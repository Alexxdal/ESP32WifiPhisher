#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "soc/soc_caps.h"
#include "TaskManager.h"
#include "server_api.h"
#include "hid.h"

#if defined(SOC_USB_OTG_SUPPORTED) && CONFIG_TINYUSB_HID_COUNT == 1

#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "class/hid/hid_device.h"

/* --- TinyUSB Descriptors (Keyboard + Mouse) --- */
#define TUSB_DESC_TOTAL_LEN (TUD_CONFIG_DESC_LEN + CFG_TUD_HID * TUD_HID_DESC_LEN)

static const char *TAG = "USB_HID";
static bool hid_initialized = false;
static QueueHandle_t hid_queue = NULL;
static TaskHandle_t hid_live_task_handle = NULL;
static volatile bool badusb_running = false;

static const uint8_t hid_report_descriptor[] = {
    TUD_HID_REPORT_DESC_KEYBOARD(HID_REPORT_ID(HID_ITF_PROTOCOL_KEYBOARD)),
    TUD_HID_REPORT_DESC_MOUSE(HID_REPORT_ID(HID_ITF_PROTOCOL_MOUSE))
};

static const char *hid_string_descriptor[5] = {
    (char[]){0x09, 0x04},
    "Espressif",
    "ESP32 HID Device",
    "123456",
    "HID Interface",
};

static const uint8_t hid_configuration_descriptor[] = {
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, TUSB_DESC_TOTAL_LEN, TUSB_DESC_CONFIG_ATT_REMOTE_WAKEUP, 100),
    TUD_HID_DESCRIPTOR(0, 4, false, sizeof(hid_report_descriptor), 0x81, 16, 10),
};


uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) 
{
    (void)instance;
    return hid_report_descriptor;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id, hid_report_type_t report_type, uint8_t *buffer, uint16_t reqlen) 
{
    (void)instance; (void)report_id; (void)report_type; (void)buffer; (void)reqlen;
    return 0;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id, hid_report_type_t report_type, uint8_t const *buffer, uint16_t bufsize) 
{
    (void)instance; (void)report_id; (void)report_type; (void)buffer; (void)bufsize;
}


/* --- Low-level HID Report Helpers --- */
static void send_key_report(uint8_t modifier, uint8_t keycode) 
{
    if (!tud_mounted()) return;
    uint8_t keys[6] = { keycode, 0, 0, 0, 0, 0 };
    tud_hid_keyboard_report(HID_ITF_PROTOCOL_KEYBOARD, modifier, keys);
    vTaskDelay(pdMS_TO_TICKS(15));
    tud_hid_keyboard_report(HID_ITF_PROTOCOL_KEYBOARD, 0, NULL);
    vTaskDelay(pdMS_TO_TICKS(15));
}


/* Conversione ASCII -> (modifier, keycode) per layout US e IT */
static bool char_to_hid(char c, hid_layout_t layout, uint8_t *mod, uint8_t *kc) 
{
    *mod = 0;
    *kc = 0;

    if (c >= 'a' && c <= 'z') { *kc = HID_KEY_A + (c - 'a'); return true; }
    if (c >= 'A' && c <= 'Z') { *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_A + (c - 'A'); return true; }
    if (c >= '1' && c <= '9') { *kc = HID_KEY_1 + (c - '1'); return true; }
    if (c == '0') { *kc = HID_KEY_0; return true; }
    if (c == ' ') { *kc = HID_KEY_SPACE; return true; }
    if (c == '\n') { *kc = HID_KEY_ENTER; return true; }
    if (c == '\t') { *kc = HID_KEY_TAB; return true; }

    if (layout == HID_LAYOUT_IT) {
        switch (c) {
            case '!': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_1; return true;
            case '"': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_2; return true;
            case '$': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_4; return true;
            case '%': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_5; return true;
            case '&': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_6; return true;
            case '/': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_7; return true;
            case '(': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_8; return true;
            case ')': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_9; return true;
            case '=': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_0; return true;
            case '\'': *kc = HID_KEY_MINUS; return true;
            case '?': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_MINUS; return true;
            case '+': *kc = HID_KEY_BRACKET_RIGHT; return true;
            case '*': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_BRACKET_RIGHT; return true;
            case ',': *kc = HID_KEY_COMMA; return true;
            case ';': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_COMMA; return true;
            case '.': *kc = HID_KEY_PERIOD; return true;
            case ':': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_PERIOD; return true;
            case '-': *kc = HID_KEY_SLASH; return true;
            case '_': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_SLASH; return true;
            case '\\': *kc = HID_KEY_GRAVE; return true;
            case '|': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_GRAVE; return true;
            case '@': *mod = KEYBOARD_MODIFIER_RIGHTALT; *kc = HID_KEY_SEMICOLON; return true;
            case '#': *mod = KEYBOARD_MODIFIER_RIGHTALT; *kc = HID_KEY_APOSTROPHE; return true;
            case '[': *mod = KEYBOARD_MODIFIER_RIGHTALT; *kc = HID_KEY_BRACKET_LEFT; return true;
            case ']': *mod = KEYBOARD_MODIFIER_RIGHTALT; *kc = HID_KEY_BRACKET_RIGHT; return true;
            default: return false;
        }
    } else { /* US Layout */
        switch (c) {
            case '!': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_1; return true;
            case '@': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_2; return true;
            case '#': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_3; return true;
            case '$': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_4; return true;
            case '%': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_5; return true;
            case '^': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_6; return true;
            case '&': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_7; return true;
            case '*': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_8; return true;
            case '(': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_9; return true;
            case ')': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_0; return true;
            case '-': *kc = HID_KEY_MINUS; return true;
            case '_': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_MINUS; return true;
            case '=': *kc = HID_KEY_EQUAL; return true;
            case '+': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_EQUAL; return true;
            case '[': *kc = HID_KEY_BRACKET_LEFT; return true;
            case ']': *kc = HID_KEY_BRACKET_RIGHT; return true;
            case '\\': *kc = HID_KEY_BACKSLASH; return true;
            case ';': *kc = HID_KEY_SEMICOLON; return true;
            case ':': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_SEMICOLON; return true;
            case '\'': *kc = HID_KEY_APOSTROPHE; return true;
            case '"': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_APOSTROPHE; return true;
            case ',': *kc = HID_KEY_COMMA; return true;
            case '.': *kc = HID_KEY_PERIOD; return true;
            case '/': *kc = HID_KEY_SLASH; return true;
            case '?': *mod = KEYBOARD_MODIFIER_LEFTSHIFT; *kc = HID_KEY_SLASH; return true;
            default: return false;
        }
    }
}


static void type_string_blocking(const char *str, hid_layout_t layout) 
{
    for (size_t i = 0; str[i] != '\0'; i++) {
        uint8_t mod = 0, kc = 0;
        if (char_to_hid(str[i], layout, &mod, &kc)) {
            send_key_report(mod, kc);
        }
    }
}


static uint8_t parse_special_key(const char *tok) 
{
    if (strcasecmp(tok, "ENTER") == 0 || strcasecmp(tok, "RETURN") == 0) return HID_KEY_ENTER;
    if (strcasecmp(tok, "BACKSPACE") == 0) return HID_KEY_BACKSPACE;
    if (strcasecmp(tok, "TAB") == 0) return HID_KEY_TAB;
    if (strcasecmp(tok, "ESC") == 0 || strcasecmp(tok, "ESCAPE") == 0) return HID_KEY_ESCAPE;
    if (strcasecmp(tok, "SPACE") == 0) return HID_KEY_SPACE;
    if (strcasecmp(tok, "DELETE") == 0 || strcasecmp(tok, "DEL") == 0) return HID_KEY_DELETE;
    if (strcasecmp(tok, "INSERT") == 0) return HID_KEY_INSERT;
    if (strcasecmp(tok, "HOME") == 0) return HID_KEY_HOME;
    if (strcasecmp(tok, "END") == 0) return HID_KEY_END;
    if (strcasecmp(tok, "PAGEUP") == 0) return HID_KEY_PAGE_UP;
    if (strcasecmp(tok, "PAGEDOWN") == 0) return HID_KEY_PAGE_DOWN;
    if (strcasecmp(tok, "UP") == 0 || strcasecmp(tok, "UPARROW") == 0) return HID_KEY_ARROW_UP;
    if (strcasecmp(tok, "DOWN") == 0 || strcasecmp(tok, "DOWNARROW") == 0) return HID_KEY_ARROW_DOWN;
    if (strcasecmp(tok, "LEFT") == 0 || strcasecmp(tok, "LEFTARROW") == 0) return HID_KEY_ARROW_LEFT;
    if (strcasecmp(tok, "RIGHT") == 0 || strcasecmp(tok, "RIGHTARROW") == 0) return HID_KEY_ARROW_RIGHT;
    if (tok[0] == 'F' && isdigit((unsigned char)tok[1])) {
        int fn = atoi(tok + 1);
        if (fn >= 1 && fn <= 12) return HID_KEY_F1 + (fn - 1);
    }
    if (strlen(tok) == 1) {
        char c = tolower((unsigned char)tok[0]);
        if (c >= 'a' && c <= 'z') return HID_KEY_A + (c - 'a');
        if (c >= '1' && c <= '9') return HID_KEY_1 + (c - '1');
        if (c == '0') return HID_KEY_0;
    }
    return 0;
}


static void execute_combo_blocking(const char *combo_str) 
{
    char buf[64];
    strlcpy(buf, combo_str, sizeof(buf));

    uint8_t mod = 0;
    uint8_t kc = 0;

    char *saveptr = NULL;
    char *tok = strtok_r(buf, "+ ", &saveptr);
    while (tok) {
        if (strcasecmp(tok, "CTRL") == 0 || strcasecmp(tok, "CONTROL") == 0) mod |= KEYBOARD_MODIFIER_LEFTCTRL;
        else if (strcasecmp(tok, "SHIFT") == 0) mod |= KEYBOARD_MODIFIER_LEFTSHIFT;
        else if (strcasecmp(tok, "ALT") == 0) mod |= KEYBOARD_MODIFIER_LEFTALT;
        else if (strcasecmp(tok, "GUI") == 0 || strcasecmp(tok, "WINDOWS") == 0 || strcasecmp(tok, "WIN") == 0) mod |= KEYBOARD_MODIFIER_LEFTGUI;
        else {
            uint8_t k = parse_special_key(tok);
            if (k) kc = k;
        }
        tok = strtok_r(NULL, "+ ", &saveptr);
    }
    send_key_report(mod, kc);
}


/* --- Live HID Task --- */
static void hid_live_task(void *pvParam) 
{
    (void)pvParam;
    hid_evt_t evt;
    while (1) {
        if (xQueueReceive(hid_queue, &evt, portMAX_DELAY) == pdTRUE) {
            if (!tud_mounted()) continue;

            switch (evt.type) {
                case HID_EVT_TEXT:
                    type_string_blocking(evt.str, evt.layout);
                    break;
                case HID_EVT_COMBO:
                    execute_combo_blocking(evt.str);
                    break;
                case HID_EVT_MOUSE_MOVE:
                    tud_hid_mouse_report(HID_ITF_PROTOCOL_MOUSE, 0x00, evt.dx, evt.dy, evt.wheel, 0);
                    break;
                case HID_EVT_MOUSE_CLICK:
                    tud_hid_mouse_report(HID_ITF_PROTOCOL_MOUSE, evt.btn, 0, 0, 0, 0);
                    vTaskDelay(pdMS_TO_TICKS(30));
                    tud_hid_mouse_report(HID_ITF_PROTOCOL_MOUSE, 0x00, 0, 0, 0, 0);
                    break;
            }
        }
    }
}


/* --- BadUSB DuckyScript Task --- */
static void badusb_script_task(void *pvParam) 
{
    badusb_ctx_t *ctx = (badusb_ctx_t *)pvParam;
    int default_delay = 0;

    ws_log("info", "BadUSB: Execution started.");

    char *saveptr = NULL;
    char *line = strtok_r(ctx->script, "\r\n", &saveptr);

    while (line && badusb_running) {
        while (*line == ' ' || *line == '\t') line++;

        if (*line != '\0' && strncasecmp(line, "REM", 3) != 0) {
            if (strncasecmp(line, "DELAY ", 6) == 0) {
                int ms = atoi(line + 6);
                while (ms > 0 && badusb_running) {
                    int step = (ms > 50) ? 50 : ms;
                    vTaskDelay(pdMS_TO_TICKS(step));
                    ms -= step;
                }
            } else if (strncasecmp(line, "DEFAULT_DELAY ", 14) == 0) {
                default_delay = atoi(line + 14);
            } else if (strncasecmp(line, "STRING ", 7) == 0) {
                type_string_blocking(line + 7, ctx->layout);
            } else {
                execute_combo_blocking(line);
            }

            if (default_delay > 0 && badusb_running) {
                vTaskDelay(pdMS_TO_TICKS(default_delay));
            }
        }
        line = strtok_r(NULL, "\r\n", &saveptr);
    }

    ws_log(badusb_running ? "success" : "warning",
           badusb_running ? "BadUSB: Payload completed." : "BadUSB: Payload aborted.");

    badusb_running = false;
    free(ctx->script);
    free(ctx);

    task_manager_unregister_current_task();
    vTaskDelete(NULL);
}


/* --- Public API --- */
esp_err_t hid_init(void) 
{
    if (hid_initialized) return ESP_OK;

    tinyusb_config_t tusb_cfg = TINYUSB_DEFAULT_CONFIG();
    tusb_cfg.descriptor.device = NULL;
    tusb_cfg.descriptor.full_speed_config = hid_configuration_descriptor;
    tusb_cfg.descriptor.string = hid_string_descriptor;
    tusb_cfg.descriptor.string_count = sizeof(hid_string_descriptor) / sizeof(hid_string_descriptor[0]);
#if (TUD_OPT_HIGH_SPEED)
    tusb_cfg.descriptor.high_speed_config = hid_configuration_descriptor;
#endif

    esp_err_t err = tinyusb_driver_install(&tusb_cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "TinyUSB init failed: %s", esp_err_to_name(err));
        return err;
    }

    hid_queue = xQueueCreate(32, sizeof(hid_evt_t));
    if (!hid_queue) return ESP_ERR_NO_MEM;

    task_manager_create_task(hid_live_task, "hid_live_task", 3072, NULL, 5, &hid_live_task_handle);
    hid_initialized = true;
    ESP_LOGI(TAG, "USB HID initialized.");
    return ESP_OK;
}


bool hid_is_mounted(void) 
{
    return hid_initialized && tud_mounted();
}


bool hid_is_script_running(void) 
{
    return badusb_running;
}


esp_err_t hid_run_ducky_script(const char *script, hid_layout_t layout) 
{
    if (!hid_initialized) hid_init();
    if (!tud_mounted()) return ESP_ERR_INVALID_STATE;
    if (badusb_running) return ESP_ERR_INVALID_STATE;

    badusb_ctx_t *ctx = malloc(sizeof(badusb_ctx_t));
    if (!ctx) return ESP_ERR_NO_MEM;

    ctx->script = strdup(script);
    if (!ctx->script) {
        free(ctx);
        return ESP_ERR_NO_MEM;
    }
    ctx->layout = layout;
    badusb_running = true;

    task_manager_create_task(badusb_script_task, "badusb_task", 4096, ctx, 5, NULL);
    return ESP_OK;
}


void hid_stop_ducky_script(void) 
{
    badusb_running = false;
}


esp_err_t hid_send_text(const char *text, hid_layout_t layout) 
{
    if (!hid_initialized || !hid_queue || !text) return ESP_ERR_INVALID_STATE;
    hid_evt_t evt = { .type = HID_EVT_TEXT, .layout = layout };
    strlcpy(evt.str, text, sizeof(evt.str));
    return (xQueueSend(hid_queue, &evt, 0) == pdTRUE) ? ESP_OK : ESP_ERR_TIMEOUT;
}


esp_err_t hid_send_combo(const char *combo) 
{
    if (!hid_initialized || !hid_queue || !combo) return ESP_ERR_INVALID_STATE;
    hid_evt_t evt = { .type = HID_EVT_COMBO };
    strlcpy(evt.str, combo, sizeof(evt.str));
    return (xQueueSend(hid_queue, &evt, 0) == pdTRUE) ? ESP_OK : ESP_ERR_TIMEOUT;
}


esp_err_t hid_mouse_move(int8_t dx, int8_t dy, int8_t wheel) 
{
    if (!hid_initialized || !hid_queue) return ESP_ERR_INVALID_STATE;
    hid_evt_t evt = { .type = HID_EVT_MOUSE_MOVE, .dx = dx, .dy = dy, .wheel = wheel };
    return (xQueueSend(hid_queue, &evt, 0) == pdTRUE) ? ESP_OK : ESP_ERR_TIMEOUT;
}


esp_err_t hid_mouse_click(uint8_t btn_mask) 
{
    if (!hid_initialized || !hid_queue) return ESP_ERR_INVALID_STATE;
    hid_evt_t evt = { .type = HID_EVT_MOUSE_CLICK, .btn = btn_mask };
    return (xQueueSend(hid_queue, &evt, 0) == pdTRUE) ? ESP_OK : ESP_ERR_TIMEOUT;
}

#else
esp_err_t hid_init(void) { return ESP_ERR_NOT_SUPPORTED; }
bool hid_is_mounted(void) { return false; }
bool hid_is_script_running(void) { return false; }
esp_err_t hid_run_ducky_script(const char *script, hid_layout_t layout) { (void)script; (void)layout; return ESP_ERR_NOT_SUPPORTED; }
void hid_stop_ducky_script(void) {}
esp_err_t hid_send_text(const char *text, hid_layout_t layout) { (void)text; (void)layout; return ESP_ERR_NOT_SUPPORTED; }
esp_err_t hid_send_combo(const char *combo) { (void)combo; return ESP_ERR_NOT_SUPPORTED; }
esp_err_t hid_mouse_move(int8_t dx, int8_t dy, int8_t wheel) { (void)dx; (void)dy; (void)wheel; return ESP_ERR_NOT_SUPPORTED; }
esp_err_t hid_mouse_click(uint8_t btn_mask) { (void)btn_mask; return ESP_ERR_NOT_SUPPORTED; }
#endif