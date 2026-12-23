#ifndef _HID_H
#define _HID_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

typedef enum {
    HID_LAYOUT_US = 0,
    HID_LAYOUT_IT = 1
} hid_layout_t;

typedef enum {
    HID_EVT_TEXT,
    HID_EVT_COMBO,
    HID_EVT_MOUSE_MOVE,
    HID_EVT_MOUSE_CLICK
} hid_evt_type_t;

typedef struct {
    hid_evt_type_t type;
    hid_layout_t layout;
    char str[64];
    int8_t dx;
    int8_t dy;
    int8_t wheel;
    uint8_t btn;
} hid_evt_t;

typedef struct {
    char *script;
    hid_layout_t layout;
} badusb_ctx_t;

esp_err_t hid_init(void);
bool hid_is_mounted(void);

esp_err_t hid_run_ducky_script(const char *script, hid_layout_t layout);
void hid_stop_ducky_script(void);
bool hid_is_script_running(void);

esp_err_t hid_send_text(const char *text, hid_layout_t layout);
esp_err_t hid_send_combo(const char *combo);
esp_err_t hid_mouse_move(int8_t dx, int8_t dy, int8_t wheel);
esp_err_t hid_mouse_click(uint8_t btn_mask);

#endif /* _HID_H */