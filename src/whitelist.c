#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <esp_err.h>
#include <esp_log.h>
#include "config.h"
#include "whitelist.h"

static const char *TAG = "WHITELIST";
static whitelist_list_t whitelist = {0};
static whitelist_list_t temp_whitelist = {0};


static void normalize_value(wl_type_t type, const char *src, char *dst, size_t dst_size) {
    strncpy(dst, src, dst_size - 1);
    dst[dst_size - 1] = '\0';

    if (type == WL_TYPE_MAC) {
        for (size_t i = 0; dst[i] != '\0'; i++) {
            dst[i] = (char)toupper((unsigned char)dst[i]);
        }
    }
}


static int find_entry_index(const whitelist_list_t *list, wl_type_t type, const char *norm_value) {
    for (int i = 0; i < list->count; i++) {
        if (list->entries[i].type == type) {
            if (type == WL_TYPE_SSID) {
                if (strncmp(list->entries[i].value, norm_value, sizeof(list->entries[i].value)) == 0) return i;
            } else {
                if (strcasecmp(list->entries[i].value, norm_value) == 0) return i;
            }
        }
    }
    return -1;
}


static esp_err_t add_entry_to_list(whitelist_list_t *list, const char *list_name,
                                   wl_type_t type, const char *value, const char *label) {
    if (value == NULL || value[0] == '\0') {
        return ESP_ERR_INVALID_ARG;
    }

    char norm_val[sizeof(((whitelist_entry_t *)0)->value)];
    normalize_value(type, value, norm_val, sizeof(norm_val));

    // If the entry already exists, update only the label instead of duplicating the row
    int existing_idx = find_entry_index(list, type, norm_val);
    if (existing_idx >= 0) {
        if (label != NULL) {
            strncpy(list->entries[existing_idx].label, label, sizeof(list->entries[existing_idx].label) - 1);
            list->entries[existing_idx].label[sizeof(list->entries[existing_idx].label) - 1] = '\0';
        }
        return ESP_OK;
    }

    if (list->count >= WHITELIST_MAX_ENTRIES) {
        ESP_LOGW(TAG, "%s whitelist full (max %d entries)", list_name, WHITELIST_MAX_ENTRIES);
        return ESP_ERR_NO_MEM;
    }

    whitelist_entry_t *entry = &list->entries[list->count];
    memset(entry, 0, sizeof(whitelist_entry_t));
    entry->type = type;
    strncpy(entry->value, norm_val, sizeof(entry->value) - 1);

    if (label != NULL && label[0] != '\0') {
        strncpy(entry->label, label, sizeof(entry->label) - 1);
    } else {
        strncpy(entry->label, "Device", sizeof(entry->label) - 1);
    }

    list->count++;
    return ESP_OK;
}


static esp_err_t remove_entry_from_list(whitelist_list_t *list, wl_type_t type, const char *value) {
    if (value == NULL || value[0] == '\0') {
        return ESP_ERR_INVALID_ARG;
    }

    char norm_val[sizeof(((whitelist_entry_t *)0)->value)];
    normalize_value(type, value, norm_val, sizeof(norm_val));

    int idx = find_entry_index(list, type, norm_val);
    if (idx < 0) {
        return ESP_ERR_NOT_FOUND;
    }

    for (int i = idx; i < list->count - 1; i++) {
        list->entries[i] = list->entries[i + 1];
    }

    list->count--;
    memset(&list->entries[list->count], 0, sizeof(whitelist_entry_t));

    return ESP_OK;
}


/* ==================== Fixed Whitelist (NVS) ==================== */

esp_err_t whitelist_init_from_nvs(void) {
    whitelist_list_t tmp = {0};
    size_t read_size = 0;

    esp_err_t err = read_blob_from_nvs_sized(WHITELIST_NVS_KEY, &tmp, sizeof(whitelist_list_t), &read_size);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        whitelist.count = 0;
        return ESP_OK;
    }
    if (err != ESP_OK || read_size != sizeof(whitelist_list_t)) {
        ESP_LOGW(TAG, "Whitelist NVS not valid or corrupted, reset.");
        whitelist.count = 0;
        return err;
    }

    memcpy(&whitelist, &tmp, sizeof(whitelist_list_t));

    return ESP_OK;
}


esp_err_t whitelist_save_to_nvs(void) {
    return save_blob_to_nvs(WHITELIST_NVS_KEY, &whitelist, sizeof(whitelist_list_t));
}


esp_err_t whitelist_add_entry(wl_type_t type, const char *value, const char *label) {
    esp_err_t err = add_entry_to_list(&whitelist, "Fixed", type, value, label);
    if (err != ESP_OK) {
        return err;
    }
    return whitelist_save_to_nvs();
}


esp_err_t whitelist_remove_entry(wl_type_t type, const char *value) {
    esp_err_t err = remove_entry_from_list(&whitelist, type, value);
    if (err != ESP_OK) {
        return err;
    }
    return whitelist_save_to_nvs();
}


esp_err_t whitelist_clear(void) {
    memset(&whitelist, 0, sizeof(whitelist_list_t));
    return whitelist_save_to_nvs();
}


const whitelist_list_t* whitelist_get_all(void) {
    return &whitelist;
}


/* ================== Temporary Whitelist (RAM) ================== */

esp_err_t whitelist_temp_add_entry(wl_type_t type, const char *value, const char *label) {
    return add_entry_to_list(&temp_whitelist, "Temp", type, value, label);
}


esp_err_t whitelist_temp_remove_entry(wl_type_t type, const char *value) {
    return remove_entry_from_list(&temp_whitelist, type, value);
}


void whitelist_temp_clear(void) {
    memset(&temp_whitelist, 0, sizeof(whitelist_list_t));
}


const whitelist_list_t* whitelist_temp_get_all(void) {
    return &temp_whitelist;
}


/* ============== Lookup (Fixed + Temporary) ===================== */

const whitelist_entry_t* whitelist_find_entry(wl_type_t type, const char *value) {
    if (value == NULL || value[0] == '\0') {
        return NULL;
    }

    char norm_val[sizeof(((whitelist_entry_t *)0)->value)];
    normalize_value(type, value, norm_val, sizeof(norm_val));

    int idx = find_entry_index(&whitelist, type, norm_val);
    if (idx >= 0) {
        return &whitelist.entries[idx];
    }

    idx = find_entry_index(&temp_whitelist, type, norm_val);
    if (idx >= 0) {
        return &temp_whitelist.entries[idx];
    }

    return NULL;
}


bool whitelist_contains(wl_type_t type, const char *value) {
    return whitelist_find_entry(type, value) != NULL;
}


bool whitelist_has_mac(const char *mac_str) {
    return whitelist_contains(WL_TYPE_MAC, mac_str);
}


bool whitelist_has_mac_bytes(const uint8_t mac[6]) {
    if (mac == NULL) {
        return false;
    }

    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    return whitelist_contains(WL_TYPE_MAC, mac_str);
}


bool whitelist_has_ssid(const char *ssid) {
    return whitelist_contains(WL_TYPE_SSID, ssid);
}


bool whitelist_has_hostname(const char *hostname) {
    return whitelist_contains(WL_TYPE_HOSTNAME, hostname);
}