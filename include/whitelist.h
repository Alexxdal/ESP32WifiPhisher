#ifndef _WHITELIST_H_
#define _WHITELIST_H_

#include <stdbool.h>
#include <stdint.h>
#include <esp_err.h>

#define WHITELIST_MAX_ENTRIES 10


typedef enum {
    WL_TYPE_MAC = 0,
    WL_TYPE_SSID = 1,
    WL_TYPE_HOSTNAME = 2
} wl_type_t;


typedef struct __attribute__((packed)) {
    uint8_t type;
    char value[33];
    char label[24];
} whitelist_entry_t;


typedef struct __attribute__((packed)) {
    uint8_t count;
    whitelist_entry_t entries[WHITELIST_MAX_ENTRIES];
} whitelist_list_t;


/* ==================== Fixed Whitelist (NVS) ==================== */

/**
 * @brief Initialize the fixed whitelist from NVS storage.
 *
 * @return esp_err_t
 */
esp_err_t whitelist_init_from_nvs(void);


/**
 * @brief Save the fixed whitelist to NVS storage.
 *
 * @return esp_err_t
 */
esp_err_t whitelist_save_to_nvs(void);


/**
 * @brief Add an entry to the fixed whitelist (persisted in NVS).
 *        If the entry already exists, update its label.
 *
 * @param type The type of the entry.
 * @param value The value of the entry.
 * @param label The label of the entry.
 * @return esp_err_t
 */
esp_err_t whitelist_add_entry(wl_type_t type, const char *value, const char *label);


/**
 * @brief Remove an entry from the fixed whitelist.
 *
 * @param type The type of the entry.
 * @param value The value of the entry.
 * @return esp_err_t
 */
esp_err_t whitelist_remove_entry(wl_type_t type, const char *value);


/**
 * @brief Clear the fixed whitelist (and save to NVS).
 *
 * @return esp_err_t
 */
esp_err_t whitelist_clear(void);


/**
 * @brief Get a pointer to the fixed whitelist.
 *
 * @return const whitelist_list_t*
 */
const whitelist_list_t* whitelist_get_all(void);



/* ================== Temporary Whitelist (RAM) ================== */

/**
 * @brief Add an entry to the temporary whitelist (RAM only, lost on reboot).
 *        If the entry already exists, update its label.
 *
 * @param type The type of the entry.
 * @param value The value of the entry.
 * @param label The label of the entry.
 * @return esp_err_t
 */
esp_err_t whitelist_temp_add_entry(wl_type_t type, const char *value, const char *label);


/**
 * @brief Remove an entry from the temporary whitelist.
 *
 * @param type The type of the entry.
 * @param value The value of the entry.
 * @return esp_err_t
 */
esp_err_t whitelist_temp_remove_entry(wl_type_t type, const char *value);


/**
 * @brief Clear the temporary whitelist.
 */
void whitelist_temp_clear(void);


/**
 * @brief Get a pointer to the temporary whitelist.
 *
 * @return const whitelist_list_t*
 */
const whitelist_list_t* whitelist_temp_get_all(void);


/* ============== Lookup (Fixed + Temporary) ===================== */


/**
 * @brief Find an entry in either the fixed or temporary whitelist.
 *
 * @param type The type of the entry.
 * @param value The value of the entry.
 * @return const whitelist_entry_t* Pointer to the entry if found, NULL otherwise.
 */
const whitelist_entry_t* whitelist_find_entry(wl_type_t type, const char *value);


/**
 * @brief Check if an entry exists in either the fixed or temporary whitelist.
 *
 * @param type The type of the entry.
 * @param value The value of the entry.
 * @return true if present, false otherwise.
 */
bool whitelist_contains(wl_type_t type, const char *value);


/**
 * @brief Check if a MAC address string (e.g. "AA:BB:CC:DD:EE:FF") is in either whitelist.
 */
bool whitelist_has_mac(const char *mac_str);


/**
 * @brief Check if a raw 6-byte MAC address is in either whitelist.
 */
bool whitelist_has_mac_bytes(const uint8_t mac[6]);


/**
 * @brief Check if an SSID is in either whitelist.
 */
bool whitelist_has_ssid(const char *ssid);


/**
 * @brief Check if a hostname is in either whitelist.
 */
bool whitelist_has_hostname(const char *hostname);


#endif // _WHITELIST_H_