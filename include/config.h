#ifndef _CONFIG_H
#define _CONFIG_H

#include <esp_system.h>
#include <esp_wifi.h> 
#include <nvs_flash.h>
#include "nvs_keys.h"

/* WIFI CONFIGURATION */
#define DEFAULT_WIFI_SSID           "MagicWifi"
#define DEFAULT_WIFI_PASS           "MagicWifi1234"
#define DEFAULT_WIFI_MAX_CONN       5
#define DEFAULT_WIFI_CHAN           1
#define DEFAULT_WIFI_AUTH           WIFI_AUTH_WPA_WPA2_PSK
#define DEFAULT_WIFI_TX_RATE        WIFI_PHY_RATE_9M
#define DEFAULT_WIFI_HIDDEN_SSID    0


/**
 * @brief Save string value to flash
 * 
 * @param key 
 * @param value 
 */
void save_string_to_nvs(const char* key, const char* value);


/**
 * @brief Read string value from flash into a buffer of a known size.
 *
 */
esp_err_t read_string_from_nvs_sized(const char* key, char* value, size_t value_size);


/**
 * @brief Save int32 to flash
 * 
 * @param key 
 * @param value 
 */
esp_err_t save_int_to_nvs(const char* key, int32_t value);


/**
 * @brief Read int32_ from Flash
 * 
 * @param key 
 * @param value 
 * @return esp_err_t 
 */
esp_err_t read_int_from_nvs(const char* key, int32_t *value);


/**
 * @brief Save bool to flash
 * 
 * @param key 
 * @param value 
 */
esp_err_t save_bool_to_nvs(const char* key, bool value);


/**
 * @brief Read bool from flash
 * 
 * @param key 
 * @param value 
 * @return esp_err_t 
 */
esp_err_t read_bool_from_nvs(const char* key, bool *value);


/**
 * @brief Save blob to flash
 * @param key
 * @param data
 * @param length
 * @return esp_err_t
 */
esp_err_t save_blob_to_nvs(const char* key, const void* data, size_t length);


/**
 * @brief Read blob from flash into a buffer of a known size.
 * @param key
 * @param data
 * @param max_size
 * @param out_size
 * @return esp_err_t
 */
esp_err_t read_blob_from_nvs_sized(const char* key, void* data, size_t max_size, size_t* out_size);


#endif
