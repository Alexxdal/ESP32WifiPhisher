#ifndef _UTILS_H
#define _UTILS_H

#include <esp_system.h>
#include "sniffer.h"


/**
 * @brief Check if a MAC Address is broadcast
 * 
 * @param mac 
 * @return true 
 * @return false 
 */
bool isMacBroadcast(const uint8_t *mac);


/**
 * @brief Check if a MAC Address is Zero
 * 
 * @param mac 
 * @return true 
 * @return false 
 */
bool isMacZero(uint8_t *mac);


/**
 * @brief Check if two MAC Addresses are equal
 * 
 * @param mac1 
 * @param mac2 
 * @return true 
 * @return false 
 */
bool isMacEqual(const uint8_t *mac1, const uint8_t *mac2);


/**
 * @brief Check if a MAC Address is randomized (locally administered)
 * 
 * @param mac 
 * @return true 
 * @return false 
 */
bool isMacRandomized(const uint8_t *mac);


/**
 * @brief Convert MAC String to byte array
 * 
 * @param mac_str MAC String char array
 * @param mac_out Pointer to byte array
 */
bool macstr_to_bytes(const char *mac_str, uint8_t *mac_out);


/**
 * @brief Print packet bytes
 * 
 * @param data 
 * @param len 
 */
void print_packet(uint8_t *data, size_t len);


/**
 * @brief Print buffer data
 * 
 * @param buffer 
 * @param len 
 */
void print_buffer(uint8_t *buffer, size_t len);


/**
 * @brief Print handshake information
 * 
 * @param handshake 
 */
void print_handshake(handshake_info_t *handshake);


/**
 * @brief Get the Next Wifi Channel
 * 
 * @param current_channel 
 * @return uint8_t 
 */
uint8_t getNextChannel(uint8_t current_channel);


/**
 * @brief Convert wifi_auth_mode_t to string
 * 
 * @param m 
 * @return const char* 
 */
const char *authmode_to_str(wifi_auth_mode_t m);


/**
 * @brief Convert wifi_phy_rate_t to string
 * 
 * @param rate 
 * @return const char* 
 */
const char *wifi_rate_to_str(wifi_phy_rate_t rate);


/**
 * @brief Convert wifi deauth reason to string
 * 
 * @param reason 
 * @return const char* 
 */
const char *wifi_deauth_reason_to_str(uint16_t reason);


/**
 * @brief Hex dump bytes
 * 
 * @param tag 
 * @param buf 
 * @param len 
 */
void hex_dump_bytes(const char *tag, const uint8_t *buf, size_t len);


/**
 * @brief Resolve MAC OUI to Vendor Name
 * 
 * @param mac 
 * @return const char* 
 */
const char* resolve_mac_oui(const uint8_t mac[6]);


/**
 * @brief Check if a WiFi channel is valid for the current hardware
 * 
 * @param channel
 * @return true
 */
bool wifi_is_valid_channel(uint8_t channel);


/**
 * @brief Get the chip model string
 * 
 * @return const char* 
 */
const char* get_chip_model_str(void);

#endif