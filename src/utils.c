#include <string.h>
#include <esp_chip_info.h>
#include <esp_log.h>
#include "oui_database.h"
#include "utils.h"

static const char *TAG = "UTILS";


bool isMacBroadcast(const uint8_t *mac)
{
    uint8_t broadcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    return memcmp(mac, broadcast, 6) == 0;
}


bool isMacZero(uint8_t *mac)
{
    uint8_t zero_mac[6] = {0};
    return memcmp(mac, zero_mac, 6) == 0;
}


bool isMacEqual(const uint8_t *mac1, const uint8_t *mac2)
{
    return memcmp(mac1, mac2, 6) == 0;
}


bool isMacRandomized(const uint8_t *mac)
{
    /* MAC randomizzato (privacy): unicast + locally-administered
       bit I/G (0x01) = 0  -> unicast
       bit U/L (0x02) = 1  -> locally administered (non è un OUI reale) */
    return (mac[0] & 0x03) == 0x02;
}


bool macstr_to_bytes(const char *mac_str, uint8_t *mac_out) 
{
    if (mac_str == NULL || mac_out == NULL || strlen(mac_str) != 17) {
        return false;
    }
    int bytes[6];
    if (sscanf(mac_str, "%x:%x:%x:%x:%x:%x", 
        &bytes[0], &bytes[1], &bytes[2], &bytes[3], &bytes[4], &bytes[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        mac_out[i] = (uint8_t)bytes[i];
    }
    return true;
}


void print_packet(uint8_t *data, size_t len)
{
    printf("\nPACKET DATA: ############\n");
    for(size_t i = 0; i < len; i++ )
    {
        printf("%02X ", data[i]);
    }
    printf("\n####################\n");
}


void print_buffer(uint8_t *buffer, size_t len)
{
    for(size_t i = 0; i < len; i++ )
    {
        printf("%02X ", buffer[i]);
    }
}


void print_handshake(handshake_info_t *handshake)
{
    printf("\nHANDSHAKE DATA: ############\n");
    printf("Station: ");
    print_buffer(handshake->mac_sta, sizeof(handshake->mac_sta));
    printf("\nANonce: ");
    print_buffer(handshake->anonce, sizeof(handshake->anonce));
    printf("\nSNonce: ");
    print_buffer(handshake->snonce, sizeof(handshake->snonce));
    printf("\nMIC: ");
    print_buffer(handshake->mic, sizeof(handshake->mic));
    printf("\nEAPOL: ");
    print_buffer(handshake->eapol_m2, handshake->eapol_m2_len);
    printf("\nKey Descriptor Version: %d", handshake->key_decriptor_version);
    printf("\n#####################\n");
}


uint8_t getNextChannel(uint8_t current_channel)
{
#ifdef CONFIG_SOC_WIFI_SUPPORT_5G
    const uint8_t ch5g[] = {36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165};
    const int num_ch5g = sizeof(ch5g) / sizeof(ch5g[0]);
    if (current_channel < 14) {
        return current_channel + 1;
    } 
    else if (current_channel == 14) {
        return ch5g[0]; 
    } 
    else {
        for (int i = 0; i < num_ch5g; i++) {
            if (current_channel == ch5g[i]) {
                if (i + 1 < num_ch5g) {
                    return ch5g[i + 1];
                } else {
                    return 1;
                }
            }
        }
        return 1;
    }
#else
    if( current_channel >= 14 )
    {
        return 1;
    }
    else
    {
        return current_channel + 1;
    }
#endif
}


const char *authmode_to_str(wifi_auth_mode_t m)
{
    switch (m) {
        case WIFI_AUTH_OPEN:                        return "OPEN";
        case WIFI_AUTH_WEP:                         return "WEP";
        case WIFI_AUTH_WPA_PSK:                     return "WPA_PSK";
        case WIFI_AUTH_WPA2_PSK:                    return "WPA2_PSK";
        case WIFI_AUTH_WPA_WPA2_PSK:                return "WPA_WPA2_PSK";
        case WIFI_AUTH_WPA2_ENTERPRISE:             return "WPA2_ENTERPRISE"; // Include anche WIFI_AUTH_ENTERPRISE
        case WIFI_AUTH_WPA3_PSK:                    return "WPA3_PSK";
        case WIFI_AUTH_WPA2_WPA3_PSK:               return "WPA2_WPA3_PSK";
        case WIFI_AUTH_WAPI_PSK:                    return "WAPI_PSK";
        case WIFI_AUTH_OWE:                         return "OWE";
        case WIFI_AUTH_WPA3_ENT_192:                return "WPA3_ENT_SUITE_B_192_BIT";
        case WIFI_AUTH_WPA3_EXT_PSK:                return "WPA3_EXT_PSK";
        case WIFI_AUTH_WPA3_EXT_PSK_MIXED_MODE:     return "WPA3_EXT_PSK_MIXED_MODE";
        case WIFI_AUTH_DPP:                         return "DPP";
        case WIFI_AUTH_WPA3_ENTERPRISE:             return "WPA3_ENTERPRISE";
        case WIFI_AUTH_WPA2_WPA3_ENTERPRISE:        return "WPA2_WPA3_ENTERPRISE";
        case WIFI_AUTH_WPA_ENTERPRISE:              return "WPA_ENTERPRISE";
        default:                                    return "UNKNOWN";
    }
}


const char *wifi_rate_to_str(wifi_phy_rate_t rate)
{
    switch (rate) {
        // 802.11b Rates (Long Preamble)
        case WIFI_PHY_RATE_1M_L:      return "1 Mbps (Long Preamble)";
        case WIFI_PHY_RATE_2M_L:      return "2 Mbps (Long Preamble)";
        case WIFI_PHY_RATE_5M_L:      return "5.5 Mbps (Long Preamble)";
        case WIFI_PHY_RATE_11M_L:     return "11 Mbps (Long Preamble)";
        // 802.11b Rates (Short Preamble)
        case WIFI_PHY_RATE_2M_S:      return "2 Mbps (Short Preamble)";
        case WIFI_PHY_RATE_5M_S:      return "5.5 Mbps (Short Preamble)";
        case WIFI_PHY_RATE_11M_S:     return "11 Mbps (Short Preamble)";
        // 802.11g Rates
        case WIFI_PHY_RATE_48M:       return "48 Mbps";
        case WIFI_PHY_RATE_24M:       return "24 Mbps";
        case WIFI_PHY_RATE_12M:       return "12 Mbps";
        case WIFI_PHY_RATE_6M:        return "6 Mbps";
        case WIFI_PHY_RATE_54M:       return "54 Mbps";
        case WIFI_PHY_RATE_36M:       return "36 Mbps";
        case WIFI_PHY_RATE_18M:       return "18 Mbps";
        case WIFI_PHY_RATE_9M:        return "9 Mbps";
        // 802.11n/ac/ax MCS Rates (Long Guard Interval)
        case WIFI_PHY_RATE_MCS0_LGI:  return "MCS0 (LGI)";
        case WIFI_PHY_RATE_MCS1_LGI:  return "MCS1 (LGI)";
        case WIFI_PHY_RATE_MCS2_LGI:  return "MCS2 (LGI)";
        case WIFI_PHY_RATE_MCS3_LGI:  return "MCS3 (LGI)";
        case WIFI_PHY_RATE_MCS4_LGI:  return "MCS4 (LGI)";
        case WIFI_PHY_RATE_MCS5_LGI:  return "MCS5 (LGI)";
        case WIFI_PHY_RATE_MCS6_LGI:  return "MCS6 (LGI)";
        case WIFI_PHY_RATE_MCS7_LGI:  return "MCS7 (LGI)";
#if CONFIG_SOC_WIFI_HE_SUPPORT || !CONFIG_SOC_WIFI_SUPPORTED
        case WIFI_PHY_RATE_MCS8_LGI:  return "MCS8 (LGI)";
        case WIFI_PHY_RATE_MCS9_LGI:  return "MCS9 (LGI)";
#endif
        // 802.11n/ac/ax MCS Rates (Short Guard Interval)
        case WIFI_PHY_RATE_MCS0_SGI:  return "MCS0 (SGI)";
        case WIFI_PHY_RATE_MCS1_SGI:  return "MCS1 (SGI)";
        case WIFI_PHY_RATE_MCS2_SGI:  return "MCS2 (SGI)";
        case WIFI_PHY_RATE_MCS3_SGI:  return "MCS3 (SGI)";
        case WIFI_PHY_RATE_MCS4_SGI:  return "MCS4 (SGI)";
        case WIFI_PHY_RATE_MCS5_SGI:  return "MCS5 (SGI)";
        case WIFI_PHY_RATE_MCS6_SGI:  return "MCS6 (SGI)";
        case WIFI_PHY_RATE_MCS7_SGI:  return "MCS7 (SGI)";
        
#if CONFIG_SOC_WIFI_HE_SUPPORT || !CONFIG_SOC_WIFI_SUPPORTED
        case WIFI_PHY_RATE_MCS8_SGI:  return "MCS8 (SGI)";
        case WIFI_PHY_RATE_MCS9_SGI:  return "MCS9 (SGI)";
#endif
        // Proprietary LoRa Rates
        case WIFI_PHY_RATE_LORA_250K: return "LoRa 250 Kbps";
        case WIFI_PHY_RATE_LORA_500K: return "LoRa 500 Kbps";
        
        default:                      return "UNKNOWN_RATE";
    }
}


const char *wifi_deauth_reason_to_str(uint16_t reason) 
{
    switch (reason) {
        // Core IEEE 802.11 Reasons
        case 1: return "Unspecified reason";
        case 2: return "Previous authentication no longer valid";
        case 3: return "Deauthenticated because sending station is leaving (or has left) BSS";
        case 4: return "Disassociated due to inactivity";
        case 5: return "Disassociated because AP is unable to handle all currently associated stations";
        case 6: return "Class 2 frame received from nonauthenticated station";
        case 7: return "Class 3 frame received from nonassociated station";
        case 8: return "Disassociated because sending station has left the BSS";
        case 9: return "Station requesting (re)association is not authenticated with responding station";
        case 10: return "Disassociation due to reason outside the scope of this standard";
        case 11: return "Specified information element not acceptable";
        case 12: return "Power Capability element not acceptable"; // Non gestito da molti AP
        case 13: return "Invalid information element";
        case 14: return "Message Integrity Code (MIC) failure";
        case 15: return "4-Way Handshake timeout";
        case 16: return "Group Key update timeout";
        case 17: return "Information element in 4-Way Handshake different from (Re)Association Request/Probe Response/Beacon frame";
        case 18: return "Invalid group cipher";
        case 19: return "Invalid pairwise cipher";
        case 20: return "Invalid AKMP (Authentication and Key Management Protocol)";
        case 21: return "Unsupported RSN (Robust Security Network) IE version";
        case 22: return "Invalid RSN IE capabilities";
        case 23: return "IEEE 802.1X Authentication failed";
        case 24: return "Cipher suite rejected because of the security policy";
        case 32: return "Disassociated for unspecified, QoS-related reason";
        case 33: return "Disassociated because QAP lacks sufficient bandwidth for this QSTA";
        case 34: return "Disassociated because of excessive number of frames need to be acknowledged, but are not acknowledged due to AP transmissions and/or poor channel conditions";
        case 35: return "Disassociated because QSTA is transmitting outside the limits of its TXOPs";
        case 39: return "Peer requested station to leave BSS";
        // ESP-IDF internal
        case 200: return "ESP_IDF: Beacon timeout";
        case 201: return "ESP_IDF: No AP found";
        case 202: return "ESP_IDF: Authentication failed";
        case 203: return "ESP_IDF: Association failed";
        case 204: return "ESP_IDF: Handshake timeout";
        case 205: return "ESP_IDF: Connection failed";
        case 206: return "ESP_IDF: AP dropped connection";

        default: return "Unknown reason code";
    }
}


void hex_dump_bytes(const char *tag, const uint8_t *buf, size_t len)
{
    if (!buf || len == 0) return;

    printf("%s (%u bytes)\n", tag, (unsigned)len);

    for (size_t i = 0; i < len; i += 16) {
        printf("%04u: ", (unsigned)i);
        for (size_t j = 0; j < 16 && (i + j) < len; j++) {
            printf("%02X ", buf[i + j]);
        }
        printf(" |");
        for (size_t j = 0; j < 16 && (i + j) < len; j++) {
            uint8_t c = buf[i + j];
            printf("%c", (c >= 32 && c <= 126) ? (char)c : '.');
        }
        printf("|\n");
    }
}


static int oui_compare(const void *key, const void *element) 
{
    uint32_t target = *(const uint32_t *)key;
    const mac_oui_t *entry = (const mac_oui_t *)element;
    if (target < entry->oui) return -1;
    if (target > entry->oui) return 1;
    return 0;
}


const char* resolve_mac_oui(const uint8_t mac[6]) 
{
    uint32_t target_oui = (mac[0] << 16) | (mac[1] << 8) | mac[2];

    if ((mac[0] & 0x02) == 0x02) {
        return "Randomized MAC"; 
    }
    
    size_t db_size = sizeof(oui_db) / sizeof(oui_db[0]);
    mac_oui_t *result = bsearch(&target_oui, oui_db, db_size, sizeof(mac_oui_t), oui_compare);
    if (result != NULL) {
        return result->vendor;
    }
    return "Unknown Vendor";
}


bool wifi_is_valid_channel(uint8_t channel) 
{
    if (channel >= 1 && channel <= 14) {
        return true; 
    }

#if SOC_WIFI_SUPPORT_5G
    switch (channel) {
        case 36: case 40: case 44: case 48:
        case 52: case 56: case 60: case 64:
        case 100: case 104: case 108: case 112: case 116: case 120:
        case 124: case 128: case 132: case 136: case 140: case 144:
        case 149: case 153: case 157: case 161: case 165:
            return true;
    }
#else
    if (channel > 14) {
        ESP_LOGW(TAG, "Channel %d not supported on this hardware", channel);
    }
#endif
    return false;
}


const char* get_chip_model_str(void)
{
    esp_chip_info_t info;
    esp_chip_info(&info);
    switch (info.model) {
        case CHIP_ESP32S2:  return "ESP32-S2";
        case CHIP_ESP32S3:  return "ESP32-S3";
        case CHIP_ESP32C3:  return "ESP32-C3";
        case CHIP_ESP32C5:  return "ESP32-C5";
        case CHIP_ESP32C6:  return "ESP32-C6";
        case CHIP_ESP32H2:  return "ESP32-H2";
        case CHIP_ESP32P4:  return "ESP32-P4";
        case CHIP_ESP32C61: return "ESP32-C61";
        case CHIP_ESP32H21: return "ESP32-H21";
        case CHIP_ESP32H4:  return "ESP32-H4";
        default:            return "ESP32";
    }
}