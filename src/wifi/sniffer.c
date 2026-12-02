#include <string.h>
#include <esp_wifi.h>
#include <esp_log.h>
#include <esp_timer.h>
#include <esp_err.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/event_groups.h>
#include <cJSON.h>
#include "wifi_attacks.h"
#include "sniffer.h"
#include "libwifi_extension.h"
#include "wifiMng.h"
#include "utils.h"
#include "target.h"
#include "server_api.h"
#include "evil_twin.h"
#include "karma_attack.h"
#include "deauther.h"
#include "TaskManager.h"

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    #include "esp_wifi_usb.h"
#endif

#define HANDSHAKE_TIMEOUT_US 2000000 // 2 Seconds timeout between M1 and M2 and M3

static const char *TAG = "SNIFFER";

/* Tasks Priority and queue len */
#define PACKET_PARSING_TASK_PRIO            10
#define PACKET_QUEUE_LEN                    50
#define CHANNEL_HOPPING_TASK_PRIO           3
/* Sniffer task status bits */
#define SNIFFER_EVT_TASK_RUNNING            (1 << 0)
#define SNIFFER_EVT_TASK_EXITED             (1 << 1)
/* Channel hopping task status bits */
#define CH_HOP_EVT_TASK_RUNNING             (1 << 0)
#define CH_HOP_EVT_TASK_EXITED              (1 << 1)

/* Queue and semaphore */
static QueueHandle_t packet_queue = NULL;
static SemaphoreHandle_t clients_semaphore = NULL;
static SemaphoreHandle_t aps_semaphore = NULL;
static SemaphoreHandle_t handshake_semaphore = NULL;
static SemaphoreHandle_t probes_semaphore = NULL;
static EventGroupHandle_t sniffer_evt = NULL;

/* Tasks handlers */
static TaskHandle_t packet_parsing_task_handle = NULL;
static TaskHandle_t channel_hopping_task_handle = NULL;
static volatile bool packet_parsing_task_running = false;
static volatile bool channel_hopping_task_running = false;

/* Group Bits */
#define SCAN_DONE_BIT (1<<0)
#define ROC_DONE_BIT (1<<0)
static EventGroupHandle_t scan_evt = NULL;
static EventGroupHandle_t roc_evt = NULL;
static EventGroupHandle_t ch_hop_evt = NULL;
static esp_event_handler_instance_t scan_done_event_instance = NULL;
static esp_event_handler_instance_t roc_done_event_instance = NULL;

/* Client and target info */
static client_list_t clients = {0};
static handshake_info_list_t captured_handshakes = {0};
static probe_request_list_t captured_probes = {0};
static aps_info_t detected_aps = {0};

static uint8_t own_ap_bssid[6] = {0};

/* Filters for promiscous mode */
static int filter_type_main = 0;
static uint32_t filter_subtype_mask = 0;
static uint8_t filter_channel = 0;
static uint8_t filter_bssid[6] = {0};
static bool filter_bssid_enabled = false;
static bool live_packet_analyzer = false;

/* Callback */
sniffer_packet_t callback_sniffer_pkt = {0};

/* Private Functions */
static void wifi_sniffer_channel_hopping_task(void *param);
static void add_client_to_list(const uint8_t *mac, const uint8_t *bssid, uint16_t length, bool is_tx, int8_t rssi, uint8_t channel);


esp_err_t wifi_sniffer_init(void)
{
    /* Init semaphore */
    clients_semaphore = xSemaphoreCreateMutex();
    if (clients_semaphore == NULL) return ESP_ERR_NO_MEM;

    aps_semaphore = xSemaphoreCreateMutex();
    if (aps_semaphore == NULL) return ESP_ERR_NO_MEM;

    handshake_semaphore = xSemaphoreCreateMutex();
    if (handshake_semaphore == NULL) return ESP_ERR_NO_MEM;

    probes_semaphore = xSemaphoreCreateMutex();
    if (probes_semaphore == NULL) return ESP_ERR_NO_MEM;

    sniffer_evt = xEventGroupCreate();
    if(sniffer_evt == NULL) return ESP_ERR_NO_MEM;

    scan_evt = xEventGroupCreate();
    if(scan_evt == NULL) return ESP_ERR_NO_MEM;

    roc_evt = xEventGroupCreate();
    if(roc_evt == NULL) return ESP_ERR_NO_MEM;

    ch_hop_evt = xEventGroupCreate();
    if(ch_hop_evt == NULL) return ESP_ERR_NO_MEM;

    esp_wifi_get_mac(WIFI_IF_AP, own_ap_bssid);

    return ESP_OK;
}


static void enrich_ap_record_from_beacom(ap_ext_t *record, struct libwifi_bss *bss)
{
    // 1. Impostazione WPS nativa da libwifi
    record->wps = bss->wps;

    // 2. Inizializzazione default sicuri (Rete Aperta)
    record->authmode = WIFI_AUTH_OPEN;
    record->pairwise_cipher = WIFI_CIPHER_TYPE_NONE;
    record->group_cipher = WIFI_CIPHER_TYPE_NONE;

    uint64_t enc = bss->encryption_info;

    if (enc != 0) {
        /* =========================================
         *  MAPPATURA AUTH MODE E TIPI DI RETE
         * ========================================= */
        if (enc & WPA3) {
            // Controlla se è una rete in Transition Mode (WPA2 + WPA3)
            if (enc & WPA2) {
                record->authmode = WIFI_AUTH_WPA2_WPA3_PSK;
            } 
            // OWE (Enhanced Open) è sotto l'ombrello di WPA3 nelle definizioni
            else if (enc & LIBWIFI_AKM_SUITE_OWE) {
                record->authmode = WIFI_AUTH_OWE;
            } 
            else if ((enc & LIBWIFI_AKM_SUITE_1X_SUITEB_SHA256) || (enc & LIBWIFI_AKM_SUITE_1X_SUITEB_SHA384)) {
                record->authmode = WIFI_AUTH_WPA3_ENT_192;
            }
            else {
                record->authmode = WIFI_AUTH_WPA3_PSK; // Default WPA3 SAE
            }
        }
        else if (enc & WPA2) {
            // Controlla se è mista WPA1 / WPA2
            if (enc & WPA) {
                record->authmode = WIFI_AUTH_WPA_WPA2_PSK;
            } 
            // Controlla se è una rete Enterprise (802.1X)
            else if (enc & LIBWIFI_AKM_SUITE_1X) {
                record->authmode = WIFI_AUTH_WPA2_ENTERPRISE;
            } 
            else {
                record->authmode = WIFI_AUTH_WPA2_PSK;
            }
        }
        else if (enc & WPA) {
            record->authmode = WIFI_AUTH_WPA_PSK;
        }
        else if (enc & WEP) {
            record->authmode = WIFI_AUTH_WEP;
        }
        /* =========================================
         *  MAPPATURA PAIRWISE (UNICAST) CIPHER
         * ========================================= */
        if ((enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_CCMP128) || (enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_CCMP256) || 
            (enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_GCMP128) || (enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_GCMP256)) {
            record->pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
        } 
        else if (enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_TKIP) {
            record->pairwise_cipher = WIFI_CIPHER_TYPE_TKIP;
        } 
        else if (enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_WEP104) {
            record->pairwise_cipher = WIFI_CIPHER_TYPE_WEP104;
        } 
        else if (enc & LIBWIFI_PAIRWISE_CIPHER_SUITE_WEP40) {
            record->pairwise_cipher = WIFI_CIPHER_TYPE_WEP40;
        }
        /* =========================================
         *  MAPPATURA GROUP (MULTICAST) CIPHER
         * ========================================= */
        if ((enc & LIBWIFI_GROUP_CIPHER_SUITE_CCMP128) || (enc & LIBWIFI_GROUP_CIPHER_SUITE_CCMP256) ||
            (enc & LIBWIFI_GROUP_CIPHER_SUITE_GCMP128) || (enc & LIBWIFI_GROUP_CIPHER_SUITE_GCMP256)) {
            record->group_cipher = WIFI_CIPHER_TYPE_CCMP;
        } 
        else if (enc & LIBWIFI_GROUP_CIPHER_SUITE_TKIP) {
            record->group_cipher = WIFI_CIPHER_TYPE_TKIP;
        } 
        else if (enc & LIBWIFI_GROUP_CIPHER_SUITE_WEP104) {
            record->group_cipher = WIFI_CIPHER_TYPE_WEP104;
        } 
        else if (enc & LIBWIFI_GROUP_CIPHER_SUITE_WEP40) {
            record->group_cipher = WIFI_CIPHER_TYPE_WEP40;
        }
    }
}


static void wifi_event_scan_done_handler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data)
{
    if(event_base != WIFI_EVENT) return;
    if (event_id == WIFI_EVENT_SCAN_DONE) 
    {
        if(scan_evt) xEventGroupSetBits(scan_evt, SCAN_DONE_BIT);
    }
}


static void wifi_event_roc_done_handler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data)
{
    if(event_base != WIFI_EVENT) return;
    if (event_id == WIFI_EVENT_ROC_DONE) 
    {
        if(roc_evt) xEventGroupSetBits(roc_evt, ROC_DONE_BIT);
    }
}


IRAM_ATTR static void promiscuous_callback(void *buf, wifi_promiscuous_pkt_type_t type)
{
    const wifi_promiscuous_pkt_t *packet = (wifi_promiscuous_pkt_t *)buf;
    uint16_t len = packet->rx_ctrl.sig_len;

    // Ignore CRTL packet
    if ((packet->payload[0] & 0x0C) == 0x04) {
        return; 
    }

    if (packet_queue == NULL) {
        return; // Queue not initialized
    }

    if (len == 0 || len > PACKET_MAX_PAYLOAD_LEN) {
        return;
    }

    if(packet->rx_ctrl.channel != filter_channel && filter_channel != 0) {
        return;
    }

    if (filter_bssid_enabled) 
    {
        bool match = false;
        const uint8_t *payload = packet->payload;
        // Controllo Addr1 (Destinazione) - Presente se len >= 10
        if (len >= 10 && memcmp(payload + 4, filter_bssid, 6) == 0) match = true;
        // Controllo Addr2 (Sorgente) - Presente se len >= 16
        else if (len >= 16 && memcmp(payload + 10, filter_bssid, 6) == 0) match = true;
        // Controllo Addr3 (BSSID/Filtering) - Presente se len >= 22
        else if (len >= 22 && memcmp(payload + 16, filter_bssid, 6) == 0) match = true;

        if (!match) {
            return;
        }
    }

    callback_sniffer_pkt.length = packet->rx_ctrl.sig_len;
    callback_sniffer_pkt.rssi = packet->rx_ctrl.rssi;
    callback_sniffer_pkt.channel = packet->rx_ctrl.channel;
    memcpy(callback_sniffer_pkt.payload, packet->payload, callback_sniffer_pkt.length);

    if( xQueueSend(packet_queue, &callback_sniffer_pkt, 0) != pdTRUE ) {
        return;
    }
}


__attribute__((unused)) static void wifi_sniffer_capture_beacon(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if(frame == NULL || sniffer_pkt == NULL || probes_semaphore == NULL) return;

    if (frame->frame_control.type != TYPE_MANAGEMENT || frame->frame_control.subtype != SUBTYPE_BEACON) {
        return;
    }

    struct libwifi_bss beacon_info = {0};
    if (libwifi_parse_beacon(&beacon_info, frame) == 0)
    {
        if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(10)) == pdTRUE) 
        {
            const uint8_t *bssid = (uint8_t *)frame->header.mgmt_ordered.addr3; //AP Mac
            
            /* 1. Controlla se l'AP è già presente nella lista */
            for (int i = 0; i < detected_aps.count; i++) {
                if (memcmp(detected_aps.ap[i].bssid, bssid, 6) == 0) {
                    // Aggiorna i dati con l'ultimo beacon ricevuto
                    detected_aps.ap[i].rssi = sniffer_pkt->rssi;
                    detected_aps.ap[i].primary = sniffer_pkt->channel;
                    detected_aps.ap[i].packets_rx++;
                    detected_aps.ap[i].last_seen_us = esp_timer_get_time();

                    // Se prima l'SSID era nascosto e ora è visibile, aggiornalo
                    if (strlen(beacon_info.ssid) > 0 && strlen((char*)detected_aps.ap[i].ssid) == 0) {
                        strncpy((char *)detected_aps.ap[i].ssid, beacon_info.ssid, 32);
                    }
                    
                    xSemaphoreGive(aps_semaphore);
                    goto cleanup;
                }
            }
            
            /* 2. Nuovo AP Rilevato */
            if (detected_aps.count < MAX_AP) {
                ap_ext_t *new_ap = &detected_aps.ap[detected_aps.count];
                
                // Inizializza a zero l'intera struttura del nuovo AP
                memset(new_ap, 0, sizeof(ap_ext_t));
                
                // Copia i dati base estratti da libwifi e dal pacchetto sniffer
                memcpy(new_ap->bssid, bssid, 6);
                if (strlen(beacon_info.ssid) > 0) {
                    strncpy((char *)new_ap->ssid, beacon_info.ssid, 32);
                }
                
                new_ap->rssi = sniffer_pkt->rssi;
                new_ap->primary = sniffer_pkt->channel;
                
                // Imposta le statistiche iniziali
                new_ap->packets_rx = 1;
                new_ap->last_seen_us = esp_timer_get_time();
                
                detected_aps.count++;
                
                ESP_LOGI(TAG, "New AP: %s (BSSID: %02x:%02x:%02x:%02x:%02x:%02x) CH: %d RSSI: %d", 
                         strlen((char*)new_ap->ssid) > 0 ? (char*)new_ap->ssid : "Hidden SSID",
                         bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
                         new_ap->primary, new_ap->rssi);
            }
            xSemaphoreGive(aps_semaphore);
        }
    cleanup:
        libwifi_free_bss(&beacon_info);
    }
}


static void wifi_sniffer_capture_probes(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if(frame == NULL || sniffer_pkt == NULL || probes_semaphore == NULL) return;

    if (frame->frame_control.type != TYPE_MANAGEMENT || frame->frame_control.subtype != SUBTYPE_PROBE_REQ) return;

    struct libwifi_sta probe_req_info = {0};
    if (libwifi_parse_probe_req(&probe_req_info, frame) == 0)
    {
        if(strlen(probe_req_info.ssid) == 0) {
            goto cleanup;
        }

        if (xSemaphoreTake(probes_semaphore, pdMS_TO_TICKS(10)) == pdTRUE) 
        {
            const uint8_t *dst_mac = (uint8_t *)&frame->header.data.addr1;
            const uint8_t *src_mac = (uint8_t *)frame->header.mgmt_ordered.addr2;
            /* Check if this is a new probe request */
            for (int i = 0; i < captured_probes.num_probes; i++) {
                if (memcmp(captured_probes.probes[i].ssid, probe_req_info.ssid, 32) == 0) {
                    /* Check if randomized mac is sending the same probe request */
                    if (isMacRandomized(src_mac) && isMacRandomized(captured_probes.probes[i].mac)) {
                        memcpy(captured_probes.probes[i].mac, src_mac, 6);
                        captured_probes.probes[i].rssi = sniffer_pkt->rssi;
                        captured_probes.probes[i].channel = sniffer_pkt->channel;
                        xSemaphoreGive(probes_semaphore);
                        goto cleanup;
                    }
                    else if (isMacEqual(captured_probes.probes[i].mac, src_mac)) {
                        captured_probes.probes[i].rssi = sniffer_pkt->rssi;
                        captured_probes.probes[i].channel = sniffer_pkt->channel;
                        xSemaphoreGive(probes_semaphore);
                        goto cleanup;
                    }
                }
            }
            /* New Probe Request */
            if (captured_probes.num_probes < MAX_PROBE_REQ) {
                memcpy(captured_probes.probes[captured_probes.num_probes].mac, src_mac, 6);
                strncpy(captured_probes.probes[captured_probes.num_probes].ssid, probe_req_info.ssid, 32);
                captured_probes.probes[captured_probes.num_probes].rssi = sniffer_pkt->rssi;
                captured_probes.probes[captured_probes.num_probes].channel = sniffer_pkt->channel;
                captured_probes.num_probes++;
                ws_log(TAG, "New Probe Req: %s from "MACSTR, probe_req_info.ssid, MAC2STR(src_mac));
                ESP_LOGI(TAG, "New Probe Req: %s from "MACSTR, probe_req_info.ssid, MAC2STR(src_mac));
            }
            /* Is better to skip randomized mac clients from probe request */
            if (!isMacRandomized(src_mac)) {
                add_client_to_list(src_mac, dst_mac, sniffer_pkt->length, true, sniffer_pkt->rssi, sniffer_pkt->channel);
            }
            xSemaphoreGive(probes_semaphore);
        }
    cleanup:
        libwifi_free_sta(&probe_req_info);
    }
}


static void wifi_sniffer_capture_assoc_req(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if(frame == NULL || sniffer_pkt == NULL || aps_semaphore == NULL) return;

    if (frame->frame_control.type != TYPE_MANAGEMENT) return;
    if (frame->frame_control.subtype != SUBTYPE_ASSOC_REQ && frame->frame_control.subtype != SUBTYPE_REASSOC_REQ) return;

    const uint8_t *bssid_mac = (uint8_t *)frame->header.mgmt_ordered.addr3;

    struct libwifi_sta sta_info = {0};
    if (frame->frame_control.subtype == SUBTYPE_ASSOC_REQ) {
        if (libwifi_parse_assoc_req(&sta_info, frame) != 0) {
            return;
        }
    } else if (frame->frame_control.subtype == SUBTYPE_REASSOC_REQ) {
        if (libwifi_parse_reassoc_req(&sta_info, frame) != 0) {
            return;
        }
    }

    if (strnlen(sta_info.ssid, 32) > 0) 
    {
        if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(10)) == pdTRUE) 
        {
            for(int i = 0; i < detected_aps.count; i++) {
                if (memcmp(detected_aps.ap[i].bssid, bssid_mac, 6) == 0) 
                {
                    if(detected_aps.ap[i].ssid[0] == '\0') 
                    {
                        memcpy(detected_aps.ap[i].ssid, sta_info.ssid, 33);
                        ESP_LOGI(TAG, "Found hidden SSID for AP "MACSTR ": %s", MAC2STR(bssid_mac), sta_info.ssid);
                        ws_log(TAG, "Found hidden SSID for AP "MACSTR ": %s", MAC2STR(bssid_mac), sta_info.ssid);
                    }
                    break;
                }
            }
            xSemaphoreGive(aps_semaphore);
        }
    }

    libwifi_free_sta(&sta_info);
}


static void wifi_sniffer_capture_clients(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if(frame == NULL || sniffer_pkt == NULL) return;

    if (frame->frame_control.type != TYPE_DATA) return;

    uint8_t to_ds = frame->frame_control.flags.to_ds;
    uint8_t from_ds = frame->frame_control.flags.from_ds;
    const uint8_t *addr1 = (uint8_t *)&frame->header.data.addr1;
    const uint8_t *addr2 = (uint8_t *)&frame->header.data.addr2;

    uint16_t len = sniffer_pkt->length;
    int8_t rssi = sniffer_pkt->rssi;
    uint8_t ch = sniffer_pkt->channel;

    // Caso 1: Client invia all'AP (ToDS=1, FromDS=0)
    // Addr1 = BSSID (Dest), Addr2 = Client (Src)
    if (to_ds == 1 && from_ds == 0) {
        add_client_to_list(addr2, addr1, len, true, rssi, ch);
    }
    // Caso 2: AP invia al Client (ToDS=0, FromDS=1)
    // Addr1 = Client (Dest), Addr2 = BSSID (Src)
    else if (to_ds == 0 && from_ds == 1) {
        add_client_to_list(addr1, addr2, len, false, rssi, ch);
    }
}


static void wifi_sniffer_capture_aps(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if(frame == NULL || sniffer_pkt == NULL || aps_semaphore == NULL) return;

    if(sniffer_pkt->rssi < AP_SCAN_MIN_RSSI) {
        return;
    }

    // Filtra solo i pacchetti Management di tipo BEACON o PROBE RESPONSE
    if (frame->frame_control.type != TYPE_MANAGEMENT) return;
    
    struct libwifi_bss bss = {0};
    int ret = 0;
    
    if (frame->frame_control.subtype == SUBTYPE_BEACON ) 
    {
        ret = libwifi_parse_beacon(&bss, frame);
    } else if (frame->frame_control.subtype == SUBTYPE_PROBE_RESP)
    {
        ret = libwifi_parse_probe_resp(&bss, frame);
    } else { 
        return; 
    }

    if (ret == 0)
    {
        const uint8_t *bssid_mac = (uint8_t *)frame->header.mgmt_ordered.addr3;

        /* Never track our own softAP as a detected AP */
        if (memcmp(bssid_mac, own_ap_bssid, 6) == 0) {
            libwifi_free_bss(&bss);
            return;
        }

        int8_t rssi = sniffer_pkt->rssi;
        uint16_t length = sniffer_pkt->length;
        int64_t now = esp_timer_get_time();
        uint8_t ch = bss.channel > 0 ? bss.channel : sniffer_pkt->channel;

        if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(10)) == pdTRUE) 
        {
            bool found = false;
            
            /* 1. Controlla se questo AP è già nella lista */
            for (int i = 0; i < detected_aps.count; i++) {
                if (memcmp(detected_aps.ap[i].bssid, bssid_mac, 6) == 0)
                {
                    bool is_incoming_valid = (strnlen((char*)bss.ssid, 32) > 0);
                    
                    // Se il pacchetto in arrivo ha un SSID valido, aggiorna quello salvato
                    // Questo risolve automaticamente il passaggio da Hidden SSID> al nome reale
                    if (is_incoming_valid) {
                        memset(detected_aps.ap[i].ssid, 0, 33);
                        strncpy((char *)detected_aps.ap[i].ssid, bss.ssid, 32);
                    } 
                    
                    detected_aps.ap[i].rssi = rssi;
                    detected_aps.ap[i].primary = ch;
                    detected_aps.ap[i].last_seen_us = now;
                    detected_aps.ap[i].packets_tx++;
                    detected_aps.ap[i].bytes_tx += length;
                    enrich_ap_record_from_beacom(&detected_aps.ap[i], &bss);
                    
                    found = true;
                    break;
                }
            }          

            /* 2. Se non è stato trovato, aggiungilo come nuovo AP */
            if (!found && detected_aps.count < MAX_AP) {
                ap_ext_t *new_ap = &detected_aps.ap[detected_aps.count];
                memset(new_ap, 0, sizeof(ap_ext_t));
                memcpy(new_ap->bssid, bssid_mac, 6);
                
                char tmp[33] = {0};
                if (strnlen((char*)bss.ssid, 32) > 0) {
                    strncpy(tmp, (char *)bss.ssid, 32);
                    strncpy((char *)new_ap->ssid, bss.ssid, 32);
                }
                else {
                    strncpy(tmp, "[Hidden SSID]", 32);
                }

                new_ap->rssi = rssi;
                new_ap->primary = ch;
                new_ap->last_seen_us = now;
                new_ap->packets_tx = 1;
                new_ap->bytes_tx = length;
                enrich_ap_record_from_beacom(new_ap, &bss);
                detected_aps.count++;

                ESP_LOGI(TAG, "New AP Added: %s (%02x:%02x:%02x:%02x:%02x:%02x)", 
                         tmp, 
                         bssid_mac[0], bssid_mac[1], bssid_mac[2], 
                         bssid_mac[3], bssid_mac[4], bssid_mac[5]);
            }

            xSemaphoreGive(aps_semaphore);
        }
        libwifi_free_bss(&bss); 
    }
}


static void wifi_sniffer_capture_handshakes(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if (frame == NULL || sniffer_pkt == NULL || handshake_semaphore == NULL || aps_semaphore == NULL) return;

    if (frame->frame_control.type != TYPE_DATA) return;

    /* Check if it is a valid WPA Handshake frame */
    if (!libwifi_check_wpa_handshake(frame)) return;

    struct libwifi_wpa_auth_data wpa_data = {0};
    if (libwifi_get_wpa_data(frame, &wpa_data) != 0) return;

    /* Extract MAC addresses */
    // In Data frames: Addr1=Dest, Addr2=Src, Addr3=BSSID
    const uint8_t *dest_mac = (uint8_t *)&frame->header.data.addr1;
    const uint8_t *src_mac = (uint8_t *)&frame->header.data.addr2;
    const uint8_t *bssid = (uint8_t *)&frame->header.data.addr3;
    
    int msg_type = libwifi_check_wpa_message(frame);
    int64_t current_time = esp_timer_get_time(); // Time in microseconds

    if (xSemaphoreTake(handshake_semaphore, pdMS_TO_TICKS(portMAX_DELAY)) == pdTRUE) 
    {
        handshake_info_t *entry = NULL;
        for (int i = 0; i < captured_handshakes.count; i++) {
            if (memcmp(captured_handshakes.handshake[i].bssid, bssid, 6) == 0) {
                entry = &captured_handshakes.handshake[i];
                break;
            }
        }

        if (entry != NULL && entry->handshake_captured) {
            xSemaphoreGive(handshake_semaphore);
            libwifi_free_wpa_data(&wpa_data);
            return;
        }

        /* --- HANDLE M1 (AP -> Station) --- */
        if (msg_type == HANDSHAKE_M1)
        {
            /* If not found, create a new entry for this AP */
            if (entry == NULL && captured_handshakes.count < MAX_HANDSHAKE_NUM) {
                entry = &captured_handshakes.handshake[captured_handshakes.count];
                memset(entry, 0, sizeof(handshake_info_t));
                memcpy(entry->bssid, bssid, 6);
                
                // Get SSID from detected APs list
                if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(portMAX_DELAY)) == pdTRUE) {
                    for (int ap_entry_id = 0; ap_entry_id < detected_aps.count; ap_entry_id++) {
                        if (memcmp(detected_aps.ap[ap_entry_id].bssid, bssid, 6) == 0) {
                            strncpy((char *)entry->ssid, (char *)detected_aps.ap[ap_entry_id].ssid, 32);
                            break;
                        }
                    }
                    xSemaphoreGive(aps_semaphore);
                }
                captured_handshakes.count++;
            }

            if (entry != NULL) {
                memcpy(entry->mac_sta, dest_mac, 6);
                /* Store ANonce and Key Version */
                memcpy(entry->anonce, wpa_data.key_info.nonce, 32);
                entry->key_decriptor_version = wpa_data.key_info.information & 0x0003;
                entry->last_m1_timestamp = current_time;
                entry->replay_counter = wpa_data.key_info.replay_counter;
                
                /* Capture PMKID if present in M1 (Robust Security Network IE) */
                if (!entry->pmkid_captured && wpa_data.key_info.key_data_length >= 20) {
                    struct libwifi_tag_iterator iterator = {0};
                    if (libwifi_tag_iterator_init(&iterator, wpa_data.key_info.key_data, wpa_data.key_info.key_data_length) == 0) {
                        const uint8_t *tag_data = iterator.tag_data;
                        /* Check RSN OUI (00:0F:AC) and Type (04) */
                        if (tag_data[0] == 0x00 && tag_data[1] == 0x0F && tag_data[2] == 0xAC && tag_data[3] == 0x04) {
                            memcpy(entry->pmkid, tag_data + 4, 16);
                            entry->pmkid_captured = true;
                            ESP_LOGI(TAG, "PMKID Captured: %02X... (Client: %02X...)", bssid[0], dest_mac[0]);
                            ws_log(TAG, "PMKID Captured: %02X... (Client: %02X...)", bssid[0], dest_mac[0]);
                        }
                    }
                }

                uint16_t raw_len = 0;
                uint8_t *raw_ptr = find_eapol_frame(sniffer_pkt->payload, sniffer_pkt->length, &raw_len);
                if (raw_ptr && raw_len <= sizeof(entry->eapol_m1)) {
                    memcpy(entry->eapol_m1, raw_ptr, raw_len);
                    entry->eapol_m1_len = raw_len;
                }
            }
        }
        /* --- HANDLE M2 (Station -> AP) --- */
        else if (msg_type == HANDSHAKE_M2)
        {
            /* Ci assicuriamo che M2 provenga dall'ultima station tracciata */
            if (entry != NULL && memcmp(entry->mac_sta, src_mac, 6) == 0) 
            {
                if (entry->replay_counter != wpa_data.key_info.replay_counter) {
                    ESP_LOGD(TAG, "M2 discarded: Replay Counter mismatch (M1:%llu != M2:%llu)", 
                             entry->replay_counter, wpa_data.key_info.replay_counter);
                }
                else if ((current_time - entry->last_m1_timestamp) > HANDSHAKE_TIMEOUT_US) {
                    ESP_LOGD(TAG, "M2 discarded: M1 timeout");
                }
                else {
                    entry->last_m2_timestamp = current_time;
                    memcpy(entry->snonce, wpa_data.key_info.nonce, 32);
                    memcpy(entry->mic, wpa_data.key_info.mic, 16);

                    uint16_t raw_len = 0;
                    uint8_t *raw_ptr = find_eapol_frame(sniffer_pkt->payload, sniffer_pkt->length, &raw_len);
                    if (raw_ptr && raw_len <= sizeof(entry->eapol_m2)) {
                        memcpy(entry->eapol_m2, raw_ptr, raw_len);
                        entry->eapol_m2_len = raw_len;
                    }
                }
            } 
        } 
        /* --- HANDLE M3 (AP -> STATION) --- */
        else if (msg_type == HANDSHAKE_M3) 
        {
            if (entry != NULL && memcmp(entry->mac_sta, dest_mac, 6) == 0) 
            {
                if (wpa_data.key_info.replay_counter <= entry->replay_counter) {
                    ESP_LOGD(TAG, "M3 discarded: Invalid Replay Counter");
                }
                else if ((current_time - entry->last_m2_timestamp) > HANDSHAKE_TIMEOUT_US) {
                    ESP_LOGD(TAG, "M3 discarded: M2 timeout");
                }
                else {
                    entry->last_m3_timestamp = current_time;
                    uint16_t raw_len = 0;
                    uint8_t *raw_ptr = find_eapol_frame(sniffer_pkt->payload, sniffer_pkt->length, &raw_len);
                    if (raw_ptr && raw_len <= sizeof(entry->eapol_m3)) {
                        memcpy(entry->eapol_m3, raw_ptr, raw_len);
                        entry->eapol_m3_len = raw_len;
                    }
                    memcpy(entry->anonce, wpa_data.key_info.nonce, 32);
                }
            }
        }
        /* --- HANDLE M4 (STATION -> AP) --- */
        else if (msg_type == HANDSHAKE_M4) 
        {
            if (entry != NULL && memcmp(entry->mac_sta, src_mac, 6) == 0) 
            {
                if (wpa_data.key_info.replay_counter <= entry->replay_counter) {
                    ESP_LOGD(TAG, "M4 discarded: Invalid Replay Counter");
                }
                else if ((current_time - entry->last_m3_timestamp) > HANDSHAKE_TIMEOUT_US) {
                    ESP_LOGD(TAG, "M4 discarded: M3 timeout");
                }
                else {
                    uint16_t raw_len = 0;
                    uint8_t *raw_ptr = find_eapol_frame(sniffer_pkt->payload, sniffer_pkt->length, &raw_len);
                    if (raw_ptr && raw_len <= sizeof(entry->eapol_m4)) {
                        memcpy(entry->eapol_m4, raw_ptr, raw_len);
                        entry->eapol_m4_len = raw_len;
                    }
                    
                    entry->handshake_captured = true;
                    ESP_LOGI(TAG, "Full Handshake Captured! AP: "MACSTR" Client: "MACSTR"", MAC2STR(bssid), MAC2STR(src_mac));
                    ws_log(TAG, "Full Handshake Captured! AP: "MACSTR" Client: "MACSTR"", MAC2STR(bssid), MAC2STR(src_mac));
                }
            }
        }
        xSemaphoreGive(handshake_semaphore);
    }

    libwifi_free_wpa_data(&wpa_data);
}


static void wifi_sniffer_packet_analyzer_handler(struct libwifi_frame *frame, sniffer_packet_t *sniffer_pkt)
{
    if (frame == NULL || sniffer_pkt == NULL) return;

    // Rate Limiting
    static int64_t last_pkt_time = 0;
    if (esp_timer_get_time() - last_pkt_time < 30000) return; 

    uint16_t type = frame->frame_control.type;       
    uint16_t subtype = frame->frame_control.subtype; 

    // --- FILTRAGGIO SOFTWARE (Mgmt / Data) ---
    // Mappatura interna: 0=Mgmt, 1=Ctrl, 2=Data -> Nostri ID menu: 1=Mgmt, 2=Ctrl, 3=Data
    int type_menu_id = -1;
    if (type == TYPE_MANAGEMENT) type_menu_id = 1;
    else if (type == TYPE_CONTROL) type_menu_id = 2;
    else if (type == TYPE_DATA) type_menu_id = 3;

    if (filter_type_main != 0 && filter_type_main != type_menu_id) return; 

    // Filtro Sottotipo (Solo Mgmt e Data)
    if (type_menu_id == 1 || type_menu_id == 3) {
        if (filter_subtype_mask != 0xFFFF) { 
            // filter_subtype_mask dal frontend è (enum << 4)
            if ((subtype << 4) != filter_subtype_mask) return; 
        }
    }
    // Nota: Control (type 2) è filtrato in Hardware via maschera
    last_pkt_time = esp_timer_get_time();
    char type_str[10] = "UNK";
    char subtype_str[32] = "Unk";
    char info[128] = "";
    char sec[32] = "UNK";

    if (type == TYPE_MANAGEMENT) {
        strcpy(type_str, "MGMT");
        switch(subtype) {
            case SUBTYPE_ASSOC_REQ: {
                strcpy(subtype_str, "ASSOC_REQ");
                struct libwifi_sta sta = {0};
                if (libwifi_parse_assoc_req(&sta, frame) == 0) {
                    snprintf(info, sizeof(info),
                            "SSID:%s%s | Ch:%u",
                            sta.ssid,
                            sta.broadcast_ssid ? " (hidden)" : "",
                            sta.channel);
                    libwifi_free_sta(&sta);
                }
            } break;

            case SUBTYPE_ASSOC_RESP: {
                strcpy(subtype_str, "ASSOC_RESP"); 
            } break;

            case SUBTYPE_REASSOC_REQ: {
                strcpy(subtype_str, "REASSOC_REQ");
                struct libwifi_sta sta = {0};
                if (libwifi_parse_reassoc_req(&sta, frame) == 0) {
                    snprintf(info, sizeof(info),
                            "SSID:%s%s | Ch:%u",
                            sta.ssid,
                            sta.broadcast_ssid ? " (hidden)" : "",
                            sta.channel);
                    libwifi_free_sta(&sta);
                }
            } break;

            case SUBTYPE_REASSOC_RESP: {
                strcpy(subtype_str, "REASSOC_RESP"); 
            } break;

            case SUBTYPE_PROBE_REQ: {
                strcpy(subtype_str, "PROBE_REQ");
                struct libwifi_sta sta = {0};
                if (libwifi_parse_probe_req(&sta, frame) == 0) {
                    snprintf(info, sizeof(info),
                            "SSID:%s%s | Ch:%u",
                            sta.ssid,
                            sta.broadcast_ssid ? " (hidden)" : "",
                            sta.channel);
                    libwifi_free_sta(&sta);
                }
            } break;

            case SUBTYPE_PROBE_RESP: {
                strcpy(subtype_str, "PROBE_RESP");
                struct libwifi_bss bss = {0};
                if (libwifi_parse_probe_resp(&bss, frame) == 0) {
                    libwifi_get_security_type_s(&bss, sec, sizeof(sec));
                    char cc[4] = "";
                    if (bss.country_present) snprintf(cc, sizeof(cc), "%.2s", bss.country);
                    snprintf(info, sizeof(info),
                            "SSID:%s%s | Ch:%u | Sec:%s | WPS:%s | 11%s%s%s",
                            bss.ssid,
                            bss.hidden ? " (hidden)" : "",
                            bss.channel,
                            sec,
                            bss.wps ? "yes" : "no",
                            bss_phy_mode(&bss),
                            bss.country_present ? " | " : "",
                            cc);
                    libwifi_free_bss(&bss);
                }
            } break;

            case SUBTYPE_TIME_ADV: {
                strcpy(subtype_str, "TIME_ADV"); 
            } break;

            case SUBTYPE_BEACON: {
                strcpy(subtype_str, "BEACON");
                struct libwifi_bss bss = {0};
                if (libwifi_parse_beacon(&bss, frame) == 0) {
                    libwifi_get_security_type_s(&bss, sec, sizeof(sec));
                    char cc[4] = "";
                    if (bss.country_present) snprintf(cc, sizeof(cc), "%.2s", bss.country);
                    snprintf(info, sizeof(info),
                            "SSID:%s%s | Ch:%u | Sec:%s | WPS:%s | 11%s%s%s",
                            bss.ssid,
                            bss.hidden ? " (hidden)" : "",
                            bss.channel,
                            sec,
                            bss.wps ? "yes" : "no",
                            bss_phy_mode(&bss),
                            bss.country_present ? " | " : "",
                            cc);
                    libwifi_free_bss(&bss);
                }
            } break;

            case SUBTYPE_ATIM: {
                strcpy(subtype_str, "ATIM"); 
            } break;

            case SUBTYPE_DISASSOC: {
                strcpy(subtype_str, "DISASSOC");
                struct libwifi_parsed_disassoc dis = {0};
                if (libwifi_parse_disassoc(&dis, frame) == 0) {
                    snprintf(info, sizeof(info), "Reason:%u (%s)", dis.fixed_parameters.reason_code, wifi_deauth_reason_to_str(dis.fixed_parameters.reason_code));
                    libwifi_free_parsed_disassoc(&dis);
                }
            } break;

            case SUBTYPE_AUTH: {
                strcpy(subtype_str, "AUTH");
                struct libwifi_parsed_auth auth = {0};
                if (libwifi_parse_auth(&auth, frame) == 0) {
                    const char *algo;
                    switch (auth.fixed_parameters.algorithm_number) {
                        case 0:  algo = "Open";   break;
                        case 1:  algo = "Shared"; break;
                        case 2:  algo = "FT";     break;
                        case 3:  algo = "SAE";    break;
                        default: algo = "?";      break;
                    }
                    snprintf(info, sizeof(info), "%s | Seq:%u | Status:%u",
                            algo,
                            auth.fixed_parameters.transaction_sequence,
                            auth.fixed_parameters.status_code);
                    libwifi_free_parsed_auth(&auth);
                }
            } break;

            case SUBTYPE_DEAUTH: {
                strcpy(subtype_str, "DEAUTH");
                struct libwifi_parsed_deauth de = {0};
                if (libwifi_parse_deauth(&de, frame) == 0) {
                    snprintf(info, sizeof(info), "Reason:%u (%s)", de.fixed_parameters.reason_code, wifi_deauth_reason_to_str(de.fixed_parameters.reason_code));
                    libwifi_free_parsed_deauth(&de);
                }
            } break;

            case SUBTYPE_ACTION: {
                strcpy(subtype_str, "ACTION");
                csa_event_t csa;
                if (libwifi_extract_csa_from_action_frame(frame, &csa)) {
                    snprintf(info, sizeof(info), "CSA%s -> Ch:%u (count:%u)",
                            csa.extended ? "/ECSA" : "", csa.new_channel, csa.count);
                } else if ((frame->len - frame->header_len) >= 2) {
                    snprintf(info, sizeof(info), "Category:%u | Act:%u", frame->body[0], frame->body[1]);
                } else {
                    snprintf(info, sizeof(info), "Malformed ACTION");
                }
            } break;

            case SUBTYPE_ACTION_NOACK: {
                strcpy(subtype_str, "ACTION_NOACK");
            } break;

            default: snprintf(subtype_str, sizeof(subtype_str), "MGMT_%d", subtype); break;
        }
    } else if (type == TYPE_CONTROL) {
        strcpy(type_str, "CTRL");
        switch(subtype) {
            case 3: strcpy(subtype_str, "TACK"); break;
            case 4: strcpy(subtype_str, "BEAMFORM_POLL"); break;
            case 5: strcpy(subtype_str, "VHT_NDP"); break;
            case 6: strcpy(subtype_str, "CF_EXT"); break;
            case 7: strcpy(subtype_str, "WRAPPER"); break;
            case 8: strcpy(subtype_str, "BLOCK_ACK_REQ"); break;
            case 9: strcpy(subtype_str, "BLOCK_ACK"); break;
            case 10: strcpy(subtype_str, "PS_POLL"); break;
            case 11: strcpy(subtype_str, "RTS"); break;
            case 12: strcpy(subtype_str, "CTS"); break;
            case 13: strcpy(subtype_str, "ACK"); break;
            case 14: strcpy(subtype_str, "CF_END"); break;
            case 15: strcpy(subtype_str, "CF_END+ACK"); break;
            default: snprintf(subtype_str, sizeof(subtype_str), "CTRL_%d", subtype); break;
        }

    } else if (type == TYPE_DATA) {
        strcpy(type_str, "DATA");
        struct libwifi_wpa_auth_data wpa_data = {0};
        if (libwifi_get_wpa_data(frame, &wpa_data) == 0) {
            const char *handshake_message = libwifi_get_wpa_message_string(frame);
            strcpy(type_str, "EAPOL");
            snprintf(subtype_str, sizeof(subtype_str), "Handshake: %s", handshake_message);
            libwifi_free_wpa_data(&wpa_data);
        } else {
            switch(subtype) {
                case SUBTYPE_DATA:                        strcpy(subtype_str, "DATA"); break;
                case SUBTYPE_DATA_NULL:                   strcpy(subtype_str, "DATA_NULL"); break;
                case SUBTYPE_DATA_QOS_DATA:               strcpy(subtype_str, "QOS_DATA"); break;
                case SUBTYPE_DATA_QOS_DATA_CF_ACK:        strcpy(subtype_str, "QOS_DATA_CF_ACK"); break;
                case SUBTYPE_DATA_QOS_DATA_CF_POLL:       strcpy(subtype_str, "QOS_DATA_CF_POLL"); break;
                case SUBTYPE_DATA_QOS_DATA_CF_ACK_CF_POLL: strcpy(subtype_str, "QOS_DATA_CF_ACK+POLL"); break;
                case SUBTYPE_DATA_QOS_NULL:               strcpy(subtype_str, "QOS_NULL"); break;
                case SUBTYPE_DATA_QOS_CF_POLL:            strcpy(subtype_str, "QOS_CF_POLL"); break;
                case SUBTYPE_DATA_QOS_CF_ACK_CF_POLL:     strcpy(subtype_str, "QOS_CF_ACK+POLL"); break;
                default: snprintf(subtype_str, sizeof(subtype_str), "DATA_%d", subtype); break;
            }

            struct libwifi_data data = {0};
            if (libwifi_parse_data(&data, frame) == 0) {
                const char *dir = (data.to_ds && data.from_ds) ? "WDS"
                                : data.to_ds   ? "STA->DS"
                                : data.from_ds ? "DS->STA"
                                : "IBSS";
                if (data.has_snap) {
                    const char *l3;
                    switch (data.ethertype) {
                        case 0x0800: l3 = "IPv4";  break;
                        case 0x86DD: l3 = "IPv6";  break;
                        case 0x0806: l3 = "ARP";   break;
                        case 0x888E: l3 = "EAPOL"; break;
                        default:     l3 = "?";     break;
                    }
                    snprintf(info, sizeof(info), "%s | %s (0x%04X)%s",
                            dir, l3, data.ethertype, data.is_qos ? " | QoS" : "");
                } else {
                    snprintf(info, sizeof(info), "%s%s", dir, data.is_qos ? " | QoS" : "");
                }
                libwifi_free_data(&data);
            }
        }
    }

    // Indirizzi MAC
    char src[18] = "NA", dst[18] = "NA";
    const uint8_t *a1 = (uint8_t *)&frame->header.data.addr1; 
    const uint8_t *a2 = (uint8_t *)&frame->header.data.addr2; 
    snprintf(dst, sizeof(dst), "%02X:%02X:%02X:%02X:%02X:%02X", a1[0],a1[1],a1[2],a1[3],a1[4],a1[5]);
    snprintf(src, sizeof(src), "%02X:%02X:%02X:%02X:%02X:%02X", a2[0],a2[1],a2[2],a2[3],a2[4],a2[5]);

    // Costruzione JSON
    cJSON *root = cJSON_CreateObject();
    if(!root) return;

    cJSON_AddStringToObject(root, "type", "packet");
    cJSON_AddNumberToObject(root, "ch", sniffer_pkt->channel);
    cJSON_AddNumberToObject(root, "rssi", sniffer_pkt->rssi);
    cJSON_AddNumberToObject(root, "len", sniffer_pkt->length);
    cJSON_AddStringToObject(root, "type_str", type_str);
    cJSON_AddStringToObject(root, "subtype_str", subtype_str);
    cJSON_AddStringToObject(root, "src", src);
    cJSON_AddStringToObject(root, "dst", dst);
    cJSON_AddStringToObject(root, "info", info);

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    if (json) {
        ws_frame_req_t req;
        req.hd = get_web_server_handle();
        req.fd = -1; // Broadcast
        req.payload = json;
        req.len = strlen(json);
        req.need_free = true;
        req.frame_type = WS_TX_FRAME; 
        
        if(ws_send_broadcast_to_queue(&req) != ESP_OK) {
            cJSON_free(json);
        }
    }
}


/** 
 * @brief Packet parsing task
 * 
 * @param param 
 */
static void packet_parsing_task(void *param)
{
    if (sniffer_evt) {
        xEventGroupClearBits(sniffer_evt, SNIFFER_EVT_TASK_EXITED);
        xEventGroupSetBits(sniffer_evt, SNIFFER_EVT_TASK_RUNNING);
    }

    sniffer_packet_t parsing_sniffer_pkt = {0};

    while (packet_parsing_task_running)
    {
        if (xQueueReceive(packet_queue, &parsing_sniffer_pkt, pdMS_TO_TICKS(1000)) == pdTRUE)
        {
            struct libwifi_frame frame = {0};
            int ret = libwifi_get_wifi_frame(&frame, (uint8_t *)parsing_sniffer_pkt.payload, parsing_sniffer_pkt.length, false);

            /* Failed to parse the Wi-Fi frame */
            if (ret != 0)
            {
                #ifdef DEBUG
                ESP_LOGE(TAG, "Failed to parse wifi frame.");
                #endif
                goto cleanup;
            }

            if(live_packet_analyzer == true) {
                wifi_sniffer_packet_analyzer_handler(&frame, &parsing_sniffer_pkt);
            }

            if (frame.frame_control.type == TYPE_MANAGEMENT) {
                if (frame.frame_control.subtype == SUBTYPE_PROBE_REQ) {
                    wifi_sniffer_capture_aps(&frame, &parsing_sniffer_pkt);
                    wifi_sniffer_capture_probes(&frame, &parsing_sniffer_pkt);
                }
                else if (frame.frame_control.subtype == SUBTYPE_BEACON) {
                    wifi_sniffer_capture_aps(&frame, &parsing_sniffer_pkt);
                }
                else if (frame.frame_control.subtype == SUBTYPE_ASSOC_REQ) {
                    wifi_sniffer_capture_assoc_req(&frame, &parsing_sniffer_pkt);
                    wifi_sniffer_capture_clients(&frame, &parsing_sniffer_pkt);
                }
                else if  (frame.frame_control.subtype == SUBTYPE_REASSOC_REQ) {
                    wifi_sniffer_capture_assoc_req(&frame, &parsing_sniffer_pkt);
                    wifi_sniffer_capture_clients(&frame, &parsing_sniffer_pkt);
                }
            }
            else if (frame.frame_control.type == TYPE_DATA) {
                wifi_sniffer_capture_handshakes(&frame, &parsing_sniffer_pkt);
                wifi_sniffer_capture_clients(&frame, &parsing_sniffer_pkt);
            }

        cleanup:
            /* Cleanup allocated resources */
            libwifi_free_wifi_frame(&frame);
        }
    }

    if (sniffer_evt) {
        xEventGroupClearBits(sniffer_evt, SNIFFER_EVT_TASK_RUNNING);
        xEventGroupSetBits(sniffer_evt, SNIFFER_EVT_TASK_EXITED);
    }
    task_manager_unregister_current_task();
    vTaskDelete(NULL);
}


static void wifi_sniffer_resource_cleanup(void)
{
    bool en = false;
    ESP_ERROR_CHECK(esp_wifi_get_promiscuous(&en));
    if (en) {
        ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(NULL));
        ESP_ERROR_CHECK(esp_wifi_set_promiscuous(false));
    }

    /* Clean Packet Parsing Task */
    if (packet_parsing_task_handle != NULL) {
        packet_parsing_task_running = false;

        if (packet_queue != NULL) {
            sniffer_packet_t dummy = {0};
            xQueueSend(packet_queue, &dummy, 0);
        }

        if (sniffer_evt != NULL) {
            EventBits_t bits = xEventGroupWaitBits(
                sniffer_evt,
                SNIFFER_EVT_TASK_EXITED,
                pdTRUE,
                pdFALSE,
                pdMS_TO_TICKS(2000)
            );

            if ((bits & SNIFFER_EVT_TASK_EXITED) == 0) {
                task_manager_delete_task_by_handle(packet_parsing_task_handle);
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(50));
            task_manager_delete_task_by_handle(packet_parsing_task_handle);
        }

        packet_parsing_task_handle = NULL;
    }

    if (packet_queue != NULL) {
        vQueueDelete(packet_queue);
        packet_queue = NULL;
    }
}


esp_err_t wifi_start_sniffing(void)
{
    bool en = false;
    ESP_ERROR_CHECK(esp_wifi_get_promiscuous(&en));
    /* Start wifi promiscuos mode */
    if (en == true)
    {
        ESP_LOGW(TAG, "Promiscuous mode already enabled");
        return ESP_ERR_INVALID_STATE;
    }

    /* Create packet queue */
    if (packet_queue == NULL) {
        packet_queue = xQueueCreate(PACKET_QUEUE_LEN, sizeof(sniffer_packet_t));
        if (!packet_queue) goto fail;
    }

    /* Create packet parsing task */
    if (packet_parsing_task_handle == NULL) {
        packet_parsing_task_running = true;
        if (task_manager_create_task(packet_parsing_task, "packet_parsing_task", 4096, NULL,
                        PACKET_PARSING_TASK_PRIO, &packet_parsing_task_handle) != ESP_OK) {
            packet_parsing_task_running = false;
            goto fail;
        }
    }

    /* Reset client count */
    memset(&clients, 0, sizeof(client_list_t));
    memset(&captured_handshakes, 0, sizeof(handshake_info_list_t));
    memset(&captured_probes, 0, sizeof(probe_request_list_t));

    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
    wifi_promiscuous_filter_t filter = {.filter_mask = WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_MGMT};
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filter));
    filter.filter_mask = 0;
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_ctrl_filter(&filter));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(promiscuous_callback));

    ESP_LOGI(TAG, "Wifi Sniffer Started.");

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_present()) {
        esp_wifi_usb_set_promiscuous(true);
        esp_wifi_usb_set_promiscuous_rx_cb(promiscuous_callback);
        ESP_LOGI(TAG, "Wifi Sniffer USB Started.");
    }
    #endif

    return ESP_OK;

fail:
    ESP_LOGE(TAG, "Failed to Start sniffer not enough memory.");
    wifi_sniffer_resource_cleanup();
    return ESP_ERR_NO_MEM;
}


esp_err_t wifi_stop_sniffing(void)
{
    /* Clear filters and channel hopping */
    wifi_sniffer_start_packet_analyzer(false);
    wifi_sniffer_set_bssid_filter(NULL);
    wifi_sniffer_set_fine_filter(0, 0, 0);
    wifi_sniffer_stop_channel_hopping();
    wifi_sniffer_resource_cleanup();
    filter_channel = 0;
    ESP_LOGI(TAG, "Wifi Sniffer Stopped.");

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_present()) {
        esp_wifi_usb_set_promiscuous(false);
        esp_wifi_usb_set_promiscuous_rx_cb(NULL);
        ESP_LOGI(TAG, "Wifi Sniffer USB Started.");
    }
    #endif

    return ESP_OK;
}


void wifi_sniffer_set_fine_filter(int type, uint32_t subtype, uint8_t channel) 
{
    filter_type_main = type;
    filter_subtype_mask = subtype;
    filter_channel = channel;

    // Switch to filter channel if specified (0 means all channels)
    if (channel != 0) {
        /* If there is usb wifi dont switch ap channel */
        #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
        if(wifi_usb_present()) {
            esp_wifi_usb_set_channel(channel);
        }
        else 
        #endif
        {
            wifi_switch_ap_channel_csa(channel);
        }
    }

    wifi_promiscuous_filter_t filter = {0};
    filter.filter_mask = 0;

    // Reset Ctrl Filter di default (nessun pacchetto control)
    wifi_promiscuous_filter_t ctrl_filter = { .filter_mask = 0 };
    esp_wifi_set_promiscuous_ctrl_filter(&ctrl_filter);

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_present()) {
        esp_wifi_usb_set_promiscuous_ctrl_filter(&ctrl_filter);
    }
    #endif

    switch(type) {
        case 0: // ALL
            filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL;
            break;

        case 1: // MANAGEMENT
            filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
            break;

        case 2: // CONTROL
            filter.filter_mask = WIFI_PROMIS_FILTER_MASK_CTRL;
            ctrl_filter.filter_mask = subtype;
            esp_wifi_set_promiscuous_ctrl_filter(&ctrl_filter);

            #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
            if(wifi_usb_present()) {
                esp_wifi_usb_set_promiscuous_ctrl_filter(&ctrl_filter);
            }
            #endif
            break;

        case 3: // DATA
            filter.filter_mask = WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_DATA_MPDU | WIFI_PROMIS_FILTER_MASK_DATA_AMPDU;
            break;
    }

    // Applica filtro principale
    esp_wifi_set_promiscuous_filter(&filter);

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_present()) {
        esp_wifi_usb_set_promiscuous_filter(&filter);
    }
    #endif
}


void wifi_sniffer_set_bssid_filter(uint8_t *bssid) 
{
    if(bssid) {
        memcpy(filter_bssid, bssid, 6);
        filter_bssid_enabled = true;
    } else {
        filter_bssid_enabled = false;
    }
}


esp_err_t wifi_sniffer_start_channel_hopping(uint8_t channel)
{
    if(roc_done_event_instance == NULL) {
        ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_ROC_DONE, &wifi_event_roc_done_handler, NULL, &roc_done_event_instance));
    }
    if(scan_done_event_instance == NULL) {
        ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_SCAN_DONE, &wifi_event_scan_done_handler, NULL, &scan_done_event_instance));
    }

    if (channel_hopping_task_handle == NULL) {
        channel_hopping_task_running = true;
        if (task_manager_create_task(wifi_sniffer_channel_hopping_task, "channel_hopping_task", 4096, (void*)(uintptr_t)channel, CHANNEL_HOPPING_TASK_PRIO, &channel_hopping_task_handle) != ESP_OK) {
            channel_hopping_task_running = false;
            goto fail;
        }
    }
    return ESP_OK;

fail:
    wifi_sniffer_stop_channel_hopping();
    return ESP_ERR_NO_MEM;
}


esp_err_t wifi_sniffer_stop_channel_hopping(void)
{
    esp_wifi_scan_stop();
    vTaskDelay(pdMS_TO_TICKS(10));

    /* Clean Channel hopping task */
    if (channel_hopping_task_handle != NULL) {
        channel_hopping_task_running = false;

        if(ch_hop_evt != NULL) {
            EventBits_t bits = xEventGroupWaitBits(
                ch_hop_evt,
                CH_HOP_EVT_TASK_EXITED,
                pdTRUE,
                pdFALSE,
                pdMS_TO_TICKS(2000)
            );

            if ((bits & CH_HOP_EVT_TASK_EXITED) == 0) {
                task_manager_delete_task_by_handle(channel_hopping_task_handle);
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(50));
            task_manager_delete_task_by_handle(channel_hopping_task_handle);
        }

        channel_hopping_task_handle = NULL;
    }

    if(roc_done_event_instance != NULL) {
        ESP_ERROR_CHECK(esp_event_handler_instance_unregister(WIFI_EVENT, WIFI_EVENT_ROC_DONE, roc_done_event_instance));
        roc_done_event_instance = NULL;
    }
    if(scan_done_event_instance != NULL) {
        ESP_ERROR_CHECK(esp_event_handler_instance_unregister(WIFI_EVENT, WIFI_EVENT_SCAN_DONE, scan_done_event_instance));
        scan_done_event_instance = NULL;
    }
    vTaskDelay(pdMS_TO_TICKS(10));

    return ESP_OK;
}


void wifi_sniffer_start_packet_analyzer(bool start)
{
    live_packet_analyzer = start;
}


/* ################ GETTER FUNCTIONS ########################## */
esp_err_t wifi_sniffer_get_probes(probe_request_list_t *out)
{
    if(out == NULL || probes_semaphore == NULL) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(probes_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) 
    {
        memcpy(out, &captured_probes, sizeof(probe_request_list_t));
        xSemaphoreGive(probes_semaphore);
        return ESP_OK;
    }
    return ESP_FAIL;
}


esp_err_t wifi_sniffer_get_handshake_for_target(const uint8_t *bssid, const uint8_t *client_mac, handshake_info_t *out)
{
    if (bssid == NULL || out == NULL || handshake_semaphore == NULL) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(handshake_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) 
    {
        for (int i = 0; i < captured_handshakes.count; i++) {
            /* Check BSSID */
            if (memcmp(captured_handshakes.handshake[i].bssid, bssid, 6) == 0) {
                
                /* Se client_mac è specificato, controllalo. Altrimenti prendi il primo handshake valido per quell'AP */
                if (client_mac == NULL || memcmp(captured_handshakes.handshake[i].mac_sta, client_mac, 6) == 0) {
                    
                    /* Check valid data */
                    if (captured_handshakes.handshake[i].handshake_captured || 
                        captured_handshakes.handshake[i].pmkid_captured) {
                        memcpy(out, &captured_handshakes.handshake[i], sizeof(handshake_info_t));
                        xSemaphoreGive(handshake_semaphore);
                        return ESP_OK;
                    }
                }
            }
        }
        xSemaphoreGive(handshake_semaphore);
    }
    
    return ESP_FAIL;
}


int wifi_sniffer_get_handshake_status_for_target(const uint8_t *bssid)
{
    if (bssid == NULL || handshake_semaphore == NULL) return 0;

    int ret_value = 0;

    if (xSemaphoreTake(handshake_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) {
        for (int i = 0; i < captured_handshakes.count; i++) {
            /* Check BSSID */
            if (memcmp(captured_handshakes.handshake[i].bssid, bssid, 6) == 0) {
                if (captured_handshakes.handshake[i].handshake_captured ) {
                    ret_value = 2;
                    break;
                }
                if (captured_handshakes.handshake[i].pmkid_captured) {
                    ret_value = 1;
                    break;
                }
            }
        }
        xSemaphoreGive(handshake_semaphore);
    }

    return ret_value;
}


esp_err_t wifi_sniffer_get_clients(client_list_t *out)
{
    if(out == NULL || clients_semaphore == NULL) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(clients_semaphore, pdMS_TO_TICKS(100)) == pdTRUE)
    {
        memcpy(out, &clients, sizeof(client_list_t));
        xSemaphoreGive(clients_semaphore);
        return ESP_OK;
    }
    return ESP_FAIL;
}


esp_err_t wifi_sniffer_get_clients_light(client_list_light_t *out)
{
    if(out == NULL || clients_semaphore == NULL) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(clients_semaphore, pdMS_TO_TICKS(100)) == pdTRUE)
    {
        out->count = clients.count;
        for (int i = 0; i < clients.count; i++) {
            memcpy(out->client[i].mac, clients.client[i].mac, sizeof(out->client[i].mac));
            memcpy(out->client[i].bssid, clients.client[i].bssid, sizeof(out->client[i].bssid));
            out->client[i].rssi = clients.client[i].rssi;
        }
        xSemaphoreGive(clients_semaphore);
        return ESP_OK;
    }
    return ESP_FAIL;
}


uint8_t wifi_sniffer_get_clients_count(void)
{
    uint8_t ret_value = 0;
    if(clients_semaphore == NULL) return 0;

    if (xSemaphoreTake(clients_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) 
    {
        ret_value = clients.count;
        xSemaphoreGive(clients_semaphore);
    }
    return ret_value;
}


uint8_t wifi_sniffer_get_associated_client_count(const uint8_t *bssid)
{
    uint8_t count = 0;
    if(clients_semaphore == NULL) return 0;
    if (xSemaphoreTake(clients_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) 
    {
        for(uint8_t client_idx = 0; client_idx < clients.count; client_idx++) {
            if(memcmp(bssid, clients.client[client_idx].bssid, 6) == 0) {
                count++;
            }
        }
        xSemaphoreGive(clients_semaphore);
    }
    return count;
}


esp_err_t wifi_sniffer_get_aps(aps_info_t *out)
{
    if(out == NULL || aps_semaphore == NULL) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(100)) == pdTRUE)
    {
        memcpy(out, &detected_aps, sizeof(aps_info_t));
        xSemaphoreGive(aps_semaphore);
        return ESP_OK;
    }
    return ESP_FAIL;
}


esp_err_t wifi_sniffer_get_aps_light(aps_info_light_t *out)
{
    if(out == NULL || aps_semaphore == NULL) return ESP_ERR_INVALID_ARG;

    if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(100)) == pdTRUE)
    {
        out->count = detected_aps.count;
        for (int i = 0; i < detected_aps.count; i++) {
            memcpy(out->ap[i].bssid, detected_aps.ap[i].bssid, sizeof(out->ap[i].bssid));
            memcpy(out->ap[i].ssid, detected_aps.ap[i].ssid, sizeof(out->ap[i].ssid));
            out->ap[i].primary = detected_aps.ap[i].primary;
            out->ap[i].rssi = detected_aps.ap[i].rssi;
            out->ap[i].authmode = detected_aps.ap[i].authmode;
            out->ap[i].group_cipher = detected_aps.ap[i].group_cipher;
            out->ap[i].pairwise_cipher = detected_aps.ap[i].pairwise_cipher;
        }
        xSemaphoreGive(aps_semaphore);
        return ESP_OK;
    }
    return ESP_FAIL;
}


uint8_t wifi_sniffer_get_aps_count(void)
{
    uint8_t ret_value = 0;
    if(aps_semaphore == NULL) return 0;

    if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) {
        ret_value = detected_aps.count;
        xSemaphoreGive(aps_semaphore);
    }
    return ret_value;
}


int8_t wifi_sniffer_get_ap_rssi(const uint8_t *bssid)
{
    int8_t ret_value = 0;
    if(aps_semaphore == NULL) return 0;

    if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) {
        for(uint8_t ap_idx = 0; ap_idx < detected_aps.count; ap_idx++) {
            if(memcmp(bssid, detected_aps.ap[ap_idx].bssid, 6) == 0) {
                ret_value = detected_aps.ap[ap_idx].rssi;
                break;
            }
        }
        xSemaphoreGive(aps_semaphore);
    }
    return ret_value;
}


esp_err_t wifi_sniffer_scan_fill_aps(void) 
{
    if(aps_semaphore == NULL) return ESP_ERR_INVALID_STATE;

    wifi_scan_config_t scan_config = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active.min = 0,
        .scan_time.active.max = 150,
        .home_chan_dwell_time = 150,
    };
    
    if(esp_wifi_scan_start(&scan_config, true) != ESP_OK ) return ESP_FAIL;
    uint16_t ap_count = 0;
    esp_wifi_scan_get_ap_num(&ap_count);

    if (ap_count > MAX_AP) {
        ap_count = MAX_AP;
    }

    if (ap_count == 0) {
        esp_wifi_clear_ap_list();
        return ESP_OK;
    }

    wifi_ap_record_t ap_record = { 0 };
    for(uint8_t record = 0; record < ap_count; record++) 
    {
        memset(&ap_record, 0, sizeof(wifi_ap_record_t));
        if(esp_wifi_scan_get_ap_record(&ap_record) == ESP_OK)
        {
            if (ap_record.rssi < AP_SCAN_MIN_RSSI) continue;

            if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) 
            {
                bool found = false;
                for(uint8_t memory_ap = 0; memory_ap < detected_aps.count; memory_ap++)
                {
                    if (memcmp(detected_aps.ap[memory_ap].bssid, ap_record.bssid, 6) == 0) 
                    {
                        if( strnlen((char*)ap_record.ssid, 33) > 0 ) {
                            memcpy(detected_aps.ap[memory_ap].ssid, ap_record.ssid, 33);
                        }
                        detected_aps.ap[memory_ap].primary = ap_record.primary;
                        detected_aps.ap[memory_ap].rssi = ap_record.rssi;
                        detected_aps.ap[memory_ap].wps = ap_record.wps;
                        detected_aps.ap[memory_ap].authmode = ap_record.authmode;
                        detected_aps.ap[memory_ap].pairwise_cipher = ap_record.pairwise_cipher;
                        detected_aps.ap[memory_ap].group_cipher = ap_record.group_cipher;
                        detected_aps.ap[memory_ap].bandwidth = ap_record.bandwidth;
                        detected_aps.ap[memory_ap].last_seen_us = esp_timer_get_time();
                        found = true;
                        break;
                    }
                }
                /* Add new AP */
                if (!found && detected_aps.count < MAX_AP) 
                {
                    uint8_t new_idx = detected_aps.count;
                    memset(&detected_aps.ap[new_idx], 0, sizeof(ap_ext_t));
                    memcpy(detected_aps.ap[new_idx].bssid, ap_record.bssid, 6);
                    memcpy(detected_aps.ap[new_idx].ssid, ap_record.ssid, 33);
                    detected_aps.ap[new_idx].primary = ap_record.primary;
                    detected_aps.ap[new_idx].rssi = ap_record.rssi;
                    detected_aps.ap[new_idx].wps = ap_record.wps;
                    detected_aps.ap[new_idx].authmode = ap_record.authmode;
                    detected_aps.ap[new_idx].pairwise_cipher = ap_record.pairwise_cipher;
                    detected_aps.ap[new_idx].group_cipher = ap_record.group_cipher;
                    detected_aps.ap[new_idx].bandwidth = ap_record.bandwidth;
                    detected_aps.ap[new_idx].last_seen_us = esp_timer_get_time();
                    detected_aps.count++;
                }
                xSemaphoreGive(aps_semaphore);
            }
        }
    }
    esp_wifi_clear_ap_list();
    return ESP_OK;
}


esp_err_t wifi_sniffer_scan_fill_aps_fast(void) 
{
    if(aps_semaphore == NULL) return ESP_ERR_INVALID_STATE;

    wifi_scan_config_t scan_config = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active.min = 20,
        .scan_time.active.max = 70,
        .home_chan_dwell_time = 30,
    };
    
    if(esp_wifi_scan_start(&scan_config, true) != ESP_OK ) return ESP_FAIL;
    uint16_t ap_count = 0;
    esp_wifi_scan_get_ap_num(&ap_count);

    if (ap_count > MAX_AP) {
        ap_count = MAX_AP;
    }

    if (ap_count == 0) {
        esp_wifi_clear_ap_list();
        return ESP_OK;
    }

    wifi_ap_record_t ap_record = { 0 };
    for(uint8_t record = 0; record < ap_count; record++) 
    {
        memset(&ap_record, 0, sizeof(wifi_ap_record_t));
        if(esp_wifi_scan_get_ap_record(&ap_record) == ESP_OK)
        {
            if (ap_record.rssi < AP_SCAN_MIN_RSSI) continue;

            if (xSemaphoreTake(aps_semaphore, pdMS_TO_TICKS(100)) == pdTRUE) 
            {
                bool found = false;
                for(uint8_t memory_ap = 0; memory_ap < detected_aps.count; memory_ap++)
                {
                    if (memcmp(detected_aps.ap[memory_ap].bssid, ap_record.bssid, 6) == 0) 
                    {
                        if( strnlen((char*)ap_record.ssid, 33) > 0 ) {
                            memcpy(detected_aps.ap[memory_ap].ssid, ap_record.ssid, 33);
                        }
                        detected_aps.ap[memory_ap].primary = ap_record.primary;
                        detected_aps.ap[memory_ap].rssi = ap_record.rssi;
                        detected_aps.ap[memory_ap].wps = ap_record.wps;
                        detected_aps.ap[memory_ap].authmode = ap_record.authmode;
                        detected_aps.ap[memory_ap].pairwise_cipher = ap_record.pairwise_cipher;
                        detected_aps.ap[memory_ap].group_cipher = ap_record.group_cipher;
                        detected_aps.ap[memory_ap].bandwidth = ap_record.bandwidth;
                        detected_aps.ap[memory_ap].last_seen_us = esp_timer_get_time();
                        found = true;
                        break;
                    }
                }
                /* Add new AP */
                if (!found && detected_aps.count < MAX_AP) 
                {
                    uint8_t new_idx = detected_aps.count;
                    memset(&detected_aps.ap[new_idx], 0, sizeof(ap_ext_t));
                    memcpy(detected_aps.ap[new_idx].bssid, ap_record.bssid, 6);
                    memcpy(detected_aps.ap[new_idx].ssid, ap_record.ssid, 33);
                    detected_aps.ap[new_idx].primary = ap_record.primary;
                    detected_aps.ap[new_idx].rssi = ap_record.rssi;
                    detected_aps.ap[new_idx].wps = ap_record.wps;
                    detected_aps.ap[new_idx].authmode = ap_record.authmode;
                    detected_aps.ap[new_idx].pairwise_cipher = ap_record.pairwise_cipher;
                    detected_aps.ap[new_idx].group_cipher = ap_record.group_cipher;
                    detected_aps.ap[new_idx].bandwidth = ap_record.bandwidth;
                    detected_aps.ap[new_idx].last_seen_us = esp_timer_get_time();
                    detected_aps.count++;
                }
                xSemaphoreGive(aps_semaphore);
            }
        }
    }
    esp_wifi_clear_ap_list();
    return ESP_OK;
}
/* ########################################################### */

static void wifi_sniffer_channel_hopping_task(void *param)
{
    if (ch_hop_evt) {
        xEventGroupClearBits(ch_hop_evt, CH_HOP_EVT_TASK_EXITED);
        xEventGroupSetBits(ch_hop_evt, CH_HOP_EVT_TASK_RUNNING);
    }

    uint8_t target_channel = (uint8_t)(uintptr_t)param;
    uint8_t current_channel = 1;
    const uint32_t ROC_DURATION_MS = 50;
    const uint32_t AP_REST_TIME_MS = 100;
    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    const uint32_t NEXT_CHANNEL_DELAY_MS = 300;
    #endif

    while (channel_hopping_task_running)
    {
        if (roc_evt != NULL) xEventGroupClearBits(roc_evt, ROC_DONE_BIT);

        uint8_t channel_to_scan = 0;
        if (target_channel != 0) {
            channel_to_scan = target_channel;
        } else {
            channel_to_scan = current_channel;
        }

        #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
        if(wifi_usb_present()) {
            esp_wifi_usb_set_channel(channel_to_scan);
            vTaskDelay(pdMS_TO_TICKS(NEXT_CHANNEL_DELAY_MS));
        }
        else 
        #endif
        {
            wifi_roc_req_t req = {
                .ifx = WIFI_IF_STA,
                .type = WIFI_ROC_REQ,
                .channel = channel_to_scan,
                .sec_channel = WIFI_SECOND_CHAN_NONE,
                .wait_time_ms = ROC_DURATION_MS, 
                .rx_cb = NULL,
                .done_cb = NULL
            };
            esp_err_t err = esp_wifi_remain_on_channel(&req);
            if (err == ESP_OK) {
                if (roc_evt != NULL) {
                    xEventGroupWaitBits(roc_evt, ROC_DONE_BIT, pdTRUE, pdFALSE, pdMS_TO_TICKS(ROC_DURATION_MS + 50));
                }
            } else {
                ESP_LOGW(TAG, "ROC request failed: %s", esp_err_to_name(err));
            }
            vTaskDelay(pdMS_TO_TICKS(AP_REST_TIME_MS + ROC_DURATION_MS));
        }

        if (target_channel == 0) {
            current_channel = getNextChannel(current_channel);
        }
    }

    if (ch_hop_evt) {
        xEventGroupClearBits(ch_hop_evt, CH_HOP_EVT_TASK_RUNNING);
        xEventGroupSetBits(ch_hop_evt, CH_HOP_EVT_TASK_EXITED);
    }
    task_manager_unregister_current_task();
    vTaskDelete(NULL);
}


static void add_client_to_list(const uint8_t *mac, const uint8_t *bssid, uint16_t length, bool is_tx, int8_t rssi, uint8_t channel)
{
    if (clients_semaphore == NULL) return;

    // Filter null MAC or Broadcast/Multicast
    if (mac == NULL || (mac[0] & 0x01) == 1 || bssid == NULL /*|| isMacBroadcast(bssid)*/) {
        return;
    }

    if (xSemaphoreTake(clients_semaphore, pdMS_TO_TICKS(CLIENT_SEM_WAIT)) == pdTRUE)
    {
        bool found = false;
        int64_t now = esp_timer_get_time();

        /* Update existing client info */
        for (uint8_t i = 0; i < clients.count; i++) {
            if (memcmp(clients.client[i].mac, mac, 6) == 0) 
            {
                memcpy(clients.client[i].bssid, bssid, 6);
                clients.client[i].rssi = rssi;
                clients.client[i].channel = channel;
                clients.client[i].last_seen_us = now;
                if (is_tx) {
                    clients.client[i].packets_tx++;
                    clients.client[i].bytes_tx += length;
                } else {
                    clients.client[i].packets_rx++;
                    clients.client[i].bytes_rx += length;
                }
                found = true;
                break;
            }
        }

        /* Add new client if not found and space available */
        if (!found && clients.count < MAX_CLIENTS) 
        {
            client_t *c = &clients.client[clients.count];
            memset(c, 0, sizeof(client_t));
            memcpy(c->mac, mac, 6);
            memcpy(c->bssid, bssid, 6);
            c->rssi = rssi;
            c->channel = channel;
            c->last_seen_us = now;
            if (is_tx) { c->packets_tx = 1; c->bytes_tx = length; }
            else       { c->packets_rx = 1; c->bytes_rx = length; }
            clients.count++;
            
            ws_log(TAG, "New Client: "MACSTR"(%s) linked to "MACSTR"(%s)", MAC2STR(mac), resolve_mac_oui(mac), MAC2STR(bssid), resolve_mac_oui(bssid));
            ESP_LOGI(TAG, "New Client: "MACSTR"(%s) linked to "MACSTR"(%s)", MAC2STR(mac), resolve_mac_oui(mac), MAC2STR(bssid), resolve_mac_oui(bssid));
        }

        xSemaphoreGive(clients_semaphore);
    }
}