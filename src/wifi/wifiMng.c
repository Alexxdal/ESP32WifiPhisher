#include <string.h>
#include <stdint.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <esp_mac.h>
#include <esp_event.h>
#include <esp_log.h>
#include <esp_timer.h>
//#include "esp_private/wifi.h" 
#include "config.h"
#include "wifiMng.h"
#include "nvs_keys.h"
#include "utils.h"
#include "node.h"

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    #include "esp_wifi_usb.h"
#endif

#define MAX_TRACKED_CLIENTS MAX_CLIENTS
#define MAX_CONSECUTIVE_FAILS 10         // Dopo quanti ACK mancati lo consideriamo "sordo"
#define BACKOFF_TIMEOUT_US    2000000    // 2 secondi di pausa prima di riprovare
// Wifi Connection
#define MAX_WIFI_RETRIES 3
#define WIFI_TIMEOUT_MS  10000

static const char *TAG = "WIFI_MNG";

static volatile uint32_t g_tx_packets_success = 0;
static volatile uint32_t g_tx_packets_dropped = 0;
static client_ack_tracker_t ack_tracker[MAX_TRACKED_CLIENTS] = {0};
/* --- PPS VARIABLES--- */
static volatile uint32_t g_tx_pps = 0;
static uint32_t last_tx_success_count = 0;
static TimerHandle_t pps_timer = NULL;
static bool wifi_connected = false;
static bool wifi_usb_connected = false;


static inline void IRAM_ATTR update_ack_tracker(const uint8_t *mac, wifi_tx_status_t success) {
    int target_idx = -1;
    int64_t oldest_time = INT64_MAX;
    int64_t now = esp_timer_get_time();

    for (int i = 0; i < MAX_TRACKED_CLIENTS; i++) {
        // Se il MAC esiste già, usiamo questo slot e usciamo dal loop
        if (ack_tracker[i].active && memcmp(ack_tracker[i].mac, mac, 6) == 0) {
            target_idx = i;
            break;
        }
        // Troviamo uno slot vuoto oppure il più vecchio (LRU)
        if (!ack_tracker[i].active) {
            // Priorità assoluta agli slot vuoti
            if (target_idx == -1 || ack_tracker[target_idx].active) {
                target_idx = i;
            }
        } else if (target_idx == -1 || (ack_tracker[target_idx].active && ack_tracker[i].last_activity_us < oldest_time)) {
            // Tieni traccia del client più vecchio nel caso in cui dobbiamo sovrascrivere
            oldest_time = ack_tracker[i].last_activity_us;
            target_idx = i;
        }
    }

    // 2. Aggiorna i dati dello slot individuato
    if (target_idx != -1) {
        // Se è un nuovo inserimento o un'eviction, resetta i campi
        if (!ack_tracker[target_idx].active || memcmp(ack_tracker[target_idx].mac, mac, 6) != 0) {
            memcpy(ack_tracker[target_idx].mac, mac, 6);
            ack_tracker[target_idx].active = true;
            ack_tracker[target_idx].fail_count = 0;
            ack_tracker[target_idx].block_until_us = 0;
        }

        // Aggiorna sempre l'attività per l'LRU
        ack_tracker[target_idx].last_activity_us = now;

        // Gestione del tracking
        if (success == WIFI_SEND_SUCCESS) {
            ack_tracker[target_idx].fail_count = 0;
        } else {
            ack_tracker[target_idx].fail_count++;
            // Applica il backoff se il client non risponde più
            if (ack_tracker[target_idx].fail_count >= MAX_CONSECUTIVE_FAILS) {
                ack_tracker[target_idx].block_until_us = now + BACKOFF_TIMEOUT_US;
                ack_tracker[target_idx].fail_count = 0;
            }
        }
    }
}


static void IRAM_ATTR wifi_80211_tx_done_cb(const esp_80211_tx_info_t *tx_info) 
{
    uint8_t *buffer = tx_info->data;
    if (buffer == NULL) return;
    bool is_unicast = (buffer[4] & 0x01) == 0;

    if (tx_info->tx_status == WIFI_SEND_SUCCESS) {
        g_tx_packets_success++;
    } else {
        g_tx_packets_dropped++;
    }

    if (is_unicast) {
        uint8_t *dst_mac = buffer + 4;
        update_ack_tracker(dst_mac, tx_info->tx_status);
    }
}


static void pps_timer_cb(TimerHandle_t xTimer) 
{
    uint32_t current_count = g_tx_packets_success;
    g_tx_pps = current_count - last_tx_success_count;
    last_tx_success_count = current_count;
}


/* Enable send management frames */
extern int ieee80211_raw_frame_sanity_check(int32_t arg, int32_t arg2, int32_t arg3){
    return 0;
}


static void wifi_event_handler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data)
{
    if(event_base != WIFI_EVENT) return;

    if (event_id == WIFI_EVENT_AP_STACONNECTED) 
    {
        wifi_event_ap_staconnected_t* event = (wifi_event_ap_staconnected_t*) event_data;
        ESP_LOGI(TAG, "Station ("MACSTR") connected to AP, AID=%d", MAC2STR(event->mac), event->aid);
    } 
    else if (event_id == WIFI_EVENT_AP_STADISCONNECTED)
    {
        wifi_event_ap_stadisconnected_t* event = (wifi_event_ap_stadisconnected_t*) event_data;
        ESP_LOGI(TAG, "Station ("MACSTR") disconnected from AP, AID=%d, reason=%d (%s)", MAC2STR(event->mac), event->aid, event->reason, wifi_deauth_reason_to_str(event->reason));
        if (get_node_role() == NODE_ROLE_MASTER) {
            node_unregister_by_mac(event->mac);
        }
    }
    else if (event_id == WIFI_EVENT_STA_DISCONNECTED)
    {
        wifi_connected = false;
        wifi_event_sta_disconnected_t* event = (wifi_event_sta_disconnected_t*) event_data;
        ESP_LOGI(TAG, "Device disconnected from AP, reason=%d (%s)", event->reason, wifi_deauth_reason_to_str(event->reason));
        if (get_node_role() == NODE_ROLE_SLAVE) {
            esp_wifi_connect();
        }
    }
    else if (event_id == WIFI_EVENT_STA_CONNECTED)
    {
        wifi_connected = true;
        wifi_event_sta_connected_t* event = (wifi_event_sta_connected_t*) event_data;
        ESP_LOGI(TAG, "Device connected to AP, SSID=%.*s, BSSID="MACSTR, event->ssid_len, event->ssid, MAC2STR(event->bssid));
    }
}


static esp_err_t set_wifi_region(void) {
    wifi_country_t country = {
        .cc = "01",          // "world safe mode"
        .schan = 1,
        .nchan = 13,
        .max_tx_power = 20,
        .policy = WIFI_COUNTRY_POLICY_MANUAL,
#if CONFIG_SOC_WIFI_SUPPORT_5G
        .wifi_5g_channel_mask = 0x1FFFFFFE, // 5GHz (36-177)
#endif
    };
    return esp_wifi_set_country(&country);
}


static esp_err_t wifi_set_tx_rate(wifi_interface_t ifx, wifi_phy_rate_t target_rate) 
{
    wifi_tx_rate_config_t rate_config = {
        .ersu = false,
        .dcm = false,
        .rate = target_rate
    };

    if (target_rate >= WIFI_PHY_RATE_1M_L && target_rate <= WIFI_PHY_RATE_11M_S) {
        // 0x00 - 0x07 standard 802.11b
        rate_config.phymode = WIFI_PHY_MODE_11B;
        ESP_LOGI(TAG, "Setting TX Rate to 802.11b mode (%s)", wifi_rate_to_str(target_rate));
        
    } else if (target_rate >= WIFI_PHY_RATE_48M && target_rate <= WIFI_PHY_RATE_9M) {
        // 0x08 - 0x0F standard 802.11g
        rate_config.phymode = WIFI_PHY_MODE_11G;
        ESP_LOGI(TAG, "Setting TX Rate to 802.11g mode (%s)", wifi_rate_to_str(target_rate));
        
    } else {
        // 0x10 in poi sono indici MCS (802.11n / HT20)
        rate_config.phymode = WIFI_PHY_MODE_HT20;
        ESP_LOGI(TAG, "Setting TX Rate to 802.11n (HT20) mode (%s)", wifi_rate_to_str(target_rate));
    }

    esp_err_t err = esp_wifi_config_80211_tx(ifx, &rate_config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to set TX rate: %s", esp_err_to_name(err));
    }

    return err;
}


esp_err_t wifi_init(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_ap();
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(set_wifi_region());
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(84));

    wifi_phy_rate_t target_rate = 0;
    if(read_int_from_nvs(WIFI_TX_RATE_KEY, (int32_t *)&target_rate) != ESP_OK ) {
        target_rate = DEFAULT_WIFI_TX_RATE;
    }
    esp_err_t tx_rate_err = wifi_set_tx_rate(WIFI_IF_STA, target_rate);
    if (tx_rate_err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to set TX rate on STA (chip may not support this phymode): %s", esp_err_to_name(tx_rate_err));
    }

#if CONFIG_SOC_WIFI_SUPPORT_5G
    wifi_bandwidths_t bands = {
        .ghz_2g = WIFI_BW_HT20,
        .ghz_5g = WIFI_BW_HT20
    };
    ESP_ERROR_CHECK(esp_wifi_set_bandwidths(WIFI_IF_AP, &bands));
    ESP_ERROR_CHECK(esp_wifi_set_bandwidths(WIFI_IF_STA, &bands));
#else
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT20));
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20));
#endif

    esp_netif_t *ap_netif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
    if (ap_netif != NULL) {
        esp_netif_ip_info_t ap_ip;
        if (esp_netif_get_ip_info(ap_netif, &ap_ip) == ESP_OK && ap_ip.ip.addr != 0) {
            esp_netif_dhcps_stop(ap_netif);

            /* DNS address the server will advertise (option 6 payload). */
            esp_netif_dns_info_t dns = {0};
            dns.ip.type = ESP_IPADDR_TYPE_V4;
            dns.ip.u_addr.ip4.addr = ap_ip.ip.addr;
            esp_err_t e1 = esp_netif_set_dns_info(ap_netif, ESP_NETIF_DNS_MAIN, &dns);

            /* Turn the offer flag on (boolean, not the address). */
            uint8_t offer_dns = 1;
            esp_err_t e2 = esp_netif_dhcps_option(ap_netif, ESP_NETIF_OP_SET,
                              ESP_NETIF_DOMAIN_NAME_SERVER, &offer_dns, sizeof(offer_dns));

            /* Captive portal URI hint. */
            char portal_uri[48];
            snprintf(portal_uri, sizeof(portal_uri), "http://" IPSTR "/", IP2STR(&ap_ip.ip));
            esp_err_t e3 = esp_netif_dhcps_option(ap_netif, ESP_NETIF_OP_SET,
                              ESP_NETIF_CAPTIVEPORTAL_URI, portal_uri, strlen(portal_uri));

            esp_netif_dhcps_start(ap_netif);

            if (e1 != ESP_OK) ESP_LOGW(TAG, "Set DNS addr failed (%s)", esp_err_to_name(e1));
            if (e2 != ESP_OK) ESP_LOGW(TAG, "DHCP DNS offer flag failed (%s)", esp_err_to_name(e2));
            if (e3 != ESP_OK) ESP_LOGW(TAG, "Captive portal URI option failed (%s)", esp_err_to_name(e3));

            ESP_LOGI(TAG, "AP DHCP: DNS " IPSTR ", portal " IPSTR " (option 6+114)",
                     IP2STR(&ap_ip.ip), IP2STR(&ap_ip.ip));
        }
    }

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));

    /* Callback for frame statistics */
    esp_err_t err = esp_wifi_register_80211_tx_cb(wifi_80211_tx_done_cb);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to register TX callback: %s", esp_err_to_name(err));
    }

    /* Timer for PPS Calculation */
    pps_timer = xTimerCreate("pps_timer", pdMS_TO_TICKS(1000), pdTRUE, (void *)0, pps_timer_cb);
    if (pps_timer != NULL) {
        xTimerStart(pps_timer, 0);
    }

    return ESP_OK;
}


esp_err_t wifi_connect(const char *ssid, const char *password)
{
    if (ssid == NULL || strlen(ssid) == 0) return ESP_ERR_INVALID_ARG;

    wifi_config_t sta_config = {0};
    strncpy((char *)sta_config.sta.ssid, ssid, sizeof(sta_config.sta.ssid) - 1);
    
    if (password && strlen(password) > 0) {
        strncpy((char *)sta_config.sta.password, password, sizeof(sta_config.sta.password) - 1);
    } else {
        sta_config.sta.threshold.authmode = WIFI_AUTH_OPEN;
    }
    sta_config.sta.pmf_cfg.capable = true;
    sta_config.sta.pmf_cfg.required = false;

    esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &sta_config);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Errore set_config STA: %s", esp_err_to_name(err));
        return err;
    }

    for (int attempt = 1; attempt <= MAX_WIFI_RETRIES; attempt++) 
    {
        wifi_connected = false;
        err = esp_wifi_connect();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Error esp_wifi_connect: %s", esp_err_to_name(err));
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue; 
        }

        int wait_time = 0;
        while (wait_time < WIFI_TIMEOUT_MS) {
            if (wifi_connected) {
                return ESP_OK;
            }
            vTaskDelay(pdMS_TO_TICKS(100));
            wait_time += 100;
        }

        esp_wifi_disconnect(); 
        vTaskDelay(pdMS_TO_TICKS(1000)); 
    }

    ESP_LOGE(TAG, "Failed to connect to Wi-Fi after %d attempts.", MAX_WIFI_RETRIES);
    return ESP_FAIL;
}


bool wifi_is_connected(void) 
{
    return wifi_connected;
}


void wifi_start_softap(void)
{
    wifi_config_t wifi_config = {
        .ap = {
            .ssid = DEFAULT_WIFI_SSID,
            .password = DEFAULT_WIFI_PASS,
            .ssid_hidden = DEFAULT_WIFI_HIDDEN_SSID,
            .ssid_len = strlen(DEFAULT_WIFI_SSID),
            .channel = DEFAULT_WIFI_CHAN,
            .authmode = DEFAULT_WIFI_AUTH,
            .beacon_interval = 100,
            .max_connection = DEFAULT_WIFI_MAX_CONN,
            .dtim_period = 1,
            .pmf_cfg = {
                    /* Cannot set pmf to required when in wpa-wpa2 mixed mode! Setting pmf to optional mode. */
                    .required = false,
                    .capable = false
            }
        }
    };

    if(read_string_from_nvs_sized(WIFI_SSID_KEY, (char *)&wifi_config.ap.ssid, sizeof(wifi_config.ap.ssid)) != ESP_OK )
    {
        strcpy((char *)&wifi_config.ap.ssid, DEFAULT_WIFI_SSID);
    }
    wifi_config.ap.ssid_len = strlen((char *)&wifi_config.ap.ssid);
    if(read_string_from_nvs_sized(WIFI_PASS_KEY, (char *)&wifi_config.ap.password, sizeof(wifi_config.ap.password)) != ESP_OK )
    {
        strcpy((char *)&wifi_config.ap.password, DEFAULT_WIFI_PASS);
    }
    
    int32_t nvs_val = 0;

    if (read_int_from_nvs(WIFI_CHAN_KEY, &nvs_val) == ESP_OK) {
        wifi_config.ap.channel = (uint8_t)nvs_val;
    } else {
        wifi_config.ap.channel = DEFAULT_WIFI_CHAN;
    }

    if (read_int_from_nvs(WIFI_HIDDEN_SSID_KEY, &nvs_val) == ESP_OK) {
        wifi_config.ap.ssid_hidden = nvs_val ? 1 : 0;
    } else {
        wifi_config.ap.ssid_hidden = DEFAULT_WIFI_HIDDEN_SSID;
    }

    wifi_config.ap.authmode = DEFAULT_WIFI_AUTH;


    esp_err_t cfg_err = esp_wifi_set_config(WIFI_IF_AP, &wifi_config);
    if (cfg_err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_set_config failed (%s), retrying with defaults", esp_err_to_name(cfg_err));
        strcpy((char *)wifi_config.ap.ssid, DEFAULT_WIFI_SSID);
        wifi_config.ap.ssid_len = strlen(DEFAULT_WIFI_SSID);
        strcpy((char *)wifi_config.ap.password, DEFAULT_WIFI_PASS);
        wifi_config.ap.channel = DEFAULT_WIFI_CHAN;
        wifi_config.ap.ssid_hidden = DEFAULT_WIFI_HIDDEN_SSID;
        wifi_config.ap.max_connection = DEFAULT_WIFI_MAX_CONN;
        wifi_config.ap.beacon_interval = 100;
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wifi_config));
    }

    /* Force only 11b and 11g for max stability */
#if CONFIG_SOC_WIFI_SUPPORT_5G
    wifi_protocols_t protos = {
        .ghz_2g = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G,
        .ghz_5g = WIFI_PROTOCOL_11A
    };
    esp_err_t err_prot = esp_wifi_set_protocols(WIFI_IF_AP, &protos);
    if (err_prot != ESP_OK) {
        ESP_LOGE(TAG, "Failed to set AP protocols (dual-band API): %s", esp_err_to_name(err_prot));
    }
#else
    esp_err_t err_prot = esp_wifi_set_protocol(WIFI_IF_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
    if (err_prot != ESP_OK) {
        ESP_LOGE(TAG, "Failed to set AP protocol (single-band API): %s", esp_err_to_name(err_prot));
    }
#endif
}


esp_err_t wifi_ap_clone(wifi_config_t *wifi_config, uint8_t *bssid)
{
    if (wifi_config == NULL) return ESP_ERR_INVALID_ARG;

    if( bssid != NULL )
    {
        esp_err_t mac_err = esp_wifi_set_mac(WIFI_IF_AP, bssid);
        if (mac_err != ESP_OK) {
            ESP_LOGW(TAG, "wifi_ap_clone: set_mac failed (%s)", esp_err_to_name(mac_err));
            /* not fatal: keep the driver MAC and continue cloning */
        }
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    esp_err_t err = esp_wifi_set_config(WIFI_IF_AP, wifi_config);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "wifi_ap_clone: set_config failed (%s)", esp_err_to_name(err));
    }
    return err;
}


esp_err_t wifi_set_channel_safe(uint8_t new_channel)
{
    if(!wifi_is_valid_channel(new_channel)) {
        ESP_LOGD(TAG, "Invalid channel %d, aborting channel switch", new_channel);
        return ESP_ERR_INVALID_ARG;
    }

    uint8_t current_channel = 0;
    wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
    esp_wifi_get_channel(&current_channel, &second);
    if(current_channel == new_channel) {
        ESP_LOGD(TAG, "Already on channel %d, no switch needed", new_channel);
        return ESP_OK; // No need to switch
    }

    wifi_sta_list_t station_list;
    esp_err_t err = esp_wifi_ap_get_sta_list(&station_list);
    if (err == ESP_OK && station_list.num > 0) {
        ESP_LOGW(TAG, "Forcing deauth of %d clients to switch channel", station_list.num);
        err = esp_wifi_deauth_sta(0);
        if( err != ESP_OK) {
            ESP_LOGW(TAG, "Failed to deauth clients: %s", esp_err_to_name(err));
        }
        vTaskDelay(pdMS_TO_TICKS(100)); 
    }
    
    err = esp_wifi_set_channel(new_channel, WIFI_SECOND_CHAN_NONE);
    if(err != ESP_OK) {
        ESP_LOGW(TAG, "Channel switch failed (%s) - Radio locked", esp_err_to_name(err));
    }

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_connected == true) {
        esp_wifi_usb_set_channel(new_channel);
    }
    #endif

    return err;
}


esp_err_t wifi_set_temporary_channel(uint8_t new_channel, uint32_t window)
{
    uint8_t current_primary;
    wifi_second_chan_t current_secondary;
    esp_err_t err = esp_wifi_get_channel(&current_primary, &current_secondary);

    if(!wifi_is_valid_channel(new_channel)) {
        ESP_LOGD(TAG, "Invalid channel %d, aborting temporary channel switch", new_channel);
        return ESP_ERR_INVALID_ARG;
    }
    
    if (err != ESP_OK) return err;
    if (current_primary == new_channel) {
        return ESP_OK;
    }

    wifi_roc_req_t roc_req = {
        .ifx = WIFI_IF_STA,
        .type = WIFI_ROC_REQ,
        .channel = new_channel,
        .sec_channel = WIFI_SECOND_CHAN_NONE,
        .wait_time_ms = window,
        .rx_cb = NULL,
        .done_cb = NULL
    };

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_connected == true) {
        esp_wifi_usb_set_channel(new_channel);
    }
    #endif

    return esp_wifi_remain_on_channel(&roc_req);
}


esp_err_t wifi_switch_ap_channel_csa(uint8_t new_channel)
{
    uint8_t current_primary;
    wifi_second_chan_t current_secondary;
    esp_err_t err = esp_wifi_get_channel(&current_primary, &current_secondary);

    // Verify correct channel
    if (!wifi_is_valid_channel(new_channel)) {
        ESP_LOGD(TAG, "Invalid channel %d, aborting channel switch", new_channel);
        return ESP_ERR_INVALID_ARG;
    }
    
    if (err != ESP_OK) return err;
    if (current_primary == new_channel) {
        return ESP_OK;
    }

    ESP_LOGI(TAG, "Forcing SoftAP switch from CH %d to CH %d...", current_primary, new_channel);

    wifi_config_t ap_config;
    err = esp_wifi_get_config(WIFI_IF_AP, &ap_config);
    if (err != ESP_OK) return err;
    ap_config.ap.channel = new_channel;
    ap_config.ap.beacon_interval = 100;
    ap_config.ap.csa_count = 10;
    // Applichiamo la configurazione. 
    // Su ESP-IDF questo innesca l'aggiornamento della radio. 
    // Sui chip più recenti genera un CSA implicito; sui più vecchi fa un salto brutale.
    err = esp_wifi_set_config(WIFI_IF_AP, &ap_config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to set new AP config: %s", esp_err_to_name(err));
        return err;
    }

    #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    if(wifi_usb_connected == true) {
        esp_wifi_usb_set_channel(new_channel);
    }
    #endif
    // Pausa tattica: diamo tempo al telefono di accorgersi del salto 
    // e di "inseguire" l'ESP32 sul nuovo canale prima di iniziare a inondare
    // l'etere di pacchetti deauth (che potrebbero causare packet loss alla dashboard).
    vTaskDelay(pdMS_TO_TICKS(5000)); 
    return ESP_OK;
}


uint32_t wifi_get_sent_frames(void) 
{
    return g_tx_packets_success;
}


uint32_t wifi_get_dropped_frames(void) 
{
    return g_tx_packets_dropped;
}


void wifi_dropped_frame_increment(void)
{
    g_tx_packets_dropped++;
}


void wifi_sent_frame_increment(void)
{
    g_tx_packets_success++;
}


void wifi_reset_frame_counters(void)
{
    g_tx_packets_success = 0;
    g_tx_packets_dropped = 0;
    g_tx_pps = 0;
}


uint32_t wifi_get_frame_pps(void) 
{
    return g_tx_pps;
}


bool wifi_mng_is_client_responsive(const uint8_t *mac) 
{
    bool responsive = true;
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < MAX_TRACKED_CLIENTS; i++) {
        if (ack_tracker[i].active && memcmp(ack_tracker[i].mac, mac, 6) == 0) {
            if (now < ack_tracker[i].block_until_us) {
                responsive = false;
            }
            break;
        }
    }
    return responsive;
}


bool wifi_usb_present(void)
{
    return wifi_usb_connected;
}


void wifi_usb_set_present(bool presence)
{
    wifi_usb_connected = presence;
}
