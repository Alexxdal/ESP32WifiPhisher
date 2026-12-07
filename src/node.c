#include <lwip/sockets.h>
#include <esp_log.h>
#include "nvs_keys.h"
#include "node.h"
#include "TaskManager.h"
#include "server_api.h"

static const char *TAG = "NODE";

static node_config_t node_config = {0};
static node_ip_entry_t   s_entries[MAX_CANDIDATE_SLOTS] = {0};
static SemaphoreHandle_t s_list_lock = NULL;
static int               s_udp_sock  = -1;


void set_node_role(node_role_t new_role)
{
    node_config = get_node_config();
    node_config.role = new_role;
    esp_err_t err = save_blob_to_nvs(NODE_CONFIG_KEY, &node_config, sizeof(node_config));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error saving node role (%s)", esp_err_to_name(err));
    }
}


node_role_t get_node_role(void)
{
    return get_node_config().role;
}


esp_err_t set_node_config(node_role_t role, const char *slave_id, const char *ssid, const char *password)
{
    memset(&node_config, 0, sizeof(node_config));
    node_config.role = role;
    if (slave_id) strlcpy(node_config.slave_id, slave_id, sizeof(node_config.slave_id));
    if (ssid)     strlcpy(node_config.master_ssid, ssid, sizeof(node_config.master_ssid));
    if (password) strlcpy(node_config.master_password, password, sizeof(node_config.master_password));

    esp_err_t err = save_blob_to_nvs(NODE_CONFIG_KEY, &node_config, sizeof(node_config));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error saving node config (%s)", esp_err_to_name(err));
    }
    return err;
}


node_config_t get_node_config(void)
{
    node_config_t stored_config;
    esp_err_t err = read_blob_from_nvs_sized(NODE_CONFIG_KEY, &stored_config, sizeof(stored_config), NULL);
    if (err == ESP_OK) {
        node_config = stored_config;
        return stored_config;
    }
    return node_config;
}

/* =========================================================================
 * MASTER: CANDIDATE REGISTRATION & DISCONNECT CLEANUP
 * ========================================================================= */
void node_register_candidate(uint32_t ip_addr, const uint8_t mac[6])
{
    if (s_list_lock == NULL || ip_addr == 0 || mac == NULL) return;
    if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(100)) != pdTRUE) return;

    /* Aggiorna se MAC o IP erano gia' presenti */
    for (int i = 0; i < MAX_CANDIDATE_SLOTS; i++) {
        if (s_entries[i].state != ENTRY_FREE &&
           (s_entries[i].ip == ip_addr || memcmp(s_entries[i].mac, mac, 6) == 0)) {
            s_entries[i].ip = ip_addr;
            memcpy(s_entries[i].mac, mac, 6);
            s_entries[i].state = ENTRY_CANDIDATE;
            s_entries[i].counter = 0;
            xSemaphoreGive(s_list_lock);
            return;
        }
    }

    for (int i = 0; i < MAX_CANDIDATE_SLOTS; i++) {
        if (s_entries[i].state == ENTRY_FREE) {
            s_entries[i].ip = ip_addr;
            memcpy(s_entries[i].mac, mac, 6);
            s_entries[i].state = ENTRY_CANDIDATE;
            s_entries[i].counter = 0;
            break;
        }
    }

    xSemaphoreGive(s_list_lock);
}


void node_unregister_by_mac(const uint8_t mac[6])
{
    if (s_list_lock == NULL || mac == NULL) return;
    if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(100)) != pdTRUE) return;

    for (int i = 0; i < MAX_CANDIDATE_SLOTS; i++) {
        if (s_entries[i].state != ENTRY_FREE && memcmp(s_entries[i].mac, mac, 6) == 0) {
            ESP_LOGI(TAG, "Slave disconnected, slot %d freed", i);
            memset(&s_entries[i], 0, sizeof(node_ip_entry_t));
            break;
        }
    }

    xSemaphoreGive(s_list_lock);
}


/* =========================================================================
 * MASTER: PROBE TASK (SENDS API_GET_STATUS TO CANDIDATES)
 * ========================================================================= */
static void master_probe_task(void *arg)
{
    char probe_msg[32];
    snprintf(probe_msg, sizeof(probe_msg), "{\"cmd\":%d,\"req_id\":0}", API_GET_STATUS);

    char rx_buf[512];
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 }; /* 200 ms */
    setsockopt(s_udp_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (true) {
        uint32_t candidates[MAX_CANDIDATE_SLOTS];
        int cand_count = 0;

        if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(200)) == pdTRUE) {
            for (int i = 0; i < MAX_CANDIDATE_SLOTS; i++) {
                if (s_entries[i].state == ENTRY_CANDIDATE) {
                    if (s_entries[i].counter >= PROBE_MAX_RETRIES) {
                        ESP_LOGD(TAG, "IP 0x%08lx discarded (not a slave)", (unsigned long)s_entries[i].ip);
                        memset(&s_entries[i], 0, sizeof(node_ip_entry_t));
                    } else {
                        s_entries[i].counter++;
                        candidates[cand_count++] = s_entries[i].ip;
                    }
                }
            }
            xSemaphoreGive(s_list_lock);
        }

        for (int i = 0; i < cand_count; i++) {
            struct sockaddr_in dest = {
                .sin_family = AF_INET,
                .sin_port = htons(CLUSTER_UDP_PORT),
                .sin_addr.s_addr = candidates[i]
            };
            sendto(s_udp_sock, probe_msg, strlen(probe_msg), 0, (struct sockaddr *)&dest, sizeof(dest));
        }

        if (cand_count > 0) {
            while (true) {
                struct sockaddr_in src_addr;
                socklen_t socklen = sizeof(src_addr);
                int len = recvfrom(s_udp_sock, rx_buf, sizeof(rx_buf) - 1, 0, (struct sockaddr *)&src_addr, &socklen);
                if (len <= 0) break;

                rx_buf[len] = '\0';
                cJSON *resp = cJSON_Parse(rx_buf);
                if (resp) {
                    cJSON *j_type = cJSON_GetObjectItemCaseSensitive(resp, "type");
                    cJSON *j_role = cJSON_GetObjectItemCaseSensitive(resp, "node_role");
                    if (cJSON_IsString(j_type) &&
                        strcmp(j_type->valuestring, "get_status") == 0 &&
                        cJSON_IsNumber(j_role) &&
                        (int)cJSON_GetNumberValue(j_role) == NODE_ROLE_SLAVE) {

                        if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
                            for (int k = 0; k < MAX_CANDIDATE_SLOTS; k++) {
                                if (s_entries[k].state != ENTRY_FREE && s_entries[k].ip == src_addr.sin_addr.s_addr) {
                                    s_entries[k].state = ENTRY_CONFIRMED;
                                    s_entries[k].counter = 0;
                                    char ip_str[16];
                                    inet_ntoa_r(src_addr.sin_addr, ip_str, sizeof(ip_str));
                                    ESP_LOGI(TAG, "Slave CONFIRMED at %s", ip_str);
                                    break;
                                }
                            }
                            xSemaphoreGive(s_list_lock);
                        }
                    }
                    cJSON_Delete(resp);
                }
            }
        }

        vTaskDelay(pdMS_TO_TICKS(1500));
    }
}


/* =========================================================================
 * MASTER: LIVE QUERY & COMMAND FORWARDING (ZERO TELEMETRY IN RAM)
 * ========================================================================= */
cJSON* node_query_all_slaves_live(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr || s_list_lock == NULL) return arr;

    uint32_t confirmed_ips[MAX_SLAVE_NODES];
    int count = 0;

    if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(200)) == pdTRUE) {
        for (int i = 0; i < MAX_CANDIDATE_SLOTS && count < MAX_SLAVE_NODES; i++) {
            if (s_entries[i].state == ENTRY_CONFIRMED) {
                confirmed_ips[count++] = s_entries[i].ip;
            }
        }
        xSemaphoreGive(s_list_lock);
    }

    if (count == 0) return arr;

    /* Socket effimero dedicato: le risposte tornano sulla porta effimera
     * e non interferiscono mai con s_udp_sock (porta 9000) */
    int q_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (q_sock < 0) return arr;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 }; /* 300 ms */
    setsockopt(q_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char req_msg[32];
    snprintf(req_msg, sizeof(req_msg), "{\"cmd\":%d,\"req_id\":1}", API_GET_STATUS);

    for (int i = 0; i < count; i++) {
        struct sockaddr_in dest = {
            .sin_family = AF_INET,
            .sin_port = htons(CLUSTER_UDP_PORT),
            .sin_addr.s_addr = confirmed_ips[i]
        };
        sendto(q_sock, req_msg, strlen(req_msg), 0, (struct sockaddr *)&dest, sizeof(dest));
    }

    bool responded[MAX_SLAVE_NODES] = {false};
    char rx_buf[768];

    for (int r = 0; r < count; r++) {
        struct sockaddr_in src_addr;
        socklen_t socklen = sizeof(src_addr);
        int len = recvfrom(q_sock, rx_buf, sizeof(rx_buf) - 1, 0, (struct sockaddr *)&src_addr, &socklen);
        if (len <= 0) break;

        rx_buf[len] = '\0';
        cJSON *status_json = cJSON_Parse(rx_buf);
        if (status_json) {
            char ip_str[16];
            inet_ntoa_r(src_addr.sin_addr, ip_str, sizeof(ip_str));
            cJSON_AddStringToObject(status_json, "ip", ip_str);
            cJSON_AddStringToObject(status_json, "id", ip_str);

            if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(50)) == pdTRUE) {
                for (int k = 0; k < MAX_CANDIDATE_SLOTS; k++) {
                    if (s_entries[k].state == ENTRY_CONFIRMED && s_entries[k].ip == src_addr.sin_addr.s_addr) {
                        char mac_str[18];
                        snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
                                 s_entries[k].mac[0], s_entries[k].mac[1], s_entries[k].mac[2],
                                 s_entries[k].mac[3], s_entries[k].mac[4], s_entries[k].mac[5]);
                        cJSON_AddStringToObject(status_json, "mac", mac_str);
                        break;
                    }
                }
                xSemaphoreGive(s_list_lock);
            }

            cJSON_AddItemToArray(arr, status_json);

            for (int i = 0; i < count; i++) {
                if (confirmed_ips[i] == src_addr.sin_addr.s_addr) {
                    responded[i] = true;
                    break;
                }
            }
        }
    }
    close(q_sock);

    /* Aggiorna contatore risposte mancate: tollera fino a SLAVE_MAX_MISSED
     * (es. se lo Slave era momentaneamente su un altro canale durante ROC) */
    if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
        for (int i = 0; i < count; i++) {
            for (int k = 0; k < MAX_CANDIDATE_SLOTS; k++) {
                if (s_entries[k].state == ENTRY_CONFIRMED && s_entries[k].ip == confirmed_ips[i]) {
                    if (responded[i]) {
                        s_entries[k].counter = 0;
                    } else if (++s_entries[k].counter >= SLAVE_MAX_MISSED) {
                        ESP_LOGW(TAG, "Slave timed out after %d missed polls, removing", SLAVE_MAX_MISSED);
                        memset(&s_entries[k], 0, sizeof(node_ip_entry_t));
                    }
                    break;
                }
            }
        }
        xSemaphoreGive(s_list_lock);
    }

    return arr;
}


char* node_forward_command_to_slave(const char *ip_str, const char *json_payload, uint32_t timeout_ms)
{
    if (!ip_str || !json_payload) return NULL;

    struct in_addr target_ip;
    if (inet_aton(ip_str, &target_ip) == 0) return NULL;

    int fwd_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (fwd_sock < 0) return NULL;

    struct timeval tv = {
        .tv_sec  = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000
    };
    setsockopt(fwd_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_port = htons(CLUSTER_UDP_PORT),
        .sin_addr = target_ip
    };

    if (sendto(fwd_sock, json_payload, strlen(json_payload), 0, (struct sockaddr *)&dest, sizeof(dest)) < 0) {
        close(fwd_sock);
        return NULL;
    }

    char *rx_buf = cJSON_malloc(1500);
    if (!rx_buf) {
        close(fwd_sock);
        return NULL;
    }

    int len = recvfrom(fwd_sock, rx_buf, 1499, 0, NULL, NULL);
    close(fwd_sock);

    if (len <= 0) {
        cJSON_free(rx_buf);
        return NULL;
    }
    rx_buf[len] = '\0';
    return rx_buf;
}


esp_err_t node_remove_slave_by_ip(const char *ip_str)
{
    if (!ip_str || s_udp_sock < 0) return ESP_ERR_INVALID_ARG;

    struct in_addr target_ip;
    if (inet_aton(ip_str, &target_ip) == 0) return ESP_ERR_INVALID_ARG;

    char msg[64];
    snprintf(msg, sizeof(msg), "{\"cmd\":%d,\"role\":\"master\"}", API_SET_NODE_ROLE);

    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_port = htons(CLUSTER_UDP_PORT),
        .sin_addr = target_ip
    };
    sendto(s_udp_sock, msg, strlen(msg), 0, (struct sockaddr *)&dest, sizeof(dest));

    if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
        for (int i = 0; i < MAX_CANDIDATE_SLOTS; i++) {
            if (s_entries[i].state != ENTRY_FREE && s_entries[i].ip == target_ip.s_addr) {
                memset(&s_entries[i], 0, sizeof(node_ip_entry_t));
                break;
            }
        }
        xSemaphoreGive(s_list_lock);
    }
    return ESP_OK;
}


esp_err_t node_remove_all_slaves(void)
{
    if (s_list_lock == NULL) return ESP_FAIL;

    uint32_t ips[MAX_SLAVE_NODES];
    int count = 0;

    if (xSemaphoreTake(s_list_lock, pdMS_TO_TICKS(200)) == pdTRUE) {
        for (int i = 0; i < MAX_CANDIDATE_SLOTS && count < MAX_SLAVE_NODES; i++) {
            if (s_entries[i].state == ENTRY_CONFIRMED) {
                ips[count++] = s_entries[i].ip;
            }
        }
        xSemaphoreGive(s_list_lock);
    }

    char ip_str[16];
    for (int i = 0; i < count; i++) {
        struct in_addr addr = { .s_addr = ips[i] };
        inet_ntoa_r(addr, ip_str, sizeof(ip_str));
        node_remove_slave_by_ip(ip_str);
    }
    return ESP_OK;
}


/* =========================================================================
 * SLAVE: UDP LISTENER -> EXECUTES http_api_parse() DIRECTLY
 * ========================================================================= */
static void slave_udp_listener_task(void *arg)
{
    static char rx_buf[1024];
    struct sockaddr_in src_addr;
    socklen_t socklen = sizeof(src_addr);

    while (true) {
        int len = recvfrom(s_udp_sock, rx_buf, sizeof(rx_buf) - 1, 0, (struct sockaddr *)&src_addr, &socklen);
        if (len <= 0) continue;

        rx_buf[len] = '\0';

        ws_frame_req_t udp_req = {0};
        udp_req.transport    = API_TRANSPORT_UDP;
        udp_req.udp_sock     = s_udp_sock;
        udp_req.udp_addr     = src_addr;
        udp_req.udp_addr_len = socklen;
        udp_req.payload      = rx_buf;
        udp_req.len          = (size_t)len;
        udp_req.need_free    = false;

        http_api_parse(&udp_req);
    }
}


/* =========================================================================
 * INIT
 * ========================================================================= */
esp_err_t node_cluster_init(void)
{
    if (s_list_lock == NULL) {
        s_list_lock = xSemaphoreCreateMutex();
        if (s_list_lock == NULL) return ESP_ERR_NO_MEM;
    }

    s_udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (s_udp_sock < 0) {
        ESP_LOGE(TAG, "Failed to create cluster UDP socket");
        return ESP_FAIL;
    }

    struct sockaddr_in bind_addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(CLUSTER_UDP_PORT),
    };

    if (bind(s_udp_sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        ESP_LOGE(TAG, "Failed to bind cluster UDP socket");
        close(s_udp_sock);
        s_udp_sock = -1;
        return ESP_FAIL;
    }

    if (get_node_role() == NODE_ROLE_MASTER) {
        return task_manager_create_task(master_probe_task, "node_probe", 3072, NULL, 5, NULL);
    } else {
        return task_manager_create_task(slave_udp_listener_task, "node_slave", 8192, NULL, 5, NULL);
    }
}