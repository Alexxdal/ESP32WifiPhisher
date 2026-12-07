#ifndef _NODE_H_
#define _NODE_H_

#include "config.h"
#include "cJSON.h"

#define MAX_SLAVE_NODES      14
#define MAX_CANDIDATE_SLOTS  16
#define CLUSTER_UDP_PORT     9000
#define PROBE_MAX_RETRIES    3
#define SLAVE_MAX_MISSED     3


/** 
 * @brief Entry state enumeration
 */
typedef enum {
    ENTRY_FREE = 0,
    ENTRY_CANDIDATE,
    ENTRY_CONFIRMED
} entry_state_t;


/**
 * @brief Node IP entry structure
 */
typedef struct {
    uint32_t ip;          /* Network byte order */
    uint8_t  mac[6];      /* MAC della station per rimozione istantanea su disconnect */
    uint8_t  state;       /* entry_state_t */
    uint8_t  counter;     /* retries in CANDIDATE, missed polls in CONFIRMED */
} node_ip_entry_t;


/** 
 * @brief Node role enumeration 
 */
typedef enum {
    NODE_ROLE_MASTER = 0,
    NODE_ROLE_SLAVE,
    NODE_ROLE_MAX
} node_role_t;


/**
 * @brief Node configuration structure
 */
typedef struct {
    node_role_t role;
    char slave_id[24];
    char master_ssid[33];
    char master_password[64];
} node_config_t;


/**
 * @brief Get the current node role
 * 
 * @return node_role_t 
 */
node_role_t get_node_role(void);


/** 
 * @brief Set the current node role and save it to flash
 * 
 * @param new_role
 */
void set_node_role(node_role_t new_role);


/**
 * @brief Set the current node configuration and save it to flash
 * 
 * @param role 
 * @param slave_id 
 * @param ssid 
 * @param password 
 * @return esp_err_t 
 */
esp_err_t set_node_config(node_role_t role, const char *slave_id, const char *ssid, const char *password);


/**
 * @brief Get the current node configuration
 * 
 * @return node_config_t 
 */
node_config_t get_node_config(void);


esp_err_t node_cluster_init(void);
void      node_register_candidate(uint32_t ip_addr, const uint8_t mac[6]);
void      node_unregister_by_mac(const uint8_t mac[6]);
cJSON*    node_query_all_slaves_live(void);
char*     node_forward_command_to_slave(const char *ip_str, const char *json_payload, uint32_t timeout_ms);
esp_err_t node_remove_slave_by_ip(const char *ip_str);
esp_err_t node_remove_all_slaves(void);

#endif // _NODE_H_