#ifndef _SERVER_H
#define _SERVER_H

#include <esp_http_server.h>
#include <lwip/sockets.h>

typedef enum 
{
    FIRMWARE_UPGRADE = 0,
    WEB_NET_MANAGER,
    PLUGIN_UPDATE,
    OAUTH_LOGIN
} attack_scheme_t;


/**
 * @brief API transport type
 */
typedef enum {
    API_TRANSPORT_WS  = 0,
    API_TRANSPORT_UDP = 1
} api_transport_t;


#define WS_FRAME_BUFFER_SIZE 1024
#define WS_FRAME_QUEUE_LENGTH 128

/**
 * @brief Websocket frame type
 */
typedef enum {
    WS_RX_FRAME = 0,
    WS_TX_FRAME,
    WS_MAX_FRAME
} ws_frame_type_t;


/**
 * @brief HTTP websocket send request structure
 * 
 * @param hd HTTP server handle
 * @param fd Websocket file descriptor
 * @param payload Payload to send
 */
typedef struct {
    api_transport_t transport;
    ws_frame_type_t frame_type;

    /* WebSocket Fields */
    httpd_handle_t hd;
    int fd;

    /* UDP Fields */
    int udp_sock;
    struct sockaddr_in udp_addr;
    socklen_t udp_addr_len;

    /* Payload & Request ID */
    uint32_t req_id;
    size_t len;
    char *payload;
    bool need_free;
} ws_frame_req_t;


/**
 * @brief Send command over websocket
 * 
 * @param _req Websocket send request structure
 */
esp_err_t ws_send_command_to_queue(ws_frame_req_t *_req);


/**
 * @brief Send broadcast message to all connected websocket clients
 * 
 * @param _req Websocket send request structure
 */
esp_err_t ws_send_broadcast_to_queue(ws_frame_req_t *_req);


/**
 * @brief Start http server task
 * 
 */
void http_server_start(void);


/**
 * @brief Stop http server
 * 
 */
void http_server_stop(void);


/**
 * @brief Get Server Handler
 * 
 */
httpd_handle_t get_web_server_handle(void);

#endif