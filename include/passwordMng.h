#ifndef _PASSWORD_MNG_H
#define _PASSWORD_MNG_H

#include "esp_http_server.h"


/* Keep captured credentials outside the public static web root. */
#define PASSWORD_FILE "/spiffs/private/credentials.log"


/**
 * @brief Initialize password manager
 * 
 * @return esp_err_t 
 */
esp_err_t password_manager_init(void);


/**
 * @brief Save the input string
 * 
 * @param text 
 */
void password_manager_save(const char *text);


/**
 * @brief Erase all file content
 * 
 */
void password_manager_clean(void);


/**
 * @brief Read password file and put output directly on web response
 * 
 * @param req 
 */
void password_manager_read_passwords(httpd_req_t *req);


#endif
