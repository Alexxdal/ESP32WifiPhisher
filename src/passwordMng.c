#include <string.h>
#include <sys/stat.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_spiffs.h"
#include "esp_log.h"
#include "passwordMng.h"
#include "sniffer.h"
#include "TaskManager.h"


static const char *TAG = "PASSWORD_MANAGER";
static QueueHandle_t password_queue = NULL;
#define QUEUE_LENGTH 4
#define PASSWORD_ITEM_SIZE 128


static esp_err_t password_manager_check_space(size_t data_to_write)
{
    size_t total = 0, used = 0;
    if (esp_spiffs_info(NULL, &total, &used) != ESP_OK) 
    {
        return ESP_FAIL;
    }
    /* Check space */
    if ((total - used) < data_to_write)
    {
        ESP_LOGE(TAG, "Not enough space!");
        return ESP_FAIL;
    }

    return ESP_OK;
}


static void password_manager_save_spiffs(const char *text)
{
    size_t len = strlen(text);
    if (password_manager_check_space(len + 1) != ESP_OK)
    {
        ESP_LOGW(TAG, "Not enough space in SPIFFS to save password, skipping...");
        return;
    }

    FILE *file = fopen(PASSWORD_FILE, "a");
    if (file == NULL) {
        ESP_LOGE(TAG, "Unable to open %s file!", PASSWORD_FILE);
        return;
    }

    fwrite(text, 1, len, file);
    fputc('\n', file);
    fflush(file);
    fclose(file);
}


static void password_manager_task(void *arg)
{
    char text_buffer[PASSWORD_ITEM_SIZE] = { 0 };

    while (1) {
        if (xQueueReceive(password_queue, text_buffer, portMAX_DELAY)) {
            password_manager_save_spiffs(text_buffer);
        }
    }
}


esp_err_t password_manager_init(void)
{
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/spiffs", // Percorso di base per accedere ai file
        .partition_label = NULL,
        .max_files = 5,        // Numero massimo di file aperti contemporaneamente
        .format_if_mount_failed = true
    };

    esp_err_t ret = esp_vfs_spiffs_register(&conf);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Error mounting SPIFFS: (%s)", esp_err_to_name(ret));
        return ESP_FAIL;
    }

    /* Ensure the private credential directory exists before first append. */
    mkdir("/spiffs/private", 0700);

    ESP_LOGI(TAG, "Checking SPIFFS partition...");
    ret = esp_spiffs_check(conf.partition_label);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "SPIFFS_check() failed (%s)", esp_err_to_name(ret));
        return ESP_FAIL;
    }

    password_queue = xQueueCreate(QUEUE_LENGTH, PASSWORD_ITEM_SIZE);
    if (password_queue == NULL) {
        ESP_LOGE(TAG, "Failed to create queue!");
        return ESP_FAIL;
    }

    task_manager_create_task(password_manager_task, "password_manager_task", 4096, NULL, 5, NULL);
    return ESP_OK;
}


void password_manager_save(const char *text)
{
    if (text == NULL) {
        return;
    }

    size_t len = strlen(text);
    if (len >= PASSWORD_ITEM_SIZE) {
        ESP_LOGE(TAG, "Text too large to save in queue");
        return;
    }

    /* Copy into a full PASSWORD_ITEM_SIZE buffer so xQueueSend never over-reads */
    char item[PASSWORD_ITEM_SIZE] = { 0 };
    memcpy(item, text, len);

    if (xQueueSend(password_queue, item, pdMS_TO_TICKS(500)) != pdPASS) {
        ESP_LOGE(TAG, "Failed to enqueue password for saving");
    }
}


void password_manager_read_passwords(httpd_req_t *req)
{
    /* Check if the queue is empty */
    if (uxQueueMessagesWaiting(password_queue) != 0)
    {
        return;
    }

    char buffer[256] = { 0 };
    size_t bytesRead = 0;

    FILE *file = fopen(PASSWORD_FILE, "r");
    if (file == NULL) {
        ESP_LOGE(TAG, "Unable to open %s file!", PASSWORD_FILE);
        return;
    }

    httpd_resp_set_type(req, "text/plain; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "Connection", "keep-alive");
    while ((bytesRead = fread(buffer, 1, 256, file)) > 0) 
    {
        httpd_resp_send_chunk(req, buffer, bytesRead);
    }
    httpd_resp_send_chunk(req, NULL, 0);

    fclose(file);
}


void password_manager_clean(void)
{
    FILE *file = fopen(PASSWORD_FILE, "w");
    if (file == NULL) {
        ESP_LOGE(TAG, "Unable to open %s file!", PASSWORD_FILE);
        return;
    }
    fclose(file);
}
