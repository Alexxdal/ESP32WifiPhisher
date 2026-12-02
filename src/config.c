#include "nvs.h"
#include "esp_log.h"
#include "config.h"


static const char *TAG = "CONFIG";


void save_string_to_nvs(const char* key, const char* value) 
{
    nvs_handle_t nvs_handle;
    esp_err_t err;

    err = nvs_open("storage", NVS_READWRITE, &nvs_handle);
    if (err != ESP_OK) {
        printf("Error opening NVS (%s)\n", esp_err_to_name(err));
        return;
    }

    err = nvs_set_str(nvs_handle, key, value);
    if (err != ESP_OK) {
        printf("Error while setting string '%s' (%s)\n", key, esp_err_to_name(err));
    }

    err = nvs_commit(nvs_handle);
    if (err != ESP_OK) {
        printf("Error while committing string '%s' (%s)\n", key, esp_err_to_name(err));
    }

    nvs_close(nvs_handle);
}


esp_err_t read_string_from_nvs_sized(const char* key, char* value, size_t value_size)
{
    nvs_handle_t nvs_handle;
    esp_err_t err;
    size_t required_size = 0;

    if (value == NULL || value_size == 0) return ESP_ERR_INVALID_ARG;

    err = nvs_open("storage", NVS_READONLY, &nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Error opening NVS (%s)\n", esp_err_to_name(err));
        return ESP_FAIL;
    }

    err = nvs_get_str(nvs_handle, key, NULL, &required_size);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Error reading string size (%s)\n", esp_err_to_name(err));
        nvs_close(nvs_handle);
        return ESP_FAIL;
    }

    if (required_size > value_size) {
        ESP_LOGE(TAG, "NVS value for '%s' (%u bytes) exceeds buffer (%u bytes); refusing",
                 key, (unsigned)required_size, (unsigned)value_size);
        nvs_close(nvs_handle);
        return ESP_ERR_INVALID_SIZE;
    }

    err = nvs_get_str(nvs_handle, key, value, &required_size);
    if (err != ESP_OK)
    {
        ESP_LOGD(TAG, "Error reading string (%s)\n", esp_err_to_name(err));
        nvs_close(nvs_handle);
        return ESP_FAIL;
    }

    nvs_close(nvs_handle);

    return ESP_OK;
}


esp_err_t save_int_to_nvs(const char* key, int32_t value) 
{
    nvs_handle_t nvs_handle;
    esp_err_t err;

    err = nvs_open("storage", NVS_READWRITE, &nvs_handle);
    if (err != ESP_OK) {
        printf("Error opening NVS (%s)\n", esp_err_to_name(err));
        return err;
    }

    err = nvs_set_i32(nvs_handle, key, value);
    if (err != ESP_OK) {
        printf("Error while setting int32 '%s' (%s)\n", key, esp_err_to_name(err));
        return err;
    }

    err = nvs_commit(nvs_handle);
    if (err != ESP_OK) {
        printf("Error while committing int32 '%s' (%s)\n", key, esp_err_to_name(err));
        return err;
    }

    nvs_close(nvs_handle);

    return ESP_OK;
}


esp_err_t read_int_from_nvs(const char* key, int32_t *value) 
{
    nvs_handle_t nvs_handle;
    esp_err_t err;

    err = nvs_open("storage", NVS_READONLY, &nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Error opening NVS (%s)\n", esp_err_to_name(err));
        return ESP_FAIL;
    }

    err = nvs_get_i32(nvs_handle, key, value);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Error reading int32 (%s)\n", esp_err_to_name(err));
        nvs_close(nvs_handle);
        return ESP_FAIL;
    }

    nvs_close(nvs_handle);
    
    return ESP_OK;
}


esp_err_t read_bool_from_nvs(const char* key, bool *value) 
{
    int32_t int_value;
    esp_err_t err = read_int_from_nvs(key, &int_value);
    if (err != ESP_OK) {
        return err;
    }
    *value = (int_value != 0);
    return ESP_OK;
}


esp_err_t save_bool_to_nvs(const char* key, bool value) 
{
    return save_int_to_nvs(key, value ? 1 : 0);
}


esp_err_t save_blob_to_nvs(const char* key, const void* data, size_t length)
{
    if (key == NULL || data == NULL || length == 0) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t nvs_handle;
    esp_err_t err = nvs_open("storage", NVS_READWRITE, &nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error opening NVS (%s)", esp_err_to_name(err));
        return err;
    }

    err = nvs_set_blob(nvs_handle, key, data, length);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error while setting blob '%s' (%s)", key, esp_err_to_name(err));
        nvs_close(nvs_handle);
        return err;
    }

    err = nvs_commit(nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error while committing blob '%s' (%s)", key, esp_err_to_name(err));
    }

    nvs_close(nvs_handle);
    return err;
}


esp_err_t read_blob_from_nvs_sized(const char* key, void* data, size_t max_size, size_t* out_size)
{
    if (key == NULL || data == NULL || max_size == 0) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t nvs_handle;
    esp_err_t err = nvs_open("storage", NVS_READONLY, &nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Error opening NVS (%s)", esp_err_to_name(err));
        return err;
    }

    size_t required_size = 0;
    err = nvs_get_blob(nvs_handle, key, NULL, &required_size);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Blob '%s' not found or error reading size (%s)", key, esp_err_to_name(err));
        nvs_close(nvs_handle);
        return err;
    }

    if (required_size > max_size) {
        ESP_LOGE(TAG, "NVS blob '%s' (%u bytes) exceeds buffer (%u bytes); refusing",
                 key, (unsigned)required_size, (unsigned)max_size);
        nvs_close(nvs_handle);
        return ESP_ERR_INVALID_SIZE;
    }

    err = nvs_get_blob(nvs_handle, key, data, &required_size);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Error while reading blob '%s' (%s)", key, esp_err_to_name(err));
        nvs_close(nvs_handle);
        return err;
    }

    if (out_size != NULL) {
        *out_size = required_size;
    }

    nvs_close(nvs_handle);
    return ESP_OK;
}
