/**
 * @file ota_update.c
 * @brief OTA 升级实现（HTTPS + 自签名证书校验 + A/B 分区切换）
 */

#include "ota_update.h"

#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include "esp_log.h"
#include "esp_err.h"
#include "esp_system.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "cJSON.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "app_config.h"

static const char *TAG = "OTA";

/* ======================== 服务器证书 ========================
 * 由 ota_server/ota_server.py --gen-cert 生成，
 * 经 main/CMakeLists.txt 的 EMBED_TXTFILES 嵌入固件。
 * 符号名由文件名 server.crt 决定：_binary_server_crt_start / _end。
 */
extern const uint8_t server_crt_start[] asm("_binary_server_crt_start");
extern const uint8_t server_crt_end[]   asm("_binary_server_crt_end");

/* ======================== 参数 ======================== */
#define OTA_HTTP_TIMEOUT_MS   15000   /* 单次 HTTP 操作超时 */
#define OTA_MANIFEST_MAX_LEN  1024    /* manifest.json 缓冲（实际约 200 字节） */
#define OTA_TASK_STACK_SIZE   8192    /* TLS 握手较吃栈，留足 */
#define OTA_TASK_PRIORITY     4
#define OTA_URL_MAX_LEN       256

/** 每次上电只检查一次（IP_EVENT_STA_GOT_IP 在重连时会反复触发） */
static bool s_check_started = false;

/* ======================== manifest 接收缓冲 ======================== */

typedef struct {
    char   buf[OTA_MANIFEST_MAX_LEN];
    size_t len;
    bool   overflow;
} manifest_ctx_t;

static esp_err_t manifest_http_event(esp_http_client_event_t *evt)
{
    manifest_ctx_t *ctx = (manifest_ctx_t *)evt->user_data;
    if (ctx == NULL) {
        return ESP_OK;
    }

    if (evt->event_id == HTTP_EVENT_ON_DATA && evt->data_len > 0) {
        if (ctx->len + (size_t)evt->data_len < sizeof(ctx->buf)) {
            memcpy(ctx->buf + ctx->len, evt->data, evt->data_len);
            ctx->len += (size_t)evt->data_len;
            ctx->buf[ctx->len] = '\0';
        } else {
            ctx->overflow = true;
        }
    }
    return ESP_OK;
}

/* ======================== 版本与确认 ======================== */

const char *ota_get_running_version(void)
{
    const esp_app_desc_t *desc = esp_app_get_description();
    return (desc != NULL) ? desc->version : "unknown";
}

void ota_confirm_running_image(void)
{
    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();

    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Firmware %s confirmed, auto-rollback cancelled", ota_get_running_version());
    } else if (err == ESP_ERR_OTA_ROLLBACK_INVALID_STATE) {
        ESP_LOGI(TAG, "Not in pending-verify state, nothing to confirm");
    } else if (err == ESP_FAIL) {
        /* otadata 为空（USB 首刷）时 IDF 会打印 "Running firmware is factory"，属正常 */
        ESP_LOGI(TAG, "No valid otadata entry (USB flash), nothing to confirm");
    } else {
        ESP_LOGW(TAG, "Confirm failed: %s (firmware keeps running)", esp_err_to_name(err));
    }
}

/* ======================== manifest 拉取与解析 ======================== */

static esp_err_t fetch_manifest(char *out, size_t out_len)
{
    char url[OTA_URL_MAX_LEN];
    int n = snprintf(url, sizeof(url), "%s/manifest.json", OTA_SERVER_BASE_URL);
    if (n < 0 || n >= (int)sizeof(url)) {
        ESP_LOGE(TAG, "Manifest URL too long");
        return ESP_ERR_INVALID_SIZE;
    }

    manifest_ctx_t ctx = {0};
    esp_http_client_config_t cfg = {
        .url                        = url,
        .cert_pem                   = (const char *)server_crt_start,
        .skip_cert_common_name_check = true,   /* IP 变了也不用换证书，链本身仍被校验 */
        .timeout_ms                 = OTA_HTTP_TIMEOUT_MS,
        .keep_alive_enable          = true,
        .event_handler              = manifest_http_event,
        .user_data                  = &ctx,
    };

    ESP_LOGI(TAG, "Fetching %s", url);

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (client == NULL) {
        ESP_LOGE(TAG, "esp_http_client_init failed");
        return ESP_FAIL;
    }

    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    esp_http_client_cleanup(client);

    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Manifest request failed: %s", esp_err_to_name(err));
        return err;
    }
    if (status != 200) {
        ESP_LOGW(TAG, "Manifest HTTP status %d", status);
        return ESP_ERR_INVALID_RESPONSE;
    }
    if (ctx.overflow) {
        ESP_LOGW(TAG, "Manifest larger than %d bytes", OTA_MANIFEST_MAX_LEN);
        return ESP_ERR_INVALID_SIZE;
    }
    if (ctx.len == 0) {
        ESP_LOGW(TAG, "Empty manifest");
        return ESP_ERR_INVALID_RESPONSE;
    }

    snprintf(out, out_len, "%s", ctx.buf);
    return ESP_OK;
}

static esp_err_t parse_manifest(const char *json, char *version, size_t version_len,
                                char *file, size_t file_len)
{
    cJSON *root = cJSON_Parse(json);
    if (root == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    esp_err_t ret = ESP_ERR_NOT_FOUND;
    const cJSON *j_version = cJSON_GetObjectItemCaseSensitive(root, "version");
    const cJSON *j_file    = cJSON_GetObjectItemCaseSensitive(root, "file");

    if (cJSON_IsString(j_version) && j_version->valuestring != NULL &&
        cJSON_IsString(j_file) && j_file->valuestring != NULL) {
        snprintf(version, version_len, "%s", j_version->valuestring);
        snprintf(file, file_len, "%s", j_file->valuestring);
        ret = ESP_OK;
    }

    cJSON_Delete(root);
    return ret;
}

/* ======================== 下载与写入 ======================== */

static esp_err_t run_https_ota(const char *url)
{
    esp_http_client_config_t http_cfg = {
        .url                        = url,
        .cert_pem                   = (const char *)server_crt_start,
        .skip_cert_common_name_check = true,
        .timeout_ms                 = OTA_HTTP_TIMEOUT_MS,
        .keep_alive_enable          = true,
        .buffer_size                = 4096,
        .buffer_size_tx             = 1024,
    };
    esp_https_ota_config_t ota_cfg = {
        .http_config = &http_cfg,
    };

    esp_https_ota_handle_t handle = NULL;
    esp_err_t err = esp_https_ota_begin(&ota_cfg, &handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_https_ota_begin failed: %s", esp_err_to_name(err));
        return err;
    }

    int image_size = esp_https_ota_get_image_size(handle);
    ESP_LOGI(TAG, "Downloading image, size %d bytes", image_size);

    int next_report = 10;
    while (true) {
        err = esp_https_ota_perform(handle);
        if (err != ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
            break;
        }

        if (image_size > 0) {
            int read_len = esp_https_ota_get_image_len_read(handle);
            int percent = (int)(((int64_t)read_len * 100) / image_size);
            if (percent >= next_report) {
                ESP_LOGI(TAG, "Progress %d%% (%d/%d)", percent, read_len, image_size);
                next_report = (percent / 10 + 1) * 10;
            }
        }
    }

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Download failed: %s", esp_err_to_name(err));
        esp_https_ota_abort(handle);
        return err;
    }

    if (!esp_https_ota_is_complete_data_received(handle)) {
        ESP_LOGE(TAG, "Incomplete image received");
        esp_https_ota_abort(handle);
        return ESP_ERR_INVALID_SIZE;
    }

    err = esp_https_ota_finish(handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Write/verify failed: %s", esp_err_to_name(err));
        return err;
    }
    return ESP_OK;
}

/* ======================== 升级任务 ======================== */

static void ota_check_task(void *arg)
{
    (void)arg;

    const char *running = ota_get_running_version();
    ESP_LOGI(TAG, "Embedded server cert: %u bytes",
             (unsigned)(server_crt_end - server_crt_start));
    ESP_LOGI(TAG, "Running version %s, server %s", running, OTA_SERVER_BASE_URL);

    char json[OTA_MANIFEST_MAX_LEN];
    if (fetch_manifest(json, sizeof(json)) != ESP_OK) {
        ESP_LOGW(TAG, "No update this boot, keep running current firmware");
        vTaskDelete(NULL);
        return;
    }

    char remote_version[64] = {0};
    char remote_file[128] = {0};
    if (parse_manifest(json, remote_version, sizeof(remote_version),
                       remote_file, sizeof(remote_file)) != ESP_OK) {
        ESP_LOGW(TAG, "Bad manifest: %s", json);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Server version %s", remote_version);
    if (strcmp(remote_version, running) == 0) {
        ESP_LOGI(TAG, "Already up to date, skip");
        vTaskDelete(NULL);
        return;
    }

    char url[OTA_URL_MAX_LEN];
    int n = snprintf(url, sizeof(url), "%s/firmware/%s", OTA_SERVER_BASE_URL, remote_file);
    if (n < 0 || n >= (int)sizeof(url)) {
        ESP_LOGE(TAG, "Firmware URL too long");
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Updating %s -> %s", running, remote_version);
    esp_err_t err = run_https_ota(url);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Update done, rebooting into new firmware in 3s");
        vTaskDelay(pdMS_TO_TICKS(3000));
        esp_restart();
    }

    ESP_LOGE(TAG, "Update aborted: %s, keep running current firmware", esp_err_to_name(err));
    vTaskDelete(NULL);
}

void ota_start_check_task(void)
{
    if (s_check_started) {
        ESP_LOGD(TAG, "OTA check already started this boot, ignore");
        return;
    }
    s_check_started = true;

    if (xTaskCreate(ota_check_task, "ota_check", OTA_TASK_STACK_SIZE, NULL,
                    OTA_TASK_PRIORITY, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Failed to create OTA task");
    }
}
