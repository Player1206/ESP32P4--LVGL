#ifndef __OTA_UPDATE_H
#define __OTA_UPDATE_H

/**
 * @file ota_update.h
 * @brief OTA 升级：版本比对、HTTPS 下载、切换启动分区、回滚确认
 *
 * 工作方式：
 *   1. 联网后拉取服务器 manifest.json，与当前固件版本比对
 *   2. 版本不同则通过 HTTPS 下载新固件，写入另一个 app 槽并切换启动分区
 *   3. 重启进入新固件；新固件启动时调用确认函数，否则下次重启会自动回滚
 *
 * 服务器证书由 ota_server/ota_server.py 生成并随构建嵌入固件，
 * 因此这里是真实的 TLS 证书校验，而非"跳过校验"。
 */

/**
 * @brief 确认当前运行的固件可用，取消自动回滚
 *
 * 必须在固件启动且关键功能（UI）就绪后调用一次。
 *
 * 注意：不要用 ESP_ERROR_CHECK 包裹本函数。这是"能确认就确认、不能确认也不影响运行"的
 * 兜底操作，任何非成功的返回值都只记录日志。
 *
 * 实测行为：本项目的分区表没有 factory 分区，bootloader 在 otadata 为空时会自动写入一条
 * 指向 ota_0、状态为 VALID 的记录（见 bootloader_utility.c 的 set_actual_ota_seq），
 * 所以正常启动后本函数通常直接返回 ESP_OK。
 */
void ota_confirm_running_image(void);

/**
 * @brief 获取当前运行固件的版本号（来自 app 描述符，与 CMakeLists 的 VERSION 一致）
 */
const char *ota_get_running_version(void);

/**
 * @brief 启动一次后台升级检查任务（幂等：每次上电只生效一次）
 *
 * 任何失败都只记录日志并结束任务，不会阻塞、不会重启，当前固件继续正常运行。
 * 后续若要由 MQTT 下发触发升级，直接调用本函数即可（受幂等保护）。
 */
void ota_start_check_task(void);

#endif /* __OTA_UPDATE_H */
