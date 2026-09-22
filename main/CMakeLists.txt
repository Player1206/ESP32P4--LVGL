
set(INCLUDE "." "./ui/generated" "./ui/custom" "./ui/generated/guider_customer_fonts")
file(GLOB_RECURSE LVGL_SOURCE "./ui/*.c")

idf_component_register(
    SRCS
	    ${LVGL_SOURCE}
        main.c
        bsp/display_init.c
        bsp/touch_init.c
        bsp/SD.c
        adapter/lvgl_adapter.c
        ui/ui_manager.c
		network/mqtt.c
		network/wifi_hosted.c
		ota/ota_update.c
    INCLUDE_DIRS
	    ${INCLUDE}
        .
        bsp
        adapter
        ui
		network
		config
    # app_update 提供 esp_ota_ops.h（回滚确认 / 分区查询），esp_app_format 提供 esp_app_desc.h（版本号）
    REQUIRES esp_driver_gpio esp_driver_uart nvs_flash esp_lcd_touch mqtt esp_hosted esp_wifi esp_netif esp_event fatfs sdmmc json app_update esp_https_ota esp_http_client esp_app_format
    # 把 OTA 服务器证书嵌入固件，供 esp_http_client / esp_https_ota 做 TLS 校验
    # 符号名由文件名决定：_binary_server_crt_start / _binary_server_crt_end
    EMBED_TXTFILES "../ota_server/certs/server.crt"
)

idf_component_get_property(LVGL_LIB lvgl__lvgl COMPONENT_LIB)
target_compile_options(
    ${LVGL_LIB}
    PRIVATE
        -DLV_LVGL_H_INCLUDE_SIMPLE
)
