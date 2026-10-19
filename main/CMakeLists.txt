idf_component_register(SRCS "esp32-s3-tailscale.c" "app_config.c" "wifi_manager.c" "ping_command.c" "peer_dns.c" "dns_protocol.c"
    INCLUDE_DIRS "." REQUIRES microlink router_policy console nvs_flash esp_wifi
    esp_event esp_netif esp_timer esp_psram esp_system wireguard_lwip)
