#pragma once
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

/* The manager is the sole owner of Wi-Fi start/stop/connect operations. */
esp_err_t wifi_manager_init(EventGroupHandle_t network_events, EventBits_t ready_bit);
esp_err_t wifi_manager_connect(const char *ssid, const char *password);
esp_err_t wifi_manager_disconnect(void);

/* Run a scan on the manager task and print results; blocks until complete. */
esp_err_t wifi_manager_list(void);
