#pragma once
#include "esp_err.h"
#include "router_policy.h"
typedef struct {
    char ssid[33];
    char password[65];
    char authkey[256];
    char hostname[64];
    bool enabled;
    bool derp_only;
    uint16_t derp_region;
    router_config_t router;
} app_config_t;
void app_config_load(app_config_t *config);
esp_err_t app_config_save(const app_config_t *config);
