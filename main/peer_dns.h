#pragma once
#include "microlink.h"
#include "esp_netif.h"
void app_peer_dns_start(microlink_t *vpn,esp_netif_t *station);
void app_peer_dns_status(void);
