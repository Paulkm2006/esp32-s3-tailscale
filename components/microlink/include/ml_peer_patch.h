#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "cJSON.h"
#define ML_PATCH_MAX_ENDPOINTS 8
typedef struct {
    uint64_t node_id;
    uint16_t derp_region;
    bool endpoints_changed;
    unsigned endpoint_count;
    struct { uint32_t ip;uint16_t port; } endpoints[ML_PATCH_MAX_ENDPOINTS];
} ml_peer_patch_t;
/* Accept only endpoint/DERP and informational updates. Identity, key expiry,
 * authorization and unknown changes still require a fresh authoritative map. */
bool ml_peer_patch_parse(const cJSON *json,ml_peer_patch_t *patch);
