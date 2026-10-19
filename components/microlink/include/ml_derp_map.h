#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

#define ML_MAX_DERP_REGIONS 32
#define ML_MAX_DERP_NODES 4
#define ML_DEFAULT_DERP_REGION 9

typedef struct {
    char hostname[128];
    char ipv4[16];
    char ipv6[46];
    uint16_t stun_port;
    uint16_t derp_port;
    bool stun_only;
    bool stun_disabled;
    bool unsupported_cert;
} ml_derp_node_t;
typedef struct {
    uint16_t region_id;
    char code[16];
    ml_derp_node_t nodes[ML_MAX_DERP_NODES];
    uint8_t node_count;
    bool avoid;
} ml_derp_region_t;

bool ml_derp_parse_region_id(const char *text,uint16_t *region);
/* Missing/null Regions means unchanged; an empty object replaces with no regions.
 * Always keep the pinned region first, even when it occurs beyond the capacity. */
bool ml_derp_map_parse(const cJSON *map,uint16_t preferred,ml_derp_region_t *regions,uint8_t *count);
/* Select only from this region; never silently fall back to an official server. */
bool ml_derp_map_select(const ml_derp_region_t *regions,size_t count,uint16_t preferred,ml_derp_node_t *node);
