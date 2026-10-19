#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define CONTROL_H2_MAX_FRAME 16384
/* Allocation belongs to caller; feed functions never allocate. */
typedef struct {
    uint8_t header[9], payload[CONTROL_H2_MAX_FRAME];
    size_t header_used, used, length;
    bool failed;
} control_h2_t;
typedef struct {
    uint8_t header[4];
    size_t header_used, used, length, capacity;
    uint8_t *json;
    bool failed;
} control_maps_t;
typedef bool (*control_h2_cb)(void *ctx,uint8_t type,uint8_t flags,uint32_t stream,const uint8_t *data,size_t len);
typedef bool (*control_map_cb)(void *ctx,const uint8_t *json,size_t len);
bool control_h2_feed(control_h2_t *s,const uint8_t *data,size_t len,control_h2_cb cb,void *ctx);
bool control_maps_feed(control_maps_t *s,const uint8_t *data,size_t len,control_map_cb cb,void *ctx);
