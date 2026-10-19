#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint8_t header[5],*payload;
    size_t header_used,payload_used,capacity;
    uint32_t length;
} ml_derp_frames_t;
typedef bool (*ml_derp_frame_fn)(void *ctx,uint8_t type,const uint8_t *payload,size_t length);
void ml_derp_frames_reset(ml_derp_frames_t *frames);
bool ml_derp_frames_feed(ml_derp_frames_t *frames,const uint8_t *data,size_t length,ml_derp_frame_fn callback,void *ctx);
