#include "control_frames.h"
#include <string.h>
static size_t minimum(size_t a,size_t b) { return a<b?a:b; }
bool control_h2_feed(control_h2_t *s,const uint8_t *data,size_t len,control_h2_cb cb,void *ctx) {
    if(s->failed) return false;
    while(len) {
        if(s->header_used<9) {
            size_t n=minimum(9-s->header_used,len); memcpy(s->header+s->header_used,data,n);
            s->header_used+=n; data+=n; len-=n;
            if(s->header_used<9) break;
            s->length=(size_t)s->header[0]<<16 | (size_t)s->header[1]<<8 | s->header[2];
            if(s->length>CONTROL_H2_MAX_FRAME) { s->failed=true; return false; }
        }
        size_t n=minimum(s->length-s->used,len); memcpy(s->payload+s->used,data,n);
        s->used+=n; data+=n; len-=n;
        if(s->used==s->length) {
            uint32_t id=(uint32_t)(s->header[5]&127)<<24 | (uint32_t)s->header[6]<<16 | (uint32_t)s->header[7]<<8 | s->header[8];
            if(!cb(ctx,s->header[3],s->header[4],id,s->payload,s->length)) { s->failed=true; return false; }
            s->header_used=s->used=s->length=0;
        }
    }
    return true;
}
bool control_maps_feed(control_maps_t *s,const uint8_t *data,size_t len,control_map_cb cb,void *ctx) {
    if(s->failed || !s->json || !s->capacity) return false;
    while(len) {
        if(s->header_used<4) {
            size_t n=minimum(4-s->header_used,len); memcpy(s->header+s->header_used,data,n);
            s->header_used+=n; data+=n; len-=n;
            if(s->header_used<4) break;
            s->length=(uint32_t)s->header[0] | (uint32_t)s->header[1]<<8 | (uint32_t)s->header[2]<<16 | (uint32_t)s->header[3]<<24;
            if(!s->length || s->length>=s->capacity) { s->failed=true; return false; }
        }
        size_t n=minimum(s->length-s->used,len); memcpy(s->json+s->used,data,n);
        s->used+=n; data+=n; len-=n;
        if(s->used==s->length) {
            s->json[s->length]=0;
            if(!cb(ctx,s->json,s->length)) { s->failed=true; return false; }
            s->header_used=s->used=s->length=0;
        }
    }
    return true;
}
