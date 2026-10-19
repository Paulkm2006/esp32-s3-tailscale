#include "ml_derp_frames.h"
#include <string.h>
void ml_derp_frames_reset(ml_derp_frames_t *f) { f->header_used=f->payload_used=f->length=0; }
bool ml_derp_frames_feed(ml_derp_frames_t *f,const uint8_t *data,size_t len,ml_derp_frame_fn callback,void *ctx) {
    if(!f || !f->payload || !callback || (!data&&len) || f->header_used>5 || f->length>f->capacity || f->payload_used>f->length) return false;
    while(len) {
        if(f->header_used<5) {
            size_t n=5-f->header_used;if(n>len)n=len;
            memcpy(f->header+f->header_used,data,n);f->header_used+=n;data+=n;len-=n;
            if(f->header_used<5) continue;
            f->length=(uint32_t)f->header[1]<<24|(uint32_t)f->header[2]<<16|(uint32_t)f->header[3]<<8|f->header[4];
            if(f->length>f->capacity) return false;
        }
        size_t n=f->length-f->payload_used;if(n>len)n=len;
        if(n) memcpy(f->payload+f->payload_used,data,n);
        f->payload_used+=n;data+=n;len-=n;
        if(f->payload_used==f->length) {
            if(!callback(ctx,f->header[0],f->payload,f->length)) return false;
            ml_derp_frames_reset(f);
        }
    }
    return true;
}
