#include "ml_derp_frames.h"
#include <assert.h>
#include <string.h>
static unsigned count;
static bool frame(void *ctx,uint8_t type,const uint8_t *p,size_t n) {
    (void)ctx;
    if(count%3==0) { assert(type==5&&n==3&&!memcmp(p,"abc",3)); }
    else if(count%3==1) { assert(type==6&&!n); }
    else { assert(type==0x12&&n==2&&!memcmp(p,"hi",2)); }
    ++count;return true;
}
static bool reject(void *ctx,uint8_t type,const uint8_t *p,size_t n) { (void)ctx;(void)type;(void)p;(void)n;return false; }
void test_derp_frames(void) {
    const uint8_t data[]={5,0,0,0,3,'a','b','c',6,0,0,0,0,0x12,0,0,0,2,'h','i'};
    uint8_t buffer[32];
    for(size_t split=0;split<=sizeof(data);++split) {
        ml_derp_frames_t f={.payload=buffer,.capacity=sizeof(buffer)};count=0;
        assert(ml_derp_frames_feed(&f,data,split,frame,NULL));
        assert(ml_derp_frames_feed(&f,data+split,sizeof(data)-split,frame,NULL));
        assert(count==3&&!f.header_used&&!f.payload_used);
    }
    ml_derp_frames_t f={.payload=buffer,.capacity=sizeof(buffer)};count=0;
    for(size_t i=0;i<sizeof(data);++i) { assert(ml_derp_frames_feed(&f,data+i,1,frame,NULL)); assert(ml_derp_frames_feed(&f,NULL,0,frame,NULL)); }
    assert(count==3);
    const uint8_t too_big[]={5,255,255,255,255};
    assert(!ml_derp_frames_feed(&f,too_big,sizeof(too_big),frame,NULL));
    ml_derp_frames_reset(&f);assert(f.payload==buffer&&f.capacity==sizeof(buffer));
    assert(!ml_derp_frames_feed(&f,data,sizeof(data),reject,NULL));
    ml_derp_frames_reset(&f);count=0;
    for(unsigned i=0;i<10;++i) assert(ml_derp_frames_feed(&f,data,sizeof(data),frame,NULL));
    assert(count==30);
}
