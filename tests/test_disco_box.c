#include "nacl_box.h"
#include "x25519.h"
#include <assert.h>
#include <string.h>
void test_disco_box(void) {
    uint8_t a[32],b[32],ap[32],bp[32],base[32]={9},ab[32],ba[32],nonce[24]={0};
    for(unsigned i=0;i<32;++i) { a[i]=i+1;b[i]=i+65; }
    assert(x25519(ap,a,base,1)==0&&x25519(bp,b,base,1)==0);
    assert(!nacl_box_beforenm(ab,bp,a)&&!nacl_box_beforenm(ba,ap,b));assert(!memcmp(ab,ba,32));
    uint8_t plain[256],direct[272],cached[272],out[256];
    for(unsigned i=0;i<256;++i) plain[i]=(uint8_t)i;
    const size_t sizes[]={0,1,32,46,256};
    for(unsigned i=0;i<5;++i) {
        size_t n=sizes[i];nonce[0]=(uint8_t)i;
        assert(!nacl_box(direct,plain,n,nonce,bp,a));
        assert(!nacl_box_afternm(cached,plain,n,nonce,ab));assert(!memcmp(direct,cached,n+16));
        assert(!nacl_box_open_afternm(out,cached,n+16,nonce,ba));assert(!memcmp(out,plain,n));
        cached[0]^=1;assert(nacl_box_open_afternm(out,cached,n+16,nonce,ba)!=0);
    }
}
