#include "dns_protocol.h"
#include <string.h>
#include <strings.h>

static unsigned read16(const uint8_t *p) { return (unsigned)p[0]<<8|p[1]; }
static size_t question_end(const uint8_t *q,size_t len) {
    if(len<12 || read16(q+4)!=1) return 0;
    size_t off=12;
    for(;;) {
        if(off>=len || off-12>254) return 0;
        unsigned n=q[off++];
        if(n>63 || n>len-off) return 0;
        if(!n) break;
        off+=n;
    }
    return off-12<=255 && len-off>=4 ? off+4 : 0;
}
bool exit_dns_query_valid(const uint8_t *q,size_t len) {
    size_t end=question_end(q,len);
    return end && len<=EXIT_DNS_QUERY_MAX && !(q[2]&0xf8) && !(q[3]&0x0f) &&
        !read16(q+6) && !read16(q+8) && read16(q+end-4)!=0 && read16(q+end-2)==1;
}
bool exit_dns_reply_matches(const uint8_t *q,size_t qlen,const uint8_t *r,size_t rlen) {
    size_t end=question_end(q,qlen),rend=question_end(r,rlen);
    return end && rend==end && rlen<=EXIT_DNS_REPLY_MAX && (r[2]&0xf8)==0x80 &&
        !memcmp(q,r,2) && !memcmp(q+12,r+12,end-12);
}
static const uint8_t *crlf(const uint8_t *p,const uint8_t *end) {
    for(;end-p>=2;++p) if(p[0]=='\r'&&p[1]=='\n') return p;
    return NULL;
}
static bool eq(const uint8_t *p,size_t n,const char *s) { return strlen(s)==n&&!strncasecmp((const char *)p,s,n); }
static int b64(unsigned c) {
    if(c>='A'&&c<='Z') return c-'A';
    if(c>='a'&&c<='z') return c-'a'+26;
    if(c>='0'&&c<='9') return c-'0'+52;
    return c=='-'?62:c=='_'?63:-1;
}
bool exit_dns_http_keepalive(const uint8_t *r,size_t len) {
    const uint8_t *end=r+len,*line=crlf(r,end);
    if(!line || line-r<8) return false;
    bool yes=!memcmp(line-8,"HTTP/1.1",8);
    for(const uint8_t *p=line+2;p<end;) {
        const uint8_t *stop=crlf(p,end);
        if(!stop || stop==p) break;
        const uint8_t *colon=memchr(p,':',(size_t)(stop-p));
        if(colon&&eq(p,(size_t)(colon-p),"Connection")) {
            for(const uint8_t *value=colon+1;value<stop;) {
                while(value<stop&&(*value==' '||*value=='\t'||*value==',')) ++value;
                const uint8_t *last=value;
                while(last<stop&&*last!=',') ++last;
                const uint8_t *trim=last;
                while(trim>value&&(trim[-1]==' '||trim[-1]=='\t')) --trim;
                if(eq(value,(size_t)(trim-value),"close")) return false;
                if(eq(value,(size_t)(trim-value),"keep-alive")) yes=true;
                value=last;
            }
        }
        p=stop+2;
    }
    return yes;
}
int exit_dns_http_query(const uint8_t *r,size_t len,uint8_t *q,size_t *qlen) {
    if(!r || !q || !qlen || len>EXIT_DNS_HTTP_MAX) return 413;
    const uint8_t *end=r+len,*line=crlf(r,end);
    if(!line) return 0;
    const uint8_t *head_end=NULL;
    for(const uint8_t *p=r;end-p>=4;++p) if(!memcmp(p,"\r\n\r\n",4)) { head_end=p+4; break; }
    if(!head_end) return 0;
    if(memchr(r,0,(size_t)(head_end-r))) return 400;
    const uint8_t *space=memchr(r,' ',(size_t)(line-r));
    if(!space) return 400;
    bool get=eq(r,(size_t)(space-r),"GET"),post=eq(r,(size_t)(space-r),"POST");
    if(!get&&!post) return 405;
    const uint8_t *target=space+1,*version=memchr(target,' ',(size_t)(line-target));
    if(!version || !(eq(version+1,(size_t)(line-version-1),"HTTP/1.1")||eq(version+1,(size_t)(line-version-1),"HTTP/1.0"))) return 400;
    size_t uri=(size_t)(version-target),body=0;
    if(uri<10 || memcmp(target,"/dns-query",10) || (uri>10&&target[10]!='?')) return 404;
    bool content_type=false,content_length=false;
    for(const uint8_t *p=line+2;p<head_end-2;) {
        const uint8_t *stop=crlf(p,head_end),*colon=stop?memchr(p,':',(size_t)(stop-p)):NULL;
        if(!colon) return 400;
        const uint8_t *value=colon+1,*last=stop;
        while(value<last&&(*value==' '||*value=='\t')) ++value;
        while(last>value&&(last[-1]==' '||last[-1]=='\t')) --last;
        if(eq(p,(size_t)(colon-p),"Transfer-Encoding")) return 400;
        if(eq(p,(size_t)(colon-p),"Content-Length")) {
            if(content_length||value==last) return 400;
            content_length=true;
            for(;value<last;++value) { if(*value<'0'||*value>'9') return 400; body=body*10+(*value-'0'); if(body>EXIT_DNS_QUERY_MAX) return 413; }
        }
        if(eq(p,(size_t)(colon-p),"Content-Type")) {
            if(content_type || !eq(value,(size_t)(last-value),"application/dns-message")) return 415;
            content_type=true;
        }
        p=stop+2;
    }
    if(post) {
        if(!content_type) return 415;
        if(!content_length || body<12) return 400;
        if((size_t)(end-head_end)<body) return 0;
        if((size_t)(end-head_end)!=body) return 400;
        memcpy(q,head_end,body); *qlen=body;
    } else {
        if(body || head_end!=end || uri<=15 || memcmp(target+10,"?dns=",5)) return 400;
        size_t n=uri-15,out=0; unsigned bits=0,acc=0;
        if(n%4==1) return 400;
        for(size_t i=0;i<n;++i) {
            int v=b64(target[15+i]); if(v<0) return 400;
            acc=(acc<<6)|(unsigned)v; bits+=6;
            if(bits>=8) { bits-=8; if(out==EXIT_DNS_QUERY_MAX) return 413; q[out++]=(uint8_t)(acc>>bits); }
        }
        if(bits && (acc&((1u<<bits)-1))) return 400;
        *qlen=out;
    }
    return exit_dns_query_valid(q,*qlen)?200:400;
}
