// Bitcoin SHA256d over 80-byte headers, for AArch64 with SHA2.
// The API uses serialized header bytes, host-order nonces and little-endian targets.
#include <arm_neon.h>
#include <stdint.h>
#include <string.h>
#if !defined(__ARM_FEATURE_SHA2) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "Requires little-endian ARMv8 with SHA2"
#endif
#ifndef LANES
#define LANES 1
#endif
#define JOIN_(x,y) x##y
#define JOIN(x,y) JOIN_(x,y)
#define INLINE static inline __attribute__((always_inline))
typedef uint32x4_t vec;
typedef struct { vec a,b; } State;
static const State iv={
  {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a},
  {0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
};
static const uint32_t k[64] __attribute__((aligned(64)))={
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
  0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
  0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
  0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
  0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
  0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
  0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
  0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
  0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
INLINE vec words(const uint8_t *p) {
    return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
}
INLINE vec swap(vec x) {
    return vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(x)));
}
// Rotate the four message vectors. Interleave independent nonces to hide
// latency of the SHA instructions on the two different CPU clusters.
#define ROUND(i,x,y,z,w) do { \
    vec add=vld1q_u32(k+4*(i)); \
    _Pragma("GCC unroll 4") \
    for (int j=0;j<LANES;j++) { \
        vec old=s[j].a, wk=vaddq_u32((x)[j],add); \
        s[j].a=vsha256hq_u32(old,s[j].b,wk); \
        s[j].b=vsha256h2q_u32(s[j].b,old,wk); \
        if ((i)<12) (x)[j]=vsha256su1q_u32(vsha256su0q_u32((x)[j],(y)[j]),(z)[j],(w)[j]); \
    } \
} while (0)
INLINE void compress(State s[],vec x[],vec y[],vec z[],vec w[], State init) {
    for(int i=0;i<LANES;i++) s[i]=init;
    #pragma GCC unroll 4
    for(int i=0;i<16;i+=4){
        ROUND(i,x,y,z,w); ROUND(i+1,y,z,w,x);
        ROUND(i+2,z,w,x,y); ROUND(i+3,w,x,y,z);
    }
    for(int i=0;i<LANES;i++){
        s[i].a+=init.a;
        s[i].b+=init.b;
    }
}
#if LANES == 1
static State midstate(const uint8_t *p) {
    vec x=words(p),y=words(p+16),z=words(p+32),w=words(p+48);
    State s;
    compress(&s,&x,&y,&z,&w,iv);
    return s;
}
#endif
INLINE void finish(State out[], State mid, vec tail,uint32_t n) {
    vec x[LANES],y[LANES],z[LANES],w[LANES];
    for(int i=0;i<LANES;i++){
        x[i]=vsetq_lane_u32(__builtin_bswap32(n+i),tail,3);
        y[i]=(vec){0x80000000,0,0,0};
        z[i]=vdupq_n_u32(0);
        w[i]=(vec){0,0,0,640};
    }
    compress(out,x,y,z,w,mid);
    for(int i=0;i<LANES;i++){
        x[i]=out[i].a; y[i]=out[i].b;
        z[i]=(vec){0x80000000,0,0,0};
        w[i]=(vec){0,0,0,256};
    }
    compress(out,x,y,z,w,iv);
}
#if LANES == 1
void digest80(const uint8_t *h,uint8_t *out) {
    State s;
    uint32_t n;
    memcpy(&n,h+76,4);
    finish(&s,midstate(h),words(h+64),n);
    s.a=swap(s.a); s.b=swap(s.b);
    memcpy(out,&s,32);
}
#endif
#if LANES == 2 && defined(USE_ASM2)
// All vector registers except the working set hold K constants in the
// two-way loop. Only full-width ties and rare hits need the scalar path.
extern void shared_mid(const uint8_t *, State *);
extern void digest80(const uint8_t *, uint8_t *);
extern uint32_t first_high2(const State *, const uint8_t *, uint32_t, uint32_t,
                            uint32_t, const uint32_t *, const State *, const vec *);
uint32_t scan2(const uint8_t *header,uint32_t first,uint32_t count,const uint8_t *target){
    static const vec pads[3]={{0x80000000,0,0,0},{0,0,0,640},{0,0,0,256}};
    uint32_t t[8],off=0;
    State seed[2];
    memcpy(t,target,32);
    shared_mid(header,seed);
    // Only round 3 sees W3. Its contribution to A and E is additive.
    vec first4=vsetq_lane_u32(0,words(header+64),3)+vld1q_u32(k);
    seed[1].a=vsha256hq_u32(seed[0].a,seed[0].b,first4);
    seed[1].b=vsha256h2q_u32(seed[0].b,seed[0].a,first4);
    while (off<count) {
        off+=first_high2(seed,header,first+off,count-off,t[7],k,&iv,pads);
        if (off==count) break;
        uint8_t candidate[80];
        uint32_t n=first+off,a[8];
        memcpy(candidate,header,76);
        memcpy(candidate+76,&n,4);
        digest80(candidate,(uint8_t *)a);
        int j=7;
        while (j>=0 && a[j]==t[j]) --j;
        if (j<0 || a[j]<t[j]) return off;
        off++;
    }
    return count;
}
#else
static __attribute__((noinline)) int within(State s, const uint32_t t[8]){
    uint32_t a[8];
    vst1q_u32(a,swap(s.a)); vst1q_u32(a+4,swap(s.b));
    for(int i=7;i>=0;i--) if(a[i]!=t[i]) return a[i]<t[i];
    return 1;
}
// Scan a bounded range with no wrap. Return the first matching offset,
// or count if none matched. The Python layer checks every hit independently.
uint32_t JOIN(scan,LANES)(const uint8_t *header,uint32_t first,
                           uint32_t count,const uint8_t *target){
    uint32_t t[8];
    memcpy(t,target,32);
    State mid;
#if LANES == 1
    mid=midstate(header);
#else
    // Reuse the scalar version of compression for the shared first block.
    extern void shared_mid(const uint8_t *, State *);
    shared_mid(header,&mid);
#endif
    vec tail=words(header+64);
    for(uint32_t off=0;off<count;){
        State s[LANES];
        finish(s,mid,tail,first+off);
        #pragma GCC unroll 4
        for(unsigned i=0;i<LANES;i++){
            uint32_t high=__builtin_bswap32(vgetq_lane_u32(s[i].b,3));
            if (__builtin_expect(high<=t[7],0) && i<count-off &&
                (high<t[7] || within(s[i],t))) return off+i;
        }
        if (count-off<=LANES) break;
        off+=LANES;
    }
    return count;
}
#if LANES == 1
void shared_mid(const uint8_t *header,State *s){ *s=midstate(header); }
#endif

#endif /* USE_ASM2 */
