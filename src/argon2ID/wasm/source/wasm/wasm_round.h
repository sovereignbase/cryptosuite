#ifndef ARGON2_WASM_ROUND_H
#define ARGON2_WASM_ROUND_H
#include <wasm_simd128.h>
typedef v128_t __m128i;
#define _mm_xor_si128(a,b) wasm_v128_xor(a,b)
#define _mm_loadu_si128(p) wasm_v128_load(p)
#define _mm_storeu_si128(p,x) wasm_v128_store(p,x)
#define SH64(a,b,x,y) wasm_i64x2_shuffle(a,b,x,y)
#define R32(x) wasm_i8x16_shuffle(x,x,4,5,6,7,0,1,2,3,12,13,14,15,8,9,10,11)
#define R24(x) wasm_i8x16_shuffle(x,x,3,4,5,6,7,0,1,2,11,12,13,14,15,8,9,10)
#define R16(x) wasm_i8x16_shuffle(x,x,2,3,4,5,6,7,0,1,10,11,12,13,14,15,8,9)
#define R63(x) wasm_v128_or(wasm_i64x2_shl(x,1),wasm_u64x2_shr(x,63))
static inline v128_t blamka(v128_t a,v128_t b) {
    v128_t z=wasm_u64x2_extmul_low_u32x4(
      wasm_i32x4_shuffle(a,a,0,2,0,2),
      wasm_i32x4_shuffle(b,b,0,2,0,2));
    return wasm_i64x2_add(wasm_i64x2_add(a,b),wasm_i64x2_add(z,z));
}
#define G(a,b,c,d) do { \
    a=blamka(a,b); d=R32(wasm_v128_xor(d,a)); \
    c=blamka(c,d); b=R24(wasm_v128_xor(b,c)); \
    a=blamka(a,b); d=R16(wasm_v128_xor(d,a)); \
    c=blamka(c,d); b=R63(wasm_v128_xor(b,c)); \
} while(0)
#define BLAKE2_ROUND(a0,a1,b0,b1,c0,c1,d0,d1) do {\
    G(a0,b0,c0,d0); G(a1,b1,c1,d1); \
    v128_t t=(b0); b0=SH64(b0,b1,1,2); b1=SH64(b1,t,1,2);\
    t=c0; c0=c1; c1=t; \
    t=d0; d0=SH64(d1,d0,1,2); d1=SH64(t,d1,1,2);\
    G(a0,b0,c0,d0); G(a1,b1,c1,d1); \
    t=b0; b0=SH64(b1,b0,1,2); b1=SH64(t,b1,1,2);\
    t=c0; c0=c1; c1=t; \
    t=d0; d0=SH64(d0,d1,1,2); d1=SH64(d1,t,1,2);\
} while(0)
#endif
