/*
 * util.c — Shared utility functions
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>

/* ── Shannon entropy ────────────────────────────────────────────────── */

double calc_entropy(const uint8_t *data, size_t len) {
    if (len == 0) return 0.0;
    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++)
        freq[data[i]]++;
    double ent = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / (double)len;
        ent -= p * log2(p);
    }
    return ent;
}

const char *entropy_class_str(double e) {
    if (e < 1.0)  return "null/padding";
    if (e < 3.5)  return "structured";
    if (e < 5.0)  return "code/text";
    if (e < 6.5)  return "mixed";
    if (e < 7.5)  return "compressed";
    return "encrypted/random";
}

/* ── SHA-256 (minimal, self-contained) ──────────────────────────────── */

#define RR(x,n)  (((x)>>(n))|((x)<<(32-(n))))
#define CH(x,y,z)  (((x)&(y))^((~(x))&(z)))
#define MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define EP0(x) (RR(x,2)^RR(x,13)^RR(x,22))
#define EP1(x) (RR(x,6)^RR(x,11)^RR(x,25))
#define SIG0(x) (RR(x,7)^RR(x,18)^((x)>>3))
#define SIG1(x) (RR(x,17)^RR(x,19)^((x)>>10))

static const uint32_t sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

typedef struct { uint32_t state[8]; uint64_t count; uint8_t buf[64]; } SHA256;

static void sha256_xform(SHA256 *c, const uint8_t d[64]) {
    uint32_t a,b,cc,dd,e,f,g,h,t1,t2,m[64];
    for (int i = 0; i < 16; i++)
        m[i] = ((uint32_t)d[i*4]<<24)|((uint32_t)d[i*4+1]<<16)|
               ((uint32_t)d[i*4+2]<<8)|d[i*4+3];
    for (int i = 16; i < 64; i++)
        m[i] = SIG1(m[i-2]) + m[i-7] + SIG0(m[i-15]) + m[i-16];
    a=c->state[0]; b=c->state[1]; cc=c->state[2]; dd=c->state[3];
    e=c->state[4]; f=c->state[5]; g=c->state[6]; h=c->state[7];
    for (int i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e,f,g) + sha256_k[i] + m[i];
        t2 = EP0(a) + MAJ(a,b,cc);
        h=g; g=f; f=e; e=dd+t1; dd=cc; cc=b; b=a; a=t1+t2;
    }
    c->state[0]+=a; c->state[1]+=b; c->state[2]+=cc; c->state[3]+=dd;
    c->state[4]+=e; c->state[5]+=f; c->state[6]+=g; c->state[7]+=h;
}

void recon_compute_hashes(RekitCtx *ctx) {
    SHA256 s;
    s.count = 0;
    s.state[0]=0x6a09e667; s.state[1]=0xbb67ae85;
    s.state[2]=0x3c6ef372; s.state[3]=0xa54ff53a;
    s.state[4]=0x510e527f; s.state[5]=0x9b05688c;
    s.state[6]=0x1f83d9ab; s.state[7]=0x5be0cd19;

    for (size_t i = 0; i < ctx->data_len; i++) {
        s.buf[s.count % 64] = ctx->data[i];
        s.count++;
        if ((s.count % 64) == 0) sha256_xform(&s, s.buf);
    }

    uint64_t bits = s.count * 8;
    size_t idx = s.count % 64;
    s.buf[idx++] = 0x80;
    if (idx > 56) {
        while (idx < 64) s.buf[idx++] = 0;
        sha256_xform(&s, s.buf);
        idx = 0;
    }
    while (idx < 56) s.buf[idx++] = 0;
    for (int i = 7; i >= 0; i--)
        s.buf[56 + (7 - i)] = (uint8_t)(bits >> (i * 8));
    sha256_xform(&s, s.buf);

    uint8_t hash[32];
    for (int i = 0; i < 8; i++) {
        hash[i*4]   = (s.state[i]>>24)&0xff;
        hash[i*4+1] = (s.state[i]>>16)&0xff;
        hash[i*4+2] = (s.state[i]>>8)&0xff;
        hash[i*4+3] =  s.state[i]&0xff;
    }
    for (int i = 0; i < 32; i++)
        sprintf(ctx->sha256_hex + i*2, "%02x", hash[i]);

    ctx->file_entropy = calc_entropy(ctx->data, ctx->data_len);
}

/* ── Notes ──────────────────────────────────────────────────────────── */

void add_note(RekitCtx *ctx, const char *fmt, ...) {
    if (ctx->n_notes >= 32) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(ctx->notes[ctx->n_notes], 256, fmt, ap);
    va_end(ap);
    ctx->n_notes++;
}
