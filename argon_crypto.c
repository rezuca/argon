#define _GNU_SOURCE
#include "argon_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---------- SHA-256 (FIPS 180-4) ---------- */
static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

typedef struct {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} sha256_ctx_t;

static void sha256_init(sha256_ctx_t *c) {
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total_len = 0;
    c->buf_len = 0;
}

static void sha256_block(sha256_ctx_t *c, const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i*4] << 24) | ((uint32_t)b[i*4+1] << 16) |
               ((uint32_t)b[i*4+2] << 8) | (uint32_t)b[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h[0], bb=c->h[1], cc=c->h[2], d=c->h[3];
    uint32_t e=c->h[4], f=c->h[5], g=c->h[6], hh=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & bb) ^ (a & cc) ^ (bb & cc);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = cc; cc = bb; bb = a; a = t1 + t2;
    }
    c->h[0]+=a; c->h[1]+=bb; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f;  c->h[6]+=g;  c->h[7]+=hh;
}

static void sha256_update(sha256_ctx_t *c, const uint8_t *data, size_t len) {
    c->total_len += len;
    while (len > 0) {
        size_t take = 64 - c->buf_len;
        if (take > len) take = len;
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        data += take;
        len -= take;
        if (c->buf_len == 64) {
            sha256_block(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *c, uint8_t out[32]) {
    uint64_t bits = c->total_len * 8ULL;
    uint8_t pad = 0x80;
    sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->buf_len != 56) sha256_update(c, &zero, 1);
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) len_be[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(c, len_be, 8);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)(c->h[i]);
    }
}

void argon_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx_t c;
    sha256_init(&c);
    if (data && len > 0) sha256_update(&c, data, len);
    sha256_final(&c, out);
}

int argon_sha256_file(const char *path, uint8_t out[32], char hex_out[65]) {
    if (!path || !out) return -EINVAL;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;
    sha256_ctx_t c;
    sha256_init(&c);
    uint8_t buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        sha256_update(&c, buf, (size_t)n);
    }
    int saved = errno;
    close(fd);
    if (n < 0) return -saved;
    sha256_final(&c, out);
    if (hex_out) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            hex_out[i*2]   = hx[(out[i] >> 4) & 0xf];
            hex_out[i*2+1] = hx[out[i] & 0xf];
        }
        hex_out[64] = '\0';
    }
    return 0;
}

/* ---------- HMAC-SHA256 (RFC 2104) ---------- */
void argon_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[32]) {
    uint8_t kpad[64];
    memset(kpad, 0, sizeof(kpad));
    if (key_len > 64) {
        argon_sha256(key, key_len, kpad);
    } else if (key && key_len > 0) {
        memcpy(kpad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = kpad[i] ^ 0x36u;
        opad[i] = kpad[i] ^ 0x5cu;
    }
    sha256_ctx_t inner;
    sha256_init(&inner);
    sha256_update(&inner, ipad, 64);
    if (msg && msg_len > 0) sha256_update(&inner, msg, msg_len);
    uint8_t ih[32];
    sha256_final(&inner, ih);

    sha256_ctx_t outer;
    sha256_init(&outer);
    sha256_update(&outer, opad, 64);
    sha256_update(&outer, ih, 32);
    sha256_final(&outer, out);
}

/* ---------- ChaCha20 (RFC 8439) ---------- */
static inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

#define QR(a,b,c,d) \
    a+=b; d^=a; d=rotl32(d,16); \
    c+=d; b^=c; b=rotl32(b,12); \
    a+=b; d^=a; d=rotl32(d,8);  \
    c+=d; b^=c; b=rotl32(b,7);

static void chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                           uint32_t counter, uint8_t out[64]) {
    uint32_t st[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(key),    load_le32(key+4),  load_le32(key+8),  load_le32(key+12),
        load_le32(key+16), load_le32(key+20), load_le32(key+24), load_le32(key+28),
        counter, load_le32(nonce), load_le32(nonce+4), load_le32(nonce+8)
    };
    uint32_t x[16];
    memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; i++) {
        QR(x[0],x[4],x[8], x[12]); QR(x[1],x[5],x[9], x[13]);
        QR(x[2],x[6],x[10],x[14]); QR(x[3],x[7],x[11],x[15]);
        QR(x[0],x[5],x[10],x[15]); QR(x[1],x[6],x[11],x[12]);
        QR(x[2],x[7],x[8], x[13]); QR(x[3],x[4],x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) store_le32(out + i * 4, x[i] + st[i]);
}

void argon_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                        uint32_t counter, const uint8_t *in,
                        uint8_t *out, size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, nonce, counter++, ks);
        size_t chunk = len - off;
        if (chunk > 64) chunk = 64;
        for (size_t i = 0; i < chunk; i++) out[off + i] = in[off + i] ^ ks[i];
        off += chunk;
    }
}

/* ---------- Authenticated File Seal / Unseal (PBKDF2 + ChaCha20 + HMAC) ---------- */
#define ARGON_PBKDF2_ITERS 100000u

static void derive_keys_v1(const char *pass, uint8_t enc_key[32], uint8_t mac_key[32]) {
    const uint8_t *p = (const uint8_t *)pass;
    size_t plen = strlen(pass);
    argon_hmac_sha256(p, plen, (const uint8_t *)"argon-enc-v1", 12, enc_key);
    argon_hmac_sha256(p, plen, (const uint8_t *)"argon-mac-v1", 12, mac_key);
}

static void pbkdf2_hmac_sha256(const uint8_t *pass, size_t plen,
                               const uint8_t *salt, size_t slen,
                               uint32_t iters, uint8_t out[64]) {
    /* RFC 2898 for dklen=64 (2 x 32-byte blocks) */
    for (uint32_t blk = 1; blk <= 2; blk++) {
        uint8_t u[32], t[32];
        uint8_t sb[64];
        if (slen > 56) slen = 56;
        memcpy(sb, salt, slen);
        sb[slen]     = (uint8_t)(blk >> 24);
        sb[slen + 1] = (uint8_t)(blk >> 16);
        sb[slen + 2] = (uint8_t)(blk >> 8);
        sb[slen + 3] = (uint8_t)blk;
        argon_hmac_sha256(pass, plen, sb, slen + 4, u);
        memcpy(t, u, 32);
        for (uint32_t i = 1; i < iters; i++) {
            uint8_t next[32];
            argon_hmac_sha256(pass, plen, u, 32, next);
            memcpy(u, next, 32);
            for (int k = 0; k < 32; k++) t[k] ^= u[k];
        }
        memcpy(out + (blk - 1) * 32, t, 32);
    }
}

static void derive_keys_v2(const char *pass, const uint8_t salt[16],
                           uint32_t iters, uint8_t enc_key[32], uint8_t mac_key[32]) {
    uint8_t dk[64];
    pbkdf2_hmac_sha256((const uint8_t *)pass, strlen(pass), salt, 16, iters, dk);
    memcpy(enc_key, dk, 32);
    memcpy(mac_key, dk + 32, 32);
    memset(dk, 0, sizeof(dk));
}

static int ct_equal32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static uint8_t *read_all_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 0 || sz > 64 * 1024 * 1024) { fclose(fp); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t nr = (sz > 0) ? fread(buf, 1, (size_t)sz, fp) : 0;
    fclose(fp);
    *out_len = nr;
    return buf;
}

static int random_bytes(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -errno;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) { close(fd); return -EIO; }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static inline void store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static inline uint32_t load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

int argon_seal_file(const char *in_path, const char *out_path, const char *passphrase) {
    if (!in_path || !out_path || !passphrase || !passphrase[0]) return -EINVAL;
    size_t plen = 0;
    uint8_t *plain = read_all_file(in_path, &plen);
    if (!plain) return -EIO;

    uint8_t salt[16], nonce[12], enc_key[32], mac_key[32];
    int rc = random_bytes(salt, sizeof(salt));
    if (rc == 0) rc = random_bytes(nonce, sizeof(nonce));
    if (rc < 0) { free(plain); return rc; }

    derive_keys_v2(passphrase, salt, ARGON_PBKDF2_ITERS, enc_key, mac_key);

    /* ARG2 frame: magic(4) + salt(16) + iters_be32(4) + nonce(12) + ct(plen) + tag(32) */
    size_t hdr_len = 4 + 16 + 4 + 12;
    size_t payload_len = hdr_len + plen;
    uint8_t *frame = (uint8_t *)malloc(payload_len + 32);
    if (!frame) { free(plain); return -ENOMEM; }

    memcpy(frame, "ARG2", 4);
    memcpy(frame + 4, salt, 16);
    store_be32(frame + 20, ARGON_PBKDF2_ITERS);
    memcpy(frame + 24, nonce, 12);
    argon_chacha20_xor(enc_key, nonce, 1, plain, frame + hdr_len, plen);
    free(plain);

    argon_hmac_sha256(mac_key, 32, frame, payload_len, frame + payload_len);
    memset(enc_key, 0, sizeof(enc_key));
    memset(mac_key, 0, sizeof(mac_key));

    FILE *fp = fopen(out_path, "wb");
    if (!fp) { free(frame); return -errno; }
    size_t nw = fwrite(frame, 1, payload_len + 32, fp);
    fclose(fp);
    free(frame);
    return (nw == payload_len + 32) ? 0 : -EIO;
}

int argon_unseal_file(const char *in_path, const char *out_path, const char *passphrase) {
    if (!in_path || !out_path || !passphrase || !passphrase[0]) return -EINVAL;
    size_t flen = 0;
    uint8_t *frame = read_all_file(in_path, &flen);
    if (!frame) return -EIO;

    size_t hdr_len = 0;
    uint8_t enc_key[32], mac_key[32];
    const uint8_t *nonce = NULL;

    if (flen >= 4 + 16 + 4 + 12 + 32 && memcmp(frame, "ARG2", 4) == 0) {
        uint32_t iters = load_be32(frame + 20);
        if (iters < 1000 || iters > 5000000) { free(frame); return -EBADMSG; }
        derive_keys_v2(passphrase, frame + 4, iters, enc_key, mac_key);
        nonce = frame + 24;
        hdr_len = 36;
    } else if (flen >= 4 + 12 + 32 && memcmp(frame, "ARGN", 4) == 0) {
        derive_keys_v1(passphrase, enc_key, mac_key);
        nonce = frame + 4;
        hdr_len = 16;
    } else {
        free(frame);
        return -EBADMSG;
    }

    size_t payload_len = flen - 32;
    uint8_t expected_tag[32];
    argon_hmac_sha256(mac_key, 32, frame, payload_len, expected_tag);
    if (!ct_equal32(expected_tag, frame + payload_len)) {
        memset(enc_key, 0, sizeof(enc_key));
        memset(mac_key, 0, sizeof(mac_key));
        free(frame);
        return -EACCES; /* Tampered or wrong passphrase */
    }

    size_t plen = payload_len - hdr_len;
    uint8_t *plain = (uint8_t *)malloc(plen + 1);
    if (!plain) { free(frame); return -ENOMEM; }
    argon_chacha20_xor(enc_key, nonce, 1, frame + hdr_len, plain, plen);
    memset(enc_key, 0, sizeof(enc_key));
    memset(mac_key, 0, sizeof(mac_key));
    free(frame);

    FILE *fp = fopen(out_path, "wb");
    if (!fp) { free(plain); return -errno; }
    size_t nw = (plen > 0) ? fwrite(plain, 1, plen, fp) : 0;
    fclose(fp);
    free(plain);
    return (nw == plen) ? 0 : -EIO;
}
