/* ChaCha20-Poly1305 (RFC 8439), the authenticated cipher WireGuard, TLS 1.3
 * and SSH use. Given: lab 12.2 is about the protocol around the cipher.
 *
 *   chapoly_seal()      encrypt and authenticate
 *   chapoly_open()      verify and decrypt
 *   chapoly_selftest()  0 if the implementation reproduces the RFC's test vector
 *
 * What a caller must know:
 *
 *   - key: 32 secret bytes.
 *   - nonce: 12 bytes that need not be secret but must never be used twice
 *     with the same key. Two messages sealed with the same key and nonce
 *     give away the XOR of their plaintexts and the means to forge tags.
 *   - aad: "associated data", bytes that are authenticated but not encrypted
 *     (a header the receiver must read before it can decrypt).
 *   - The output of seal is as long as the plaintext plus a 16-byte tag.
 *   - open returns -1 without producing plaintext if a single bit of key,
 *     nonce, aad, ciphertext or tag differs from what was sealed.
 *
 * Not written for speed, and not hardened against side channels beyond a
 * constant-time tag comparison. Use a library for anything real.
 */
#ifndef CHAPOLY_H
#define CHAPOLY_H

#include <stdint.h>
#include <string.h>

#define CHAPOLY_KEY 32
#define CHAPOLY_NONCE 12
#define CHAPOLY_TAG 16
#define CHAPOLY_MAX 66000       /* largest plaintext this implementation takes */

static inline uint32_t cp_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline void cp_put32(uint8_t *p, uint32_t v)
{
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

#define CP_ROTL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define CP_QR(a, b, c, d)               \
    a += b; d ^= a; d = CP_ROTL(d, 16); \
    c += d; b ^= c; b = CP_ROTL(b, 12); \
    a += b; d ^= a; d = CP_ROTL(d, 8);  \
    c += d; b ^= c; b = CP_ROTL(b, 7)

/* One 64-byte block of key stream. */
static void cp_block(uint8_t out[64], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    uint32_t init[16], x[16];

    init[0] = 0x61707865; init[1] = 0x3320646e; init[2] = 0x79622d32; init[3] = 0x6b206574;   /* "expand 32-byte k" */
    for (int i = 0; i < 8; i++)
        init[4 + i] = cp_le32(key + 4 * i);
    init[12] = counter;
    for (int i = 0; i < 3; i++)
        init[13 + i] = cp_le32(nonce + 4 * i);
    memcpy(x, init, sizeof(x));
    for (int i = 0; i < 10; i++) {
        CP_QR(x[0], x[4], x[8], x[12]);
        CP_QR(x[1], x[5], x[9], x[13]);
        CP_QR(x[2], x[6], x[10], x[14]);
        CP_QR(x[3], x[7], x[11], x[15]);
        CP_QR(x[0], x[5], x[10], x[15]);
        CP_QR(x[1], x[6], x[11], x[12]);
        CP_QR(x[2], x[7], x[8], x[13]);
        CP_QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++)
        cp_put32(out + 4 * i, x[i] + init[i]);
}

/* XOR len bytes with the key stream that starts at block `counter`. */
static void cp_xor(uint8_t *out, const uint8_t *in, size_t len, const uint8_t key[32],
                   uint32_t counter, const uint8_t nonce[12])
{
    uint8_t ks[64];

    for (size_t off = 0; off < len; off += 64, counter++) {
        size_t n = len - off < 64 ? len - off : 64;

        cp_block(ks, key, counter, nonce);
        for (size_t i = 0; i < n; i++)
            out[off + i] = in[off + i] ^ ks[i];
    }
}

/* Poly1305: a 16-byte tag over len bytes under a one-time 32-byte key. The
 * accumulator is a number modulo 2^130 - 5, kept in five 26-bit limbs. */
static void cp_poly1305(uint8_t tag[16], const uint8_t *m, size_t len, const uint8_t key[32])
{
    uint32_t r0 = cp_le32(key) & 0x3ffffff, r1 = (cp_le32(key + 3) >> 2) & 0x3ffff03,
             r2 = (cp_le32(key + 6) >> 4) & 0x3ffc0ff, r3 = (cp_le32(key + 9) >> 6) & 0x3f03fff,
             r4 = (cp_le32(key + 12) >> 8) & 0x00fffff;
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0, c, g0, g1, g2, g3, g4, mask;
    uint64_t d0, d1, d2, d3, d4, f;

    while (len > 0) {
        uint8_t b[17] = { 0 };
        size_t n = len < 16 ? len : 16;

        memcpy(b, m, n);
        b[n] = 1;                               /* the block, with a 1 bit appended, as a number */
        h0 += cp_le32(b) & 0x3ffffff;
        h1 += (cp_le32(b + 3) >> 2) & 0x3ffffff;
        h2 += (cp_le32(b + 6) >> 4) & 0x3ffffff;
        h3 += (cp_le32(b + 9) >> 6) & 0x3ffffff;
        h4 += (cp_le32(b + 12) >> 8) | (uint32_t)b[16] << 24;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;

        m += n;
        len -= n;
    }

    /* Reduce fully: h may still be p or more. */
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;

    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;         /* g = h - p, computed as h + 5 - 2^130 */
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1UL << 26);

    mask = (g4 >> 31) - 1;                              /* all ones if g is not negative: take g */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = h0 | h1 << 26;                                 /* back to four 32-bit words */
    h1 = h1 >> 6 | h2 << 20;
    h2 = h2 >> 12 | h3 << 14;
    h3 = h3 >> 18 | h4 << 8;

    f = (uint64_t)h0 + cp_le32(key + 16); cp_put32(tag, (uint32_t)f);          /* plus the key's second half */
    f = (uint64_t)h1 + cp_le32(key + 20) + (f >> 32); cp_put32(tag + 4, (uint32_t)f);
    f = (uint64_t)h2 + cp_le32(key + 24) + (f >> 32); cp_put32(tag + 8, (uint32_t)f);
    f = (uint64_t)h3 + cp_le32(key + 28) + (f >> 32); cp_put32(tag + 12, (uint32_t)f);
}

/* The tag covers: aad, zero padding to 16, ciphertext, zero padding to 16,
 * and both lengths as 64-bit little-endian numbers. */
static void cp_tag(uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len)
{
    static uint8_t buf[CHAPOLY_MAX + 96];
    uint8_t block0[64];
    size_t n = 0;

    memset(buf, 0, sizeof(buf));
    memcpy(buf, aad, aadlen);
    n = (aadlen + 15) & ~(size_t)15;
    memcpy(buf + n, ct, len);
    n += (len + 15) & ~(size_t)15;
    for (int i = 0; i < 8; i++) {
        buf[n + i] = (uint64_t)aadlen >> (8 * i);
        buf[n + 8 + i] = (uint64_t)len >> (8 * i);
    }
    cp_block(block0, key, 0, nonce);                    /* the Poly1305 key is the start of block 0 */
    cp_poly1305(tag, buf, n + 16, block0);
}

/* Write len bytes of ciphertext followed by the 16-byte tag to out.
 * aadlen must be at most 64 and len at most CHAPOLY_MAX. */
static void chapoly_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                         const uint8_t *aad, size_t aadlen, const uint8_t *plain, size_t len)
{
    cp_xor(out, plain, len, key, 1, nonce);
    cp_tag(out + len, key, nonce, aad, aadlen, out, len);
}

/* `sealed` is len bytes: ciphertext followed by the tag. If the tag verifies,
 * write len - 16 bytes of plaintext to out and return 0. Otherwise return -1
 * and write nothing. */
static int chapoly_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aadlen, const uint8_t *sealed, size_t len)
{
    uint8_t tag[16], diff = 0;

    if (len < CHAPOLY_TAG || len - CHAPOLY_TAG > CHAPOLY_MAX || aadlen > 64)
        return -1;
    len -= CHAPOLY_TAG;
    cp_tag(tag, key, nonce, aad, aadlen, sealed, len);
    for (int i = 0; i < 16; i++)
        diff |= tag[i] ^ sealed[len + i];               /* no early exit: do not leak where they differ */
    if (diff)
        return -1;
    cp_xor(out, sealed, len, key, 1, nonce);
    return 0;
}

/* RFC 8439, section 2.8.2. */
static int chapoly_selftest(void)
{
    static const uint8_t nonce[12] = { 0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
    static const uint8_t aad[12] = { 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
    static const uint8_t want_tag[16] = { 0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
                                          0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91 };
    static const char text[] = "Ladies and Gentlemen of the class of '99: If I could offer you "
                               "only one tip for the future, sunscreen would be it.";
    uint8_t key[32], out[sizeof(text) + 16], back[sizeof(text)];
    size_t len = sizeof(text) - 1;

    for (int i = 0; i < 32; i++)
        key[i] = 0x80 + i;
    chapoly_seal(out, key, nonce, aad, sizeof(aad), (const uint8_t *)text, len);
    if (out[0] != 0xd3 || out[1] != 0x1a || memcmp(out + len, want_tag, 16))
        return -1;
    if (chapoly_open(back, key, nonce, aad, sizeof(aad), out, len + 16) || memcmp(back, text, len))
        return -1;
    out[5] ^= 1;
    return chapoly_open(back, key, nonce, aad, sizeof(aad), out, len + 16) == -1 ? 0 : -1;
}

#endif
