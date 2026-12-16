/*
 * rtc.c - SHA-256, ChaCha20, Poly1305, ChaCha20-Poly1305 (RFC 8439).
 *
 * This file is deliberately self-contained: the payload container must not
 * pull another library into the loader, and every byte of it has to be
 * reproducible from tools/rtcrypto.py so a payload can be verified without a
 * compiler. Keep both sides in lockstep; tests/crypto_vectors.py is the shared
 * oracle.
 */
#include "rtc.h"

#include <string.h>

/* ===================================================================== */
/* SHA-256                                                               */
/* ===================================================================== */

typedef struct {
	uint32_t h[8];
	uint64_t len;
	uint8_t buf[64];
	size_t used;
} sha256_ctx;

static const uint32_t sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t ror32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void sha256_block(sha256_ctx *c, const uint8_t *p)
{
	uint32_t w[64];
	uint32_t a, b, cc, d, e, f, g, h;
	unsigned i;

	for (i = 0; i < 16; i++) {
		w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
		       ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
	}
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^
			      (w[i - 15] >> 3);
		uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^
			      (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = c->h[0];
	b = c->h[1];
	cc = c->h[2];
	d = c->h[3];
	e = c->h[4];
	f = c->h[5];
	g = c->h[6];
	h = c->h[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + sha_k[i] + w[i];
		uint32_t s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
		uint32_t t2 = s0 + maj;
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = cc;
		cc = b;
		b = a;
		a = t1 + t2;
	}

	c->h[0] += a;
	c->h[1] += b;
	c->h[2] += cc;
	c->h[3] += d;
	c->h[4] += e;
	c->h[5] += f;
	c->h[6] += g;
	c->h[7] += h;
}

static void sha256_init(sha256_ctx *c)
{
	c->h[0] = 0x6a09e667u;
	c->h[1] = 0xbb67ae85u;
	c->h[2] = 0x3c6ef372u;
	c->h[3] = 0xa54ff53au;
	c->h[4] = 0x510e527fu;
	c->h[5] = 0x9b05688cu;
	c->h[6] = 0x1f83d9abu;
	c->h[7] = 0x5be0cd19u;
	c->len = 0;
	c->used = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *p, size_t n)
{
	c->len += (uint64_t)n;
	if (c->used != 0) {
		size_t take = 64 - c->used;
		if (take > n) {
			take = n;
		}
		memcpy(c->buf + c->used, p, take);
		c->used += take;
		p += take;
		n -= take;
		if (c->used == 64) {
			sha256_block(c, c->buf);
			c->used = 0;
		}
	}
	while (n >= 64) {
		sha256_block(c, p);
		p += 64;
		n -= 64;
	}
	if (n != 0) {
		memcpy(c->buf, p, n);
		c->used = n;
	}
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
	uint64_t bits = c->len * 8u;
	uint8_t pad[72];
	size_t padlen;
	unsigned i;

	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80;
	padlen = (c->used < 56) ? (56 - c->used) : (120 - c->used);
	for (i = 0; i < 8; i++) {
		pad[padlen + i] = (uint8_t)(bits >> (56u - 8u * i));
	}
	sha256_update(c, pad, padlen + 8);
	for (i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(c->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)c->h[i];
	}
	memset(c, 0, sizeof(*c));
}

void rtc_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	sha256_ctx c;
	sha256_init(&c);
	sha256_update(&c, data, len);
	sha256_final(&c, out);
}

void rtc_sha256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
		  uint8_t out[32])
{
	sha256_ctx c;
	sha256_init(&c);
	sha256_update(&c, a, alen);
	sha256_update(&c, b, blen);
	sha256_final(&c, out);
}

void rtc_sha256_3(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
		  const uint8_t *c2, size_t clen, uint8_t out[32])
{
	sha256_ctx c;
	sha256_init(&c);
	sha256_update(&c, a, alen);
	sha256_update(&c, b, blen);
	sha256_update(&c, c2, clen);
	sha256_final(&c, out);
}

/* ===================================================================== */
/* ChaCha20 (RFC 8439 section 2.3/2.4)                                   */
/* ===================================================================== */

static uint32_t le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static void st32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

#define QR(a, b, c, d)                                                         \
	do {                                                                   \
		a += b;                                                        \
		d ^= a;                                                        \
		d = (d << 16) | (d >> 16);                                     \
		c += d;                                                        \
		b ^= c;                                                        \
		b = (b << 12) | (b >> 20);                                     \
		a += b;                                                        \
		d ^= a;                                                        \
		d = (d << 8) | (d >> 24);                                      \
		c += d;                                                        \
		b ^= c;                                                        \
		b = (b << 7) | (b >> 25);                                      \
	} while (0)

static void chacha_block(const uint8_t key[32], const uint8_t nonce[12],
			 uint32_t counter, uint8_t out[64])
{
	uint32_t s[16];
	uint32_t x[16];
	unsigned i;

	s[0] = 0x61707865u;
	s[1] = 0x3320646eu;
	s[2] = 0x79622d32u;
	s[3] = 0x6b206574u;
	for (i = 0; i < 8; i++) {
		s[4 + i] = le32(key + 4 * i);
	}
	s[12] = counter;
	s[13] = le32(nonce);
	s[14] = le32(nonce + 4);
	s[15] = le32(nonce + 8);

	memcpy(x, s, sizeof(x));
	for (i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8], x[12]);
		QR(x[1], x[5], x[9], x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8], x[13]);
		QR(x[3], x[4], x[9], x[14]);
	}
	for (i = 0; i < 16; i++) {
		st32(out + 4 * i, x[i] + s[i]);
	}
	memset(x, 0, sizeof(x));
	memset(s, 0, sizeof(s));
}

void rtc_chacha20_keystream(const uint8_t key[32], const uint8_t nonce[12],
			    uint32_t counter, uint8_t *out, size_t len)
{
	uint8_t block[64];
	size_t off = 0;

	while (off < len) {
		size_t n = len - off;
		size_t i;
		if (n > 64) {
			n = 64;
		}
		chacha_block(key, nonce, counter, block);
		counter++;
		for (i = 0; i < n; i++) {
			out[off + i] = block[i];
		}
		off += n;
	}
	memset(block, 0, sizeof(block));
}

void rtc_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
		      uint32_t counter, uint8_t *buf, size_t len)
{
	uint8_t block[64];
	size_t off = 0;

	while (off < len) {
		size_t n = len - off;
		size_t i;
		if (n > 64) {
			n = 64;
		}
		chacha_block(key, nonce, counter, block);
		counter++;
		for (i = 0; i < n; i++) {
			buf[off + i] ^= block[i];
		}
		off += n;
	}
	memset(block, 0, sizeof(block));
}

/* ===================================================================== */
/* Poly1305 (5 x 26-bit limbs)                                           */
/* ===================================================================== */

typedef struct {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
} poly_ctx;

static void poly_init(poly_ctx *st, const uint8_t key[32])
{
	uint32_t t0 = le32(key);
	uint32_t t1 = le32(key + 4);
	uint32_t t2 = le32(key + 8);
	uint32_t t3 = le32(key + 12);

	st->r[0] = (t0) & 0x3ffffffu;
	st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03u;
	st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffu;
	st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffu;
	st->r[4] = ((t3 >> 8)) & 0x00fffffu;

	st->pad[0] = le32(key + 16);
	st->pad[1] = le32(key + 20);
	st->pad[2] = le32(key + 24);
	st->pad[3] = le32(key + 28);

	st->h[0] = 0;
	st->h[1] = 0;
	st->h[2] = 0;
	st->h[3] = 0;
	st->h[4] = 0;
}

static void poly_blocks(poly_ctx *st, const uint8_t *m, size_t bytes,
			int final_block)
{
	uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3];
	uint32_t r4 = st->r[4];
	uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3];
	uint32_t h4 = st->h[4];
	uint32_t hibit = final_block ? 0u : (1u << 24);

	while (bytes >= 16) {
		uint32_t c0 = le32(m);
		uint32_t c1 = le32(m + 4);
		uint32_t c2 = le32(m + 8);
		uint32_t c3 = le32(m + 12);
		uint64_t d0, d1, d2, d3, d4;
		uint32_t mut;

		h0 += (c0) & 0x3ffffffu;
		h1 += ((c0 >> 26) | (c1 << 6)) & 0x3ffffffu;
		h2 += ((c1 >> 20) | (c2 << 12)) & 0x3ffffffu;
		h3 += ((c2 >> 14) | (c3 << 18)) & 0x3ffffffu;
		h4 += ((c3 >> 8)) | hibit;

		d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
		     (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
		d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
		     (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
		d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
		     (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
		d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
		     (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
		d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
		     (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

		d1 += (uint32_t)(d0 >> 26);
		h0 = (uint32_t)d0 & 0x3ffffffu;
		d2 += (uint32_t)(d1 >> 26);
		h1 = (uint32_t)d1 & 0x3ffffffu;
		d3 += (uint32_t)(d2 >> 26);
		h2 = (uint32_t)d2 & 0x3ffffffu;
		d4 += (uint32_t)(d3 >> 26);
		h3 = (uint32_t)d3 & 0x3ffffffu;
		h4 = (uint32_t)d4 & 0x3ffffffu;
		mut = (uint32_t)(d4 >> 26);
		h0 += mut * 5u;
		h1 += h0 >> 26;
		h0 &= 0x3ffffffu;

		m += 16;
		bytes -= 16;
	}

	st->h[0] = h0;
	st->h[1] = h1;
	st->h[2] = h2;
	st->h[3] = h3;
	st->h[4] = h4;
}

static void poly_finish(poly_ctx *st, uint8_t tag[16])
{
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3];
	uint32_t h4 = st->h[4];
	uint32_t g0, g1, g2, g3, g4, mask, c;
	uint64_t f;

	c = h1 >> 26;
	h1 &= 0x3ffffffu;
	h2 += c;
	c = h2 >> 26;
	h2 &= 0x3ffffffu;
	h3 += c;
	c = h3 >> 26;
	h3 &= 0x3ffffffu;
	h4 += c;
	c = h4 >> 26;
	h4 &= 0x3ffffffu;
	h0 += c * 5u;
	c = h0 >> 26;
	h0 &= 0x3ffffffu;
	h1 += c;

	g0 = h0 + 5u;
	c = g0 >> 26;
	g0 &= 0x3ffffffu;
	g1 = h1 + c;
	c = g1 >> 26;
	g1 &= 0x3ffffffu;
	g2 = h2 + c;
	c = g2 >> 26;
	g2 &= 0x3ffffffu;
	g3 = h3 + c;
	c = g3 >> 26;
	g3 &= 0x3ffffffu;
	g4 = h4 + c - (1u << 26);

	mask = (g4 >> 31) - 1u;
	g0 &= mask;
	g1 &= mask;
	g2 &= mask;
	g3 &= mask;
	g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	h0 = ((h0) | (h1 << 26)) & 0xffffffffu;
	h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
	h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
	h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

	f = (uint64_t)h0 + st->pad[0];
	h0 = (uint32_t)f;
	f = (uint64_t)h1 + st->pad[1] + (f >> 32);
	h1 = (uint32_t)f;
	f = (uint64_t)h2 + st->pad[2] + (f >> 32);
	h2 = (uint32_t)f;
	f = (uint64_t)h3 + st->pad[3] + (f >> 32);
	h3 = (uint32_t)f;

	st32(tag, h0);
	st32(tag + 4, h1);
	st32(tag + 8, h2);
	st32(tag + 12, h3);

	memset(st, 0, sizeof(*st));
}

void rtc_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len,
		  uint8_t tag[16])
{
	poly_ctx st;
	uint8_t tail[16];
	size_t rem = len % 16;

	poly_init(&st, key);
	poly_blocks(&st, msg, len - rem, 0);
	if (rem != 0) {
		memset(tail, 0, sizeof(tail));
		memcpy(tail, msg + (len - rem), rem);
		tail[rem] = 0x01;
		poly_blocks(&st, tail, 16, 1);
	}
	poly_finish(&st, tag);
}

/* ===================================================================== */
/* ChaCha20-Poly1305 AEAD                                                */
/* ===================================================================== */

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12],
		     const uint8_t *aad, size_t aad_len, const uint8_t *ct,
		     size_t ct_len, uint8_t tag[16])
{
	poly_ctx st;
	uint8_t polykey[64];
	uint8_t tail[16];
	uint8_t lenblk[16];
	size_t full;
	size_t i;

	/*
	 * MAC data is aad || pad16 || ct || pad16 || le64(aad_len) ||
	 * le64(ct_len). It is a multiple of 16 by construction, so every
	 * Poly1305 block here is a full block ("final" stays 0 for all of
	 * them; the pad16 bytes are part of the block, not a separate one).
	 */
	chacha_block(key, nonce, 0, polykey);
	poly_init(&st, polykey);

	full = aad_len - (aad_len % 16);
	if (full != 0) {
		poly_blocks(&st, aad, full, 0);
	}
	if (aad_len % 16 != 0) {
		memset(tail, 0, sizeof(tail));
		memcpy(tail, aad + full, aad_len % 16);
		poly_blocks(&st, tail, 16, 0);
	}

	full = ct_len - (ct_len % 16);
	if (full != 0) {
		poly_blocks(&st, ct, full, 0);
	}
	if (ct_len % 16 != 0) {
		memset(tail, 0, sizeof(tail));
		memcpy(tail, ct + full, ct_len % 16);
		poly_blocks(&st, tail, 16, 0);
	}

	memset(lenblk, 0, sizeof(lenblk));
	for (i = 0; i < 8; i++) {
		lenblk[i] = (uint8_t)((uint64_t)aad_len >> (8u * i));
		lenblk[8 + i] = (uint8_t)((uint64_t)ct_len >> (8u * i));
	}
	poly_blocks(&st, lenblk, 16, 0);
	poly_finish(&st, tag);

	memset(polykey, 0, sizeof(polykey));
	memset(tail, 0, sizeof(tail));
	memset(lenblk, 0, sizeof(lenblk));
}

void rtc_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
		   const uint8_t *aad, size_t aad_len, const uint8_t *pt,
		   size_t pt_len, uint8_t *ct, uint8_t tag[16])
{
	if (pt_len != 0 && ct != pt) {
		memcpy(ct, pt, pt_len);
	}
	rtc_chacha20_xor(key, nonce, 1, ct, pt_len);
	aead_tag(key, nonce, aad, aad_len, ct, pt_len, tag);
}

int rtc_tag_eq(const uint8_t *a, const uint8_t *b)
{
	uint8_t d = 0;
	unsigned i;
	for (i = 0; i < 16; i++) {
		d |= (uint8_t)(a[i] ^ b[i]);
	}
	/* d == 0 -> 1, otherwise 0, without a data-dependent branch. */
	return (int)(((uint32_t)d - 1u) >> 31);
}

int rtc_aead_open(const uint8_t key[32], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len,
		  const uint8_t tag[16])
{
	uint8_t want[16];
	int ok;

	/* The tag covers the ciphertext, so it is derived before decryption. */
	aead_tag(key, nonce, aad, aad_len, buf, len, want);
	ok = rtc_tag_eq(want, tag);
	memset(want, 0, sizeof(want));
	rtc_chacha20_xor(key, nonce, 1, buf, len);
	return ok ? 0 : -1;
}
