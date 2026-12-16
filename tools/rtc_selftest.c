/*
 * rtc_selftest.c - known-answer tests for rtc.c (RFC 8439 + FIPS 180-4).
 *
 *   cc -O2 -I. -o rtc_selftest rtc_selftest.c rtc.c && ./rtc_selftest
 *
 * CI runs this before any payload is packed: if the primitives drift, the
 * container decryption would fail in the field with no useful diagnostic.
 */
#include "rtc.h"

#include <stdio.h>
#include <string.h>

static int g_fail;

static void hexdump(const char *label, const uint8_t *p, size_t n)
{
	size_t i;
	printf("%s=", label);
	for (i = 0; i < n; i++) {
		printf("%02x", p[i]);
	}
	printf("\n");
}

static void check(const char *name, const uint8_t *got, const uint8_t *want,
		  size_t n)
{
	if (memcmp(got, want, n) != 0) {
		printf("FAIL %s\n", name);
		hexdump("  got", got, n);
		hexdump("  want", want, n);
		g_fail = 1;
		return;
	}
	printf("ok %s\n", name);
}

static void from_hex(const char *hex, uint8_t *out, size_t n)
{
	size_t i;
	unsigned v;
	for (i = 0; i < n; i++) {
		sscanf(hex + 2 * i, "%2x", &v);
		out[i] = (uint8_t)v;
	}
}

int main(void)
{
	/* SHA-256("abc") */
	{
		uint8_t want[32];
		uint8_t got[32];
		from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
			 want, 32);
		rtc_sha256((const uint8_t *)"abc", 3, got);
		check("sha256", got, want, 32);
	}

	/* ChaCha20 block function, RFC 8439 2.3.2 */
	{
		uint8_t key[32], nonce[12], out[64], want[64];
		for (int i = 0; i < 32; i++) {
			key[i] = (uint8_t)i;
		}
		from_hex("000000090000004a00000000", nonce, 12);
		from_hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
			 "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
			 want, 64);
		rtc_chacha20_keystream(key, nonce, 1, out, 64);
		check("chacha20-block", out, want, 64);
	}

	/* Poly1305, RFC 8439 2.5.2 */
	{
		uint8_t key[32], tag[16], want[16];
		const char *msg = "Cryptographic Forum Research Group";
		from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
			 key, 32);
		from_hex("a8061dc1305136c6c22b8baf0c0127a9", want, 16);
		rtc_poly1305(key, (const uint8_t *)msg, strlen(msg), tag);
		check("poly1305", tag, want, 16);
	}

	/* AEAD, RFC 8439 2.8.2 */
	{
		uint8_t key[32], nonce[12], aad[12], tag[16], want[16];
		static const char plaintext[] = "Ladies and Gentlemen of the class "
						"of '99: If I could offer you "
						"only one tip for the future, "
						"sunscreen would be it.";
		uint8_t ct[sizeof(plaintext) - 1];
		uint8_t back[sizeof(plaintext) - 1];
		static const char want_ct_hex[] =
		    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
		    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
		    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
		    "3ff4def08e4b7a9de576d26586cec64b6116";
		from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
			 key, 32);
		from_hex("070000004041424344454647", nonce, 12);
		from_hex("50515253c0c1c2c3c4c5c6c7", aad, 12);
		from_hex("1ae10b594f09e26a7e902ecbd0600691", want, 16);

		rtc_aead_seal(key, nonce, aad, 12, (const uint8_t *)plaintext,
			      sizeof(plaintext) - 1, ct, tag);
		{
			uint8_t want_ct[sizeof(ct)];
			from_hex(want_ct_hex, want_ct, sizeof(ct));
			check("aead-ct", ct, want_ct, sizeof(ct));
		}
		check("aead-tag", tag, want, 16);

		memcpy(back, ct, sizeof(ct));
		if (rtc_aead_open(key, nonce, aad, 12, back, sizeof(back), tag) !=
		    0) {
			printf("FAIL aead-open-ok\n");
			g_fail = 1;
		} else {
			check("aead-open", back, (const uint8_t *)plaintext,
			      sizeof(back));
		}
		/* Corruption must be detected. */
		back[0] ^= 0x01;
		if (rtc_aead_open(key, nonce, aad, 12, back, sizeof(back),
				  tag) == 0) {
			printf("FAIL aead-open-reject\n");
			g_fail = 1;
		} else {
			printf("ok aead-open-reject\n");
		}
	}

	/* Framing edge cases: empty plaintext, empty aad, 1-byte in place. */
	{
		uint8_t key[32] = {0};
		uint8_t nonce[12] = {0};
		uint8_t aad[3] = {1, 2, 3};
		uint8_t t1[16], t2[16];
		uint8_t b1 = 'x';
		uint8_t b2 = 'x';
		uint8_t clear = 'x';

		memset(key, 0x5a, sizeof(key));
		memset(nonce, 0x11, sizeof(nonce));

		rtc_aead_seal(key, nonce, NULL, 0, NULL, 0, NULL, t1);
		rtc_aead_seal(key, nonce, NULL, 0, NULL, 0, NULL, t2);
		check("aead-empty-stable", t1, t2, 16);

		rtc_aead_seal(key, nonce, aad, 3, &b1, 1, &b1, t1);
		rtc_aead_seal(key, nonce, aad, 3, &b2, 1, &b2, t2);
		check("aead-inplace-deterministic", t1, t2, 16);

		if (rtc_aead_open(key, nonce, aad, 3, &b1, 1, t1) != 0) {
			printf("FAIL aead-1b-open\n");
			g_fail = 1;
		} else {
			check("aead-1b", &b1, &clear, 1);
		}
	}

	printf(g_fail ? "RESULT=FAIL\n" : "RESULT=OK\n");
	return g_fail ? 1 : 0;
}
