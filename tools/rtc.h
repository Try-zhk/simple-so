/*
 * rtc.h - small, dependency-free primitives used by the stage-3 container.
 *
 * Contents: SHA-256, ChaCha20 (IETF 96-bit nonce), Poly1305 and the
 * ChaCha20-Poly1305 AEAD from RFC 8439. Everything here is allocation-free,
 * in-place friendly and constant-time with respect to key material (the
 * Poly1305 tag compare is branchless too, see rtc_tag_eq()).
 */
#ifndef RTC_H
#define RTC_H

#include <stddef.h>
#include <stdint.h>

#define RTC_KEY_LEN 32
#define RTC_NONCE_LEN 12
#define RTC_TAG_LEN 16

/* --- SHA-256 ----------------------------------------------------------- */
void rtc_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void rtc_sha256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
		  uint8_t out[32]);
void rtc_sha256_3(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
		  const uint8_t *c, size_t clen, uint8_t out[32]);

/* --- ChaCha20 ---------------------------------------------------------- */
/* XORs len bytes of buf with the ChaCha20 keystream starting at `counter`. */
void rtc_chacha20_xor(const uint8_t key[RTC_KEY_LEN],
		      const uint8_t nonce[RTC_NONCE_LEN], uint32_t counter,
		      uint8_t *buf, size_t len);
/* Raw keystream, same parameters, for key-derivation style uses. */
void rtc_chacha20_keystream(const uint8_t key[RTC_KEY_LEN],
			    const uint8_t nonce[RTC_NONCE_LEN], uint32_t counter,
			    uint8_t *out, size_t len);

/* --- Poly1305 ---------------------------------------------------------- */
void rtc_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len,
		  uint8_t tag[RTC_TAG_LEN]);

/* --- AEAD (RFC 8439, pad16 framing) ------------------------------------ */
/* out must hold msglen bytes; tag is written separately. ct may alias pt. */
void rtc_aead_seal(const uint8_t key[RTC_KEY_LEN],
		   const uint8_t nonce[RTC_NONCE_LEN], const uint8_t *aad,
		   size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *ct,
		   uint8_t tag[RTC_TAG_LEN]);
/* Decrypts pt_len bytes in place, then verifies the tag. Returns 0 on
 * success. On failure buf already holds unauthenticated plaintext, so the
 * caller must scrub it before returning. */
int rtc_aead_open(const uint8_t key[RTC_KEY_LEN],
		  const uint8_t nonce[RTC_NONCE_LEN], const uint8_t *aad,
		  size_t aad_len, uint8_t *buf, size_t len,
		  const uint8_t tag[RTC_TAG_LEN]);

/* Branchless 16-byte compare: returns 1 on equality, 0 otherwise. */
int rtc_tag_eq(const uint8_t *a, const uint8_t *b);

#endif /* RTC_H */
