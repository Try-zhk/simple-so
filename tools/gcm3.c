/*
 * gcm3.c - AES-256-GCM for the stage-3 container (outer layer).
 *
 *   gcm3 enc <in> <out> <key32> <nonce12> <aad>
 *   gcm3 dec <in> <out> <key32> <nonce12> <aad>
 *
 * `enc` writes ciphertext||tag; `dec` expects the same framing and fails if the
 * tag does not verify. The packer uses this so the first layer is produced by
 * the same code that will later open it (mbedtls), not by a Python imitation.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/gcm.h>

static unsigned char *slurp(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	long end;
	unsigned char *buf;

	if (f == NULL) {
		perror(path);
		return NULL;
	}
	if (fseek(f, 0, SEEK_END) != 0) {
		perror("fseek");
		fclose(f);
		return NULL;
	}
	end = ftell(f);
	if (end < 0 || fseek(f, 0, SEEK_SET) != 0) {
		perror("ftell");
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)end == 0 ? 1 : (size_t)end);
	if (buf == NULL) {
		fclose(f);
		return NULL;
	}
	if (fread(buf, 1, (size_t)end, f) != (size_t)end) {
		perror("fread");
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*len = (size_t)end;
	return buf;
}

static int spill(const char *path, const unsigned char *buf, size_t len)
{
	FILE *f = fopen(path, "wb");
	if (f == NULL) {
		perror(path);
		return -1;
	}
	if (len != 0 && fwrite(buf, 1, len, f) != len) {
		perror("fwrite");
		fclose(f);
		return -1;
	}
	return fclose(f) == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
	size_t in_len = 0, key_len = 0, nonce_len = 0, aad_len = 0;
	unsigned char *in = NULL, *key = NULL, *nonce = NULL, *aad = NULL;
	unsigned char *out = NULL;
	mbedtls_gcm_context gcm;
	int rc = 2;
	int enc;

	if (argc != 7) {
		fprintf(stderr,
			"usage: %s enc|dec <in> <out> <key32> <nonce12> <aad>\n",
			argv[0]);
		return 2;
	}
	enc = strcmp(argv[1], "enc") == 0;
	if (!enc && strcmp(argv[1], "dec") != 0) {
		fprintf(stderr, "mode must be enc or dec\n");
		return 2;
	}

	in = slurp(argv[2], &in_len);
	key = slurp(argv[4], &key_len);
	nonce = slurp(argv[5], &nonce_len);
	aad = slurp(argv[6], &aad_len);
	if (in == NULL || key == NULL || nonce == NULL || aad == NULL) {
		goto done;
	}
	if (key_len != 32 || nonce_len != 12) {
		fprintf(stderr, "bad key/nonce length\n");
		goto done;
	}
	if (enc) {
		if (in_len > (size_t)-1 - 16) {
			goto done;
		}
		out = malloc(in_len + 16);
	} else {
		if (in_len < 16) {
			fprintf(stderr, "input too short\n");
			goto done;
		}
		out = malloc(in_len - 16);
	}
	if (out == NULL) {
		goto done;
	}

	mbedtls_gcm_init(&gcm);
	if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) != 0) {
		fprintf(stderr, "setkey failed\n");
		mbedtls_gcm_free(&gcm);
		goto done;
	}

	if (enc) {
		int r = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, in_len,
						  nonce, 12, aad, aad_len, in,
						  out, 16, out + in_len);
		if (r != 0) {
			fprintf(stderr, "gcm encrypt failed\n");
			mbedtls_gcm_free(&gcm);
			goto done;
		}
		mbedtls_gcm_free(&gcm);
		if (spill(argv[3], out, in_len + 16) != 0) {
			goto done;
		}
		rc = 0;
	} else {
		int r = mbedtls_gcm_auth_decrypt(&gcm, in_len - 16, nonce, 12,
						 aad, aad_len, in + in_len - 16,
						 16, in, out);
		mbedtls_gcm_free(&gcm);
		if (r != 0) {
			fprintf(stderr, "gcm authentication failed\n");
			goto done;
		}
		if (spill(argv[3], out, in_len - 16) != 0) {
			goto done;
		}
		rc = 0;
	}

done:
	free(in);
	free(key);
	free(nonce);
	free(aad);
	if (out != NULL) {
		/* Never leave plaintext behind in a freed page if we can help it. */
		memset(out, 0, in_len + 16);
		free(out);
	}
	return rc;
}
