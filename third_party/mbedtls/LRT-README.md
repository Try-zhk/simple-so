# Trimmed Mbed TLS

Source: https://github.com/Mbed-TLS/mbedtls/tree/v3.6.2
Commit: 107ea89daaefb9867ea9121002fbbdf926780e98
License: Apache-2.0 (see `LICENSE`)

Only the headers and the following library sources are vendored:

- `aes.c`
- `aesni.c`
- `aesce.c`
- `gcm.c`
- `constant_time.c`
- `platform_util.c`
- `block_cipher.c`

`block_cipher.c` is the internal block-cipher wrapper selected automatically
by Mbed TLS when `MBEDTLS_GCM_C` is enabled without `MBEDTLS_CIPHER_C`.

The build uses `include/mbedtls/mbedtls_config.h` with only `MBEDTLS_AES_C`,
`MBEDTLS_GCM_C`, `MBEDTLS_AESNI_C`, and `MBEDTLS_AESCE_C` enabled. `aesni`
is selected on x86 and `aesce` on aarch64; other targets fall back to the
software AES path.
