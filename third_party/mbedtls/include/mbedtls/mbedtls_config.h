/*
 * Trimmed Mbed TLS configuration for the LRTP loader.
 *
 * Only AES-GCM is needed. AES-NI is used on x86 and the ARMv8-A Crypto
 * Extensions are used on aarch64; everything else stays disabled.
 */
#ifndef MBEDTLS_CONFIG_H
#define MBEDTLS_CONFIG_H

#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_AESNI_C
#define MBEDTLS_AESCE_C

#endif
