/*
 * Ed448 public-key support backed by tf_ed448.
 *
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */
#ifndef MBEDTLS_ED448_H
#define MBEDTLS_ED448_H

#include "mbedtls/build_info.h"
#include "mbedtls/private_access.h"

#include <stddef.h>
#include <stdint.h>

#define MBEDTLS_ED448_PRIVATE_KEY_SIZE 57
#define MBEDTLS_ED448_PUBLIC_KEY_SIZE 57
#define MBEDTLS_ED448_SIGNATURE_SIZE 114

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mbedtls_ed448_context {
    unsigned char MBEDTLS_PRIVATE(private_seed)[MBEDTLS_ED448_PRIVATE_KEY_SIZE];
    unsigned char MBEDTLS_PRIVATE(public_key)[MBEDTLS_ED448_PUBLIC_KEY_SIZE];
    unsigned char MBEDTLS_PRIVATE(has_private);
    unsigned char MBEDTLS_PRIVATE(has_public);
} mbedtls_ed448_context;

void mbedtls_ed448_init(mbedtls_ed448_context *ctx);
void mbedtls_ed448_free(mbedtls_ed448_context *ctx);
int mbedtls_ed448_import_public(mbedtls_ed448_context *ctx,
                                const unsigned char *public_key,
                                size_t public_key_len);
int mbedtls_ed448_import_private(mbedtls_ed448_context *ctx,
                                 const unsigned char *private_seed,
                                 size_t private_seed_len);
int mbedtls_ed448_gen_key(mbedtls_ed448_context *ctx,
                          int (*f_rng)(void *, unsigned char *, size_t),
                          void *p_rng);

#ifdef __cplusplus
}
#endif

#endif
