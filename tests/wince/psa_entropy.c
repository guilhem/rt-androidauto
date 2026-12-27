/* SPDX-License-Identifier: GPL-3.0-only
 * PSA initialisation must fail while the platform entropy callback fails, and
 * must work once the callback works again. */
#include <assert.h>
#include <psa/crypto.h>
#include <stdio.h>

extern int rtaa_test_entropy_fails, rtaa_test_entropy_calls; /* crt.c */

int main(void)
{
    unsigned char random[32];
    rtaa_test_entropy_fails = 1;
    assert(psa_crypto_init() == PSA_ERROR_INSUFFICIENT_ENTROPY);
    assert(rtaa_test_entropy_calls > 0);
    assert(psa_generate_random(random, sizeof(random)) != PSA_SUCCESS);

    rtaa_test_entropy_fails = 0;
    assert(psa_crypto_init() == PSA_SUCCESS);
    assert(psa_generate_random(random, sizeof(random)) == PSA_SUCCESS);
    mbedtls_psa_crypto_free();
    printf("PSA entropy failure: PASS\n");
    return 0;
}
