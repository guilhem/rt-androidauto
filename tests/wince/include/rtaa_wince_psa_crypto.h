/* SPDX-License-Identifier: GPL-3.0-only
 * Test build only: the product crypto profile with the clock functions taken
 * from crt.c, where the time is fixed. */
#ifndef RTAA_WINCE_PSA_CRYPTO_H
#define RTAA_WINCE_PSA_CRYPTO_H
#include "rtaa_psa_crypto.h"
/* Check certificate dates against the fixed test clock of crt.c. */
#define MBEDTLS_PLATFORM_GMTIME_R_ALT
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#endif
