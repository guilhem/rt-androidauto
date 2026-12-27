/* SPDX-License-Identifier: GPL-3.0-only
 * Test build only: the portable client profile plus what the simulated phone
 * (TLS server) needs. The entropy source is synthetic. Never ship this. */
#ifndef RTAA_WINCE_MBEDTLS_H
#define RTAA_WINCE_MBEDTLS_H
#define MBEDTLS_PLATFORM_C /* required by mbedTLS on Windows targets */
/* Check certificate dates against the fixed test clock of crt.c. */
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_PLATFORM_GMTIME_R_ALT
#define MBEDTLS_PLATFORM_MS_TIME_ALT /* 3.x only */
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT
#include "rtaa_mbedtls.h"
#endif
