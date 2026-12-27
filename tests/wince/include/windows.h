/* SPDX-License-Identifier: GPL-3.0-only
 * Test shim, not a Windows CE header: TF-PSA-Crypto platform_util.c includes
 * <windows.h> on Windows targets and uses only SecureZeroMemory. */
#ifndef RTAA_WINCE_WINDOWS_H
#define RTAA_WINCE_WINDOWS_H
#include <stddef.h>
static inline void SecureZeroMemory(void *pointer, size_t size)
{
    volatile unsigned char *p = pointer;
    while (size--)
        *p++ = 0;
}
#endif
