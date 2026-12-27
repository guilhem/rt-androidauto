/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RTAA_WINCE_STDLIB_H
#define RTAA_WINCE_STDLIB_H
#include <stddef.h>
void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void free(void *pointer);
__declspec(noreturn) void abort(void);
#endif
