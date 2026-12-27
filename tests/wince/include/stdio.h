/* SPDX-License-Identifier: GPL-3.0-only
 * Read-only in-memory fixtures and diagnostics through OutputDebugStringW. */
#ifndef RTAA_WINCE_STDIO_H
#define RTAA_WINCE_STDIO_H
#include <stdarg.h>
#include <stddef.h>
typedef struct rtaa_file FILE;
#define EOF    (-1)
#define stdout ((FILE *)0)
#define stderr ((FILE *)0)
FILE *fopen(const char *path, const char *mode);
size_t fread(void *buffer, size_t size, size_t count, FILE *file);
int fscanf(FILE *file, const char *format, ...); /* "%2x" only */
int feof(FILE *file);
int ferror(FILE *file);
int fclose(FILE *file);
int vsnprintf(char *out, size_t size, const char *format, va_list ap);
int snprintf(char *out, size_t size, const char *format, ...);
int printf(const char *format, ...);
int puts(const char *text);
int fprintf(FILE *file, const char *format, ...);
#endif
