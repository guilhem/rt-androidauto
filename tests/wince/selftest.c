/* SPDX-License-Identifier: GPL-3.0-only
 * Checks the test runtime itself before it is trusted to judge the SDK. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The volatile operands force a run-time call; the expected value is folded. */
#define CHECK_OP(type, a, op, b)                    \
    do                                              \
    {                                               \
        volatile type x = (a), y = (b);             \
        assert((x op y) == ((type)(a)op(type)(b))); \
    } while (0)

int main(void)
{
    CHECK_OP(uint64_t, 0xfedcba9876543210ULL, /, 0x123456789ULL);
    CHECK_OP(uint64_t, 0xfedcba9876543210ULL, %, 0x123456789ULL);
    CHECK_OP(uint64_t, 0xffffffffffffffffULL, /, 0x8000000000000001ULL);
    CHECK_OP(uint64_t, 0xffffffffffffffffULL, %, 0x8000000000000001ULL);
    CHECK_OP(int64_t, -1000000000007LL, /, 1000);
    CHECK_OP(int64_t, -1000000000007LL, %, 1000);
    CHECK_OP(int64_t, 1000000000007LL, /, -1000);

    char text[64];
    assert(snprintf(text, sizeof(text), "%02d|%04d|%08x|%X", 7, -5, 0x1fu, 0xabu) == 19);
    assert(!strcmp(text, "07|-005|0000001f|AB"));
    snprintf(text, sizeof(text), "%zu|%s|%c|%.*s|%%|%llu|%ld", (size_t)42, "ab", 'c', 2, "xyz",
             18446744073709551615ULL, -3L);
    assert(!strcmp(text, "42|ab|c|xy|%|18446744073709551615|-3"));
    assert(snprintf(text, 4, "%s", "abcdef") == 6 && !strcmp(text, "abc"));

    unsigned char *zeroed = calloc(1000, 4);
    assert(zeroed && !zeroed[0] && !zeroed[3999]);
    free(zeroed);
    assert(!calloc((size_t)-1, 2));

    FILE *file = fopen("tests/data/discovery-main.hex", "r");
    unsigned byte;
    size_t count = 0;
    assert(file);
    while (fscanf(file, "%2x", &byte) == 1)
        ++count;
    assert(count && feof(file));
    fclose(file);
    printf("runtime selftest: PASS\n");
    return 0;
}
