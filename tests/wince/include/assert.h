/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RTAA_WINCE_ASSERT_H
#define RTAA_WINCE_ASSERT_H
__declspec(noreturn) void rtaa_assert_fail(const char *expression, const char *file, int line);
/* Always active: the tests rely on the calls inside their assertions. */
#define assert(x) ((x) ? (void)0 : rtaa_assert_fail(#x, __FILE__, __LINE__))
#endif
