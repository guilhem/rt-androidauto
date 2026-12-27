/* SPDX-License-Identifier: GPL-3.0-only
 * The clock is fixed so certificate checks give the same result on every run. */
#ifndef RTAA_WINCE_TIME_H
#define RTAA_WINCE_TIME_H
typedef long long time_t;
struct tm
{
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};
time_t time(time_t *out); /* always 2026-01-01T00:00:00Z */
#endif
