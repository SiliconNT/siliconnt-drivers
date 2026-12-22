/* SPDX-License-Identifier: MIT */
/*
 * Host test of the battery keys' values, of what Windows is told (keys.c) and of when a
 * charger is too weak (charger.c). Built and run by ../../test.ps1. The values are the M4's
 * (SiliconNT findings/0251), and the older types of findings/0310.
 */

#include "../charger.h"

#include <stdio.h>
#include <wchar.h>

static int g_failures;

#define CHECK(cond) \
    ((cond) ? (void)0 : (void)(g_failures++, printf("    FAIL line %d: %s\n", __LINE__, #cond)))

static LONGLONG number(ULONG type, UCHAR size, ULONGLONG raw, LONG scale)
{
    struct siliconnt_smc_value v = {{type, size, 0x84}, {0}};

    memcpy(v.data, &raw, size);
    return key_number(&v, scale);
}

static void test_numbers(void)
{
    CHECK(number('ui16', 2, 12572, 1) == 12572);
    CHECK(number('ui32', 4, 1, 1) == 1 && number('hex_', 1, 0, 1) == 0); /* both BCF0 */
    CHECK(number('si32', 4, (ULONG)-6286, 1) == -6286);
    CHECK(number('si16', 2, (USHORT)-6286, 1) == -6286); /* B0AP of macOS 11.3 */
    CHECK(bat_temperature(number('ioft', 8, 0x1e3333, 10)) == 3033);
    CHECK(number('flt ', 4, 0x41f20000, 10) == 302 && number('flt ', 4, 0, 10) == 0);
    CHECK(number('ch8*', 7, 0, 1) == KEY_UNKNOWN);
    CHECK(number(0, 0, 0, 1) == KEY_UNKNOWN); /* no such key */
}

static void test_status(void)
{
    struct bat_readings r = {85, 12572, 6286, 1, 1, 0};
    ULONG full = bat_energy(5437, 3);
    BATTERY_STATUS s;

    for (r.percent = 0; r.percent <= 100; r.percent++) {
        bat_status(full, &r, &s);
        CHECK(s.Capacity * 100ull / full == (ULONGLONG)r.percent);
    }
    CHECK(full == 61981 && bat_energy(5437, KEY_UNKNOWN) == BATTERY_UNKNOWN_CAPACITY);
    CHECK(s.Voltage == 12572 && s.Rate == 6286);
    CHECK(s.PowerState == (BATTERY_POWER_ON_LINE | BATTERY_CHARGING));
    r.power = -500; /* a weak charger */
    bat_status(full, &r, &s);
    CHECK(s.PowerState == (BATTERY_POWER_ON_LINE | BATTERY_DISCHARGING) && s.Rate == -500);
    r = (struct bat_readings){KEY_UNKNOWN, KEY_UNKNOWN, KEY_UNKNOWN, 0, 0, 1};
    bat_status(full, &r, &s);
    CHECK(s.PowerState == (BATTERY_DISCHARGING | BATTERY_CRITICAL));
    CHECK(s.Capacity == BATTERY_UNKNOWN_CAPACITY && s.Voltage == BATTERY_UNKNOWN_VOLTAGE);
    CHECK(s.Rate == (LONG)BATTERY_UNKNOWN_RATE);
    CHECK(bat_time(0xffff) == BATTERY_UNKNOWN_TIME && bat_time(90) == 5400);
    CHECK(bat_time_at(50000, -10000) == 18000 && bat_time_at(50000, 1) == BATTERY_UNKNOWN_TIME);
}

static void test_strings(void)
{
    struct siliconnt_smc_value model = {{'ch8*', 32, 0x84}, "bq40z651"};
    struct siliconnt_smc_value date = {{'ch8*', 7, 0x84}, "330208"}, none = {0};
    struct siliconnt_smc_value maker = {
        {'ch8*', 32, 0x84}, "\0\0\0\0\x0b\0\1\0\x6d\x1b\0\0\4" "2714\3" "00A\3" "COS"};
    WCHAR text[BAT_TEXT_CHARS] = L"F5";
    BATTERY_MANUFACTURE_DATE d;

    bat_text(&none, text);
    bat_text(&model, text);
    CHECK(!wcscmp(text, L"F5bq40z651"));
    text[0] = 0;
    bat_maker(&maker, text);
    CHECK(!wcscmp(text, L"COS"));
    CHECK(bat_date(&date, &d) && d.Year == 2025 && d.Month == 2 && d.Day == 8);
    CHECK(!bat_date(&none, &d));
}

static void test_changes(void)
{
    CHECK(!bat_capacity_changed(60000, 60000) && !bat_capacity_changed(60000, 60599));
    CHECK(bat_capacity_changed(60000, 60600) && bat_capacity_changed(60000, 59400));
    CHECK(!bat_capacity_changed(60000, BATTERY_UNKNOWN_CAPACITY));
    CHECK(bat_event(0x71010000) && bat_event(0x710b0001));
    CHECK(!bat_event(0x71040000) && !bat_event(0x70010000));
}

static void test_charger(void)
{
    struct charger c = {0};
    struct charger_readings r = {1, 3, 1, 5000, FALSE};

    /* by its tier, 60 s after it is plugged in, and until it is pulled out */
    CHECK(charger_update(&c, &r, 1000) == CHARGER_ENOUGH);
    CHECK(charger_update(&c, &r, 1059) == CHARGER_ENOUGH);
    CHECK(charger_update(&c, &r, 1060) == CHARGER_WEAK);
    r.tier = 2;
    CHECK(charger_update(&c, &r, 1100) == CHARGER_WEAK);
    r.at_limit = TRUE;
    CHECK(charger_update(&c, &r, 1101) == CHARGER_ENOUGH);
    r.at_limit = FALSE;
    r.external = 0;
    CHECK(charger_update(&c, &r, 1102) == CHARGER_NONE);

    /* without a tier: by 60 s in a row of the battery giving power */
    r = (struct charger_readings){1, 3, KEY_UNKNOWN, -500, FALSE};
    CHECK(charger_update(&c, &r, 2000) == CHARGER_ENOUGH);
    r.power = 500;
    CHECK(charger_update(&c, &r, 2030) == CHARGER_ENOUGH);
    r.power = -500;
    CHECK(charger_update(&c, &r, 2040) == CHARGER_ENOUGH);
    CHECK(charger_update(&c, &r, 2099) == CHARGER_ENOUGH);
    CHECK(charger_update(&c, &r, 2100) == CHARGER_WEAK);
    r.port = 2; /* another charger */
    CHECK(charger_update(&c, &r, 2101) == CHARGER_ENOUGH);
}

int main(void)
{
    test_numbers();
    test_status();
    test_strings();
    test_changes();
    test_charger();
    printf("battery host test: %s\n", g_failures ? "FAILED" : "passed");
    return g_failures ? 1 : 0;
}
