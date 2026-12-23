/* SPDX-License-Identifier: MIT */
/*
 * What the values of the SMC's battery keys mean, and what Windows is told of them
 * (SiliconNT docs/design/battery.md). The keys are those of findings/0251, 0283 and 0310.
 *
 * A key's type and size are taken from the key's information, never assumed: they differ
 * from one SMC firmware to another. A key the SMC does not have is a value of no type and
 * size 0; its number is KEY_UNKNOWN, and Windows is told that this one thing is not known.
 *
 * No calls into Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef BAT_KEYS_H
#define BAT_KEYS_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif
#include <poclass.h>

#include "../smc/smc_ioctl.h"

#define KEY_UNKNOWN (-MAXLONGLONG - 1)

/*
 * The value times scale, rounded down, of an integer, of an "ioft" (16 bits of fraction) or
 * of a "flt "; KEY_UNKNOWN when it is of no such type.
 */
LONGLONG key_number(const struct siliconnt_smc_value *value, LONG scale);

/* mWh of a charge in mAh: 3.8 V a cell. BATTERY_UNKNOWN_CAPACITY when either is unknown. */
ULONG bat_energy(LONGLONG mah, LONGLONG cells);

/*
 * Whether Windows has to be given the full capacity now in place of the one it has, both in
 * mWh: from 5% of difference on. Not when the present one is unknown.
 */
BOOLEAN bat_capacity_changed(ULONG given, ULONG now);

/* Whether an event of the SMC says that the battery, the power or the adapter changed. */
BOOLEAN bat_event(ULONG number);

/* What the status is worked out from; a number that is not known is KEY_UNKNOWN. */
struct bat_readings {
    LONGLONG percent;  /* BUIC: as macOS shows it */
    LONGLONG voltage;  /* B0AV: mV */
    LONGLONG power;    /* B0AP: mW, negative while the battery gives power */
    LONGLONG external; /* CHCE: not 0 with external power */
    LONGLONG charging; /* CHSC: not 0 while charging */
    LONGLONG critical; /* BCF0: not 0 when the charge is critical */
};

/* full is the capacity in mWh Windows was given, or BATTERY_UNKNOWN_CAPACITY. */
void bat_status(ULONG full, const struct bat_readings *r, BATTERY_STATUS *status);

/*
 * The seconds left, or BATTERY_UNKNOWN_TIME: from B0TE, which is in minutes, or from the
 * capacity in mWh and the rate Windows asks about, in mW and negative for a discharge.
 */
ULONG bat_time(LONGLONG minutes);
ULONG bat_time_at(ULONG capacity, LONG rate);

/* TG0B times 10, in tenths of a degree Celsius, as tenths of a kelvin. */
ULONG bat_temperature(LONGLONG tenths);

/* BMDT, "330208" for 2025-02-08: the year counts from 1992. FALSE when it is no date. */
BOOLEAN bat_date(const struct siliconnt_smc_value *bmdt, BATTERY_MANUFACTURE_DATE *date);

/* A string for Windows: always ends in a NUL, and is cut off when it is too long. */
#define BAT_TEXT_CHARS (MAX_BATTERY_STRING_SIZE / sizeof(WCHAR))

/* Appends the value's characters, up to the first NUL. */
void bat_text(const struct siliconnt_smc_value *value, WCHAR text[BAT_TEXT_CHARS]);

/* The maker's code: the third of the strings in BMDA. */
void bat_maker(const struct siliconnt_smc_value *bmda, WCHAR text[BAT_TEXT_CHARS]);

#endif
