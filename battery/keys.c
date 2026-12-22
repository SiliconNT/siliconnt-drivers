/* SPDX-License-Identifier: MIT */
/* What the battery keys' values mean, and what Windows is told of them; see keys.h. */

#include "keys.h"

/* An IEEE 754 single, by its bits: no floating point in the kernel. */
static LONGLONG float_number(ULONG bits, LONG scale)
{
    LONG shift = (LONG)(bits >> 23 & 0xff) - 150; /* the mantissa is an integer of 24 bits */
    LONGLONG number = (LONGLONG)(bits & 0x7fffff | 0x800000) * scale;

    if (shift < -63) /* 0 is here too */
        return 0;
    if (bits >> 31)
        number = -number;
    return shift < 0 ? number >> -shift : number << shift;
}

LONGLONG key_number(const struct siliconnt_smc_value *value, LONG scale)
{
    ULONG bits = value->info.size * 8u;
    ULONGLONG raw = 0;

    if (bits == 0 || bits > 64)
        return KEY_UNKNOWN;
    for (ULONG i = 0; i < value->info.size; i++)
        raw |= (ULONGLONG)value->data[i] << (8 * i);

    switch (value->info.type) {
    case 'ui8 ':
    case 'ui16':
    case 'ui32':
    case 'ui64':
    case 'hex_':
    case 'flag':
        return (LONGLONG)raw * scale;
    case 'si8 ':
    case 'si16':
    case 'si32':
    case 'si64':
        return ((LONGLONG)(raw << (64 - bits)) >> (64 - bits)) * scale;
    case 'ioft':
        return (LONGLONG)raw * scale >> 16;
    case 'flt ':
        return float_number((ULONG)raw, scale);
    default:
        return KEY_UNKNOWN;
    }
}

ULONG bat_energy(LONGLONG mah, LONGLONG cells)
{
    if (mah == KEY_UNKNOWN || cells == KEY_UNKNOWN)
        return BATTERY_UNKNOWN_CAPACITY;
    return (ULONG)(mah * cells * 38 / 10);
}

BOOLEAN bat_capacity_changed(ULONG given, ULONG now)
{
    ULONGLONG difference = now > given ? now - given : given - now;

    return now != BATTERY_UNKNOWN_CAPACITY && difference * 100 >= given;
}

BOOLEAN bat_event(ULONG number)
{
    if (number >> 24 != 0x71) /* power */
        return FALSE;
    switch (number >> 16 & 0xff) {
    case 1:   /* external power */
    case 2:   /* the battery's state */
    case 3:   /* the charger's state */
    case 6:   /* the adapter's information */
    case 0xb: /* an accessory's information */
        return TRUE;
    default:
        return FALSE;
    }
}

void bat_status(ULONG full, const struct bat_readings *r, BATTERY_STATUS *status)
{
    /* rounded up: Windows divides by the full capacity again, and has to get percent back */
    status->Capacity = full == BATTERY_UNKNOWN_CAPACITY || r->percent == KEY_UNKNOWN
                           ? BATTERY_UNKNOWN_CAPACITY
                           : (ULONG)((full * r->percent + 99) / 100);
    status->Voltage = r->voltage == KEY_UNKNOWN ? BATTERY_UNKNOWN_VOLTAGE : (ULONG)r->voltage;
    status->Rate = r->power == KEY_UNKNOWN ? (LONG)BATTERY_UNKNOWN_RATE : (LONG)r->power;

    status->PowerState = 0;
    if (r->external != KEY_UNKNOWN && r->external != 0)
        status->PowerState |= BATTERY_POWER_ON_LINE;
    /* a charger too weak for the load: CHSC stays set while the battery gives power */
    if (r->external == 0 || (r->power != KEY_UNKNOWN && r->power < 0))
        status->PowerState |= BATTERY_DISCHARGING;
    else if (r->charging != KEY_UNKNOWN && r->charging != 0)
        status->PowerState |= BATTERY_CHARGING;
    if (r->critical != KEY_UNKNOWN && r->critical != 0)
        status->PowerState |= BATTERY_CRITICAL;
}

ULONG bat_time(LONGLONG minutes)
{
    return minutes == KEY_UNKNOWN || minutes == 0xffff ? BATTERY_UNKNOWN_TIME
                                                       : (ULONG)(minutes * 60);
}

ULONG bat_time_at(ULONG capacity, LONG rate)
{
    if (capacity == BATTERY_UNKNOWN_CAPACITY || rate >= 0)
        return BATTERY_UNKNOWN_TIME;
    return (ULONG)(capacity * 3600ll / -(LONGLONG)rate);
}

ULONG bat_temperature(LONGLONG tenths)
{
    return (ULONG)(tenths + 2732);
}

BOOLEAN bat_date(const struct siliconnt_smc_value *bmdt, BATTERY_MANUFACTURE_DATE *date)
{
    const UCHAR *d = bmdt->data;

    if (bmdt->info.size < 6)
        return FALSE;
    for (int i = 0; i < 6; i++)
        if (d[i] < '0' || d[i] > '9')
            return FALSE;
    date->Year = (USHORT)(1992 + (d[0] - '0') * 10 + d[1] - '0');
    date->Month = (UCHAR)((d[2] - '0') * 10 + d[3] - '0');
    date->Day = (UCHAR)((d[4] - '0') * 10 + d[5] - '0');
    return TRUE;
}

static void append(WCHAR text[BAT_TEXT_CHARS], const UCHAR *chars, ULONG count)
{
    ULONG n = 0;

    while (text[n])
        n++;
    for (ULONG i = 0; i < count && chars[i] && n < BAT_TEXT_CHARS - 1; i++)
        text[n++] = chars[i];
    text[n] = 0;
}

void bat_text(const struct siliconnt_smc_value *value, WCHAR text[BAT_TEXT_CHARS])
{
    append(text, value->data, value->info.size);
}

void bat_maker(const struct siliconnt_smc_value *bmda, WCHAR text[BAT_TEXT_CHARS])
{
    ULONG size = bmda->info.size, at = 12;

    /* each string is its length in one byte, then its characters */
    for (int i = 0; i < 2 && at < size; i++)
        at += 1u + bmda->data[at];
    if (at < size && bmda->data[at] < size - at)
        append(text, &bmda->data[at + 1], bmda->data[at]);
}
