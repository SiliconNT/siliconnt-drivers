/* SPDX-License-Identifier: MIT */
/*
 * The battery's information and status, read from the SMC's keys each time Windows asks, and
 * the charger's (SiliconNT docs/design/battery.md; what the values mean is in keys.c, when a
 * charger is too weak in charger.c). A key the SMC does not have leaves that one thing
 * unknown. When the SMC does not answer, the question fails.
 */

#include "battery.h"

/* A key the SMC does not have: success, and a value of no type and size 0. */
static NTSTATUS read_value(PBAT_DEVICE d, ULONG key, struct siliconnt_smc_value *value)
{
    NTSTATUS status = smc_client_read(d->smc, key, value);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        bat_log_add(BAT_LC_KEYS_MISSING, 1);
        RtlZeroMemory(value, sizeof(*value));
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        bat_log_add(BAT_LC_READS_FAILED, 1);
        bat_log("reading %c%c%c%c: %08x", (char)(key >> 24), (char)(key >> 16), (char)(key >> 8),
                (char)key, status);
    }
    return status;
}

struct number_key {
    ULONG key;
    LONGLONG *number;
};

static NTSTATUS read_numbers(PBAT_DEVICE d, const struct number_key *keys, ULONG count)
{
    struct siliconnt_smc_value value;
    NTSTATUS status = STATUS_SUCCESS;

    for (ULONG i = 0; i < count && NT_SUCCESS(status); i++) {
        status = read_value(d, keys[i].key, &value);
        if (NT_SUCCESS(status))
            *keys[i].number = key_number(&value, 1);
    }
    return status;
}

static NTSTATUS read_full_capacity(PBAT_DEVICE d, ULONG *full)
{
    LONGLONG charge, cells;
    const struct number_key keys[] = {{'B0FC', &charge}, {'BNCB', &cells}};
    NTSTATUS status = read_numbers(d, keys, ARRAYSIZE(keys));

    if (NT_SUCCESS(status))
        *full = bat_energy(charge, cells);
    return status;
}

/*
 * Reads the full capacity again. From 5% of difference on, the new one and a new tag take the
 * place of the old ones, and Windows is notified: it then asks for everything again.
 */
static NTSTATUS update_capacity_and_tag(PBAT_DEVICE d)
{
    ULONG full;
    NTSTATUS status;

    WdfWaitLockAcquire(d->capacity_lock, NULL);
    status = read_full_capacity(d, &full);
    if (NT_SUCCESS(status) && d->full_capacity == 0) {
        d->full_capacity = full; /* the first one goes with the first tag */
    } else if (NT_SUCCESS(status) && bat_capacity_changed(d->full_capacity, full)) {
        d->tag++;
        bat_log("full capacity %u mWh, was %u: tag %u", full, d->full_capacity, d->tag);
        d->full_capacity = full;
        BatteryClassStatusNotify(d->class_handle);
    }
    bat_log_set(BAT_LC_TAG, (long)d->tag);
    WdfWaitLockRelease(d->capacity_lock);
    return status;
}

/* STATUS_NO_SUCH_DEVICE when the tag is not, or no longer, the battery's. */
static NTSTATUS get_capacity_of_tag(PBAT_DEVICE d, ULONG tag, ULONG *full)
{
    NTSTATUS status;

    WdfWaitLockAcquire(d->capacity_lock, NULL);
    status = tag == d->tag ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
    *full = d->full_capacity;
    WdfWaitLockRelease(d->capacity_lock);
    return status;
}

/* --------------------------------------------------------------------------------- */
/* Status                                                                             */

static NTSTATUS read_status(PBAT_DEVICE d, ULONG full, BATTERY_STATUS *battery)
{
    struct bat_readings r;
    const struct number_key keys[] = {
        {'BUIC', &r.percent},  {'B0AV', &r.voltage},  {'B0AP', &r.power},
        {'CHCE', &r.external}, {'CHSC', &r.charging}, {'BCF0', &r.critical},
    };
    NTSTATUS status = read_numbers(d, keys, ARRAYSIZE(keys));

    if (NT_SUCCESS(status))
        bat_status(full, &r, battery);
    return status;
}

_Use_decl_annotations_
NTSTATUS bat_query_status(PVOID context, ULONG tag, PBATTERY_STATUS battery)
{
    PBAT_DEVICE d = context;
    ULONG full;
    NTSTATUS status;

    bat_log_add(BAT_LC_STATUS_QUERIES, 1);
    status = update_capacity_and_tag(d); /* the tag Windows asks with may end here */
    if (!NT_SUCCESS(status))
        return status;
    status = get_capacity_of_tag(d, tag, &full);
    if (NT_SUCCESS(status))
        status = read_status(d, full, battery);
    if (!NT_SUCCESS(status))
        return status;
    bat_log_set(BAT_LC_POWER_STATE, (long)battery->PowerState);
    if (InterlockedExchange(&d->power_state, (LONG)battery->PowerState) !=
        (LONG)battery->PowerState)
        bat_log("power state 0x%x: %u mWh, %d mW, %u mV", battery->PowerState, battery->Capacity,
                battery->Rate, battery->Voltage);
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------------------------- */
/* Information                                                                        */

static NTSTATUS read_information(PBAT_DEVICE d, ULONG full, BATTERY_INFORMATION *info)
{
    LONGLONG design, cells, cycles;
    const struct number_key keys[] = {{'B0DC', &design}, {'BNCB', &cells}, {'B0CT', &cycles}};
    NTSTATUS status = read_numbers(d, keys, ARRAYSIZE(keys));

    if (!NT_SUCCESS(status))
        return status;
    info->Capabilities = BATTERY_SYSTEM_BATTERY;
    info->Technology = 1; /* rechargeable */
    RtlCopyMemory(info->Chemistry, "LION", sizeof(info->Chemistry));
    info->DesignedCapacity = bat_energy(design, cells);
    info->FullChargedCapacity = full;
    info->CycleCount = cycles == KEY_UNKNOWN ? 0 : (ULONG)cycles;
    return STATUS_SUCCESS;
}

/* rate is the discharge Windows asks about, or 0 for the present one. */
static NTSTATUS read_time(PBAT_DEVICE d, ULONG full, LONG rate, ULONG *seconds)
{
    BATTERY_STATUS battery;
    LONGLONG minutes;
    const struct number_key key = {'B0TE', &minutes};
    NTSTATUS status;

    if (rate == 0) {
        status = read_numbers(d, &key, 1);
        if (NT_SUCCESS(status))
            *seconds = bat_time(minutes);
        return status;
    }
    status = read_status(d, full, &battery);
    if (NT_SUCCESS(status))
        *seconds = bat_time_at(battery.Capacity, rate);
    return status;
}

/* Appends what add() takes from the key; size is the text's in bytes, 0 for an empty one. */
static NTSTATUS read_text(PBAT_DEVICE d, ULONG key,
                          void (*add)(const struct siliconnt_smc_value *value, WCHAR *text),
                          WCHAR text[BAT_TEXT_CHARS], ULONG *size)
{
    struct siliconnt_smc_value value;
    NTSTATUS status = read_value(d, key, &value);

    if (!NT_SUCCESS(status))
        return status;
    add(&value, text);
    *size = text[0] ? (ULONG)((wcslen(text) + 1) * sizeof(WCHAR)) : 0;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS bat_query_information(PVOID context, ULONG tag, BATTERY_QUERY_INFORMATION_LEVEL level,
                               LONG rate, PVOID buffer, ULONG length, PULONG returned)
{
    PBAT_DEVICE d = context;
    struct siliconnt_smc_value value;
    union {
        BATTERY_INFORMATION info;
        BATTERY_MANUFACTURE_DATE date;
        ULONG number;
        WCHAR text[BAT_TEXT_CHARS];
    } out = {0};
    ULONG size = 0; /* stays 0 when the battery does not say */
    ULONG full;
    NTSTATUS status;

    *returned = 0;
    bat_log_add(BAT_LC_INFO_QUERIES, 1);
    if (d->full_capacity == 0) {
        status = update_capacity_and_tag(d);
        if (!NT_SUCCESS(status))
            return status;
    }
    status = get_capacity_of_tag(d, tag, &full);
    if (!NT_SUCCESS(status))
        return status;

    switch (level) {
    case BatteryInformation:
        status = read_information(d, full, &out.info);
        size = sizeof(out.info);
        break;
    case BatteryEstimatedTime:
        status = read_time(d, full, rate, &out.number);
        size = sizeof(out.number);
        break;
    case BatteryTemperature: {
        LONGLONG tenths;

        status = read_value(d, 'TG0B', &value);
        if (NT_SUCCESS(status) && (tenths = key_number(&value, 10)) != KEY_UNKNOWN) {
            out.number = bat_temperature(tenths);
            size = sizeof(out.number);
        }
        break;
    }
    case BatteryManufactureDate:
        status = read_value(d, 'BMDT', &value);
        if (NT_SUCCESS(status) && bat_date(&value, &out.date))
            size = sizeof(out.date);
        break;
    case BatteryManufactureName:
        status = read_text(d, 'BMDA', bat_maker, out.text, &size);
        break;
    case BatteryDeviceName:
        status = read_text(d, 'BMDN', bat_text, out.text, &size);
        break;
    case BatterySerialNumber:
        status = read_text(d, 'BMSN', bat_text, out.text, &size);
        break;
    case BatteryUniqueID: /* the serial number, then the model */
        status = read_text(d, 'BMSN', bat_text, out.text, &size);
        if (NT_SUCCESS(status))
            status = read_text(d, 'BMDN', bat_text, out.text, &size);
        break;
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (!NT_SUCCESS(status))
        return status;
    if (size == 0)
        return STATUS_INVALID_DEVICE_REQUEST;
    *returned = size;
    if (length < size)
        return STATUS_BUFFER_TOO_SMALL;
    RtlCopyMemory(buffer, &out, size);
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------------------------- */
/* The charger                                                                        */

/* the values of enum charger_state */
C_ASSERT(BatteryNoPowerSupply == 0);
C_ASSERT(BatteryInadequatePowerSupply == 1);
C_ASSERT(BatteryAdequatePowerSupply == 2);

static NTSTATUS read_charger(PBAT_DEVICE d, struct charger_readings *r)
{
    const struct number_key keys[] = {
        {'CHCE', &r->external}, {'AC-W', &r->port}, {'B0AP', &r->power}};
    struct number_key tier = {0, &r->tier};
    NTSTATUS status = read_numbers(d, keys, ARRAYSIZE(keys));

    if (!NT_SUCCESS(status) || r->port < 0) /* not known, or -1: no adapter */
        return status;
    tier.key = 'D0pt' + ((ULONG)r->port << 16);
    return read_numbers(d, &tier, 1);
}

static void log_charger(PBAT_DEVICE d, const struct charger_readings *r, LONG state)
{
    LONG port = r->port == KEY_UNKNOWN ? -1 : (LONG)r->port;
    LONG tier = r->tier == KEY_UNKNOWN ? -1 : (LONG)r->tier;

    bat_log_add(BAT_LC_CHARGER_CHECKS, 1);
    bat_log_set(BAT_LC_CHARGING_STATE, state);
    if (state == d->charging_state && port == d->charger_port && tier == d->charger_tier)
        return;
    d->charging_state = state;
    d->charger_port = port;
    d->charger_tier = tier;
    bat_log("charger state %d: port %d, tier %d, battery %d mW", state, port, tier,
            r->power == KEY_UNKNOWN ? 0 : (LONG)r->power);
}

void bat_check_charger(PBAT_DEVICE d)
{
    /* at_limit stays FALSE: the driver sets no charge limit */
    struct charger_readings r = {.tier = KEY_UNKNOWN};
    BATTERY_MINIPORT_UPDATE_DATA update = {.Version = BATTERY_MINIPORT_UPDATE_DATA_VER_2};
    enum charger_state state;
    NTSTATUS status;

    WdfWaitLockAcquire(d->charger_lock, NULL);
    if (NT_SUCCESS(read_charger(d, &r))) {
        state = charger_update(&d->charger, &r, KeQueryUnbiasedInterruptTime() / 10000000);
        update.NotifyEvent.BatteryChargingState = state;
        status = BatteryClassUpdateData(d->class_handle, &update);
        if (!NT_SUCCESS(status))
            bat_log("BatteryClassUpdateData: %08x", status);
        log_charger(d, &r, state);
    }
    WdfWaitLockRelease(d->charger_lock);
}
