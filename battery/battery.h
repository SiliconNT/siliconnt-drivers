/* SPDX-License-Identifier: MIT */
/* The battery driver's device: what driver.c and query.c share. */
#ifndef BAT_BATTERY_H
#define BAT_BATTERY_H

#include <ntddk.h>
#include <wdf.h>
#include <batclass.h>
#include <wmistr.h>
#include <wmilib.h>

#include "../smc/client.h"
#include "charger.h"
#include "log.h"

typedef struct _BAT_DEVICE {
    WDFIOTARGET smc;

    /* battc.sys's handle, NULL before the battery is registered and after it is gone; the
     * lock keeps it from going while a request is handed to battc.sys */
    PVOID class_handle;
    WDFWAITLOCK class_lock;
    WMILIB_CONTEXT wmi;

    /* The full capacity in mWh, 0 until read, and the tag it goes with. Windows's kernel
     * reads it once for each tag and works out the percentage from that, so another capacity
     * takes another tag. The lock keeps the two together */
    WDFWAITLOCK capacity_lock;
    ULONG full_capacity;
    ULONG tag;

    /* while the device is in D0: the SMC's events, and the timer for what it sends none for */
    struct siliconnt_smc_events events;
    struct siliconnt_smc_listener listener;
    WDFTIMER timer;

    /* judges the charger; two runs of the work item can overlap, the lock keeps them apart */
    WDFWORKITEM charger_work;
    WDFWAITLOCK charger_lock;
    struct charger charger;

    /* as last written to the log */
    LONG power_state, charging_state, charger_port, charger_tier;
} BAT_DEVICE, *PBAT_DEVICE;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BAT_DEVICE, bat_get)

/* battc.sys's questions, answered from the SMC's keys (query.c). */
BCLASS_QUERY_INFORMATION_CALLBACK bat_query_information;
BCLASS_QUERY_STATUS_CALLBACK bat_query_status;

/* Reads the charger's keys and tells Windows whether it gives enough power (query.c). */
void bat_check_charger(PBAT_DEVICE d);

#endif
