/* SPDX-License-Identifier: MIT */
/* The battery driver's device: what driver.c and query.c share. */
#ifndef BAT_BATTERY_H
#define BAT_BATTERY_H

#include <ntddk.h>
#include <wdf.h>
#include <batclass.h>
#include <wmistr.h>
#include <wmilib.h>

#include "log.h"

/* The battery cannot be taken out while the machine runs: it has one tag for good. */
#define BAT_TAG 1u

typedef struct _BAT_DEVICE {
    WDFIOTARGET smc;

    /* battc.sys's handle, NULL before the battery is registered and after it is gone; the
     * lock keeps it from going while a request is handed to battc.sys */
    PVOID class_handle;
    WDFWAITLOCK class_lock;
    WMILIB_CONTEXT wmi;

    /* mWh; 0 until read. Read once: Windows's kernel reads it only when the battery appears,
     * and works out the percentage from that for as long as the battery is there */
    ULONG full_capacity;
    LONG power_state; /* as last given to Windows, for the log */
} BAT_DEVICE, *PBAT_DEVICE;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BAT_DEVICE, bat_get)

/* battc.sys's questions, answered from the SMC's keys (query.c). */
BCLASS_QUERY_INFORMATION_CALLBACK bat_query_information;
BCLASS_QUERY_STATUS_CALLBACK bat_query_status;

#endif
