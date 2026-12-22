/* SPDX-License-Identifier: MIT */
/*
 * Whether the charger gives enough power (SiliconNT docs/design/battery.md). The SMC sorts
 * adapters into tiers by what the machine needs, so no wattage is known here. A charger found
 * weak stays weak until it is pulled out or another port supplies the machine: Windows shows
 * a notification each time one turns weak.
 *
 * No calls into Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef BAT_CHARGER_H
#define BAT_CHARGER_H

#include "keys.h"

/* Windows's BATTERY_CHARGING_STATE; batclass.h, which has it, is for the kernel only. */
enum charger_state {
    CHARGER_NONE = 0,
    CHARGER_WEAK = 1,
    CHARGER_ENOUGH = 2,
};

/* A number that is not known is KEY_UNKNOWN. */
struct charger_readings {
    LONGLONG external; /* CHCE: not 0 with external power */
    LONGLONG port;     /* AC-W: the port that supplies the machine */
    LONGLONG tier;     /* D<port>pt: 1 for an adapter that is too weak */
    LONGLONG power;    /* B0AP: mW, negative while the battery gives power */
    BOOLEAN at_limit;  /* the battery is kept from charging by the charge limit */
};

/* All 0 before the first charger_update(). */
struct charger {
    enum charger_state state;
    LONGLONG port;
    ULONGLONG since; /* when it was plugged in */
    BOOLEAN draining;
    ULONGLONG drain_since;
};

/* now is in seconds, from any start. Returns what to tell Windows. */
enum charger_state charger_update(struct charger *c, const struct charger_readings *r,
                                  ULONGLONG now);

#endif
