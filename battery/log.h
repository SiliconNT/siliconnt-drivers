/* SPDX-License-Identifier: MIT */
/*
 * The battery driver's log: ../coproc/memlog.h with the name "bat" (marker
 * "SiliconNTbatLog1"), BAT_LOG_TEXT_PAGES text pages and the counters of enum
 * bat_log_counter. A line is written when the battery's power state, its full capacity or its
 * charger changes and when something fails. The driver keeps the log when a start of the
 * device failed.
 */
#ifndef BAT_LOG_H
#define BAT_LOG_H

#include "../coproc/memlog.h"

#define BAT_LOG_TEXT_PAGES 4u /* about 16 KiB of text */

/* The counters. Only ever added to, but for the "latest" ones; never reset. */
enum bat_log_counter {
    BAT_LC_POWER_STATE = 0, /* BATTERY_STATUS.PowerState as last given to Windows (latest) */
    BAT_LC_STATUS_QUERIES,  /* times Windows asked for the status */
    BAT_LC_INFO_QUERIES,    /* times Windows asked for a piece of information */
    BAT_LC_KEYS_MISSING,    /* reads of keys the SMC does not have */
    BAT_LC_READS_FAILED,    /* reads of keys that failed any other way */
    BAT_LC_EVENTS,          /* events of the SMC that made Windows ask again */
    BAT_LC_TAG,             /* the battery's tag (latest) */
    BAT_LC_CHARGER_CHECKS,  /* times the charger was judged and Windows was told */
    BAT_LC_CHARGING_STATE,  /* enum charger_state as last given to Windows (latest) */
    BAT_LC_LINES,           /* lines written */
    BAT_LOG_COUNTERS
};

/* For DriverEntry's coproc_memlog_init(). */
#define BAT_LOG_DESC {"bat", BAT_LOG_TEXT_PAGES, BAT_LOG_COUNTERS, BAT_LC_LINES}

#define bat_log      coproc_memlog_line
#define bat_log_keep coproc_memlog_keep
#define bat_log_add  coproc_memlog_add
#define bat_log_set  coproc_memlog_set

#endif
