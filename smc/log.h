/* SPDX-License-Identifier: MIT */
/*
 * The SMC driver's log: ../coproc/memlog.h with the name "smc" (marker "SiliconNTsmcLog1"),
 * SMC_LOG_TEXT_PAGES text pages and the counters of enum smc_log_counter. The driver keeps
 * the log when a start of the device failed.
 */
#ifndef SMC_LOG_H
#define SMC_LOG_H

#include "../coproc/memlog.h"

#define SMC_LOG_TEXT_PAGES 4u /* about 16 KiB of text */

/* The counters. Only ever added to, but for the "latest" ones; never reset. */
enum smc_log_counter {
    SMC_LC_STATE = 0,     /* enum smc_state of the device (latest) */
    SMC_LC_IRQS,          /* mailbox interrupts that found messages */
    SMC_LC_WRITES,        /* keys written and answered with result 0 */
    SMC_LC_WRITES_FAILED, /* key writes that ended any other way */
    SMC_LC_READS,         /* keys read */
    SMC_LC_KEYS_MISSING,  /* commands answered "no such key" */
    SMC_LC_EVENTS,        /* events given to the listeners */
    SMC_LC_RTKIT_IGNORED, /* coproc_rtkit's counts (latest) */
    SMC_LC_RTKIT_REFUSED,
    SMC_LC_MBOX_LOST,
    SMC_LC_LINES,         /* lines written */
    SMC_LOG_COUNTERS
};

/* For DriverEntry's coproc_memlog_init(). */
#define SMC_LOG_DESC {"smc", SMC_LOG_TEXT_PAGES, SMC_LOG_COUNTERS, SMC_LC_LINES}

#define smc_log      coproc_memlog_line
#define smc_vlog     coproc_memlog_vline
#define smc_log_keep coproc_memlog_keep
#define smc_log_add  coproc_memlog_add
#define smc_log_set  coproc_memlog_set

#endif
