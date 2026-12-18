/* SPDX-License-Identifier: MIT */
/*
 * The SMC driver's log, the way the MTP driver keeps its own (../mtp/log.h): a page of
 * counters and a ring of text lines in nonpaged memory, readable without a debugger from a
 * copy of the machine's physical memory taken after the guest is stopped, or with the
 * debugger (dx *smc!g_smc_log).
 *
 * The memory is taken in DriverEntry and given back when the driver unloads, unless a
 * start of the device failed meanwhile: then it stays, so the log outlives the driver.
 *
 * Layout, version 1, as ../mtp/log.h with the marker "SiliconNTsmcLog1", SMC_LOG_TEXT_PAGES
 * text pages and the counters of enum smc_log_counter. Each line: "[sssss.uuuuuu] text\n",
 * seconds and microseconds since the driver was loaded. Lines are also sent to an attached
 * kernel debugger, prefixed "smc: ".
 */
#ifndef SMC_LOG_H
#define SMC_LOG_H

#include <stdarg.h>

#include "../coproc/coproc_env.h"

#define SMC_LOG_VERSION    1
#define SMC_LOG_PAGE       4096u
#define SMC_LOG_HEAD       48u
#define SMC_LOG_PAGE_TEXT  (SMC_LOG_PAGE - SMC_LOG_HEAD)
#define SMC_LOG_TEXT_PAGES 4u /* about 16 KiB of text */

/* The counters. Only ever added to, but for the "latest" ones; never reset. */
enum smc_log_counter {
    SMC_LC_STATE = 0,     /* enum smc_state of the device (latest) */
    SMC_LC_IRQS,          /* mailbox interrupts that found messages */
    SMC_LC_WRITES,        /* keys written and answered with result 0 */
    SMC_LC_WRITES_FAILED, /* key writes that ended any other way */
    SMC_LC_RTKIT_IGNORED, /* coproc_rtkit's counts (latest) */
    SMC_LC_RTKIT_REFUSED,
    SMC_LC_MBOX_LOST,
    SMC_LC_LINES,         /* lines written */
    SMC_LOG_COUNTERS
};

/* DriverEntry, PASSIVE_LEVEL: takes the memory; false when there is none. */
bool smc_log_init(void);

/* A start failed: the log stays when the driver unloads. */
void smc_log_keep(void);

/* The driver unloads. */
void smc_log_release(void);

/* One line; the text without the newline. Any IRQL. */
void smc_log(const char *fmt, ...);
void smc_vlog(const char *fmt, va_list ap);

/* Counters, any IRQL. */
void smc_log_add(enum smc_log_counter c, long n);
void smc_log_set(enum smc_log_counter c, long v);

#endif
