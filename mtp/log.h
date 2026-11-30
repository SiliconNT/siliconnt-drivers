/* SPDX-License-Identifier: MIT */
/*
 * The MTP driver's log, the way the disk driver keeps its own (../ans/log.h): a page of
 * counters and a ring of text lines in nonpaged memory, readable without a debugger from a
 * copy of the machine's physical memory taken after the guest is stopped, or with the
 * debugger (dx *mtp!g_mtp_log).
 *
 * The memory is taken in DriverEntry and given back when the driver unloads, unless a
 * start of the device failed meanwhile: then it stays, so the log outlives the driver.
 *
 * Layout, version 1, as ../ans/log.h with the marker "SiliconNTmtpLog1", MTP_LOG_TEXT_PAGES
 * text pages and the counters of enum mtp_log_counter. Each line: "[sssss.uuuuuu] text\n",
 * seconds and microseconds since the driver was loaded. Lines are also sent to an attached
 * kernel debugger, prefixed "mtp: ".
 */
#ifndef MTP_LOG_H
#define MTP_LOG_H

#include <stdarg.h>

#include "../coproc/coproc_env.h"

#define MTP_LOG_VERSION    1
#define MTP_LOG_PAGE       4096u
#define MTP_LOG_HEAD       48u
#define MTP_LOG_PAGE_TEXT  (MTP_LOG_PAGE - MTP_LOG_HEAD)
#define MTP_LOG_TEXT_PAGES 16u /* about 63 KiB of text */

/* The counters. Only ever added to, but for the "latest" ones; never reset. */
enum mtp_log_counter {
    MTP_LC_STATE = 0,        /* enum mtp_state of the device (latest) */
    MTP_LC_MBOX_IRQS,        /* mailbox interrupts that found messages */
    MTP_LC_DC_IRQS,          /* DockChannel interrupts */
    MTP_LC_DART_ERRORS,      /* errors dart-mtp reported */
    MTP_LC_PACKETS,          /* packets received whole */
    MTP_LC_PACKETS_DROPPED,  /* with a wrong checksum or sub-header */
    MTP_LC_BYTES_SKIPPED,    /* bytes that did not start a packet */
    MTP_LC_ANSWERS_UNWANTED, /* answers to nothing the driver waits for */
    MTP_LC_FRAMES,           /* trackpad frames */
    MTP_LC_FRAMES_BAD,       /* trackpad reports 0x75 that are not whole frames */
    MTP_LC_FRAMES_LOST,      /* times the frame counter skipped (lab R79) */
    MTP_LC_REPORTS,          /* reports given to Windows */
    MTP_LC_REPORTS_DROPPED,  /* reports with no read waiting and no room to keep them */
    MTP_LC_INPUT_MODE,       /* the input mode Windows set (latest) */
    MTP_LC_RTKIT_IGNORED,    /* coproc_rtkit's counts (latest) */
    MTP_LC_RTKIT_REFUSED,
    MTP_LC_MBOX_LOST,
    MTP_LC_LINES,            /* lines written */
    MTP_LOG_COUNTERS
};

/* DriverEntry, PASSIVE_LEVEL: takes the memory; false when there is none. */
bool mtp_log_init(void);

/* A start failed: the log stays when the driver unloads. */
void mtp_log_keep(void);

/* The driver unloads. */
void mtp_log_release(void);

/* One line; the text without the newline. Any IRQL. */
void mtp_log(const char *fmt, ...);
void mtp_vlog(const char *fmt, va_list ap);

/* Counters, any IRQL. */
void mtp_log_add(enum mtp_log_counter c, long n);
void mtp_log_set(enum mtp_log_counter c, long v);

#endif
