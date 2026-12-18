/* SPDX-License-Identifier: MIT */
/*
 * The MTP driver's log: ../coproc/memlog.h with the name "mtp" (marker "SiliconNTmtpLog1"),
 * MTP_LOG_TEXT_PAGES text pages and the counters of enum mtp_log_counter. The driver keeps
 * the log when a start of the device failed.
 */
#ifndef MTP_LOG_H
#define MTP_LOG_H

#include "../coproc/memlog.h"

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

/* For DriverEntry's coproc_memlog_init(). */
#define MTP_LOG_DESC {"mtp", MTP_LOG_TEXT_PAGES, MTP_LOG_COUNTERS, MTP_LC_LINES}

#define mtp_log      coproc_memlog_line
#define mtp_vlog     coproc_memlog_vline
#define mtp_log_keep coproc_memlog_keep
#define mtp_log_add  coproc_memlog_add
#define mtp_log_set  coproc_memlog_set

#endif
