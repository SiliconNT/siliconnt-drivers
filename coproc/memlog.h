/* SPDX-License-Identifier: MIT */
/*
 * A driver's log in memory, for the drivers of the Windows kernel that are not the disk
 * driver (that one keeps its own, ../ans/log.h, which moves between its image and memory
 * that outlives it): a page of counters and a ring of text lines in nonpaged memory,
 * readable without a debugger from a copy of the machine's physical memory taken after the
 * guest is stopped (SiliconNT tools/anslog.py), or with the debugger
 * (dx *<driver>!g_coproc_memlog). One log per driver image.
 *
 * The memory is taken in DriverEntry and given back when the driver unloads, unless the
 * driver asked to keep it (a start of its device failed): then it stays, so the log
 * outlives the driver.
 *
 * Layout, version 1, as ../ans/log.h: every page is 4 KiB and starts with a 48-byte head
 * (the marker "SiliconNT<name>Log1", version, page index, page count, text bytes per page,
 * an instance number that differs from one load to the next). Page 0 holds the number of
 * text bytes written, the number of counters, and the counters, 32 bits each; the other
 * pages are the ring of text. Each line: "[sssss.uuuuuu] text\n", seconds and microseconds
 * since the driver was loaded. Lines are also sent to an attached kernel debugger, prefixed
 * "<name>: ".
 */
#ifndef COPROC_MEMLOG_H
#define COPROC_MEMLOG_H

#include <stdarg.h>

#include "coproc_env.h"

#define COPROC_MEMLOG_VERSION   1
#define COPROC_MEMLOG_PAGE      4096u
#define COPROC_MEMLOG_HEAD      48u
#define COPROC_MEMLOG_PAGE_TEXT (COPROC_MEMLOG_PAGE - COPROC_MEMLOG_HEAD)

/* What a driver says of its log. */
struct coproc_memlog_desc {
    char name[4];        /* three characters and a NUL: "mtp", "smc" */
    uint32_t text_pages; /* each holds COPROC_MEMLOG_PAGE_TEXT bytes of text */
    uint32_t counters;   /* how many; the driver's enum names them */
    uint32_t lines;      /* the counter that counts the lines written */
};

/* DriverEntry, PASSIVE_LEVEL: takes the memory; false when there is none. */
bool coproc_memlog_init(const struct coproc_memlog_desc *desc);

/* The log stays when the driver unloads. */
void coproc_memlog_keep(void);

/* The driver unloads. */
void coproc_memlog_release(void);

/* One line; the text without the newline. Any IRQL. */
void coproc_memlog_line(const char *fmt, ...);
void coproc_memlog_vline(const char *fmt, va_list ap);

/* Counters, any IRQL. */
void coproc_memlog_add(uint32_t counter, long n);
void coproc_memlog_set(uint32_t counter, long v);

#endif
