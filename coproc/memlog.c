/* SPDX-License-Identifier: MIT */
/* A driver's log in memory; the layout, and where it lives, are in memlog.h. */

#include <ntddk.h>
#include <ntstrsafe.h>

#include "memlog.h"

struct page_head {
    char magic[16];
    uint32_t version;
    uint32_t index;
    uint32_t pages;
    uint32_t text_per_page;
    unsigned long long instance;
    unsigned long long reserved;
};

struct counter_page {
    struct page_head head;
    volatile long long written;
    uint32_t counters;
    uint32_t reserved;
    volatile long counter[(COPROC_MEMLOG_PAGE - 64) / 4];
};

struct text_page {
    struct page_head head;
    char text[COPROC_MEMLOG_PAGE_TEXT];
};

/* Pool memory of a page or more starts on a page: each page here is one physical page. */
struct coproc_memlog {
    struct counter_page c;
    struct text_page t[1]; /* desc.text_pages of them */
};

C_ASSERT(sizeof(struct page_head) == COPROC_MEMLOG_HEAD);
C_ASSERT(sizeof(struct counter_page) == COPROC_MEMLOG_PAGE);
C_ASSERT(sizeof(struct text_page) == COPROC_MEMLOG_PAGE);
C_ASSERT(FIELD_OFFSET(struct counter_page, written) == 48);
C_ASSERT(FIELD_OFFSET(struct counter_page, counter) == 64);
C_ASSERT(sizeof(long) == 4);

/* The log. From the debugger: dx *<driver>!g_coproc_memlog. */
struct coproc_memlog *g_coproc_memlog;
static struct coproc_memlog_desc g_desc;
static ULONG g_tag;
static bool g_keep;

/* The generic timer: the same clock on every processor, readable at any IRQL. */
#define CNTVCT_EL0 ARM64_SYSREG(3, 3, 14, 0, 2)
#define CNTFRQ_EL0 ARM64_SYSREG(3, 3, 14, 0, 0)

static ULONGLONG g_clock_start;
static ULONGLONG g_clock_freq;

#define LINE_MAX 240

/*
 * The marker is put together here, "SiliconNT", the name, "Log1": the whole of it is in
 * memory only where the live log is.
 */
static void init_head(struct page_head *h, uint32_t index, unsigned long long instance)
{
    static const char front[9] = {'S', 'i', 'l', 'i', 'c', 'o', 'n', 'N', 'T'};
    static const char back[4] = {'L', 'o', 'g', '1'};

    h->version = COPROC_MEMLOG_VERSION;
    h->index = index;
    h->pages = 1 + g_desc.text_pages;
    h->text_per_page = COPROC_MEMLOG_PAGE_TEXT;
    h->instance = instance;
    h->reserved = 0;
    /* the marker last, its first byte at the very end: a page that has it is complete */
    RtlCopyMemory(h->magic + 12, back, 4);
    RtlCopyMemory(h->magic + 9, g_desc.name, 3);
    RtlCopyMemory(h->magic + 1, front + 1, 8);
    h->magic[0] = front[0];
}

bool coproc_memlog_init(const struct coproc_memlog_desc *desc)
{
    struct coproc_memlog *log;
    unsigned long long instance;

    g_desc = *desc;
    g_tag = (ULONG)((UCHAR)desc->name[0] | ((UCHAR)desc->name[1] << 8) |
                    ((UCHAR)desc->name[2] << 16) | ('L' << 24));
    log = ExAllocatePool2(POOL_FLAG_NON_PAGED, (1 + (SIZE_T)desc->text_pages) * COPROC_MEMLOG_PAGE,
                          g_tag);
    if (!log)
        return false;
    g_clock_start = (ULONGLONG)_ReadStatusReg(CNTVCT_EL0);
    g_clock_freq = (ULONGLONG)_ReadStatusReg(CNTFRQ_EL0) & 0xffffffffull;
    /* tells this load from older logs memory may still hold */
    instance = g_clock_start ^ ((unsigned long long)(ULONG_PTR)log << 16);
    log->c.counters = desc->counters;
    init_head(&log->c.head, 0, instance);
    for (uint32_t i = 0; i < desc->text_pages; i++)
        init_head(&log->t[i].head, i + 1, instance);
    g_coproc_memlog = log;
    return true;
}

void coproc_memlog_keep(void)
{
    g_keep = true;
}

void coproc_memlog_release(void)
{
    struct coproc_memlog *log = g_coproc_memlog;

    if (g_keep)
        return;
    g_coproc_memlog = NULL;
    log->c.head.magic[0] = 0;
    for (uint32_t i = 0; i < g_desc.text_pages; i++)
        log->t[i].head.magic[0] = 0;
    ExFreePoolWithTag(log, g_tag);
}

static ULONGLONG clock_us(void)
{
    ULONGLONG ticks = (ULONGLONG)_ReadStatusReg(CNTVCT_EL0) - g_clock_start;

    return ticks / g_clock_freq * 1000000ull + ticks % g_clock_freq * 1000000ull / g_clock_freq;
}

void coproc_memlog_vline(const char *fmt, va_list ap)
{
    struct coproc_memlog *log = g_coproc_memlog;
    char line[LINE_MAX];
    ULONGLONG us = clock_us();
    size_t head = 0, n = 0;

    RtlStringCbPrintfA(line, sizeof(line), "[%5llu.%06llu] ", us / 1000000ull, us % 1000000ull);
    RtlStringCbLengthA(line, sizeof(line), &head);
    /* a line too long is cut off, still ending in a NUL */
    RtlStringCbVPrintfA(line + head, sizeof(line) - head - 1, fmt, ap);
    RtlStringCbLengthA(line, sizeof(line), &n);
    line[n++] = '\n';

    /* reserve the bytes, then copy: writers on other processors take the next ones */
    ULONGLONG at = (ULONGLONG)InterlockedExchangeAdd64(&log->c.written, (LONG64)n);
    for (size_t i = 0; i < n; i++) {
        ULONGLONG q = at + i;
        log->t[(q / COPROC_MEMLOG_PAGE_TEXT) % g_desc.text_pages].text[q % COPROC_MEMLOG_PAGE_TEXT] =
            line[i];
    }
    InterlockedIncrement(&log->c.counter[g_desc.lines]);

    line[n - 1] = '\0';
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "%s: %s\n", g_desc.name, line + head);
}

void coproc_memlog_line(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    coproc_memlog_vline(fmt, ap);
    va_end(ap);
}

void coproc_memlog_add(uint32_t counter, long n)
{
    InterlockedExchangeAdd(&g_coproc_memlog->c.counter[counter], n);
}

void coproc_memlog_set(uint32_t counter, long v)
{
    InterlockedExchange(&g_coproc_memlog->c.counter[counter], v);
}
