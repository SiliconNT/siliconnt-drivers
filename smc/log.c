/* SPDX-License-Identifier: MIT */
/* The SMC driver's log; the layout, and where it lives, are in log.h. */

#include <ntddk.h>
#include <ntstrsafe.h>

#include "log.h"

#define SMC_LOG_TAG ((ULONG)('S' | ('m' << 8) | ('c' << 16) | ('L' << 24)))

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
    volatile long counter[SMC_LOG_COUNTERS];
    char pad[SMC_LOG_PAGE - 64 - 4 * SMC_LOG_COUNTERS];
};

struct text_page {
    struct page_head head;
    char text[SMC_LOG_PAGE_TEXT];
};

/* Pool memory of a page or more starts on a page: each page here is one physical page. */
struct smc_log {
    struct counter_page c;
    struct text_page t[SMC_LOG_TEXT_PAGES];
};

C_ASSERT(sizeof(struct page_head) == SMC_LOG_HEAD);
C_ASSERT(sizeof(struct counter_page) == SMC_LOG_PAGE);
C_ASSERT(sizeof(struct text_page) == SMC_LOG_PAGE);
C_ASSERT(FIELD_OFFSET(struct counter_page, written) == 48);
C_ASSERT(FIELD_OFFSET(struct counter_page, counter) == 64);
C_ASSERT(sizeof(long) == 4);

/* The log. From the debugger: dx *smc!g_smc_log. */
struct smc_log *g_smc_log;
static bool g_keep;

/*
 * "SiliconNTsmcLog1" with every byte xor 0x5a: the plain marker is in memory only where
 * the live log is.
 */
static const unsigned char scrambled_magic[16] = {
    'S' ^ 0x5a, 'i' ^ 0x5a, 'l' ^ 0x5a, 'i' ^ 0x5a, 'c' ^ 0x5a, 'o' ^ 0x5a, 'n' ^ 0x5a, 'N' ^ 0x5a,
    'T' ^ 0x5a, 's' ^ 0x5a, 'm' ^ 0x5a, 'c' ^ 0x5a, 'L' ^ 0x5a, 'o' ^ 0x5a, 'g' ^ 0x5a, '1' ^ 0x5a,
};

/* The generic timer: the same clock on every processor, readable at any IRQL. */
#define CNTVCT_EL0 ARM64_SYSREG(3, 3, 14, 0, 2)
#define CNTFRQ_EL0 ARM64_SYSREG(3, 3, 14, 0, 0)

static ULONGLONG g_clock_start;
static ULONGLONG g_clock_freq;

#define LINE_MAX 240

static void init_head(struct page_head *h, uint32_t index, unsigned long long instance)
{
    h->version = SMC_LOG_VERSION;
    h->index = index;
    h->pages = 1 + SMC_LOG_TEXT_PAGES;
    h->text_per_page = SMC_LOG_PAGE_TEXT;
    h->instance = instance;
    h->reserved = 0;
    /* the marker last: a page that has it is complete */
    for (int i = 0; i < 16; i++)
        h->magic[i] = (char)(scrambled_magic[i] ^ 0x5a);
}

bool smc_log_init(void)
{
    struct smc_log *log = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*log), SMC_LOG_TAG);
    unsigned long long instance;

    if (!log)
        return false;
    g_clock_start = (ULONGLONG)_ReadStatusReg(CNTVCT_EL0);
    g_clock_freq = (ULONGLONG)_ReadStatusReg(CNTFRQ_EL0) & 0xffffffffull;
    /* tells this load from older logs memory may still hold */
    instance = g_clock_start ^ ((unsigned long long)(ULONG_PTR)log << 16);
    log->c.counters = SMC_LOG_COUNTERS;
    init_head(&log->c.head, 0, instance);
    for (uint32_t i = 0; i < SMC_LOG_TEXT_PAGES; i++)
        init_head(&log->t[i].head, i + 1, instance);
    g_smc_log = log;
    return true;
}

void smc_log_keep(void)
{
    g_keep = true;
}

void smc_log_release(void)
{
    struct smc_log *log = g_smc_log;

    if (g_keep)
        return;
    g_smc_log = NULL;
    log->c.head.magic[0] = 0;
    for (uint32_t i = 0; i < SMC_LOG_TEXT_PAGES; i++)
        log->t[i].head.magic[0] = 0;
    ExFreePoolWithTag(log, SMC_LOG_TAG);
}

static ULONGLONG clock_us(void)
{
    ULONGLONG ticks = (ULONGLONG)_ReadStatusReg(CNTVCT_EL0) - g_clock_start;

    return ticks / g_clock_freq * 1000000ull + ticks % g_clock_freq * 1000000ull / g_clock_freq;
}

void smc_vlog(const char *fmt, va_list ap)
{
    struct smc_log *log = g_smc_log;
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
        log->t[(q / SMC_LOG_PAGE_TEXT) % SMC_LOG_TEXT_PAGES].text[q % SMC_LOG_PAGE_TEXT] = line[i];
    }
    InterlockedIncrement(&log->c.counter[SMC_LC_LINES]);

    line[n - 1] = '\0';
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "smc: %s\n", line + head);
}

void smc_log(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    smc_vlog(fmt, ap);
    va_end(ap);
}

void smc_log_add(enum smc_log_counter c, long n)
{
    InterlockedExchangeAdd(&g_smc_log->c.counter[c], n);
}

void smc_log_set(enum smc_log_counter c, long v)
{
    InterlockedExchange(&g_smc_log->c.counter[c], v);
}
