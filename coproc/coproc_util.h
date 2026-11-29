/* SPDX-License-Identifier: MIT */
/*
 * Helpers for code that uses coproc_env.h: m1n1's bit helpers and accesses to device
 * memory.
 *
 * Written so that MSVC (Windows kernel, ARM64), m1n1's GCC and the host's compiler all
 * take it: no GNU extensions, no C library, no multi-character constants.
 */

#ifndef COPROC_UTIL_H
#define COPROC_UTIL_H

#include "coproc_env.h"

#if defined(_MSC_VER)
#define COPROC_INLINE __inline
#else
#define COPROC_INLINE inline
#endif

/* m1n1's bit helpers, without GNU extensions. */
#define BIT(n)         (1ull << (n))
#define GENMASK(h, l)  ((~0ull << (l)) & (~0ull >> (63 - (h))))
#define ALIGN_UP(x, a) (((x) + ((a) - 1)) & ~((a) - 1))

static COPROC_INLINE unsigned coproc_mask_shift(uint64_t mask)
{
    unsigned n = 0;

    while (mask && !(mask & 1)) {
        mask >>= 1;
        n++;
    }
    return n;
}

#define FIELD_GET(mask, v)  (((uint64_t)(v) & (mask)) >> coproc_mask_shift(mask))
#define FIELD_PREP(mask, v) (((uint64_t)(v) << coproc_mask_shift(mask)) & (mask))

/*
 * Device memory: only aligned 32-bit and 64-bit accesses, through volatile pointers so
 * the compiler cannot merge them into memcpy or memset (findings/0071).
 */
static COPROC_INLINE uint32_t coproc_dma_read32(const struct coproc_dma *dma, size_t off)
{
    return *(volatile uint32_t *)((char *)dma->va + off);
}

static COPROC_INLINE void coproc_dma_write32(const struct coproc_dma *dma, size_t off,
                                             uint32_t val)
{
    *(volatile uint32_t *)((char *)dma->va + off) = val;
}

static COPROC_INLINE uint64_t coproc_dma_read64(const struct coproc_dma *dma, size_t off)
{
    return *(volatile uint64_t *)((char *)dma->va + off);
}

static COPROC_INLINE void coproc_dma_write64(const struct coproc_dma *dma, size_t off,
                                             uint64_t val)
{
    *(volatile uint64_t *)((char *)dma->va + off) = val;
}

/* One byte of device memory, read with an aligned 32-bit read (little endian). */
static COPROC_INLINE uint8_t coproc_dma_read8(const struct coproc_dma *dma, size_t off)
{
    uint32_t w = coproc_dma_read32(dma, off & ~(size_t)3);
    return (uint8_t)(w >> (8 * (off & 3)));
}

#endif
