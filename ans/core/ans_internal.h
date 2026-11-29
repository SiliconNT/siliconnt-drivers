/* SPDX-License-Identifier: MIT */
/*
 * Helpers shared by the core's own files. Environments do not include this.
 *
 * Written so that MSVC (Windows kernel, ARM64), m1n1's GCC and the host's compiler
 * all take it: no GNU extensions, no C library, no multi-character constants.
 */

#ifndef ANS_INTERNAL_H
#define ANS_INTERNAL_H

#include "ans_core.h"
#include "pmgr.h"
#include "../../coproc/coproc_util.h"

#define ans_log(core, ...) coproc_env_log((core)->env, __VA_ARGS__)

static COPROC_INLINE uint32_t ans_read32(struct ans_core *core, enum ans_region rgn,
                                         uint32_t off)
{
    return coproc_env_read32(core->regs[rgn], off);
}

static COPROC_INLINE void ans_write32(struct ans_core *core, enum ans_region rgn, uint32_t off,
                                      uint32_t val)
{
    coproc_env_write32(core->regs[rgn], off, val);
}

static COPROC_INLINE uint64_t ans_read64(struct ans_core *core, enum ans_region rgn,
                                         uint32_t off)
{
    return coproc_env_read64(core->regs[rgn], off);
}

static COPROC_INLINE void ans_write64(struct ans_core *core, enum ans_region rgn, uint32_t off,
                                      uint64_t val)
{
    coproc_env_write64(core->regs[rgn], off, val);
}

/* m1n1's set32(), clear32(), mask32(), write64_lo_hi(). */
static COPROC_INLINE void ans_set32(struct ans_core *core, enum ans_region rgn, uint32_t off,
                                    uint32_t set)
{
    ans_write32(core, rgn, off, ans_read32(core, rgn, off) | set);
}

static COPROC_INLINE void ans_clear32(struct ans_core *core, enum ans_region rgn, uint32_t off,
                                      uint32_t clear)
{
    ans_write32(core, rgn, off, ans_read32(core, rgn, off) & ~clear);
}

static COPROC_INLINE void ans_mask32(struct ans_core *core, enum ans_region rgn, uint32_t off,
                                     uint32_t clear, uint32_t set)
{
    ans_write32(core, rgn, off, (ans_read32(core, rgn, off) & ~clear) | set);
}

static COPROC_INLINE void ans_write64_lo_hi(struct ans_core *core, enum ans_region rgn,
                                            uint32_t off, uint64_t val)
{
    ans_write32(core, rgn, off, (uint32_t)val);
    ans_write32(core, rgn, off + 4, (uint32_t)(val >> 32));
}

/* Device memory for the core (nvme.c). Only inside ans_start() and ans_stop(). */
bool ans_dma_alloc(struct ans_core *core, size_t size, struct coproc_dma *dma);
void ans_dma_free(struct ans_core *core, struct coproc_dma *dma);

#endif
