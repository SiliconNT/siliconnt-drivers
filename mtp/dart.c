/* SPDX-License-Identifier: MIT */
/*
 * The MTP's DART and DAPF; see dart.h. Taken from m1n1 v1.9.9 (809541515659) src/dart.c and
 * src/dapf.c; see ../coproc/LICENSE.m1n1.
 */

#include "dart.h"
#include "../coproc/coproc_util.h"

#define DART_TLB_CMD              0x80
#define DART_TLB_CMD_BUSY         BIT(31)
#define DART_TLB_CMD_OP           GENMASK(10, 8)
#define DART_TLB_CMD_OP_FLUSH_SID 1
#define DART_TLB_CMD_STREAM       GENMASK(7, 0)
#define DART_TLB_TIMEOUT_US       100

#define DART_ERROR         0x100
#define DART_ERROR_FLAG    BIT(31)
#define DART_ERROR_MASK    0x104
#define DART_ERROR_ADDR_LO 0x170
#define DART_ERROR_ADDR_HI 0x174
#define DART_ERROR_STREAMS 0x1c0

#define DART_ENABLE_STREAMS       0xc00
#define DART_TCR(sid)             (0x1000u + 4u * (sid))
#define DART_TCR_TRANSLATE_ENABLE BIT(0)
#define DART_TTBR(sid)            (0x1400u + 4u * (sid))
#define DART_TTBR_VALID           BIT(0)
#define DART_TTBR_ADDR            GENMASK(29, 2)

#define PTE_VALID    BIT(0)
#define PTE_OFFSET   GENMASK(39, 10)
#define PTE_SP_END   GENMASK(51, 40)
#define PTE_SP_START GENMASK(63, 52)
#define PAGE_SHIFT   14
#define L1_SHIFT     25

#define DAPF_STRIDE 0x40u

void mtp_dapf_decode(const uint32_t w[MTP_DAPF_WORDS], struct mtp_dapf_entry *e)
{
    /* start, end, r20, unk1, r4, unk2[5], then the bytes unk3, r0_hi, r0_lo, unk4 */
    e->start = w[0] | ((uint64_t)w[1] << 32);
    e->end = w[2] | ((uint64_t)w[3] << 32);
    e->r20 = w[4];
    e->r4 = w[6];
    e->r0 = (((w[12] >> 8) & 0xff) << 4) | ((w[12] >> 16) & 0xff);
}

void mtp_dapf_write(struct coproc_regs *dapf, const uint32_t (*w)[MTP_DAPF_WORDS], uint32_t n)
{
    struct mtp_dapf_entry e;

    for (uint32_t i = 0; i < n; i++) {
        uint32_t base = i * DAPF_STRIDE;

        mtp_dapf_decode(w[i], &e);
        coproc_env_write32(dapf, base + 0x04, e.r4);
        coproc_env_write64(dapf, base + 0x08, e.start);
        coproc_env_write64(dapf, base + 0x10, e.end);
        coproc_env_write32(dapf, base + 0x00, e.r0);
        coproc_env_write32(dapf, base + 0x20, e.r20);
    }
}

uint32_t mtp_pt_l1_index(uint64_t iova)
{
    return (uint32_t)(iova >> L1_SHIFT) & 0x7ff;
}

uint32_t mtp_pt_l2_index(uint64_t iova)
{
    return (uint32_t)(iova >> PAGE_SHIFT) & 0x7ff;
}

uint64_t mtp_pt_leaf(uint64_t pa)
{
    return FIELD_PREP(PTE_OFFSET, pa >> PAGE_SHIFT) | FIELD_PREP(PTE_SP_END, 0xfff) |
           FIELD_PREP(PTE_SP_START, 0) | PTE_VALID;
}

uint64_t mtp_pt_table(uint64_t pa)
{
    return FIELD_PREP(PTE_OFFSET, pa >> PAGE_SHIFT) | PTE_VALID;
}

uint32_t mtp_pt_ttbr(uint64_t pa)
{
    return (uint32_t)(FIELD_PREP(DART_TTBR_ADDR, pa >> PAGE_SHIFT) | DART_TTBR_VALID);
}

bool mtp_pt_layout(uint64_t region_size, struct mtp_pt_layout *l)
{
    if (region_size == 0 || region_size % MTP_PAGE)
        return false;
    /* level-2 tables for every 32 MiB the region could reach; one more page at most */
    l->l2_tables = mtp_pt_l1_index(MTP_IOVA_BASE + region_size - 1) -
                   mtp_pt_l1_index(MTP_IOVA_BASE) + 1;
    l->buf_offset = (1ull + l->l2_tables) * MTP_PAGE;
    if (region_size <= l->buf_offset)
        return false;
    l->buf_size = region_size - l->buf_offset;
    return true;
}

bool mtp_dart_start(struct coproc_env *env, struct coproc_regs *dart, uint32_t stream,
                    const struct coproc_dma *region, const struct mtp_pt_layout *l)
{
    uint32_t first = mtp_pt_l1_index(MTP_IOVA_BASE);

    for (uint64_t off = 0; off < l->buf_offset; off += 8)
        coproc_dma_write64(region, (size_t)off, 0);
    for (uint64_t off = 0; off < l->buf_size; off += MTP_PAGE) {
        uint64_t iova = MTP_IOVA_BASE + off;
        uint64_t l2 = (1ull + mtp_pt_l1_index(iova) - first) * MTP_PAGE;

        coproc_dma_write64(region, 8u * mtp_pt_l1_index(iova), mtp_pt_table(region->dva + l2));
        coproc_dma_write64(region, (size_t)(l2 + 8u * mtp_pt_l2_index(iova)),
                           mtp_pt_leaf(region->dva + l->buf_offset + off));
    }
    /* the DART sees the tables before it is pointed at them */
    coproc_env_wmb(env);

    coproc_env_write32(dart, DART_ENABLE_STREAMS + 4u * (stream >> 5), (uint32_t)BIT(stream & 31));
    coproc_env_write32(dart, DART_TTBR(stream), mtp_pt_ttbr(region->dva));
    coproc_env_write32(dart, DART_TCR(stream), (uint32_t)DART_TCR_TRANSLATE_ENABLE);
    /* clear what is pending before the error interrupt is unmasked, as Linux does */
    coproc_env_write32(dart, DART_ERROR, coproc_env_read32(dart, DART_ERROR));
    coproc_env_write32(dart, DART_ERROR_MASK, 0);

    coproc_env_write32(dart, DART_TLB_CMD,
                       (uint32_t)(FIELD_PREP(DART_TLB_CMD_OP, DART_TLB_CMD_OP_FLUSH_SID) |
                                  FIELD_PREP(DART_TLB_CMD_STREAM, stream)));
    for (uint32_t t = 0; coproc_env_read32(dart, DART_TLB_CMD) & DART_TLB_CMD_BUSY; t++) {
        if (t == DART_TLB_TIMEOUT_US)
            return false;
        coproc_env_udelay(env, 1);
    }
    return true;
}

uint32_t mtp_dart_take_error(struct coproc_regs *dart, uint32_t stream, uint64_t *addr)
{
    uint32_t error = coproc_env_read32(dart, DART_ERROR);

    if (!(error & DART_ERROR_FLAG))
        return 0;
    *addr = coproc_env_read32(dart, DART_ERROR_ADDR_LO) |
            ((uint64_t)coproc_env_read32(dart, DART_ERROR_ADDR_HI) << 32);
    coproc_env_write32(dart, DART_ERROR, error);
    coproc_env_write32(dart, DART_ERROR_STREAMS + 4u * (stream >> 5), 0xffffffffu);
    return error;
}
