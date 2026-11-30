/* SPDX-License-Identifier: MIT */
/*
 * The MTP's DART (dart-mtp, "apple,t8110-dart" in Linux's device trees of every chip with
 * an MTP) and its DAPF. Taken from m1n1 v1.9.9 (809541515659) src/dart.c, the t8110 parts, and
 * src/dapf.c, dapf_init_t8110a(); see ../coproc/LICENSE.m1n1. The error interrupt as Linux
 * handles it (AsahiLinux/linux asahi-wip 201be96df565 drivers/iommu/apple-dart.c lines
 * 116-133, 640-646, 1390-1430; only the registers are taken).
 *
 * The driver builds the page tables of the MTP's stream in "mtp-buffers", the memory the
 * firmware keeps for the MTP, and maps only that memory (SiliconNT
 * docs/design/keyboard-trackpad.md): the tables at its start, then the buffers, which the
 * MTP reaches from device address MTP_IOVA_BASE on. Two levels of tables as m1n1 sets them:
 * the stream's TTBR points at a level-1 table, which points at level-2 tables, 2048 entries
 * each, 16 KiB pages.
 *
 * Only the MTP's stream is turned on; the others stay as iBoot left them, and "remap" of
 * the device tree is not applied.
 */
#ifndef MTP_DART_H
#define MTP_DART_H

#include "../coproc/coproc_env.h"
#include "dsd.h"

#define MTP_PAGE      0x4000u
#define MTP_IOVA_BASE 0x8000u /* as m1n1's experiments/mtp.py and labs R43-R98 */

/* One DAPF entry of dapf-instance-0 (13 words), as m1n1's struct dapf_t8110_config. */
struct mtp_dapf_entry {
    uint64_t start;
    uint64_t end;
    uint32_t r0;
    uint32_t r4;
    uint32_t r20;
};

void mtp_dapf_decode(const uint32_t w[MTP_DAPF_WORDS], struct mtp_dapf_entry *e);

/* Writes the n entries into the DAPF registers ("dart-mtp-1"), with no read back. */
void mtp_dapf_write(struct coproc_regs *dapf, const uint32_t (*w)[MTP_DAPF_WORDS], uint32_t n);

/* How "mtp-buffers" is used: offsets from its start. */
struct mtp_pt_layout {
    uint32_t l2_tables;  /* level-2 tables, after the level-1 table */
    uint64_t buf_offset; /* the buffers start here: after the tables */
    uint64_t buf_size;   /* mapped at MTP_IOVA_BASE */
};

/* false when the region is not whole pages, or too small for the tables and one page. */
bool mtp_pt_layout(uint64_t region_size, struct mtp_pt_layout *l);

uint32_t mtp_pt_l1_index(uint64_t iova);
uint32_t mtp_pt_l2_index(uint64_t iova);
uint64_t mtp_pt_leaf(uint64_t pa);  /* a page of the buffers */
uint64_t mtp_pt_table(uint64_t pa); /* a level-1 entry pointing at a level-2 table */
uint32_t mtp_pt_ttbr(uint64_t pa);  /* the stream's TTBR pointing at the level-1 table */

/*
 * Builds the tables in the region (mapped at region->va, physical region->dva) and points
 * the stream at them: turns the stream on, sets its TTBR, turns translation on, clears and
 * unmasks the error interrupt, flushes the stream's TLB. Only when the MTP is not running.
 * Returns false when the flush did not finish in 100 microseconds.
 */
bool mtp_dart_start(struct coproc_env *env, struct coproc_regs *dart, uint32_t stream,
                    const struct coproc_dma *region, const struct mtp_pt_layout *l);

/*
 * The error register, cleared, when it holds an error (bit 31), with the address it was
 * about in *addr; else 0.
 */
uint32_t mtp_dart_take_error(struct coproc_regs *dart, uint32_t stream, uint64_t *addr);

#endif
