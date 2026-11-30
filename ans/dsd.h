/* SPDX-License-Identifier: MIT */
/*
 * Reads what the miniport needs from the ANS0 node's _DSD, out of what ACPI returns for it.
 *
 * The miniport evaluates _DSD with StorPortInvokeAcpiMethod and reads it with
 * ../coproc/acpi_dsd.h, which says what is in it. The driver takes:
 *   sart-version, nvme-secure-bar (only on some machines), ans/nvme-interrupt-idx
 *   memory-names     "ans-nvme" (the NVMe registers), "ans-0" (coprocessor and mailbox),
 *                    "sart-ans-0" (the SART), "ans-pmgr" (the reset register)
 *   interrupt-names  "ans-N" with N the value of "ans/nvme-interrupt-idx" (the controller's
 *                    line) and "ans-2" (the mailbox's "message received")
 *
 * Pure C, no Storport: built into the miniport and the host test (test/host_test.c).
 */
#ifndef ANS_DSD_H
#define ANS_DSD_H

#include "../coproc/acpi_dsd.h"
#include "core/ans_env.h"

/*
 * How large a buffer the miniport tries first, and the largest: a package of this format has
 * at most 64 KiB (its DataLength is 16 bits), and the properties are one package. The first
 * only saves asking twice.
 */
#define ANS_DSD_FIRST_SIZE (4u * 1024u)
#define ANS_DSD_MAX_SIZE   (128u * 1024u)

/* The two lines the miniport keeps, by their place in ans_dsd.line. */
enum ans_dsd_line {
    ANS_LINE_NVME = 0, /* "ans-N", N from "ans/nvme-interrupt-idx" */
    ANS_LINE_MBOX = 1, /* "ans-2" */
    ANS_LINE_COUNT
};

struct ans_dsd {
    uint32_t sart_version;
    bool secure_bar;               /* "nvme-secure-bar" is there and not 0 */
    uint32_t range[ANS_RGN_COUNT]; /* by enum ans_region: the place of each name in
                                      "memory-names", which is its place among the node's
                                      memory ranges */
    uint32_t line[ANS_LINE_COUNT]; /* the place of each name in "interrupt-names", which is
                                      its place among the node's interrupts */
};

/* Parses len bytes at buf into dsd. Keys it does not know are skipped. */
enum coproc_dsd_result ans_dsd_parse(const void *buf, uint32_t len, struct ans_dsd *dsd);

/*
 * The size to try next when the buffer at buf was too small: what ACPI says it needs (it
 * fills in the header, of which the Length is that). 0: more than ANS_DSD_MAX_SIZE.
 */
uint32_t ans_dsd_next_size(const void *buf);

#endif
