/* SPDX-License-Identifier: MIT */
/*
 * Reads what the miniport needs from the ANS0 node's _DSD, out of what ACPI returns for it.
 *
 * The firmware lists the controller's register ranges and interrupt lines in _CRS in the
 * order of the device tree and names them in _DSD, in the same order, among every other
 * property of the hardware the device tree has, which are not this driver's to know:
 *   _DSD = Package { ToUUID("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
 *                    Package { Package (2) { "memory-names", Package () { "ans-0", ... } },
 *                              Package (2) { "interrupt-names", Package () { "ans-0", ... } },
 *                              Package (2) { "nvme-secure-bar", 1 },   only on some machines
 *                              Package (2) { "sart-version", 3 },
 *                              Package (2) { "ans/nvme-interrupt-idx", 4 },
 *                              ... } }
 * The driver takes its ranges and lines by name:
 *   memory-names     "ans-nvme" (the NVMe registers), "ans-0" (coprocessor and mailbox),
 *                    "sart-ans-0" (the SART), "ans-pmgr" (the reset register)
 *   interrupt-names  "ans-N" with N the value of "ans/nvme-interrupt-idx" (the controller's
 *                    line) and "ans-2" (the mailbox's "message received")
 * What Windows makes of the node: SiliconNT findings/0073 and findings/0139.
 *
 * The miniport evaluates _DSD with StorPortInvokeAcpiMethod; the output buffer has
 * the layout of ACPI_EVAL_OUTPUT_BUFFER_V1 in the WDK's acpiioct.h, rewritten here so
 * the parser builds without kernel headers and runs in the host test:
 *
 *   output:   u32 Signature 'BoeA' (0x426f6541), u32 Length (bytes, whole buffer),
 *             u32 Count, then Count arguments
 *   argument: u16 Type, u16 DataLength, then max(4, DataLength) bytes of data;
 *             the next argument follows straight after
 *   Type:     0 integer (DataLength 4 or 8, little endian), 1 string (with its NUL),
 *             2 buffer, 3 package (the data is the elements, one argument each)
 *
 * Pure C, no Storport: built into the miniport and the host test (test/host_test.c).
 */
#ifndef ANS_DSD_H
#define ANS_DSD_H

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

enum ans_dsd_result {
    ANS_DSD_OK = 0,
    ANS_DSD_BAD_BUFFER,   /* not an ACPI output buffer, or an argument runs past its end */
    ANS_DSD_NO_UUID,      /* no package for the Device Properties UUID */
    ANS_DSD_BAD_PROPERTY, /* a property is not a (string, value) pair, or one the driver reads
                             has a value of another type */
    ANS_DSD_MISSING       /* a property or a name the driver needs is not there */
};

/* Parses len bytes at buf into dsd. Keys it does not know are skipped. */
enum ans_dsd_result ans_dsd_parse(const void *buf, uint32_t len, struct ans_dsd *dsd);

/*
 * The size to try next when the buffer at buf was too small: what ACPI says it needs (it
 * fills in the header, of which the Length is that). 0: more than ANS_DSD_MAX_SIZE.
 */
uint32_t ans_dsd_next_size(const void *buf);

#endif
