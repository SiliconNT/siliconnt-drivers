/* SPDX-License-Identifier: MIT */
/*
 * What the MTP driver reads out of the MTP0 node's _DSD (ACPI\SLNT0002), out of what ACPI
 * returns for it (IOCTL_ACPI_EVAL_METHOD).
 *
 * The firmware lists the node's register ranges and interrupt lines in _CRS in the order of
 * the device tree and names them in _DSD, in the same order. Every other property of
 * /arm-io/mtp, /arm-io/dart-mtp, /arm-io/dockchannel-mtp and the nodes below them is
 * there too, keyed "node/property" (SiliconNT docs/design/firmware.md):
 *   _DSD = Package { ToUUID("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
 *                    Package { Package (2) { "memory-names", Package () { "mtp-0", ... } },
 *                              Package (2) { "interrupt-names", Package () { "mtp-0", ... } },
 *                              Package (2) { "dart-mtp/dapf-instance-0", Package () { ... } },
 *                              ... } }
 * A value of more than 255 words is split into "key", "key+1", "key+2" ...
 *
 * The output buffer has the layout of ACPI_EVAL_OUTPUT_BUFFER_V1 in the WDK's acpiioct.h,
 * as ../smc/dsd.h describes it.
 *
 * Pure C, no Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef MTP_DSD_H
#define MTP_DSD_H

#include "../coproc/coproc_env.h"

/* The buffer the driver evaluates _DSD into, as ../smc/dsd.h. */
#define MTP_DSD_SIZE (128u * 1024u)

/* The register ranges the driver uses, by their names in "memory-names". */
enum mtp_range {
    MTP_RGN_ASC = 0,   /* "mtp-0": the coprocessor's control register and mailbox */
    MTP_RGN_DART,      /* "dart-mtp-0" */
    MTP_RGN_DAPF,      /* "dart-mtp-1" */
    MTP_RGN_DC_IRQ,    /* "dockchannel-mtp-1": the DockChannel's interrupt mask and flags */
    MTP_RGN_DC_CONFIG, /* "dockchannel-mtp-2": its thresholds */
    MTP_RGN_DC_DATA,   /* "dockchannel-mtp-3": its FIFOs */
    MTP_RGN_BUFFERS,   /* "mtp-buffers": the memory the firmware keeps for the MTP */
    MTP_RGN_COUNT
};

/* The interrupt lines, by their names in "interrupt-names". */
enum mtp_line {
    MTP_LINE_MBOX = 0, /* "mtp-2": the mailbox has a message */
    MTP_LINE_DART,     /* "dart-mtp-0" */
    MTP_LINE_DC,       /* "dockchannel-mtp-0" */
    MTP_LINE_COUNT
};

/* A DAPF entry of dapf-instance-0 is 13 words (52 bytes). The M4 has 9. */
#define MTP_DAPF_WORDS       13
#define MTP_DAPF_MAX_ENTRIES 32

enum mtp_dsd_result {
    MTP_DSD_OK = 0,
    MTP_DSD_BAD_BUFFER,   /* not an ACPI output buffer, or an argument runs past its end */
    MTP_DSD_NO_UUID,      /* no package for the Device Properties UUID */
    MTP_DSD_BAD_PROPERTY, /* a property is not a (string, value) pair, or not of its shape */
    MTP_DSD_MISSING       /* a property or a name the driver needs is not there */
};

struct mtp_dsd {
    uint32_t range[MTP_RGN_COUNT]; /* the place of each among the node's memory ranges */
    uint32_t line[MTP_LINE_COUNT]; /* the place of each among its interrupts */
    /*
     * The DART stream of the MTP: "reg" of the node "iommu-parent" of /arm-io/mtp names.
     * The firmware copies no other "reg" into _DSD, so it is the one key ending in "/reg".
     */
    uint32_t stream;
    uint32_t dapf[MTP_DAPF_MAX_ENTRIES][MTP_DAPF_WORDS]; /* "dart-mtp/dapf-instance-0" */
    uint32_t dapf_entries;
    /*
     * "multi-touch/function-afe-reset": phandle, function ("pKW4"), SMC key, value. Without
     * it the driver does not touch the trackpad's reset pin (docs/design/keyboard-trackpad.md).
     */
    bool has_reset;
    uint32_t reset[4];
};

enum mtp_dsd_result mtp_dsd_parse(const void *buf, uint32_t len, struct mtp_dsd *dsd);

#endif
