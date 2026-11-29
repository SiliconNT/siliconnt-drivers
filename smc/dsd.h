/* SPDX-License-Identifier: MIT */
/*
 * Finds a range or a line of the SMC0 node by its name in _DSD, out of what ACPI returns for
 * it (IOCTL_ACPI_EVAL_METHOD).
 *
 * The firmware lists the node's register ranges and interrupt lines in _CRS in the order of
 * the device tree and names them in _DSD, in the same order, among every other property
 * of the hardware, which are not this driver's to know:
 *   _DSD = Package { ToUUID("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
 *                    Package { Package (2) { "memory-names", Package () { "smc-0", ... } },
 *                              Package (2) { "interrupt-names", Package () { "smc-0", ... } },
 *                              ... } }
 * The place of a name in "memory-names" is the place of its range among the node's memory
 * ranges, and likewise for "interrupt-names" and the interrupts.
 *
 * The output buffer has the layout of ACPI_EVAL_OUTPUT_BUFFER_V1 in the WDK's acpiioct.h,
 * rewritten here so the parser builds without kernel headers and runs in the host test:
 *   output:   u32 Signature 'BoeA' (0x426f6541), u32 Length (bytes, whole buffer),
 *             u32 Count, then Count arguments
 *   argument: u16 Type, u16 DataLength, then max(4, DataLength) bytes of data;
 *             the next argument follows straight after
 *   Type:     0 integer, 1 string (with its NUL), 2 buffer, 3 package (the data is the
 *             elements, one argument each)
 *
 * Pure C, no Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef SMC_DSD_H
#define SMC_DSD_H

#include "../coproc/coproc_env.h"

/*
 * The buffer the driver evaluates _DSD into: a package of this format has at most 64 KiB
 * (its DataLength is 16 bits), and the properties are one package.
 */
#define SMC_DSD_SIZE (128u * 1024u)

enum smc_dsd_result {
    SMC_DSD_OK = 0,
    SMC_DSD_BAD_BUFFER,   /* not an ACPI output buffer, or an argument runs past its end */
    SMC_DSD_NO_UUID,      /* no package for the Device Properties UUID */
    SMC_DSD_BAD_PROPERTY, /* a property is not a (string, value) pair */
    SMC_DSD_MISSING       /* no property key holding a package with the string name */
};

/* The place of the string name in the package of strings the property key holds. */
enum smc_dsd_result smc_dsd_find(const void *buf, uint32_t len, const char *key,
                                 const char *name, uint32_t *at);

#endif
