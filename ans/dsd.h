/* SPDX-License-Identifier: MIT */
/*
 * Reads the two properties of the ANS0 node's _DSD from what ACPI returns for it.
 *
 * The firmware writes them (SiliconNT findings/0062 conclusions 1, 2), among every other
 * property of the hardware the device tree has ("node/property" keys; findings/0086), which
 * are integers, strings and packages and not this driver's to know:
 *   _DSD = Package { ToUUID("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
 *                    Package { Package (2) { "nvme-secure-bar", 1 },   only on some machines
 *                              Package (2) { "sart-version", 3 },      always
 *                              ... } }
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

struct ans_dsd {
    bool has_sart_version;
    uint64_t sart_version;
    bool has_secure_bar;
    uint64_t secure_bar;
};

enum ans_dsd_result {
    ANS_DSD_OK = 0,
    ANS_DSD_BAD_BUFFER,  /* not an ACPI output buffer, or an argument runs past its end */
    ANS_DSD_NO_UUID,     /* no package for the Device Properties UUID */
    ANS_DSD_BAD_PROPERTY /* a property is not a (string, integer) pair */
};

/*
 * Parses len bytes at buf. Fills dsd with what it found; keys it does not know are
 * skipped. Never reads past buf + len.
 */
enum ans_dsd_result ans_dsd_parse(const void *buf, uint32_t len, struct ans_dsd *dsd);

/*
 * The size to try next when size bytes at buf were too few: what ACPI says it needs (it
 * fills in the header, of which the Length is that), twice as many when it did not say so.
 * 0: more than ANS_DSD_MAX_SIZE.
 */
uint32_t ans_dsd_next_size(const void *buf, uint32_t size);

#endif
