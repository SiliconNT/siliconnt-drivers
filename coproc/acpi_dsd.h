/* SPDX-License-Identifier: MIT */
/*
 * Reads a node's _DSD out of what ACPI returns for it: the properties in the package of the
 * Device Properties UUID, each a (string key, value) pair. The SiliconNT firmware's nodes
 * (ANS0, MTP0, SMC0) list their register ranges and interrupt lines in _CRS in the order of
 * the device tree and name them in _DSD, in the same order, among every other property of
 * the hardware, keyed "node/property":
 *   _DSD = Package { ToUUID("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
 *                    Package { Package (2) { "memory-names", Package () { "ans-0", ... } },
 *                              Package (2) { "interrupt-names", Package () { "ans-0", ... } },
 *                              Package (2) { "sart-version", 3 },
 *                              ... } }
 * The place of a name in "memory-names" is the place of its range among the node's memory
 * ranges, and likewise for "interrupt-names" and the interrupts. What Windows makes of the
 * node: SiliconNT findings/0073 and findings/0139.
 *
 * The output buffer has the layout of ACPI_EVAL_OUTPUT_BUFFER_V1 in the WDK's acpiioct.h,
 * rewritten here so the parser builds without kernel headers and runs in the host tests:
 *   output:   u32 Signature 'BoeA' (0x426f6541), u32 Length (bytes, whole buffer),
 *             u32 Count, then Count arguments
 *   argument: u16 Type, u16 DataLength, then max(4, DataLength) bytes of data;
 *             the next argument follows straight after
 *   Type:     0 integer (DataLength 4 or 8, little endian), 1 string (with its NUL),
 *             2 buffer, 3 package (the data is the elements, one argument each)
 *
 * Pure C, no operating system: built into the drivers and their host tests.
 */
#ifndef COPROC_ACPI_DSD_H
#define COPROC_ACPI_DSD_H

#include "coproc_env.h"

enum coproc_dsd_result {
    COPROC_DSD_OK = 0,
    COPROC_DSD_END,          /* coproc_dsd_next(): no property left */
    COPROC_DSD_BAD_BUFFER,   /* not an ACPI output buffer, or an argument runs past its end */
    COPROC_DSD_NO_UUID,      /* no package for the Device Properties UUID */
    COPROC_DSD_BAD_PROPERTY, /* a property is not a (string, value) pair, or a value is not
                                of the type asked for */
    COPROC_DSD_MISSING       /* a property or a name asked for is not there */
};

#define COPROC_DSD_INTEGER 0
#define COPROC_DSD_STRING  1
#define COPROC_DSD_BUFFER  2
#define COPROC_DSD_PACKAGE 3

/* A key or a value, where it is in the buffer. */
struct coproc_dsd_value {
    uint16_t type;
    uint16_t len;
    const uint8_t *data;
};

/*
 * The arguments not yet taken off a run of them: the top-level arguments, the properties of
 * the Device Properties UUID, or the elements of one package.
 */
struct coproc_dsd_args {
    const uint8_t *p;
    const uint8_t *end;
};

/* Finds the properties in the len bytes at buf. */
enum coproc_dsd_result coproc_dsd_props(const void *buf, uint32_t len,
                                        struct coproc_dsd_args *props);

/* Takes the next property: COPROC_DSD_OK, or COPROC_DSD_END after the last. */
enum coproc_dsd_result coproc_dsd_next(struct coproc_dsd_args *props, struct coproc_dsd_value *key,
                                       struct coproc_dsd_value *value);

/* The value of the property key; COPROC_DSD_MISSING when there is none. */
enum coproc_dsd_result coproc_dsd_get(const void *buf, uint32_t len, const char *key,
                                      struct coproc_dsd_value *value);

/* Whether v is the string s. */
bool coproc_dsd_is(const struct coproc_dsd_value *v, const char *s);

/* The value of an integer; false when v is not one. */
bool coproc_dsd_integer(const struct coproc_dsd_value *v, uint64_t *out);

/* The place of the string name in a package of strings. */
enum coproc_dsd_result coproc_dsd_find_name(const struct coproc_dsd_value *names,
                                            const char *name, uint32_t *at);

/* Appends a package of 32-bit integers to w, which has room for cap words, at w[*n]. */
enum coproc_dsd_result coproc_dsd_words(const struct coproc_dsd_value *v, uint32_t *w,
                                        uint32_t cap, uint32_t *n);

/* The Length of the output header: what ACPI says it needs when the buffer was too small. */
uint32_t coproc_dsd_length(const void *buf);

#endif
