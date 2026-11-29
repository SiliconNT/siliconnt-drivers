/* SPDX-License-Identifier: MIT */
/* Finds names in the SMC0 node's _DSD; see dsd.h. Reads the buffer as ../ans/dsd.c does. */

#include "dsd.h"

#define ACPI_OUTPUT_SIGNATURE 0x426f6541u /* 'BoeA', ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 */
#define ACPI_OUTPUT_HEADER    12u
#define ACPI_ARG_HEADER       4u

#define ACPI_ARG_STRING  1
#define ACPI_ARG_BUFFER  2
#define ACPI_ARG_PACKAGE 3

/* Device Properties UUID daffd814-6eba-4d8c-8a91-bc9bbf4aa301, as ToUUID lays it out. */
static const uint8_t device_properties_uuid[16] = {
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
    0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
};

/* One argument, as found in the buffer. */
struct arg {
    uint16_t type;
    uint16_t len;
    const uint8_t *data;
};

/* A run of consecutive arguments. */
struct args {
    const uint8_t *p;
    const uint8_t *end;
};

static uint32_t rd16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p)
{
    return rd16(p) | (rd16(p + 2) << 16);
}

/* Takes the next argument off the run; false when it would run past the end. */
static bool next_arg(struct args *a, struct arg *out)
{
    size_t room = (size_t)(a->end - a->p);
    uint32_t len, size;

    if (room < ACPI_ARG_HEADER)
        return false;
    out->type = (uint16_t)rd16(a->p);
    len = rd16(a->p + 2);
    out->len = (uint16_t)len;
    size = ACPI_ARG_HEADER + (len > 4 ? len : 4);
    if (size > room)
        return false;
    out->data = a->p + ACPI_ARG_HEADER;
    a->p += size;
    return true;
}

static void elements(const struct arg *package, struct args *list)
{
    list->p = package->data;
    list->end = package->data + package->len;
}

static bool string_is(const struct arg *a, const char *s)
{
    uint32_t i = 0;

    if (a->type != ACPI_ARG_STRING)
        return false;
    for (; s[i]; i++) {
        if (i >= a->len || a->data[i] != (uint8_t)s[i])
            return false;
    }
    /* the rest is the terminating NUL, if anything */
    return i == a->len || (i + 1 == a->len && a->data[i] == 0);
}

static bool is_properties_uuid(const struct arg *a)
{
    if (a->type != ACPI_ARG_BUFFER || a->len != 16)
        return false;
    for (int i = 0; i < 16; i++) {
        if (a->data[i] != device_properties_uuid[i])
            return false;
    }
    return true;
}

/* The place of the string s in a package of strings. */
static enum smc_dsd_result find_name(const struct arg *names, const char *s, uint32_t *at)
{
    struct args list;
    struct arg name;

    if (names->type != ACPI_ARG_PACKAGE)
        return SMC_DSD_MISSING;
    elements(names, &list);
    for (uint32_t i = 0; list.p < list.end; i++) {
        if (!next_arg(&list, &name))
            return SMC_DSD_BAD_BUFFER;
        if (string_is(&name, s)) {
            *at = i;
            return SMC_DSD_OK;
        }
    }
    return SMC_DSD_MISSING;
}

/* The property package: each element a package of (string key, value). */
static enum smc_dsd_result find_in_properties(const struct arg *props, const char *key,
                                              const char *name, uint32_t *at)
{
    struct args list;
    struct arg prop;

    elements(props, &list);
    while (list.p < list.end) {
        struct args pair;
        struct arg k, value;

        if (!next_arg(&list, &prop))
            return SMC_DSD_BAD_BUFFER;
        if (prop.type != ACPI_ARG_PACKAGE)
            return SMC_DSD_BAD_PROPERTY;
        elements(&prop, &pair);
        if (!next_arg(&pair, &k) || !next_arg(&pair, &value) || pair.p != pair.end ||
            k.type != ACPI_ARG_STRING)
            return SMC_DSD_BAD_PROPERTY;
        if (string_is(&k, key))
            return find_name(&value, name, at);
    }
    return SMC_DSD_MISSING;
}

enum smc_dsd_result smc_dsd_find(const void *buf, uint32_t len, const char *key,
                                 const char *name, uint32_t *at)
{
    const uint8_t *b = buf;
    struct args top;
    struct arg uuid, props;
    uint32_t total;

    if (len < ACPI_OUTPUT_HEADER || rd32(b) != ACPI_OUTPUT_SIGNATURE)
        return SMC_DSD_BAD_BUFFER;
    total = rd32(b + 4);
    if (total < ACPI_OUTPUT_HEADER || total > len)
        return SMC_DSD_BAD_BUFFER;
    top.p = b + ACPI_OUTPUT_HEADER;
    top.end = b + total;

    /* _DSD's elements (UUID, package, UUID, package ...) come as the top-level arguments */
    while (top.p < top.end) {
        if (!next_arg(&top, &uuid) || !next_arg(&top, &props))
            return SMC_DSD_BAD_BUFFER;
        if (is_properties_uuid(&uuid) && props.type == ACPI_ARG_PACKAGE)
            return find_in_properties(&props, key, name, at);
    }
    return SMC_DSD_NO_UUID;
}
