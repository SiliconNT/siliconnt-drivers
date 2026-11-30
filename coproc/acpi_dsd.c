/* SPDX-License-Identifier: MIT */
/* Reads a node's _DSD; see acpi_dsd.h. */

#include "acpi_dsd.h"

#define ACPI_OUTPUT_SIGNATURE 0x426f6541u /* 'BoeA', ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 */
#define ACPI_OUTPUT_HEADER    12u
#define ACPI_ARG_HEADER       4u

/* Device Properties UUID daffd814-6eba-4d8c-8a91-bc9bbf4aa301, as ToUUID lays it out. */
static const uint8_t device_properties_uuid[16] = {
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
    0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
};

static uint32_t rd16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p)
{
    return rd16(p) | (rd16(p + 2) << 16);
}

/* Takes the next argument off a run of them; false when it would run past the end. */
static bool next_arg(struct coproc_dsd_props *a, struct coproc_dsd_value *out)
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

/* The elements of a package, as a run of arguments. */
static void elements(const struct coproc_dsd_value *package, struct coproc_dsd_props *list)
{
    list->p = package->data;
    list->end = package->data + package->len;
}

static bool is_properties_uuid(const struct coproc_dsd_value *a)
{
    if (a->type != COPROC_DSD_BUFFER || a->len != 16)
        return false;
    for (int i = 0; i < 16; i++) {
        if (a->data[i] != device_properties_uuid[i])
            return false;
    }
    return true;
}

enum coproc_dsd_result coproc_dsd_props(const void *buf, uint32_t len,
                                        struct coproc_dsd_props *props)
{
    const uint8_t *b = buf;
    struct coproc_dsd_props top;
    struct coproc_dsd_value uuid, package;
    uint32_t total;

    if (len < ACPI_OUTPUT_HEADER || rd32(b) != ACPI_OUTPUT_SIGNATURE)
        return COPROC_DSD_BAD_BUFFER;
    total = rd32(b + 4);
    if (total < ACPI_OUTPUT_HEADER || total > len)
        return COPROC_DSD_BAD_BUFFER;
    top.p = b + ACPI_OUTPUT_HEADER;
    top.end = b + total;

    /* _DSD's elements (UUID, package, UUID, package ...) come as the top-level arguments */
    while (top.p < top.end) {
        if (!next_arg(&top, &uuid) || !next_arg(&top, &package))
            return COPROC_DSD_BAD_BUFFER;
        if (is_properties_uuid(&uuid) && package.type == COPROC_DSD_PACKAGE) {
            elements(&package, props);
            return COPROC_DSD_OK;
        }
    }
    return COPROC_DSD_NO_UUID;
}

enum coproc_dsd_result coproc_dsd_next(struct coproc_dsd_props *props, struct coproc_dsd_value *key,
                                       struct coproc_dsd_value *value)
{
    struct coproc_dsd_props pair;
    struct coproc_dsd_value prop;

    if (props->p >= props->end)
        return COPROC_DSD_END;
    if (!next_arg(props, &prop))
        return COPROC_DSD_BAD_BUFFER;
    if (prop.type != COPROC_DSD_PACKAGE)
        return COPROC_DSD_BAD_PROPERTY;
    elements(&prop, &pair);
    if (!next_arg(&pair, key) || !next_arg(&pair, value) || pair.p != pair.end ||
        key->type != COPROC_DSD_STRING)
        return COPROC_DSD_BAD_PROPERTY;
    return COPROC_DSD_OK;
}

enum coproc_dsd_result coproc_dsd_get(const void *buf, uint32_t len, const char *key,
                                      struct coproc_dsd_value *value)
{
    struct coproc_dsd_props props;
    struct coproc_dsd_value k;
    enum coproc_dsd_result r = coproc_dsd_props(buf, len, &props);

    while (r == COPROC_DSD_OK) {
        r = coproc_dsd_next(&props, &k, value);
        if (r == COPROC_DSD_OK && coproc_dsd_is(&k, key))
            return COPROC_DSD_OK;
    }
    return r == COPROC_DSD_END ? COPROC_DSD_MISSING : r;
}

bool coproc_dsd_is(const struct coproc_dsd_value *v, const char *s)
{
    uint32_t i = 0;

    if (v->type != COPROC_DSD_STRING)
        return false;
    for (; s[i]; i++) {
        if (i >= v->len || v->data[i] != (uint8_t)s[i])
            return false;
    }
    /* the rest is the terminating NUL, if anything */
    return i == v->len || (i + 1 == v->len && v->data[i] == 0);
}

bool coproc_dsd_integer(const struct coproc_dsd_value *v, uint64_t *out)
{
    if (v->type != COPROC_DSD_INTEGER || (v->len != 4 && v->len != 8))
        return false;
    *out = rd32(v->data);
    if (v->len == 8)
        *out |= (uint64_t)rd32(v->data + 4) << 32;
    return true;
}

enum coproc_dsd_result coproc_dsd_find_name(const struct coproc_dsd_value *names,
                                            const char *name, uint32_t *at)
{
    struct coproc_dsd_props list;
    struct coproc_dsd_value s;

    if (names->type != COPROC_DSD_PACKAGE)
        return COPROC_DSD_BAD_PROPERTY;
    elements(names, &list);
    for (uint32_t i = 0; list.p < list.end; i++) {
        if (!next_arg(&list, &s))
            return COPROC_DSD_BAD_BUFFER;
        if (coproc_dsd_is(&s, name)) {
            *at = i;
            return COPROC_DSD_OK;
        }
    }
    return COPROC_DSD_MISSING;
}

enum coproc_dsd_result coproc_dsd_words(const struct coproc_dsd_value *v, uint32_t *w,
                                        uint32_t cap, uint32_t *n)
{
    struct coproc_dsd_props list;
    struct coproc_dsd_value e;
    uint64_t x;

    if (v->type != COPROC_DSD_PACKAGE)
        return COPROC_DSD_BAD_PROPERTY;
    elements(v, &list);
    while (list.p < list.end) {
        if (!next_arg(&list, &e))
            return COPROC_DSD_BAD_BUFFER;
        if (!coproc_dsd_integer(&e, &x) || x > 0xffffffffull || *n >= cap)
            return COPROC_DSD_BAD_PROPERTY;
        w[(*n)++] = (uint32_t)x;
    }
    return COPROC_DSD_OK;
}

uint32_t coproc_dsd_length(const void *buf)
{
    return rd32((const uint8_t *)buf + 4);
}
