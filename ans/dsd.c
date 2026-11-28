/* SPDX-License-Identifier: MIT */
/* Reads the ANS0 node's _DSD; see dsd.h. */

#include "dsd.h"
#include "format.h"

#define ACPI_OUTPUT_SIGNATURE 0x426f6541u /* 'BoeA', ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 */
#define ACPI_OUTPUT_HEADER    12u
#define ACPI_ARG_HEADER       4u

#define ACPI_ARG_INTEGER 0
#define ACPI_ARG_STRING  1
#define ACPI_ARG_BUFFER  2
#define ACPI_ARG_PACKAGE 3
#define ACPI_ARG_NONE    0xffff /* not an ACPI type: a property that is not there */

/* Device Properties UUID daffd814-6eba-4d8c-8a91-bc9bbf4aa301, as ToUUID lays it out. */
static const uint8_t device_properties_uuid[16] = {
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
    0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
};

/* The names of the ranges, by enum ans_region. */
static const char *const range_names[ANS_RGN_COUNT] = {"ans-nvme", "ans-0", "sart-ans-0",
                                                       "ans-pmgr"};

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

/* The properties the driver reads, as found; ACPI_ARG_NONE: not there. */
struct found {
    struct arg sart_version;
    struct arg secure_bar;
    struct arg nvme_line;
    struct arg memory_names;
    struct arg interrupt_names;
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

static bool get_integer(const struct arg *a, uint64_t *v)
{
    if (a->type != ACPI_ARG_INTEGER || (a->len != 4 && a->len != 8))
        return false;
    *v = rd32(a->data);
    if (a->len == 8)
        *v |= (uint64_t)rd32(a->data + 4) << 32;
    return true;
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

/* The place of the string s in a package of strings. */
static enum ans_dsd_result find_name(const struct arg *names, const char *s, uint32_t *at)
{
    struct args list;
    struct arg name;

    if (names->type != ACPI_ARG_PACKAGE)
        return ANS_DSD_MISSING;
    elements(names, &list);
    for (uint32_t i = 0; list.p < list.end; i++) {
        if (!next_arg(&list, &name))
            return ANS_DSD_BAD_BUFFER;
        if (string_is(&name, s)) {
            *at = i;
            return ANS_DSD_OK;
        }
    }
    return ANS_DSD_MISSING;
}

/* The property package: each element a package of (string key, value). */
static enum ans_dsd_result collect(const struct arg *props, struct found *f)
{
    struct args list;
    struct arg prop;

    elements(props, &list);
    while (list.p < list.end) {
        struct args pair;
        struct arg key, value;

        if (!next_arg(&list, &prop))
            return ANS_DSD_BAD_BUFFER;
        if (prop.type != ACPI_ARG_PACKAGE)
            return ANS_DSD_BAD_PROPERTY;
        elements(&prop, &pair);
        if (!next_arg(&pair, &key) || !next_arg(&pair, &value) || pair.p != pair.end ||
            key.type != ACPI_ARG_STRING)
            return ANS_DSD_BAD_PROPERTY;
        if (string_is(&key, "sart-version"))
            f->sart_version = value;
        else if (string_is(&key, "nvme-secure-bar"))
            f->secure_bar = value;
        else if (string_is(&key, "ans/nvme-interrupt-idx"))
            f->nvme_line = value;
        else if (string_is(&key, "memory-names"))
            f->memory_names = value;
        else if (string_is(&key, "interrupt-names"))
            f->interrupt_names = value;
        /* other keys: not ours to know, skipped */
    }
    return ANS_DSD_OK;
}

static enum ans_dsd_result resolve(const struct found *f, struct ans_dsd *dsd)
{
    enum ans_dsd_result r;
    uint64_t v;
    char name[16];

    if (f->sart_version.type == ACPI_ARG_NONE || f->nvme_line.type == ACPI_ARG_NONE)
        return ANS_DSD_MISSING;
    if (!get_integer(&f->sart_version, &v))
        return ANS_DSD_BAD_PROPERTY;
    dsd->sart_version = (uint32_t)v;
    dsd->secure_bar = false;
    if (f->secure_bar.type != ACPI_ARG_NONE) {
        if (!get_integer(&f->secure_bar, &v))
            return ANS_DSD_BAD_PROPERTY;
        dsd->secure_bar = v != 0;
    }
    for (uint32_t i = 0; i < ANS_RGN_COUNT; i++) {
        r = find_name(&f->memory_names, range_names[i], &dsd->range[i]);
        if (r)
            return r;
    }
    if (!get_integer(&f->nvme_line, &v))
        return ANS_DSD_BAD_PROPERTY;
    ans_format(name, sizeof(name), "ans-%u", (uint32_t)v);
    r = find_name(&f->interrupt_names, name, &dsd->line[ANS_LINE_NVME]);
    if (r)
        return r;
    return find_name(&f->interrupt_names, "ans-2", &dsd->line[ANS_LINE_MBOX]);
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

uint32_t ans_dsd_next_size(const void *buf)
{
    uint32_t need = rd32((const uint8_t *)buf + 4);

    return need <= ANS_DSD_MAX_SIZE ? need : 0;
}

enum ans_dsd_result ans_dsd_parse(const void *buf, uint32_t len, struct ans_dsd *dsd)
{
    const uint8_t *b = buf;
    struct args top;
    struct arg uuid, props;
    struct found f;
    uint32_t total;
    enum ans_dsd_result r;

    if (len < ACPI_OUTPUT_HEADER || rd32(b) != ACPI_OUTPUT_SIGNATURE)
        return ANS_DSD_BAD_BUFFER;
    total = rd32(b + 4);
    if (total < ACPI_OUTPUT_HEADER || total > len)
        return ANS_DSD_BAD_BUFFER;
    top.p = b + ACPI_OUTPUT_HEADER;
    top.end = b + total;

    f.sart_version.type = f.secure_bar.type = f.nvme_line.type = ACPI_ARG_NONE;
    f.memory_names.type = f.interrupt_names.type = ACPI_ARG_NONE;
    /* _DSD's elements (UUID, package, UUID, package ...) come as the top-level arguments */
    while (top.p < top.end) {
        if (!next_arg(&top, &uuid) || !next_arg(&top, &props))
            return ANS_DSD_BAD_BUFFER;
        if (is_properties_uuid(&uuid) && props.type == ACPI_ARG_PACKAGE) {
            r = collect(&props, &f);
            return r ? r : resolve(&f, dsd);
        }
    }
    return ANS_DSD_NO_UUID;
}
