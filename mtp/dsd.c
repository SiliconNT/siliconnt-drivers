/* SPDX-License-Identifier: MIT */
/* Reads the MTP0 node's _DSD; see dsd.h. Walks the buffer as ../smc/dsd.c does. */

#include "dsd.h"

#define ACPI_OUTPUT_SIGNATURE 0x426f6541u /* 'BoeA', ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 */
#define ACPI_OUTPUT_HEADER    12u
#define ACPI_ARG_HEADER       4u

#define ACPI_ARG_INTEGER 0
#define ACPI_ARG_STRING  1
#define ACPI_ARG_BUFFER  2
#define ACPI_ARG_PACKAGE 3
#define ACPI_ARG_NONE    0xffff /* not an ACPI type: a property that is not there */

#define DAPF_KEY   "dart-mtp/dapf-instance-0"
#define RESET_KEY  "multi-touch/function-afe-reset"
#define DAPF_PARTS 2 /* 255 words each: room for MTP_DAPF_MAX_ENTRIES */

/* Device Properties UUID daffd814-6eba-4d8c-8a91-bc9bbf4aa301, as ToUUID lays it out. */
static const uint8_t device_properties_uuid[16] = {
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
    0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
};

static const char *const range_names[MTP_RGN_COUNT] = {
    "mtp-0", "dart-mtp-0", "dart-mtp-1", "dockchannel-mtp-1", "dockchannel-mtp-2",
    "dockchannel-mtp-3", "mtp-buffers",
};

static const char *const line_names[MTP_LINE_COUNT] = {"mtp-2", "dart-mtp-0",
                                                       "dockchannel-mtp-0"};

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
    struct arg memory_names;
    struct arg interrupt_names;
    struct arg stream;
    uint32_t streams; /* keys ending in "/reg" */
    struct arg dapf[DAPF_PARTS];
    struct arg reset;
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

/* The length of a string argument without its terminating NUL. */
static uint32_t string_len(const struct arg *a)
{
    return a->len && a->data[a->len - 1] == 0 ? a->len - 1u : a->len;
}

static bool string_is(const struct arg *a, const char *s)
{
    uint32_t n = string_len(a), i = 0;

    if (a->type != ACPI_ARG_STRING)
        return false;
    for (; s[i]; i++) {
        if (i >= n || a->data[i] != (uint8_t)s[i])
            return false;
    }
    return i == n;
}

/* Which part of the DAPF table the key holds: DAPF_KEY is 0, DAPF_KEY "+1" is 1; else -1. */
static int dapf_part(const struct arg *key)
{
    uint32_t n = string_len(key), k = sizeof(DAPF_KEY) - 1;

    if (string_is(key, DAPF_KEY))
        return 0;
    for (uint32_t i = 0; i < k; i++) {
        if (i >= n || key->data[i] != (uint8_t)DAPF_KEY[i])
            return -1;
    }
    if (n != k + 2 || key->data[k] != '+' || key->data[k + 1] < '1' ||
        key->data[k + 1] >= '0' + DAPF_PARTS)
        return -1;
    return key->data[k + 1] - '0';
}

static bool ends_with_reg(const struct arg *key)
{
    static const char tail[] = "/reg";
    uint32_t n = string_len(key), t = sizeof(tail) - 1;

    if (n <= t)
        return false;
    for (uint32_t i = 0; i < t; i++) {
        if (key->data[n - t + i] != (uint8_t)tail[i])
            return false;
    }
    return true;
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

/* Appends the words of a package of 32-bit integers to w, which has room for cap. */
static enum mtp_dsd_result get_words(const struct arg *pkg, uint32_t *w, uint32_t cap,
                                     uint32_t *n)
{
    struct args list;
    struct arg e;
    uint64_t v;

    if (pkg->type != ACPI_ARG_PACKAGE)
        return MTP_DSD_BAD_PROPERTY;
    elements(pkg, &list);
    while (list.p < list.end) {
        if (!next_arg(&list, &e))
            return MTP_DSD_BAD_BUFFER;
        if (!get_integer(&e, &v) || v > 0xffffffffull || *n >= cap)
            return MTP_DSD_BAD_PROPERTY;
        w[(*n)++] = (uint32_t)v;
    }
    return MTP_DSD_OK;
}

/* The place of the string s in a package of strings. */
static enum mtp_dsd_result find_name(const struct arg *names, const char *s, uint32_t *at)
{
    struct args list;
    struct arg name;

    if (names->type != ACPI_ARG_PACKAGE)
        return MTP_DSD_MISSING;
    elements(names, &list);
    for (uint32_t i = 0; list.p < list.end; i++) {
        if (!next_arg(&list, &name))
            return MTP_DSD_BAD_BUFFER;
        if (string_is(&name, s)) {
            *at = i;
            return MTP_DSD_OK;
        }
    }
    return MTP_DSD_MISSING;
}

/* The property package: each element a package of (string key, value). */
static enum mtp_dsd_result collect(const struct arg *props, struct found *f)
{
    struct args list;
    struct arg prop;

    elements(props, &list);
    while (list.p < list.end) {
        struct args pair;
        struct arg key, value;
        int part;

        if (!next_arg(&list, &prop))
            return MTP_DSD_BAD_BUFFER;
        if (prop.type != ACPI_ARG_PACKAGE)
            return MTP_DSD_BAD_PROPERTY;
        elements(&prop, &pair);
        if (!next_arg(&pair, &key) || !next_arg(&pair, &value) || pair.p != pair.end ||
            key.type != ACPI_ARG_STRING)
            return MTP_DSD_BAD_PROPERTY;
        part = dapf_part(&key);
        if (string_is(&key, "memory-names")) {
            f->memory_names = value;
        } else if (string_is(&key, "interrupt-names")) {
            f->interrupt_names = value;
        } else if (string_is(&key, RESET_KEY)) {
            f->reset = value;
        } else if (part >= 0) {
            f->dapf[part] = value;
        } else if (ends_with_reg(&key)) {
            f->stream = value;
            f->streams++;
        }
        /* other keys: not ours to know, skipped */
    }
    return MTP_DSD_OK;
}

static enum mtp_dsd_result resolve(const struct found *f, struct mtp_dsd *dsd)
{
    uint32_t words = 0, n = 0;
    enum mtp_dsd_result r;
    uint64_t v;

    for (uint32_t i = 0; i < MTP_RGN_COUNT; i++) {
        r = find_name(&f->memory_names, range_names[i], &dsd->range[i]);
        if (r)
            return r;
    }
    for (uint32_t i = 0; i < MTP_LINE_COUNT; i++) {
        r = find_name(&f->interrupt_names, line_names[i], &dsd->line[i]);
        if (r)
            return r;
    }

    if (f->streams != 1)
        return f->streams ? MTP_DSD_BAD_PROPERTY : MTP_DSD_MISSING;
    if (!get_integer(&f->stream, &v) || v > 0xff)
        return MTP_DSD_BAD_PROPERTY;
    dsd->stream = (uint32_t)v;

    if (f->dapf[0].type == ACPI_ARG_NONE)
        return MTP_DSD_MISSING;
    for (uint32_t p = 0; p < DAPF_PARTS && f->dapf[p].type != ACPI_ARG_NONE; p++) {
        r = get_words(&f->dapf[p], &dsd->dapf[0][0], MTP_DAPF_MAX_ENTRIES * MTP_DAPF_WORDS,
                      &words);
        if (r)
            return r;
    }
    if (words == 0 || words % MTP_DAPF_WORDS)
        return MTP_DSD_BAD_PROPERTY;
    dsd->dapf_entries = words / MTP_DAPF_WORDS;

    dsd->has_reset = f->reset.type != ACPI_ARG_NONE;
    if (dsd->has_reset) {
        r = get_words(&f->reset, dsd->reset, 4, &n);
        if (r)
            return r;
        if (n != 4)
            return MTP_DSD_BAD_PROPERTY;
    }
    return MTP_DSD_OK;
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

enum mtp_dsd_result mtp_dsd_parse(const void *buf, uint32_t len, struct mtp_dsd *dsd)
{
    const uint8_t *b = buf;
    struct args top;
    struct arg uuid, props;
    struct found f;
    uint32_t total;
    enum mtp_dsd_result r;

    if (len < ACPI_OUTPUT_HEADER || rd32(b) != ACPI_OUTPUT_SIGNATURE)
        return MTP_DSD_BAD_BUFFER;
    total = rd32(b + 4);
    if (total < ACPI_OUTPUT_HEADER || total > len)
        return MTP_DSD_BAD_BUFFER;
    top.p = b + ACPI_OUTPUT_HEADER;
    top.end = b + total;

    f.memory_names.type = f.interrupt_names.type = f.stream.type = ACPI_ARG_NONE;
    f.reset.type = ACPI_ARG_NONE;
    for (uint32_t p = 0; p < DAPF_PARTS; p++)
        f.dapf[p].type = ACPI_ARG_NONE;
    f.streams = 0;
    /* _DSD's elements (UUID, package, UUID, package ...) come as the top-level arguments */
    while (top.p < top.end) {
        if (!next_arg(&top, &uuid) || !next_arg(&top, &props))
            return MTP_DSD_BAD_BUFFER;
        if (is_properties_uuid(&uuid) && props.type == ACPI_ARG_PACKAGE) {
            r = collect(&props, &f);
            return r ? r : resolve(&f, dsd);
        }
    }
    return MTP_DSD_NO_UUID;
}
