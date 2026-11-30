/* SPDX-License-Identifier: MIT */
/* Reads the MTP0 node's _DSD; see dsd.h. */

#include "dsd.h"

#define DAPF_KEY  "dart-mtp/dapf-instance-0"
#define DAPF_KEY1 DAPF_KEY "+1" /* 255 words each: room for MTP_DAPF_MAX_ENTRIES */
#define RESET_KEY "multi-touch/function-afe-reset"

static const char *const range_names[MTP_RGN_COUNT] = {
    "mtp-0", "dart-mtp-0", "dart-mtp-1", "dockchannel-mtp-1", "dockchannel-mtp-2",
    "dockchannel-mtp-3", "mtp-buffers",
};

static const char *const line_names[MTP_LINE_COUNT] = {"mtp-2", "dart-mtp-0",
                                                       "dockchannel-mtp-0"};

/* Whether the string key ends in "/reg" (and its NUL). */
static bool ends_with_reg(const struct coproc_dsd_value *key)
{
    static const char tail[] = "/reg";
    uint32_t n = key->len, t = sizeof(tail);

    if (n <= t)
        return false;
    for (uint32_t i = 0; i < t; i++) {
        if (key->data[n - t + i] != (uint8_t)tail[i])
            return false;
    }
    return true;
}

/* The stream: the value of the one key ending in "/reg". */
static enum coproc_dsd_result find_stream(const void *buf, uint32_t len, uint32_t *stream)
{
    struct coproc_dsd_args props;
    struct coproc_dsd_value key, value, found = {0};
    uint32_t count = 0;
    uint64_t v;
    enum coproc_dsd_result r = coproc_dsd_props(buf, len, &props);

    if (r)
        return r;
    while ((r = coproc_dsd_next(&props, &key, &value)) == COPROC_DSD_OK) {
        if (ends_with_reg(&key)) {
            found = value;
            count++;
        }
    }
    if (r != COPROC_DSD_END)
        return r;
    if (count != 1)
        return count ? COPROC_DSD_BAD_PROPERTY : COPROC_DSD_MISSING;
    if (!coproc_dsd_integer(&found, &v) || v > 0xff)
        return COPROC_DSD_BAD_PROPERTY;
    *stream = (uint32_t)v;
    return COPROC_DSD_OK;
}

static enum coproc_dsd_result find_names(const void *buf, uint32_t len, const char *key,
                                         const char *const *names, uint32_t n, uint32_t *at)
{
    struct coproc_dsd_value list;
    enum coproc_dsd_result r = coproc_dsd_get(buf, len, key, &list);

    for (uint32_t i = 0; !r && i < n; i++)
        r = coproc_dsd_find_name(&list, names[i], &at[i]);
    return r;
}

/* The DAPF table, in one property or two. */
static enum coproc_dsd_result find_dapf(const void *buf, uint32_t len, struct mtp_dsd *dsd)
{
    struct coproc_dsd_value value;
    uint32_t *w = &dsd->dapf[0][0];
    uint32_t cap = MTP_DAPF_MAX_ENTRIES * MTP_DAPF_WORDS, words = 0;
    enum coproc_dsd_result r = coproc_dsd_get(buf, len, DAPF_KEY, &value);

    if (!r)
        r = coproc_dsd_words(&value, w, cap, &words);
    if (r)
        return r;
    /* the second part is there only when the table is longer than 255 words */
    r = coproc_dsd_get(buf, len, DAPF_KEY1, &value);
    if (r == COPROC_DSD_OK)
        r = coproc_dsd_words(&value, w, cap, &words);
    else if (r == COPROC_DSD_MISSING)
        r = COPROC_DSD_OK;
    if (r)
        return r;
    if (words == 0 || words % MTP_DAPF_WORDS)
        return COPROC_DSD_BAD_PROPERTY;
    dsd->dapf_entries = words / MTP_DAPF_WORDS;
    return COPROC_DSD_OK;
}

enum coproc_dsd_result mtp_dsd_parse(const void *buf, uint32_t len, struct mtp_dsd *dsd)
{
    struct coproc_dsd_value value;
    uint32_t n = 0;
    enum coproc_dsd_result r;

    r = find_names(buf, len, "memory-names", range_names, MTP_RGN_COUNT, dsd->range);
    if (!r)
        r = find_names(buf, len, "interrupt-names", line_names, MTP_LINE_COUNT, dsd->line);
    if (!r)
        r = find_stream(buf, len, &dsd->stream);
    if (!r)
        r = find_dapf(buf, len, dsd);
    if (r)
        return r;

    r = coproc_dsd_get(buf, len, RESET_KEY, &value);
    dsd->has_reset = false;
    if (r == COPROC_DSD_MISSING)
        return COPROC_DSD_OK;
    if (!r)
        r = coproc_dsd_words(&value, dsd->reset, 4, &n);
    if (!r && n != 4)
        r = COPROC_DSD_BAD_PROPERTY;
    dsd->has_reset = r == COPROC_DSD_OK;
    return r;
}
