/* SPDX-License-Identifier: MIT */
/* Reads the ANS0 node's _DSD; see dsd.h. */

#include "dsd.h"
#include "format.h"

/* The names of the ranges, by enum ans_region. */
static const char *const range_names[ANS_RGN_COUNT] = {"ans-nvme", "ans-0", "sart-ans-0",
                                                       "ans-pmgr"};

/* The value of an integer property. */
static enum coproc_dsd_result get_integer(const void *buf, uint32_t len, const char *key,
                                          uint64_t *v)
{
    struct coproc_dsd_value value;
    enum coproc_dsd_result r = coproc_dsd_get(buf, len, key, &value);

    if (r)
        return r;
    return coproc_dsd_integer(&value, v) ? COPROC_DSD_OK : COPROC_DSD_BAD_PROPERTY;
}

enum coproc_dsd_result ans_dsd_parse(const void *buf, uint32_t len, struct ans_dsd *dsd)
{
    struct coproc_dsd_value names;
    enum coproc_dsd_result r;
    uint64_t v;
    char name[16];

    r = get_integer(buf, len, "sart-version", &v);
    if (r)
        return r;
    dsd->sart_version = (uint32_t)v;
    r = get_integer(buf, len, "nvme-secure-bar", &v);
    if (r && r != COPROC_DSD_MISSING)
        return r;
    dsd->secure_bar = r == COPROC_DSD_OK && v != 0;

    r = coproc_dsd_get(buf, len, "memory-names", &names);
    for (uint32_t i = 0; !r && i < ANS_RGN_COUNT; i++)
        r = coproc_dsd_find_name(&names, range_names[i], &dsd->range[i]);
    if (r)
        return r;

    r = get_integer(buf, len, "ans/nvme-interrupt-idx", &v);
    if (r)
        return r;
    ans_format(name, sizeof(name), "ans-%u", (uint32_t)v);
    r = coproc_dsd_get(buf, len, "interrupt-names", &names);
    if (!r)
        r = coproc_dsd_find_name(&names, name, &dsd->line[ANS_LINE_NVME]);
    if (!r)
        r = coproc_dsd_find_name(&names, "ans-2", &dsd->line[ANS_LINE_MBOX]);
    return r;
}

uint32_t ans_dsd_next_size(const void *buf)
{
    uint32_t need = coproc_dsd_length(buf);

    return need <= ANS_DSD_MAX_SIZE ? need : 0;
}
