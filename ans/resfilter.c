/* SPDX-License-Identifier: MIT */
/* Keeps only the interrupts the miniport uses; see resfilter.h. */

#include "resfilter.h"

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Moves the bytes [from, end) to `to` (to < from), front to back. */
static void move_down(uint8_t *to, const uint8_t *from, const uint8_t *end)
{
    while (from < end)
        *to++ = *from++;
}

/* Whether the whole list, as it says it is, lies inside [b, b + size). */
static bool list_fits(const uint8_t *b, uint32_t size)
{
    uint32_t off = ANS_RES_HEADER;
    uint32_t lists;

    if (size < ANS_RES_HEADER)
        return false;
    lists = rd32(b + 28);
    for (uint32_t l = 0; l < lists; l++) {
        uint32_t count;

        if (size - off < ANS_RES_LIST_HEADER)
            return false;
        count = rd32(b + off + 4);
        off += ANS_RES_LIST_HEADER;
        if (count > (size - off) / ANS_RES_DESCRIPTOR)
            return false;
        off += count * ANS_RES_DESCRIPTOR;
    }
    return true;
}

bool ans_res_filter(void *buf, uint32_t len, uint32_t keep, struct ans_res_result *result)
{
    uint8_t *b = buf;
    uint32_t size, lists, off;

    result->lists = result->kept = result->removed = 0;
    if (!b || len < ANS_RES_HEADER)
        return false;
    size = rd32(b);
    if (size > len || !list_fits(b, size))
        return false;

    lists = rd32(b + 28);
    off = ANS_RES_HEADER;
    for (uint32_t l = 0; l < lists; l++) {
        uint8_t *list = b + off;
        uint32_t count = rd32(list + 4);
        uint32_t seen = 0;  /* interrupts (not alternatives) met so far in this list */
        bool dropping = false;
        uint32_t i = 0;

        while (i < count) {
            uint8_t *d = list + ANS_RES_LIST_HEADER + i * ANS_RES_DESCRIPTOR;
            bool interrupt = d[1] == ANS_RES_TYPE_INTERRUPT;
            bool alternative = (d[0] & ANS_RES_ALTERNATIVE) != 0;
            bool drop;

            if (interrupt && !alternative) {
                seen++;
                dropping = seen > keep;
                if (!dropping)
                    result->kept++;
            } else if (!(interrupt && alternative)) {
                dropping = false;
            }
            drop = interrupt && dropping;
            if (!drop) {
                i++;
                continue;
            }
            /* take this descriptor out: everything after it in the buffer moves up */
            move_down(d, d + ANS_RES_DESCRIPTOR, b + size);
            size -= ANS_RES_DESCRIPTOR;
            count--;
            result->removed++;
        }
        wr32(list + 4, count);
        off += ANS_RES_LIST_HEADER + count * ANS_RES_DESCRIPTOR;
        result->lists++;
    }
    wr32(b, size);
    return true;
}
