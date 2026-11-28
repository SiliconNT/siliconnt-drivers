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

static bool kept(uint32_t place, const uint32_t *keep, uint32_t nkeep)
{
    for (uint32_t i = 0; i < nkeep; i++)
        if (keep[i] == place)
            return true;
    return false;
}

void ans_res_filter(void *buf, const uint32_t *keep, uint32_t nkeep,
                    struct ans_res_result *result)
{
    uint8_t *b = buf;
    uint32_t size = rd32(b);
    uint32_t lists = rd32(b + 28);
    uint32_t off = ANS_RES_HEADER;

    result->lists = result->kept = result->removed = 0;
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

            if (interrupt && !alternative) {
                dropping = !kept(seen, keep, nkeep);
                seen++;
                if (!dropping)
                    result->kept++;
            } else if (!interrupt) {
                dropping = false;
            }
            if (!(interrupt && dropping)) {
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
}
