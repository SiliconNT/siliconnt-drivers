/* SPDX-License-Identifier: MIT */
/* The trackpad's firmware and power sequence files; see fwfile.h. */

#include "fwfile.h"

#define FW_MAGIC   0x46444948u /* "HIDF" */
#define FW_VERSION 1u
#define FW_HEADER  20u /* the five words */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

bool mtp_fw_check(const uint8_t *file, size_t len, struct mtp_fw *fw)
{
    if (len < FW_HEADER || rd32(file) != FW_MAGIC || rd32(file + 4) != FW_VERSION)
        return false;
    fw->offset = rd32(file + 8);
    fw->size = rd32(file + 12);
    fw->iface_offset = rd32(file + 16);
    return fw->offset >= FW_HEADER && fw->offset <= len && fw->size <= len - fw->offset &&
           fw->iface_offset < fw->size;
}

void mtp_fw_set_iface(uint8_t *file, const struct mtp_fw *fw, uint8_t iface)
{
    if (fw->iface_offset)
        file[fw->offset + fw->iface_offset] = iface;
}

bool mtp_power_parse(const uint8_t *file, size_t len, struct mtp_power *pw)
{
    size_t at = 0;

    pw->steps = 0;
    while (at < len) {
        struct mtp_power_step *s = &pw->step[pw->steps];
        size_t n = 0;

        if (pw->steps == MTP_POWER_STEPS)
            return false;
        while (at + n < len && file[at + n] && n < MTP_POWER_NAME_MAX - 1) {
            s->function[n] = (char)file[at + n];
            n++;
        }
        if (n == 0 || at + n >= len || file[at + n] || len - (at + n + 1) < 4)
            return false;
        s->function[n] = '\0';
        at += n + 1;
        if (file[at + 2] > 1 || file[at + 3] > 1)
            return false;
        s->on_ms = file[at];
        s->off_ms = file[at + 1];
        s->on_high = file[at + 2] == 1;
        s->off_high = file[at + 3] == 1;
        at += 4;
        pw->steps++;
    }
    return pw->steps > 0;
}

uint32_t mtp_power_level(uint32_t value, bool high)
{
    return high ? value | 1u : value;
}
