/* SPDX-License-Identifier: MIT */
/* The MTP's DockChannel; see dockchannel.h. */

#include "dockchannel.h"

#define IRQ_MASK 0x0
#define IRQ_FLAG 0x4
#define IRQ_RX   (1u << 3)

#define CONFIG_RX_THRESH 0x4

#define DATA_TX32     0x10
#define DATA_TX_FREE  0x14
#define DATA_RX8      0x1c /* the byte in bits 15..8 */
#define DATA_RX32     0x28
#define DATA_RX_COUNT 0x2c

void mtp_dc_rx_irq(struct mtp_dc *dc, bool on)
{
    uint32_t mask = coproc_env_read32(dc->irq, IRQ_MASK);

    if (on) {
        coproc_env_write32(dc->config, CONFIG_RX_THRESH, 1);
        coproc_env_write32(dc->irq, IRQ_FLAG, IRQ_RX);
        coproc_env_write32(dc->irq, IRQ_MASK, mask | IRQ_RX);
    } else {
        coproc_env_write32(dc->irq, IRQ_MASK, mask & ~IRQ_RX);
        coproc_env_write32(dc->irq, IRQ_FLAG, IRQ_RX);
    }
}

bool mtp_dc_rx_fired(struct mtp_dc *dc)
{
    return (coproc_env_read32(dc->irq, IRQ_MASK) & coproc_env_read32(dc->irq, IRQ_FLAG) &
            IRQ_RX) != 0;
}

size_t mtp_dc_read(struct mtp_dc *dc, uint8_t *buf, size_t room)
{
    size_t n = 0, avail = coproc_env_read32(dc->data, DATA_RX_COUNT);

    if (avail > room)
        avail = room;
    for (; avail - n >= 4; n += 4) {
        uint32_t w = coproc_env_read32(dc->data, DATA_RX32);

        buf[n] = (uint8_t)w;
        buf[n + 1] = (uint8_t)(w >> 8);
        buf[n + 2] = (uint8_t)(w >> 16);
        buf[n + 3] = (uint8_t)(w >> 24);
    }
    for (; n < avail; n++)
        buf[n] = (uint8_t)(coproc_env_read32(dc->data, DATA_RX8) >> 8);
    return n;
}

size_t mtp_dc_write(struct mtp_dc *dc, const uint8_t *buf, size_t len)
{
    size_t n = 0, room = coproc_env_read32(dc->data, DATA_TX_FREE);

    for (; n + 4 <= len && n + 4 <= room; n += 4)
        coproc_env_write32(dc->data, DATA_TX32,
                           (uint32_t)buf[n] | ((uint32_t)buf[n + 1] << 8) |
                               ((uint32_t)buf[n + 2] << 16) | ((uint32_t)buf[n + 3] << 24));
    return n;
}
