/* SPDX-License-Identifier: MIT */
/* The MTP's packets on the DockChannel; see proto.h. */

#include "proto.h"

#define HEADER    8u
#define SUBHEADER 8u

/* Initialization message (dockchannel-hid.c struct dchid_init_hdr): then blocks follow. */
#define INIT_HEADER     22u
#define INIT_NAME       4u
#define INIT_MORE       20u
#define INIT_DESCRIPTOR 0 /* block types */
#define INIT_TERMINATOR 2

static uint32_t rd16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p)
{
    return rd16(p) | (rd16(p + 2) << 16);
}

static void wr16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void wr32(uint8_t *p, uint32_t v)
{
    wr16(p, v);
    wr16(p + 2, v >> 16);
}

static uint32_t sum32(const uint8_t *p, size_t len)
{
    uint32_t sum = 0;

    for (size_t i = 0; i < len; i += 4)
        sum += rd32(p + i);
    return sum;
}

enum mtp_parse_result mtp_parse(const uint8_t *buf, size_t len, struct mtp_packet *pkt,
                                size_t *used)
{
    uint32_t length, plen;
    size_t total;

    if (len < HEADER)
        return MTP_PARSE_MORE;
    length = rd16(buf + 2);
    if (buf[0] != HEADER || (buf[1] != MTP_CH_CMD && buf[1] != MTP_CH_REPORT) || buf[6] ||
        buf[7] || length < SUBHEADER || length > MTP_MAX_LENGTH || length % 4)
        return MTP_PARSE_BAD;
    total = HEADER + length + 4;
    if (len < total)
        return MTP_PARSE_MORE;
    *used = total;
    plen = rd16(buf + HEADER + 2);
    if (sum32(buf, total) != 0xffffffffu || plen + SUBHEADER > length)
        return MTP_PARSE_DROP;

    pkt->channel = buf[1];
    pkt->seq = buf[4];
    pkt->iface = buf[5];
    pkt->flags = buf[HEADER];
    pkt->retcode = rd32(buf + HEADER + 4);
    pkt->data = buf + HEADER + SUBHEADER;
    pkt->len = (uint16_t)plen;
    return MTP_PARSE_PACKET;
}

size_t mtp_build(uint8_t *out, size_t room, uint8_t iface, uint8_t seq, uint8_t flags,
                 const uint8_t *payload, uint16_t len)
{
    size_t padded = ((size_t)len + 3) & ~(size_t)3;
    size_t body = HEADER + SUBHEADER + padded;

    if (body + 4 > room)
        return 0;
    out[0] = HEADER;
    out[1] = MTP_CH_CMD;
    wr16(out + 2, (uint32_t)(SUBHEADER + padded));
    out[4] = seq;
    out[5] = iface;
    out[6] = out[7] = 0;
    out[8] = flags;
    out[9] = 0;
    wr16(out + 10, len);
    wr32(out + 12, 0);
    for (size_t i = 0; i < padded; i++)
        out[HEADER + SUBHEADER + i] = i < len ? payload[i] : 0;
    wr32(out + body, 0xffffffffu - sum32(out, body));
    return body + 4;
}

bool mtp_is_answer(const struct mtp_packet *pkt, uint8_t iface, uint8_t seq, uint8_t flags,
                   uint8_t id)
{
    return pkt->channel == MTP_CH_CMD && pkt->iface == iface && pkt->seq == seq &&
           pkt->flags == flags && pkt->len >= 1 && pkt->data[0] == id;
}

size_t mtp_cmd_enable(uint8_t *p, uint8_t iface)
{
    p[0] = MTP_CMD_ENABLE;
    p[1] = iface;
    return 2;
}

size_t mtp_cmd_firmware(uint8_t *p, uint8_t iface, uint64_t dva, uint32_t size)
{
    p[0] = MTP_CMD_FIRMWARE;
    p[1] = 2;
    p[2] = 0;
    p[3] = iface;
    wr32(p + 4, (uint32_t)dva);
    wr32(p + 8, (uint32_t)(dva >> 32));
    wr32(p + 12, size);
    return 16;
}

size_t mtp_cmd_power1(uint8_t *p, uint8_t iface, uint8_t state)
{
    p[0] = MTP_CMD_POWER;
    p[1] = 1;
    p[2] = iface;
    p[3] = state;
    return 4;
}

size_t mtp_cmd_power2(uint8_t *p, uint8_t iface, uint8_t state, uint8_t phase, uint32_t ret)
{
    p[0] = MTP_CMD_POWER;
    p[1] = 2;
    p[2] = iface;
    p[3] = state;
    p[4] = phase;
    wr32(p + 5, ret);
    return 9;
}

size_t mtp_cmd_gpio_ack(uint8_t *p, uint32_t ret, const uint8_t *req, size_t len)
{
    p[0] = MTP_CMD_GPIO_ACK;
    wr32(p + 1, ret);
    for (size_t i = 0; i < len; i++)
        p[5 + i] = req[i];
    return 5 + len;
}

bool mtp_parse_init(const uint8_t *d, size_t len, struct mtp_init *init)
{
    size_t at = INIT_HEADER;

    if (len < INIT_HEADER || d[0] != MTP_EVENT_INIT)
        return false;
    init->iface = d[3];
    for (uint32_t i = 0; i < 16; i++)
        init->name[i] = (char)d[INIT_NAME + i];
    init->name[16] = '\0';
    init->last = d[INIT_MORE] == 0;
    init->desc_len = 0;
    while (len - at >= 4) {
        uint32_t type = rd16(d + at), blen = rd16(d + at + 2);

        at += 4;
        if (blen > len - at)
            return false;
        if (type == INIT_DESCRIPTOR)
            init->desc_len = (uint16_t)blen;
        if (type == INIT_TERMINATOR)
            break;
        at += blen;
    }
    return true;
}

bool mtp_parse_ready(const uint8_t *d, size_t len, uint8_t *iface)
{
    if (len < 2 || d[0] != MTP_EVENT_READY)
        return false;
    *iface = d[1];
    return true;
}

bool mtp_parse_gpio(const uint8_t *d, size_t len, struct mtp_gpio *gpio)
{
    if (len < 5 || d[0] != MTP_EVENT_GPIO)
        return false;
    gpio->iface = d[1];
    gpio->gpio = d[2];
    gpio->cmd = d[4];
    return true;
}
