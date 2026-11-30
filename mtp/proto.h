/* SPDX-License-Identifier: MIT */
/*
 * The MTP's packets on the DockChannel, and what goes in them. Facts from Linux
 * (AsahiLinux/linux asahi-wip 201be96df565, drivers/hid/dockchannel-hid/dockchannel-hid.c,
 * GPL-2.0 OR MIT; only the layout is taken) and from SiliconNT labs R43, R46, R95-R98.
 *
 * A packet: an 8-byte header (header length 8, channel, length of what follows up to the
 * checksum, sequence number, interface, 2 bytes 0), an 8-byte sub-header (flags, 0,
 * length of the payload, return code), the payload padded to 4 bytes, and a checksum: the
 * packet's 32-bit little-endian words, the checksum among them, add up to 0xffffffff.
 *
 * The flags are the HID report type (input 0, output 1, feature 2) in bits 7..6 and the
 * request (set 0, get 1) in bits 5..0. Interface 0 ("comm") takes the commands, as
 * feature reports, and sends the notifications, as input reports. The MTP answers each
 * packet the host sends on channel MTP_CH_CMD: same interface, sequence number and flags,
 * the payload's first byte (the command, or the report number) and for a get, the report.
 * Each interface counts its own sequence numbers; the MTP does not check them
 * (findings/0189).
 *
 * Pure C, no Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef MTP_PROTO_H
#define MTP_PROTO_H

#include "../coproc/coproc_env.h"

#define MTP_CH_CMD    0x11 /* from the host, and the MTP's answers */
#define MTP_CH_REPORT 0x12 /* reports and notifications from the MTP */

#define MTP_IFACE_COMM 0

#define MTP_FLAGS_INPUT       0x00
#define MTP_FLAGS_SET_OUTPUT  0x40
#define MTP_FLAGS_SET_FEATURE 0x80
#define MTP_FLAGS_GET_FEATURE 0x81

/* The longest packet: the "length" of the header at most MaxReadSize of the MTP's plist. */
#define MTP_MAX_LENGTH 0x4000u
#define MTP_PACKET_MAX (8u + MTP_MAX_LENGTH + 4u)

/* Notifications from interface 0: the payload's first byte. */
#define MTP_EVENT_GPIO  0xa0 /* power method 1: the host pulses a reset pin */
#define MTP_EVENT_INIT  0xf0 /* an interface's name and descriptors */
#define MTP_EVENT_READY 0xf1 /* an interface is ready */

/* Commands to interface 0: the payload's first byte. */
#define MTP_CMD_POWER    0x40
#define MTP_CMD_FIRMWARE 0x95
#define MTP_CMD_GPIO_ACK 0xa1
#define MTP_CMD_ENABLE   0xb4

/* Power method 2 (findings/0087): the state, and whether it is about to change or has. */
#define MTP_POWER_OFF 0
#define MTP_POWER_ON  2
#define MTP_POWER_WILL 0
#define MTP_POWER_HAS  1

/* The return code the host gives in "has changed" when its own step failed (kIOReturnError). */
#define MTP_HOST_STEP_FAILED 0xe00002bcu

struct mtp_packet {
    uint8_t channel;
    uint8_t seq;
    uint8_t iface;
    uint8_t flags;
    uint32_t retcode;
    const uint8_t *data; /* the payload */
    uint16_t len;
};

enum mtp_parse_result {
    MTP_PARSE_MORE = 0,     /* not all of a packet yet */
    MTP_PARSE_PACKET,       /* *pkt is the packet; *used its length */
    MTP_PARSE_DROP,         /* a packet with a wrong checksum or sub-header; *used its length */
    MTP_PARSE_BAD           /* not the start of a packet */
};

/* The packet at the start of the len bytes at buf. */
enum mtp_parse_result mtp_parse(const uint8_t *buf, size_t len, struct mtp_packet *pkt,
                                size_t *used);

/* Builds a packet into out, which has room for room bytes; 0 when it does not fit. */
size_t mtp_build(uint8_t *out, size_t room, uint8_t iface, uint8_t seq, uint8_t flags,
                 const uint8_t *payload, uint16_t len);

/* Whether pkt answers what was sent to iface with seq and flags, starting with id. */
bool mtp_is_answer(const struct mtp_packet *pkt, uint8_t iface, uint8_t seq, uint8_t flags,
                   uint8_t id);

/* Payloads of the commands; each returns its length. */
size_t mtp_cmd_enable(uint8_t *p, uint8_t iface);
size_t mtp_cmd_firmware(uint8_t *p, uint8_t iface, uint64_t dva, uint32_t size);
size_t mtp_cmd_power1(uint8_t *p, uint8_t iface, uint8_t state);
size_t mtp_cmd_power2(uint8_t *p, uint8_t iface, uint8_t state, uint8_t phase, uint32_t ret);
/* Echoes a GPIO request of len bytes (at most 16) with the host's return code. */
size_t mtp_cmd_gpio_ack(uint8_t *p, uint32_t ret, const uint8_t *req, size_t len);

/* An interface's initialization message (MTP_EVENT_INIT). */
struct mtp_init {
    uint8_t iface;
    char name[17];     /* NUL-terminated */
    bool last;         /* no more initialization packets for this interface */
    uint16_t desc_len; /* bytes of its HID report descriptor; 0 when none came */
};

bool mtp_parse_init(const uint8_t *d, size_t len, struct mtp_init *init);
bool mtp_parse_ready(const uint8_t *d, size_t len, uint8_t *iface);

/* A GPIO request (MTP_EVENT_GPIO); cmd 3 is a pulse. */
struct mtp_gpio {
    uint8_t iface;
    uint8_t gpio;
    uint8_t cmd;
};

bool mtp_parse_gpio(const uint8_t *d, size_t len, struct mtp_gpio *gpio);

#endif
