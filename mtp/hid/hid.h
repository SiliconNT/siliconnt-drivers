/* SPDX-License-Identifier: MIT */
/*
 * The translation layer: what the MTP's keyboard and trackpad send, turned into the
 * reports of the one HID device the driver gives Windows (SiliconNT
 * docs/design/keyboard-trackpad.md). Its report descriptor has five collections: keyboard, consumer
 * control, precision touchpad, configuration and mouse; without the trackpad, the first two.
 * The touchpad collections follow Microsoft's "Touchpad required HID top-level
 * collections" and its sample descriptor (learn.microsoft.com, windows-hardware/design/
 * component-guidelines/touchpad-*), the layout of the reports this driver's own.
 *
 * Pure C, no Windows: built into the driver and the host test (../test/host_test.c).
 */
#ifndef MTP_HID_H
#define MTP_HID_H

#include "../../coproc/coproc_env.h"

/* Report IDs. */
#define MTP_HID_ID_KEYBOARD 1 /* input: modifiers, 0, six keys; output: the LEDs */
#define MTP_HID_ID_CONSUMER 2 /* input: two consumer usages */
#define MTP_HID_ID_TOUCHPAD 3 /* input: five contacts, scan time, contact count, button */
#define MTP_HID_ID_CAPS     4 /* feature: maximum contacts, button type */
#define MTP_HID_ID_CERT     5 /* feature: the 256-byte certification blob */
#define MTP_HID_ID_MODE     6 /* feature: input mode */
#define MTP_HID_ID_SWITCH   7 /* feature: surface switch (bit 0), button switch (bit 1) */
#define MTP_HID_ID_MOUSE    8 /* input: two buttons, x, y */

/* Report lengths, the ID included. */
#define MTP_HID_KEYBOARD_LEN 9
#define MTP_HID_LEDS_LEN     2
#define MTP_HID_CONSUMER_LEN 5
#define MTP_HID_CONTACTS     5
#define MTP_HID_TOUCHPAD_LEN (1 + MTP_HID_CONTACTS * 6 + 4)
#define MTP_HID_MOUSE_LEN    4
#define MTP_HID_CAPS_LEN     3
#define MTP_HID_CERT_LEN     257
#define MTP_HID_MODE_LEN     2
#define MTP_HID_SWITCH_LEN   2
#define MTP_HID_REPORT_MAX   MTP_HID_CERT_LEN

/* Input modes Windows sets (Microsoft: "Configuration collection"); others mean mouse. */
#define MTP_HID_MODE_MOUSE    0
#define MTP_HID_MODE_TOUCHPAD 3

/* Room for the report descriptor: it has 700 bytes with the touchpad, 89 without. */
#define MTP_HID_DESCRIPTOR_MAX 1024

/* The trackpad's feature report 0xD9 (findings/0185): its size and the range of its coordinates. */
#define MTP_TP_DIMS_REPORT 0xd9

struct mtp_tp_dims {
    uint32_t width;  /* 0.01 mm */
    uint32_t height; /* 0.01 mm */
    int32_t min_x, min_y, max_x, max_y;
};

/* d is the report, its number first. */
bool mtp_tp_dims_parse(const uint8_t *d, size_t len, struct mtp_tp_dims *dims);

/* The report descriptor and its length; dims NULL: keyboard and consumer control only. */
size_t mtp_hid_descriptor(uint8_t out[MTP_HID_DESCRIPTOR_MAX], const struct mtp_tp_dims *dims);

/* The default certification blob of Microsoft's "Windows Precision Touchpad collection". */
extern const uint8_t mtp_hid_cert_blob[256];

/*
 * The keyboard. The MTP's report 1 (10 bytes: 1, modifiers, 0, six keys, then Eject in bit
 * 0 and Fn in bits 7..1) becomes a keyboard and a consumer control report. The top row
 * sends F1-F12; while Fn is not held, the keys with a standard use (brightness, media,
 * mute, volume) send that consumer usage instead, as macOS does by default.
 */
struct mtp_hid_keys {
    uint8_t keyboard[MTP_HID_KEYBOARD_LEN];
    uint8_t consumer[MTP_HID_CONSUMER_LEN];
};

bool mtp_hid_keyboard(const uint8_t *in, size_t len, struct mtp_hid_keys *out);

/*
 * The trackpad's frames, report 0x75: a 38-byte header, then 30 bytes per finger. The
 * header's byte 1 counts frames, bytes 4..7 are the trackpad's time in milliseconds (labs
 * R46: about 1.01 ms of the host's time per unit; inferred), byte 22 the number of
 * fingers, byte 23 the button in bit 0. Each finger: contact ID, state, type, 0, x, y, then
 * the movement in x and y since the last frame, as 16-bit little-endian values; state 3
 * (touch down) and 4 (touching) are contacts on the surface, 5 is lifting; type 7 is a palm.
 * Layout from Linux (AsahiLinux/linux asahi-wip 4cc8b87d drivers/hid/hid-magicmouse.c
 * lines 137-146, 698-757), the frame counter and the time from labs R46.
 */
#define MTP_TP_FRAME_REPORT 0x75

/*
 * Whether the report is a whole frame, with as many fingers as its header says. The
 * functions below take only frames it passed.
 */
bool mtp_tp_frame_ok(const uint8_t *frame, size_t len);

/* What one frame leaves for the next. */
struct mtp_tp_state {
    struct mtp_tp_contact {
        uint8_t id;
        uint16_t x, y;
    } down[MTP_HID_CONTACTS]; /* reported with the tip switch set in the last report */
    uint32_t downs;
    bool mouse_tracking; /* the first finger was on the surface in the last frame */
    uint8_t mouse_id;
    int32_t mouse_x, mouse_y; /* movement not yet sent */
};

/*
 * Input mode 3: the precision touchpad report. A contact that leaves the surface is
 * reported once more with the tip switch clear, where it was last. surface and button are
 * the switches Windows set; with both off there is no report to send, and it returns false.
 * The report is MTP_HID_TOUCHPAD_LEN bytes.
 */
bool mtp_hid_touchpad(const uint8_t *frame, const struct mtp_tp_dims *dims, bool surface,
                      bool button, struct mtp_tp_state *st, uint8_t *report);

/*
 * Input mode 0: the mouse report, MTP_HID_MOUSE_LEN bytes, from the first finger on the
 * surface and the button.
 */
void mtp_hid_mouse(const uint8_t *frame, struct mtp_tp_state *st, uint8_t *report);

/*
 * Whether frames were lost before frame (lab R79): the counter skipped while fingers were
 * reported. After a frame with no fingers the trackpad sends nothing until it is touched
 * again, and the counter moves on meanwhile (lab R46). seq holds the frame before; filled
 * with zeros at first.
 */
struct mtp_tp_seq {
    bool seen;
    uint8_t counter;
    uint8_t fingers;
};

bool mtp_tp_frames_lost(struct mtp_tp_seq *seq, const uint8_t *frame);

#endif
