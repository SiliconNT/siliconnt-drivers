/* SPDX-License-Identifier: MIT */
/* The keyboard's reports; see hid.h. */

#include "hid.h"

#define IN_ID       1
#define IN_LEN      10
#define IN_KEYS     3
#define IN_VENDOR   9 /* Eject in bit 0, Fn in bits 7..1 (the MTP's keyboard descriptor, lab R43) */
#define KEY_F1      0x3a
#define KEY_F12     0x45
#define OUT_KEYS    3
#define CONSUMER_N  2

/*
 * The consumer usage of each top-row key while Fn is not held, 0 for none (HID Usage
 * Tables 1.5, Consumer page): brightness down and up, Mission Control, Spotlight,
 * Dictation, Do Not Disturb, previous, play/pause, next, mute, volume down and up.
 */
static const uint16_t top_row[KEY_F12 - KEY_F1 + 1] = {
    0x70, 0x6f, 0, 0, 0, 0, 0xb6, 0xcd, 0xb5, 0xe2, 0xea, 0xe9,
};

bool mtp_hid_keyboard(const uint8_t *in, size_t len, struct mtp_hid_keys *out)
{
    bool fn;
    uint32_t keys = 0, usages = 0;

    if (len < IN_LEN || in[0] != IN_ID)
        return false;
    fn = (in[IN_VENDOR] >> 1) != 0;
    for (uint32_t i = 0; i < MTP_HID_KEYBOARD_LEN; i++)
        out->keyboard[i] = 0;
    for (uint32_t i = 0; i < MTP_HID_CONSUMER_LEN; i++)
        out->consumer[i] = 0;
    out->keyboard[0] = MTP_HID_ID_KEYBOARD;
    out->keyboard[1] = in[1];
    out->consumer[0] = MTP_HID_ID_CONSUMER;

    for (uint32_t i = IN_KEYS; i < IN_KEYS + 6; i++) {
        uint8_t k = in[i];
        uint16_t usage = k >= KEY_F1 && k <= KEY_F12 && !fn ? top_row[k - KEY_F1] : 0;

        if (k == 0)
            continue;
        if (usage && usages < CONSUMER_N) {
            out->consumer[1 + 2 * usages] = (uint8_t)usage;
            out->consumer[2 + 2 * usages] = (uint8_t)(usage >> 8);
            usages++;
        } else if (!usage) {
            out->keyboard[OUT_KEYS + keys++] = k;
        }
    }
    return true;
}
