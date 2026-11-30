/* SPDX-License-Identifier: MIT */
/* The trackpad's frames and its size; see hid.h. */

#include "hid.h"

#define FRAME_HEADER  38
#define FRAME_FINGER  30
#define FRAME_COUNTER 1
#define FRAME_TIME    4
#define FRAME_FINGERS 22
#define FRAME_BUTTONS 23

#define F_ID    0
#define F_STATE 1
#define F_TYPE  2
#define F_X     4
#define F_Y     6
#define F_DX    8
#define F_DY    10

#define STATE_TOUCH_DOWN 3
#define STATE_TOUCHING   4
#define TYPE_PALM        7

/*
 * Mouse: movement units per count. Inferred from lab R46's one-finger strokes: the
 * movement adds up to about 5.65 times the change of x and y, which the trackpad measures
 * in about 0.01 mm (0xd9 on the M4: 12312 units over 124.80 mm). So about 557 units a
 * millimetre, about 35 counts a millimetre.
 */
#define MOUSE_UNITS 16

static int32_t s16(const uint8_t *p)
{
    return (int16_t)(uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

bool mtp_tp_dims_parse(const uint8_t *d, size_t len, struct mtp_tp_dims *dims)
{
    if (len < 17 || d[0] != MTP_TP_DIMS_REPORT)
        return false;
    dims->width = rd32(d + 1);
    dims->height = rd32(d + 5);
    dims->min_x = s16(d + 9);
    dims->min_y = s16(d + 11);
    dims->max_x = s16(d + 13);
    dims->max_y = s16(d + 15);
    return dims->width && dims->height && dims->max_x > dims->min_x &&
           dims->max_y > dims->min_y;
}

/* The number of fingers of a frame; false when it is not one. */
static bool frame_fingers(const uint8_t *frame, size_t len, uint32_t *n)
{
    if (len < FRAME_HEADER || frame[0] != MTP_TP_FRAME_REPORT ||
        (len - FRAME_HEADER) % FRAME_FINGER)
        return false;
    *n = frame[FRAME_FINGERS];
    return *n <= (len - FRAME_HEADER) / FRAME_FINGER;
}

static const uint8_t *finger(const uint8_t *frame, uint32_t i)
{
    return frame + FRAME_HEADER + FRAME_FINGER * i;
}

static bool on_surface(const uint8_t *f)
{
    return f[F_STATE] == STATE_TOUCH_DOWN || f[F_STATE] == STATE_TOUCHING;
}

static uint16_t clamp(int32_t v, int32_t max)
{
    return (uint16_t)(v < 0 ? 0 : v > max ? max : v);
}

static void put_contact(uint8_t *report, uint32_t i, bool confident, bool tip,
                        const struct mtp_tp_contact *c)
{
    uint8_t *p = report + 1 + 6 * i;

    p[0] = (uint8_t)((confident ? 1 : 0) | (tip ? 2 : 0));
    p[1] = c->id;
    p[2] = (uint8_t)c->x;
    p[3] = (uint8_t)(c->x >> 8);
    p[4] = (uint8_t)c->y;
    p[5] = (uint8_t)(c->y >> 8);
}

static bool is_down(const struct mtp_tp_contact *now, uint32_t nows, uint8_t id)
{
    for (uint32_t i = 0; i < nows; i++) {
        if (now[i].id == id)
            return true;
    }
    return false;
}

size_t mtp_hid_touchpad(const uint8_t *frame, size_t len, const struct mtp_tp_dims *dims,
                        bool surface, bool button, struct mtp_tp_state *st, uint8_t *report)
{
    struct mtp_tp_contact now[MTP_HID_CONTACTS];
    bool confident[MTP_HID_CONTACTS];
    uint32_t n, nows = 0, count = 0;
    uint32_t scan;

    if (!frame_fingers(frame, len, &n) || (!surface && !button))
        return 0;
    for (uint32_t i = 0; i < n && nows < MTP_HID_CONTACTS; i++) {
        const uint8_t *f = finger(frame, i);

        if (!on_surface(f))
            continue;
        now[nows].id = f[F_ID];
        now[nows].x = clamp(s16(f + F_X) - dims->min_x, dims->max_x - dims->min_x);
        now[nows].y = clamp(dims->max_y - s16(f + F_Y), dims->max_y - dims->min_y);
        confident[nows] = f[F_TYPE] != TYPE_PALM;
        nows++;
    }

    for (uint32_t i = 0; i < MTP_HID_TOUCHPAD_LEN; i++)
        report[i] = 0;
    report[0] = MTP_HID_ID_TOUCHPAD;
    if (surface) {
        for (uint32_t i = 0; i < st->downs && count < MTP_HID_CONTACTS; i++) {
            if (!is_down(now, nows, st->down[i].id))
                put_contact(report, count++, true, false, &st->down[i]);
        }
        for (uint32_t i = 0; i < nows && count < MTP_HID_CONTACTS; i++)
            put_contact(report, count++, confident[i], true, &now[i]);
    }
    for (uint32_t i = 0; i < nows; i++)
        st->down[i] = now[i];
    st->downs = nows;

    /* the trackpad's milliseconds in the 100-microsecond units Windows wants */
    scan = rd32(frame + FRAME_TIME) * 10u;
    report[1 + 6 * MTP_HID_CONTACTS] = (uint8_t)scan;
    report[2 + 6 * MTP_HID_CONTACTS] = (uint8_t)(scan >> 8);
    report[3 + 6 * MTP_HID_CONTACTS] = (uint8_t)count;
    report[4 + 6 * MTP_HID_CONTACTS] = (uint8_t)(button && (frame[FRAME_BUTTONS] & 1));
    return MTP_HID_TOUCHPAD_LEN;
}

/* Whole counts out of the movement not yet sent; the rest stays for the next report. */
static uint8_t take(int32_t *left)
{
    int32_t c = *left / MOUSE_UNITS;

    c = c > 127 ? 127 : c < -127 ? -127 : c;
    *left -= c * MOUSE_UNITS;
    return (uint8_t)(int8_t)c;
}

size_t mtp_hid_mouse(const uint8_t *frame, size_t len, struct mtp_tp_state *st, uint8_t *report)
{
    const uint8_t *first = NULL;
    uint32_t n;

    if (!frame_fingers(frame, len, &n))
        return 0;
    for (uint32_t i = 0; i < n && !first; i++) {
        if (on_surface(finger(frame, i)))
            first = finger(frame, i);
    }
    if (!first) {
        st->mouse_tracking = false;
    } else if (!st->mouse_tracking || st->mouse_id != first[F_ID]) {
        /* a new finger: its first movement is how it landed */
        st->mouse_tracking = true;
        st->mouse_id = first[F_ID];
        st->mouse_x = st->mouse_y = 0;
    } else {
        st->mouse_x += s16(first + F_DX);
        st->mouse_y -= s16(first + F_DY); /* the trackpad's y grows away from the user */
    }
    report[0] = MTP_HID_ID_MOUSE;
    report[1] = frame[FRAME_BUTTONS] & 1;
    report[2] = take(&st->mouse_x);
    report[3] = take(&st->mouse_y);
    return MTP_HID_MOUSE_LEN;
}

bool mtp_tp_frames_lost(struct mtp_tp_seq *seq, const uint8_t *frame, size_t len)
{
    uint32_t n;
    bool lost;

    if (!frame_fingers(frame, len, &n))
        return false;
    lost = seq->seen && seq->fingers != 0 && (uint8_t)(seq->counter + 1) != frame[FRAME_COUNTER];
    seq->seen = true;
    seq->counter = frame[FRAME_COUNTER];
    seq->fingers = (uint8_t)n;
    return lost;
}
