/* SPDX-License-Identifier: MIT */
/*
 * Taken from m1n1 v1.9.9 (809541515659) src/rtkit.c; see LICENSE.m1n1.
 * Changed for SiliconNT: no device tree, buffers made by the caller's callbacks, and boot
 * and shutdown are steps of a state machine driven by the messages, so the messages can be
 * taken from an interrupt handler and answered later. What m1n1 does: SiliconNT
 * findings/0072. Added: the oslog endpoint's buffer and flush messages, and AP power IDLE
 * and back to ON for a coprocessor that keeps running while its driver is away.
 */

#include "rtkit.h"
#include "coproc_util.h"

#define RTKIT_EP_MGMT     0
#define RTKIT_EP_CRASHLOG 1
#define RTKIT_EP_SYSLOG   2
#define RTKIT_EP_DEBUG    3
#define RTKIT_EP_IOREPORT 4
#define RTKIT_EP_OSLOG    8
#define RTKIT_EP_APP      0x20 /* the first application endpoint */

#define MGMT_TYPE GENMASK(59, 52)

#define MGMT_PWR_STATE GENMASK(15, 0)

#define MSG_BUFFER_REQUEST      1
#define MSG_BUFFER_REQUEST_SIZE GENMASK(51, 44)
#define MSG_BUFFER_REQUEST_IOVA GENMASK(41, 0)

#define MSG_SYSLOG_INIT           8
#define MSG_SYSLOG_INIT_ENTRYSIZE GENMASK(39, 24)
#define MSG_SYSLOG_INIT_COUNT     GENMASK(15, 0)
#define MSG_SYSLOG_LOG            5

/*
 * The oslog endpoint's messages, laid out otherwise: the type in the top byte. Fields of
 * the buffer request as Linux reads them (AsahiLinux/linux asahi-wip 201be96df565
 * drivers/soc/apple/rtkit.c lines 69-72, 267-307): size in bytes, address in 4 KiB pages.
 * Type 2 says how far the coprocessor has written its log (SiliconNT findings/0189).
 */
#define OSLOG_TYPE           GENMASK(63, 56)
#define OSLOG_BUFFER_REQUEST 1
#define OSLOG_FLUSH          2
#define OSLOG_SIZE           GENMASK(55, 36)
#define OSLOG_IOVA           GENMASK(35, 0)

#define MGMT_MSG_HELLO        1
#define MGMT_MSG_HELLO_ACK    2
#define MGMT_MSG_HELLO_MINVER GENMASK(15, 0)
#define MGMT_MSG_HELLO_MAXVER GENMASK(31, 16)

#define MGMT_MSG_IOP_PWR_STATE     6
#define MGMT_MSG_IOP_PWR_STATE_ACK 7

#define MGMT_MSG_EPMAP        8
#define MGMT_MSG_EPMAP_DONE   BIT(51)
#define MGMT_MSG_EPMAP_BASE   GENMASK(34, 32)
#define MGMT_MSG_EPMAP_BITMAP GENMASK(31, 0)

#define MGMT_MSG_EPMAP_REPLY      8
#define MGMT_MSG_EPMAP_REPLY_DONE BIT(51)
#define MGMT_MSG_EPMAP_REPLY_MORE BIT(0)

#define MGMT_MSG_AP_PWR_STATE     0xb
#define MGMT_MSG_AP_PWR_STATE_ACK 0xb

#define MGMT_MSG_START_EP      5
#define MGMT_MSG_START_EP_IDX  GENMASK(39, 32)
#define MGMT_MSG_START_EP_FLAG BIT(1)

#define RTKIT_MIN_VERSION 11
#define RTKIT_MAX_VERSION 12

/* Timeouts in microseconds. m1n1: USEC_PER_SEC for HELLO and the endpoint map. */
#define RTKIT_TIMEOUT   1000000
#define RTKIT_WAIT_STEP 50 /* how long one wait lasts */

enum rtkit_power_state {
    RTKIT_POWER_OFF = 0x00,
    RTKIT_POWER_SLEEP = 0x01,
    RTKIT_POWER_QUIESCED = 0x10,
    RTKIT_POWER_ON = 0x20,
    RTKIT_POWER_IDLE = 0x201, /* AP only: asleep, keeps running (findings/0188, 0189) */
    RTKIT_POWER_INIT = 0x220,
};

/* 'CLHE' and 'Cstr' as m1n1's multi-character constants evaluate with GCC. */
#define CRASHLOG_TYPE_CLHE 0x434c4845u
#define CRASHLOG_TYPE_CSTR 0x43737472u

/* Crash log layout: a 32-byte header, then entries of a 16-byte head and a payload. */
#define CRASHLOG_HDR_SIZE       32
#define CRASHLOG_ENTRY_HDR_SIZE 16
#define CRASHLOG_MAX_ENTRIES    64
#define CRASHLOG_MAX_STRING     120

#define rtkit_log(rtk, ...) coproc_env_log((rtk)->asc.env, "rtkit: " __VA_ARGS__)

void coproc_rtkit_bind(struct coproc_rtkit *rtk, struct coproc_env *env,
                       struct coproc_regs *regs, const struct coproc_rtkit_ops *ops, void *ctx)
{
    rtk->asc.env = env;
    rtk->asc.regs = regs;
    rtk->ops = ops;
    rtk->ctx = ctx;
}

void coproc_rtkit_init(struct coproc_rtkit *rtk)
{
    coproc_asc_init(&rtk->asc);
    rtk->phase = RTKIT_OFF;
    rtk->booted = false;
    rtk->iop_power = RTKIT_POWER_OFF;
    rtk->ap_power = RTKIT_POWER_OFF;
    rtk->endpoints = 0;
    rtk->syslog_count = rtk->syslog_size = 0;
    for (int i = 0; i < RTKIT_BUF_COUNT; i++)
        rtk->buf[i].held = false;
}

static bool rtkit_send(struct coproc_rtkit *rtk, uint8_t ep, uint64_t msg0)
{
    struct asc_message msg;

    msg.msg0 = msg0;
    msg.msg1 = ep;
    return coproc_asc_send(&rtk->asc, &msg);
}

static void rtkit_fail(struct coproc_rtkit *rtk, const char *why)
{
    rtkit_log(rtk, "%s", why);
    rtk->phase = RTKIT_FAILED;
}

/* Returns false when the caller could not undo all of the buffer. */
static bool rtkit_free_buffer(struct coproc_rtkit *rtk, struct coproc_rtkit_buffer *bfr)
{
    if (!bfr->held)
        return true;
    /* first out of this layer's record, then back to the caller */
    bfr->held = false;
    return rtk->ops->unbuffer(rtk->ctx, bfr);
}

/*
 * Gives back every buffer the coprocessor was given. Returns false when one could not be
 * undone completely: the memory went back all the same, with the coprocessor stopped.
 */
bool coproc_rtkit_free(struct coproc_rtkit *rtk)
{
    bool undone = true;

    for (int i = 0; i < RTKIT_BUF_COUNT; i++)
        if (!rtkit_free_buffer(rtk, &rtk->buf[i]))
            undone = false;
    return undone;
}

/*
 * The coprocessor asks for a buffer: the caller makes it, and the coprocessor is told the
 * address unless it named its own memory. Only where the caller said its callback may run
 * (can_buffer). A request that cannot be answered is counted and fails the conversation:
 * left unanswered, the coprocessor may hang.
 */
static void rtkit_refuse(struct coproc_rtkit *rtk, uint8_t ep, const char *why)
{
    rtk->refused++;
    rtkit_log(rtk, "ep 0x%x: %s; not answered, giving up", ep, why);
    rtk->phase = RTKIT_FAILED;
}

/*
 * Has the caller make a buffer of size bytes (rounded up to 16 KiB) at iova, 0 for
 * anywhere. Returns what the callback did; COPROC_RTKIT_REFUSED also when it was not asked.
 */
static enum coproc_rtkit_given rtkit_take_buffer(struct coproc_rtkit *rtk, uint8_t ep,
                                                 struct coproc_rtkit_buffer *bfr, uint64_t size,
                                                 uint64_t iova, bool can_buffer)
{
    uint64_t sz = ALIGN_UP(size, 0x4000ull);

    if (bfr->held) {
        rtkit_refuse(rtk, ep, "asked for a second buffer");
        return COPROC_RTKIT_REFUSED;
    }
    if (!can_buffer) {
        rtkit_log(rtk, "ep 0x%x asked for a buffer of 0x%llx bytes", ep, (unsigned long long)sz);
        rtkit_refuse(rtk, ep, "a buffer while running");
        return COPROC_RTKIT_REFUSED;
    }
    if (size == 0) {
        rtkit_fail(rtk, "buffer request of size 0");
        return COPROC_RTKIT_REFUSED;
    }

    bfr->size = (size_t)sz;
    bfr->iova = iova;
    enum coproc_rtkit_given given = rtk->ops->buffer(rtk->ctx, bfr);
    if (given == COPROC_RTKIT_REFUSED) {
        rtkit_log(rtk, "ep 0x%x: no buffer of 0x%llx bytes at %016llx", ep,
                  (unsigned long long)sz, (unsigned long long)iova);
        rtk->phase = RTKIT_FAILED;
        return COPROC_RTKIT_REFUSED;
    }
    /* from here on coproc_rtkit_free() gives it back, also when the conversation fails */
    bfr->held = true;
    return given;
}

static void rtkit_handle_buffer_request(struct coproc_rtkit *rtk, uint8_t ep, uint64_t msg0,
                                        struct coproc_rtkit_buffer *bfr, bool can_buffer)
{
    uint64_t n_4kpages = FIELD_GET(MSG_BUFFER_REQUEST_SIZE, msg0);

    if (rtkit_take_buffer(rtk, ep, bfr, n_4kpages << 12, FIELD_GET(MSG_BUFFER_REQUEST_IOVA, msg0),
                          can_buffer) != COPROC_RTKIT_TELL)
        return;

    if (bfr->iova & ~MSG_BUFFER_REQUEST_IOVA) {
        rtkit_log(rtk, "buffer at %016llx is out of the coprocessor's reach",
                  (unsigned long long)bfr->iova);
        rtk->phase = RTKIT_FAILED;
        return;
    }
    uint64_t reply = FIELD_PREP(MGMT_TYPE, MSG_BUFFER_REQUEST);
    reply |= FIELD_PREP(MSG_BUFFER_REQUEST_SIZE, n_4kpages);
    reply |= FIELD_PREP(MSG_BUFFER_REQUEST_IOVA, bfr->iova);
    if (!rtkit_send(rtk, ep, reply))
        rtkit_fail(rtk, "unable to send buffer reply");
}

/*
 * The oslog endpoint: a buffer request is answered as the other buffers are. A flush, "the
 * log is written up to here", is answered with the message itself, as macOS does: left
 * unanswered, the coprocessor sends no more of them and, once AP power leaves ON, waits
 * for the answer and does not take the AP power state (findings/0189).
 */
static void rtkit_handle_oslog(struct coproc_rtkit *rtk, const struct asc_message *msg,
                               bool can_buffer)
{
    struct coproc_rtkit_buffer *bfr = &rtk->buf[RTKIT_BUF_OSLOG];

    switch (FIELD_GET(OSLOG_TYPE, msg->msg0)) {
        case OSLOG_BUFFER_REQUEST:
            if (rtkit_take_buffer(rtk, RTKIT_EP_OSLOG, bfr, FIELD_GET(OSLOG_SIZE, msg->msg0),
                                  FIELD_GET(OSLOG_IOVA, msg->msg0) << 12,
                                  can_buffer) != COPROC_RTKIT_TELL)
                return;
            if ((bfr->iova & 0xfff) || ((bfr->iova >> 12) & ~OSLOG_IOVA)) {
                rtkit_log(rtk, "oslog buffer at %016llx is out of the coprocessor's reach",
                          (unsigned long long)bfr->iova);
                rtk->phase = RTKIT_FAILED;
                return;
            }
            if (!rtkit_send(rtk, RTKIT_EP_OSLOG,
                            FIELD_PREP(OSLOG_TYPE, OSLOG_BUFFER_REQUEST) |
                                FIELD_PREP(OSLOG_SIZE, bfr->size) |
                                FIELD_PREP(OSLOG_IOVA, bfr->iova >> 12)))
                rtkit_fail(rtk, "unable to send oslog buffer reply");
            break;
        case OSLOG_FLUSH:
            if (!coproc_asc_send(&rtk->asc, msg))
                rtkit_fail(rtk, "unable to answer oslog flush");
            break;
        default:
            rtk->ignored++;
            rtkit_log(rtk, "unknown oslog message %llx", (unsigned long long)msg->msg0);
    }
}

/* Logs what the coprocessor wrote into its crash log buffer. */
static void rtkit_crashed(struct coproc_rtkit *rtk)
{
    const struct coproc_rtkit_buffer *bfr = &rtk->buf[RTKIT_BUF_CRASHLOG];
    const struct coproc_dma *dma = &bfr->dma;
    size_t size = bfr->size;

    rtk->phase = RTKIT_CRASHED;
    rtkit_log(rtk, "IOP crashed!");

    uint32_t type = coproc_dma_read32(dma, 0);
    if (type != CRASHLOG_TYPE_CLHE) {
        rtkit_log(rtk, "bad crashlog header 0x%x", type);
        return;
    }

    rtkit_log(rtk, "== CRASH INFO ==");
    size_t p = CRASHLOG_HDR_SIZE;
    for (int n = 0; n < CRASHLOG_MAX_ENTRIES; n++) {
        if (p + CRASHLOG_ENTRY_HDR_SIZE > size || (p & 3)) {
            rtkit_log(rtk, "  crashlog entry at 0x%llx outside the buffer", (unsigned long long)p);
            return;
        }
        type = coproc_dma_read32(dma, p);
        if (type == CRASHLOG_TYPE_CLHE)
            return;
        uint32_t len = coproc_dma_read32(dma, p + 12);

        if (type == CRASHLOG_TYPE_CSTR) {
            char text[CRASHLOG_MAX_STRING + 1];
            size_t i = 0;

            /* payload byte 0 is the message number, the text starts at payload byte 4 */
            while (i < CRASHLOG_MAX_STRING && p + 20 + i < size && 20 + i < len) {
                uint8_t c = coproc_dma_read8(dma, p + 20 + i);
                if (!c)
                    break;
                text[i++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
            }
            text[i] = '\0';
            rtkit_log(rtk, "  Message %u: %s", coproc_dma_read8(dma, p + 16), text);
        } else {
            rtkit_log(rtk, "  0x%x", type);
        }

        if (len < CRASHLOG_ENTRY_HDR_SIZE) {
            rtkit_log(rtk, "  crashlog entry of length %u, stopping", len);
            return;
        }
        p += len;
    }
}

static void rtkit_handle_hello(struct coproc_rtkit *rtk, const struct asc_message *msg)
{
    if (msg->msg1 != RTKIT_EP_MGMT) {
        rtkit_log(rtk, "expected HELLO but got message for EP 0x%x", msg->msg1);
        rtk->phase = RTKIT_FAILED;
        return;
    }

    uint32_t msgtype = (uint32_t)FIELD_GET(MGMT_TYPE, msg->msg0);
    if (msgtype != MGMT_MSG_HELLO) {
        rtkit_log(rtk, "expected HELLO but got message with type 0x%02x", msgtype);
        rtk->phase = RTKIT_FAILED;
        return;
    }

    uint32_t min_ver = (uint32_t)FIELD_GET(MGMT_MSG_HELLO_MINVER, msg->msg0);
    uint32_t max_ver = (uint32_t)FIELD_GET(MGMT_MSG_HELLO_MAXVER, msg->msg0);
    uint32_t want_ver = max_ver < RTKIT_MAX_VERSION ? max_ver : RTKIT_MAX_VERSION;

    if (min_ver > RTKIT_MAX_VERSION || max_ver < RTKIT_MIN_VERSION) {
        rtkit_log(rtk, "supported versions [%d,%d] must overlap versions [%u,%u]",
                  RTKIT_MIN_VERSION, RTKIT_MAX_VERSION, min_ver, max_ver);
        rtk->phase = RTKIT_FAILED;
        return;
    }

    rtkit_log(rtk, "booting with version %u", want_ver);

    if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                    FIELD_PREP(MGMT_TYPE, MGMT_MSG_HELLO_ACK) |
                        FIELD_PREP(MGMT_MSG_HELLO_MINVER, want_ver) |
                        FIELD_PREP(MGMT_MSG_HELLO_MAXVER, want_ver))) {
        rtkit_fail(rtk, "couldn't send HELLO ack");
        return;
    }
    rtk->phase = RTKIT_WAIT_EPMAP;
}

bool coproc_rtkit_start_ep(struct coproc_rtkit *rtk, uint8_t ep)
{
    if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                    FIELD_PREP(MGMT_TYPE, MGMT_MSG_START_EP) | MGMT_MSG_START_EP_FLAG |
                        FIELD_PREP(MGMT_MSG_START_EP_IDX, ep))) {
        rtkit_log(rtk, "unable to start endpoint 0x%02x", ep);
        return false;
    }
    return true;
}

static void rtkit_handle_epmap(struct coproc_rtkit *rtk, const struct asc_message *msg)
{
    if (msg->msg1 != RTKIT_EP_MGMT) {
        rtkit_log(rtk, "expected management message while waiting for endpoint map but got "
                       "message for endpoint 0x%x",
                  msg->msg1);
        rtk->phase = RTKIT_FAILED;
        return;
    }

    uint32_t msgtype = (uint32_t)FIELD_GET(MGMT_TYPE, msg->msg0);
    if (msgtype != MGMT_MSG_EPMAP) {
        rtkit_log(rtk, "expected endpoint map message but got 0x%x instead", msgtype);
        rtk->phase = RTKIT_FAILED;
        return;
    }

    uint32_t bitmap = (uint32_t)FIELD_GET(MGMT_MSG_EPMAP_BITMAP, msg->msg0);
    uint32_t base = (uint32_t)FIELD_GET(MGMT_MSG_EPMAP_BASE, msg->msg0);
    for (unsigned int i = 0; i < 32; i++) {
        if (!(bitmap & (1U << i)))
            continue;
        uint32_t ep_idx = 32 * base + i;
        if (ep_idx >= RTKIT_EP_APP)
            continue;
        switch (ep_idx) {
            case RTKIT_EP_MGMT:
            case RTKIT_EP_CRASHLOG:
            case RTKIT_EP_DEBUG:
            case RTKIT_EP_IOREPORT:
            case RTKIT_EP_SYSLOG:
            case RTKIT_EP_OSLOG:
                rtk->endpoints |= 1u << ep_idx;
                break;
            default:
                rtkit_log(rtk, "unknown system endpoint 0x%02x", ep_idx);
        }
    }

    bool done = (msg->msg0 & MGMT_MSG_EPMAP_DONE) != 0;
    uint64_t reply = FIELD_PREP(MGMT_TYPE, MGMT_MSG_EPMAP_REPLY) |
                     FIELD_PREP(MGMT_MSG_EPMAP_BASE, base);
    reply |= done ? MGMT_MSG_EPMAP_REPLY_DONE : MGMT_MSG_EPMAP_REPLY_MORE;
    if (!rtkit_send(rtk, RTKIT_EP_MGMT, reply)) {
        rtkit_fail(rtk, "couldn't reply to endpoint map");
        return;
    }
    if (!done)
        return;

    /* start all required system endpoints, in m1n1's order */
    static const uint8_t order[] = {RTKIT_EP_DEBUG, RTKIT_EP_CRASHLOG, RTKIT_EP_SYSLOG,
                                    RTKIT_EP_IOREPORT, RTKIT_EP_OSLOG};
    for (unsigned int i = 0; i < sizeof(order); i++) {
        if ((rtk->endpoints & (1u << order[i])) && !coproc_rtkit_start_ep(rtk, order[i])) {
            rtk->phase = RTKIT_FAILED;
            return;
        }
    }
    rtk->phase = RTKIT_WAIT_POWER_ON;
}

static void rtkit_handle_mgmt(struct coproc_rtkit *rtk, const struct asc_message *msg)
{
    uint32_t msgtype = (uint32_t)FIELD_GET(MGMT_TYPE, msg->msg0);

    switch (msgtype) {
        case MGMT_MSG_IOP_PWR_STATE_ACK:
            rtk->iop_power = (uint32_t)FIELD_GET(MGMT_PWR_STATE, msg->msg0);
            if (rtk->phase == RTKIT_WAIT_POWER_ON && rtk->iop_power == RTKIT_POWER_ON) {
                /* this enables syslog */
                if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                                FIELD_PREP(MGMT_TYPE, MGMT_MSG_AP_PWR_STATE) |
                                    FIELD_PREP(MGMT_PWR_STATE, RTKIT_POWER_ON))) {
                    rtkit_fail(rtk, "unable to send AP power message");
                    return;
                }
                rtk->phase = RTKIT_RUNNING;
                rtk->booted = true;
            } else if (rtk->phase == RTKIT_WAIT_IOP && rtk->iop_power == rtk->iop_target) {
                rtk->phase =
                    rtk->iop_target == RTKIT_POWER_SLEEP ? RTKIT_ASLEEP : RTKIT_QUIESCED;
            }
            break;
        case MGMT_MSG_AP_PWR_STATE_ACK:
            rtk->ap_power = (uint32_t)FIELD_GET(MGMT_PWR_STATE, msg->msg0);
            if (rtk->phase == RTKIT_WAIT_AP_ON && rtk->ap_power == RTKIT_POWER_ON) {
                rtk->phase = RTKIT_RUNNING;
                rtk->booted = true;
            } else if (rtk->phase == RTKIT_WAIT_AP_IDLE && rtk->ap_power == RTKIT_POWER_IDLE) {
                rtk->phase = RTKIT_AP_IDLE;
            } else if (rtk->phase == RTKIT_WAIT_QUIESCED &&
                       rtk->ap_power == RTKIT_POWER_QUIESCED) {
                if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                                FIELD_PREP(MGMT_TYPE, MGMT_MSG_IOP_PWR_STATE) |
                                    FIELD_PREP(MGMT_PWR_STATE, rtk->iop_target))) {
                    rtkit_fail(rtk, "unable to send shutdown message");
                    return;
                }
                rtk->phase = RTKIT_WAIT_IOP;
            }
            break;
        default:
            rtk->ignored++;
            rtkit_log(rtk, "unknown management message %x", msgtype);
    }
}

/* One message, once the endpoint map is through (m1n1's rtkit_recv()). */
static void rtkit_handle_system(struct coproc_rtkit *rtk, const struct asc_message *msg,
                                bool can_buffer)
{
    uint8_t ep = (uint8_t)msg->msg1;
    uint32_t msgtype = (uint32_t)FIELD_GET(MGMT_TYPE, msg->msg0);

    switch (ep) {
        case RTKIT_EP_MGMT:
            rtkit_handle_mgmt(rtk, msg);
            break;
        case RTKIT_EP_SYSLOG:
            switch (msgtype) {
                case MSG_BUFFER_REQUEST:
                    rtkit_handle_buffer_request(rtk, ep, msg->msg0, &rtk->buf[RTKIT_BUF_SYSLOG],
                                                can_buffer);
                    break;
                case MSG_SYSLOG_INIT:
                    rtk->syslog_count = (uint32_t)FIELD_GET(MSG_SYSLOG_INIT_COUNT, msg->msg0);
                    rtk->syslog_size = (uint32_t)FIELD_GET(MSG_SYSLOG_INIT_ENTRYSIZE, msg->msg0);
                    break;
                case MSG_SYSLOG_LOG:
                    if (!coproc_asc_send(&rtk->asc, msg))
                        rtkit_fail(rtk, "failed to ack syslog");
                    break;
                default:
                    rtk->ignored++;
                    rtkit_log(rtk, "unknown syslog message %x", msgtype);
            }
            break;
        case RTKIT_EP_CRASHLOG:
            switch (msgtype) {
                case MSG_BUFFER_REQUEST:
                    if (!rtk->buf[RTKIT_BUF_CRASHLOG].held)
                        rtkit_handle_buffer_request(rtk, ep, msg->msg0,
                                                    &rtk->buf[RTKIT_BUF_CRASHLOG], can_buffer);
                    else
                        rtkit_crashed(rtk);
                    break;
                default:
                    rtk->ignored++;
                    rtkit_log(rtk, "unknown crashlog message %x", msgtype);
            }
            break;
        case RTKIT_EP_IOREPORT:
            switch (msgtype) {
                case MSG_BUFFER_REQUEST:
                    rtkit_handle_buffer_request(rtk, ep, msg->msg0,
                                                &rtk->buf[RTKIT_BUF_IOREPORT], can_buffer);
                    break;
                /* unknown but must be ACKed */
                case 0x8:
                case 0xc:
                    if (!coproc_asc_send(&rtk->asc, msg))
                        rtkit_fail(rtk, "unable to ACK unknown ioreport message");
                    break;
                default:
                    rtk->ignored++;
                    rtkit_log(rtk, "unknown ioreport message %x", msgtype);
            }
            break;
        case RTKIT_EP_OSLOG:
            rtkit_handle_oslog(rtk, msg, can_buffer);
            break;
        default:
            rtk->ignored++;
            rtkit_log(rtk, "message to unknown system endpoint 0x%02x: %llx", ep,
                      (unsigned long long)msg->msg0);
    }
}

/* A message lost in either ring may have needed an answer: the conversation is over. */
static void rtkit_check_lost(struct coproc_rtkit *rtk)
{
    if (rtk->asc.lost && rtk->phase != RTKIT_FAILED && rtk->phase != RTKIT_CRASHED &&
        rtk->phase != RTKIT_OFF)
        rtkit_fail(rtk, "mailbox messages were lost, giving up");
}

/* For the interrupt handler: sends what waits and empties the mailbox FIFO. Never waits. */
uint32_t coproc_rtkit_drain(struct coproc_rtkit *rtk)
{
    coproc_asc_flush(&rtk->asc);
    return coproc_asc_drain(&rtk->asc);
}

/*
 * Handles the messages waiting in the receive ring, in order, and sends the answers.
 * can_buffer is true only where the buffer callback may run: where it may allocate, for a
 * callback that allocates. Never waits.
 */
void coproc_rtkit_service(struct coproc_rtkit *rtk, bool can_buffer)
{
    struct asc_message msg;

    coproc_asc_flush(&rtk->asc);
    rtkit_check_lost(rtk);
    while (rtk->phase != RTKIT_FAILED && rtk->phase != RTKIT_CRASHED &&
           coproc_asc_recv(&rtk->asc, &msg)) {
        switch (rtk->phase) {
            case RTKIT_OFF:
            case RTKIT_QUIESCED:
            case RTKIT_ASLEEP:
                rtk->ignored++;
                rtkit_log(rtk, "message while the IOP is not running: %llx ep 0x%x",
                          (unsigned long long)msg.msg0, msg.msg1);
                continue;
            case RTKIT_WAIT_HELLO:
                rtkit_handle_hello(rtk, &msg);
                continue;
            case RTKIT_WAIT_EPMAP:
                rtkit_handle_epmap(rtk, &msg);
                continue;
            default:
                break;
        }

        if (msg.msg1 >= 0x100) {
            rtk->ignored++;
            rtkit_log(rtk, "WARNING: received message for invalid endpoint %x >= 0x100",
                      msg.msg1);
            continue;
        }
        if (msg.msg1 < RTKIT_EP_APP) {
            rtkit_handle_system(rtk, &msg, can_buffer);
        } else if (rtk->ops->recv) {
            rtk->ops->recv(rtk->ctx, (uint8_t)msg.msg1, msg.msg0);
        } else {
            rtk->ignored++;
            rtkit_log(rtk, "unexpected message to non-system endpoint 0x%02x: %llx", msg.msg1,
                      (unsigned long long)msg.msg0);
        }
    }
    rtkit_check_lost(rtk);
    coproc_asc_flush(&rtk->asc);
}

bool coproc_rtkit_send(struct coproc_rtkit *rtk, uint8_t ep, uint64_t msg)
{
    return rtkit_send(rtk, ep, msg);
}

/*
 * Moves messages until the conversation reaches want, fails or the coprocessor crashes,
 * for at most RTKIT_TIMEOUT as the environment counts time. The buffers the coprocessor
 * asks for meanwhile are made.
 */
static int rtkit_wait(struct coproc_rtkit *rtk, enum rtkit_phase want, const char *what)
{
    uint32_t left = RTKIT_TIMEOUT;

    for (;;) {
        coproc_rtkit_drain(rtk);
        coproc_rtkit_service(rtk, true);
        if (rtk->phase >= want)
            break;
        if (left == 0) {
            rtkit_log(rtk, "timeout while waiting for %s", what);
            return COPROC_ERR_TIMEOUT;
        }

        uint32_t spent =
            coproc_env_wait(rtk->asc.env, left < RTKIT_WAIT_STEP ? left : RTKIT_WAIT_STEP);
        left = spent >= left ? 0 : left - spent;
    }

    /* RTKIT_FAILED and RTKIT_CRASHED come after every other phase */
    if (rtk->phase == RTKIT_CRASHED) {
        rtkit_log(rtk, "coprocessor crashed while waiting for %s", what);
        return COPROC_ERR_CRASHED;
    }
    if (rtk->phase == RTKIT_FAILED) {
        rtkit_log(rtk, "coprocessor failed while waiting for %s", what);
        return COPROC_ERR_FAILED;
    }
    return COPROC_OK;
}

/* Lets the coprocessor run, wakes it up and waits until it is running. */
int coproc_rtkit_boot(struct coproc_rtkit *rtk)
{
    int r;

    rtk->phase = RTKIT_WAIT_HELLO;
    coproc_asc_cpu_start(&rtk->asc);
    /* can be sent unconditionally to wake up a possibly sleeping IOP */
    if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                    FIELD_PREP(MGMT_TYPE, MGMT_MSG_IOP_PWR_STATE) |
                        FIELD_PREP(MGMT_PWR_STATE, RTKIT_POWER_INIT))) {
        rtkit_fail(rtk, "unable to send wakeup message");
        return COPROC_ERR_FAILED;
    }
    r = rtkit_wait(rtk, RTKIT_WAIT_EPMAP, "HELLO");
    if (r)
        return r;
    r = rtkit_wait(rtk, RTKIT_WAIT_POWER_ON, "endpoint map");
    if (r)
        return r;
    return rtkit_wait(rtk, RTKIT_RUNNING, "IOP power on");
}

/*
 * Sets IOP power to target (m1n1's rtkit_switch_power_state()) and waits until the
 * coprocessor reports it, which is phase done. AP power must always go to QUIESCED first,
 * otherwise rebooting doesn't work. Also tried when the conversation failed after the
 * coprocessor was up: if it still goes down it can be started again. When the change was
 * asked for already (a copy taken over half way through a stop), only waits.
 */
static int rtkit_power_down(struct coproc_rtkit *rtk, uint32_t target, enum rtkit_phase done,
                            const char *what)
{
    if (rtk->phase != RTKIT_WAIT_QUIESCED && rtk->phase != RTKIT_WAIT_IOP) {
        if (!rtk->booted || (rtk->phase != RTKIT_RUNNING && rtk->phase != RTKIT_FAILED))
            return COPROC_ERR_FAILED;

        rtk->asc.lost = false;
        rtk->iop_target = target;
        rtk->phase = RTKIT_WAIT_QUIESCED;
        if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                        FIELD_PREP(MGMT_TYPE, MGMT_MSG_AP_PWR_STATE) |
                            FIELD_PREP(MGMT_PWR_STATE, RTKIT_POWER_QUIESCED))) {
            rtkit_fail(rtk, "unable to send shutdown message");
            return COPROC_ERR_FAILED;
        }
    }
    return rtkit_wait(rtk, done, what);
}

/* Puts the coprocessor to sleep and waits until it is. */
int coproc_rtkit_sleep(struct coproc_rtkit *rtk)
{
    return rtkit_power_down(rtk, RTKIT_POWER_SLEEP, RTKIT_ASLEEP, "IOP sleep");
}

/* Quiesces the coprocessor and waits until it is (m1n1's rtkit_quiesce()). */
int coproc_rtkit_quiesce(struct coproc_rtkit *rtk)
{
    return rtkit_power_down(rtk, RTKIT_POWER_QUIESCED, RTKIT_QUIESCED, "IOP quiesce");
}

/* Sets AP power to state and waits until the coprocessor reports it, which is phase done. */
static int rtkit_set_ap(struct coproc_rtkit *rtk, uint32_t state, enum rtkit_phase wait,
                        enum rtkit_phase done, const char *what)
{
    rtk->phase = wait;
    if (!rtkit_send(rtk, RTKIT_EP_MGMT,
                    FIELD_PREP(MGMT_TYPE, MGMT_MSG_AP_PWR_STATE) |
                        FIELD_PREP(MGMT_PWR_STATE, state))) {
        rtkit_fail(rtk, "unable to send AP power message");
        return COPROC_ERR_FAILED;
    }
    return rtkit_wait(rtk, done, what);
}

/*
 * AP power to IDLE, as macOS does for system sleep: the coprocessor keeps running and
 * keeps using its buffers; IOP power, the CPU and the DART stay as they are
 * (findings/0188, 0189).
 */
int coproc_rtkit_idle(struct coproc_rtkit *rtk)
{
    if (rtk->phase != RTKIT_RUNNING)
        return COPROC_ERR_FAILED;
    return rtkit_set_ap(rtk, RTKIT_POWER_IDLE, RTKIT_WAIT_AP_IDLE, RTKIT_AP_IDLE, "AP idle");
}

/*
 * Takes over a coprocessor that coproc_rtkit_idle() left running: no wakeup, no handshake,
 * AP power back to ON (findings/0189). Only then: the MTP's firmware stops when told the
 * AP power state it is in already (findings/0188).
 */
int coproc_rtkit_adopt(struct coproc_rtkit *rtk)
{
    return rtkit_set_ap(rtk, RTKIT_POWER_ON, RTKIT_WAIT_AP_ON, RTKIT_RUNNING, "AP on");
}
