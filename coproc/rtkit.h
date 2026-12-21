/* SPDX-License-Identifier: MIT */
/*
 * Taken from m1n1 v1.9.9 (809541515659) src/rtkit.h; see LICENSE.m1n1.
 * Changed for SiliconNT: the buffers the coprocessor asks for and the messages of its
 * application endpoints go to the caller's callbacks, and boot and shutdown are steps of a
 * state machine driven by the messages, so the messages can be taken from an interrupt
 * handler. What m1n1 does: SiliconNT findings/0072.
 *
 * Use:
 *   - The caller fills a struct coproc_rtkit with zeros once, calls coproc_rtkit_bind(),
 *     and keeps it for as long as the device exists. Its contents are this layer's own.
 *   - coproc_rtkit_init() before each start; coproc_rtkit_boot() lets the coprocessor run
 *     and waits until it is up; coproc_rtkit_sleep() puts it to sleep and
 *     coproc_rtkit_quiesce() quiesces it, both waiting for that; coproc_rtkit_free() gives
 *     back the buffers it was given.
 *   - A coprocessor that keeps running while its driver is away (SiliconNT findings/0189):
 *     coproc_rtkit_idle() sets AP power to IDLE and waits for that; the next driver, with
 *     no state of the last one, calls coproc_rtkit_init() and coproc_rtkit_adopt(), which
 *     sets AP power back to ON. The buffers stay where the last driver put them.
 *   - The interrupt handler calls coproc_rtkit_drain(), or coproc_asc_discard() when no
 *     one will answer; coproc_rtkit_service() afterwards, outside the interrupt handler.
 *   - coproc_rtkit_start_ep() and coproc_rtkit_send() talk to the application endpoints.
 *
 * Only coproc_rtkit_boot(), coproc_rtkit_sleep(), coproc_rtkit_quiesce(),
 * coproc_rtkit_idle() and coproc_rtkit_adopt() wait (coproc_env_wait()). The others never
 * wait, and may be called with the environment's lock held at any IRQL.
 */

#ifndef COPROC_RTKIT_H
#define COPROC_RTKIT_H

#include "asc.h"

/* Where the conversation with the coprocessor stands. */
enum rtkit_phase {
    RTKIT_OFF = 0,        /* not started, or stopped */
    RTKIT_WAIT_HELLO,     /* woken up, waiting for HELLO */
    RTKIT_WAIT_EPMAP,     /* HELLO answered, receiving the endpoint map */
    RTKIT_WAIT_POWER_ON,  /* endpoints started, waiting for the IOP to report "on" */
    RTKIT_WAIT_AP_ON,     /* taking over a running coprocessor: AP power "on" sent */
    RTKIT_RUNNING,        /* booted; AP power "on" sent */
    RTKIT_WAIT_AP_IDLE,   /* AP power "idle" sent */
    RTKIT_AP_IDLE,        /* the coprocessor reported AP power "idle"; it keeps running */
    RTKIT_WAIT_QUIESCED,  /* AP power "quiesced" sent */
    RTKIT_WAIT_IOP,       /* IOP power iop_target ("sleep" or "quiesced") sent */
    RTKIT_QUIESCED,       /* IOP reported "quiesced" */
    RTKIT_ASLEEP,         /* IOP reported "sleep" */
    RTKIT_FAILED,         /* the coprocessor broke the protocol, or a reply could not be sent */
    RTKIT_CRASHED,        /* the coprocessor asked for a second crash log buffer */
};

/* How coproc_rtkit_boot(), coproc_rtkit_sleep() and coproc_rtkit_quiesce() ended. */
enum coproc_result {
    COPROC_OK = 0,
    COPROC_ERR_TIMEOUT, /* the coprocessor did not answer in time */
    COPROC_ERR_FAILED,  /* the conversation failed (RTKIT_FAILED) */
    COPROC_ERR_CRASHED, /* the coprocessor crashed (RTKIT_CRASHED) */
};

/* The buffers the coprocessor asks for, one per system endpoint that asks. */
enum rtkit_buf {
    RTKIT_BUF_CRASHLOG = 0,
    RTKIT_BUF_SYSLOG,
    RTKIT_BUF_IOREPORT,
    RTKIT_BUF_OSLOG,
    RTKIT_BUF_COUNT
};

struct coproc_rtkit_buffer {
    size_t size;           /* bytes asked for, rounded up to 16 KiB */
    uint64_t iova;         /* the address the coprocessor uses */
    struct coproc_dma dma; /* the callbacks' own, but for dma.va: where the CPU reads it */
    bool held;
};

/* What the buffer callback did. */
enum coproc_rtkit_given {
    COPROC_RTKIT_REFUSED = 0, /* nothing: the conversation fails */
    COPROC_RTKIT_TELL,        /* the coprocessor is told buf->iova */
    COPROC_RTKIT_SILENT,      /* the coprocessor named memory of its own; no answer is sent */
};

/*
 * The caller's part, called with ctx.
 *
 * buffer    The coprocessor asked for buf->size bytes and named buf->iova, 0 when it named
 *           no address. The callback makes the buffer: sets buf->iova to the address the
 *           coprocessor uses and buf->dma.va to where the CPU reads it. Called only from
 *           coproc_rtkit_boot(), coproc_rtkit_sleep(), coproc_rtkit_quiesce() and
 *           coproc_rtkit_service() told it may: the former wait, so there the callback may
 *           allocate; the caller of coproc_rtkit_service() says whether it may run.
 * unbuffer  Gives back a buffer that buffer made. Returns false when it could not undo all
 *           of it; the memory is given back all the same, with the coprocessor stopped.
 * recv      A message to an application endpoint (0x20 and up). Never waits. NULL for a
 *           caller with no application endpoints: such messages are logged and ignored.
 */
struct coproc_rtkit_ops {
    enum coproc_rtkit_given (*buffer)(void *ctx, struct coproc_rtkit_buffer *buf);
    bool (*unbuffer)(void *ctx, struct coproc_rtkit_buffer *buf);
    void (*recv)(void *ctx, uint8_t ep, uint64_t msg);
};

struct coproc_rtkit {
    struct coproc_asc asc;
    const struct coproc_rtkit_ops *ops;
    void *ctx;
    enum rtkit_phase phase;
    bool booted; /* reached RTKIT_RUNNING since it was started */
    uint32_t iop_power;
    uint32_t ap_power;
    uint32_t iop_target; /* what a sleep or quiesce sets IOP power to */
    uint32_t endpoints; /* system endpoints (0..31) in the endpoint map */
    struct coproc_rtkit_buffer buf[RTKIT_BUF_COUNT];
    uint32_t syslog_count, syslog_size;
    /* Counted from the first start on, never reset; all should stay 0, but for ignored
       when the coprocessor was left running with its notifications on. */
    uint32_t ignored; /* messages of a kind this layer does not know, and those of other
                         endpoints during the handshake: logged and not answered */
    uint32_t refused; /* messages that needed an answer this layer could not give (a
                         buffer asked for while running, a second buffer): RTKIT_FAILED */
};

/*
 * Points rtk at its environment, the coprocessor's register range (control at +0, mailbox
 * at +0x8000) and its caller, and changes nothing else: for the first use, and for a copy
 * taken over from another copy of the caller that never runs again.
 */
void coproc_rtkit_bind(struct coproc_rtkit *rtk, struct coproc_env *env,
                       struct coproc_regs *regs, const struct coproc_rtkit_ops *ops, void *ctx);
/* Forgets the last conversation and empties the rings; buffers are given back before. */
void coproc_rtkit_init(struct coproc_rtkit *rtk);
int coproc_rtkit_boot(struct coproc_rtkit *rtk);
int coproc_rtkit_sleep(struct coproc_rtkit *rtk);
int coproc_rtkit_quiesce(struct coproc_rtkit *rtk);
int coproc_rtkit_idle(struct coproc_rtkit *rtk);
int coproc_rtkit_adopt(struct coproc_rtkit *rtk);
bool coproc_rtkit_free(struct coproc_rtkit *rtk);

uint32_t coproc_rtkit_drain(struct coproc_rtkit *rtk);
void coproc_rtkit_service(struct coproc_rtkit *rtk, bool can_buffer);

bool coproc_rtkit_start_ep(struct coproc_rtkit *rtk, uint8_t ep);
bool coproc_rtkit_send(struct coproc_rtkit *rtk, uint8_t ep, uint64_t msg);

#endif
