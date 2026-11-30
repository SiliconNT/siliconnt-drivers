/* SPDX-License-Identifier: MIT */
/*
 * The MTP driver's device: what its C files share.
 *
 * Locks:
 *   - The mailbox interrupt's lock ("mtp-2", WdfInterruptAcquireLock) guards the RTKit
 *     conversation and the buffers given out of "mtp-buffers"; it is the coprocessor
 *     layer's lock (coproc_env.h).
 *   - The DockChannel interrupt's lock guards its interrupt mask and rx_on.
 *   - lock (a spin lock) guards the protocol and HID state below; never taken with an
 *     interrupt's lock held, nor the other way round.
 *   - cmd_lock (a wait lock, PASSIVE_LEVEL) lets one command at a time go to the MTP.
 * Only the DockChannel's DPC reads its FIFO, and only while rx_on; the start drains it
 * before.
 */
#ifndef MTP_MTP_H
#define MTP_MTP_H

#include <ntddk.h>
#include <wdf.h>

#include "../coproc/rtkit.h"
#include "dart.h"
#include "dockchannel.h"
#include "dsd.h"
#include "fwfile.h"
#include "hid/hid.h"
#include "log.h"
#include "proto.h"

struct coproc_env {
    WDFINTERRUPT irq; /* the mailbox's "message received" line, "mtp-2" */
    KEVENT wake;      /* set by the mailbox DPC after every interrupt */
};

struct coproc_regs {
    PUCHAR base;
};

/* Where the device stands. */
enum mtp_state {
    MTP_OFF = 0,  /* not started, or stopped: AP power IDLE, the MTP runs on */
    MTP_STARTING, /* D0 entry */
    MTP_RUNNING,  /* keyboard up; the trackpad too when has_tp */
    MTP_BROKEN    /* the start failed: nothing until the next start */
};

/* What the MTP said about one interface. */
#define MTP_IFACES 16

struct mtp_iface {
    char name[17];
    bool inited; /* its last initialization packet came */
    bool ready;
    uint8_t seq; /* the next sequence number to send it */
};

/* An answer of the MTP to a command. */
struct mtp_answer {
    uint32_t retcode;
    uint8_t data[32]; /* the answer's payload, the id first */
    uint16_t len;
};

/* The command waiting for its answer. */
struct mtp_cmd {
    bool due;
    uint8_t iface, seq, flags, id;
    struct mtp_answer answer;
};

/* Reports for Windows that came while no read was waiting. */
#define MTP_RING 32

struct mtp_report {
    uint8_t len;
    uint8_t data[MTP_HID_TOUCHPAD_LEN];
};

typedef struct _MTP_DEVICE {
    WDFDEVICE device;
    struct coproc_env env;
    struct coproc_regs regs[MTP_RGN_COUNT]; /* mapped, but for MTP_RGN_BUFFERS */
    SIZE_T reg_size[MTP_RGN_COUNT];
    struct coproc_dma region; /* "mtp-buffers": va mapped, dva its physical address */
    struct mtp_pt_layout layout;
    uint64_t used; /* bytes of the buffers given out since the cold start */
    struct mtp_dsd dsd;
    struct mtp_dc dc;
    WDFINTERRUPT irq_dc, irq_dart;
    bool rx_on; /* the DockChannel's DPC may read and unmask */
    struct coproc_rtkit rtk;

    /* the protocol, under lock */
    WDFSPINLOCK lock;
    WDFWAITLOCK cmd_lock;
    enum mtp_state state;
    struct mtp_iface iface[MTP_IFACES];
    uint8_t kbd, mt; /* the keyboard's and the trackpad's interface; 0: not known */
    struct mtp_cmd cmd;
    KEVENT answered; /* set when cmd.due goes false */
    KEVENT notified; /* set on every notification */
    bool gpio_due;   /* a GPIO request waits for the trackpad's start */
    uint8_t gpio[16];
    uint8_t gpio_len;

    /* the DockChannel's DPC's own */
    uint8_t rx[MTP_PACKET_MAX];
    size_t rx_len;
    struct mtp_tp_seq tp_seq;

    /* HID, under lock; desc and dims set while starting */
    WDFQUEUE reads;
    bool has_tp;
    struct mtp_tp_dims dims;
    uint8_t desc[MTP_HID_DESCRIPTOR_MAX];
    size_t desc_len;
    uint8_t mode;
    bool surface, button;
    struct mtp_tp_state tp;
    struct mtp_hid_keys sent; /* the keyboard and consumer reports sent last */
    struct mtp_report ring[MTP_RING];
    uint32_t ring_head, ring_tail;
} MTP_DEVICE, *PMTP_DEVICE;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MTP_DEVICE, mtp_get)

#define MTP_POOL_TAG ((ULONG)('M' | ('t' << 8) | ('p' << 16) | ('d' << 24)))

/*
 * command.c, PASSIVE_LEVEL. mtp_command() sends a command and waits for its answer while
 * the device is starting or running. mtp_wait_for() waits until cond(d, iface), checked
 * under lock, is true.
 */
NTSTATUS mtp_command(PMTP_DEVICE d, uint8_t iface, uint8_t flags, const uint8_t *payload,
                     uint16_t len, struct mtp_answer *a);
bool mtp_enable(PMTP_DEVICE d, uint8_t iface);
typedef bool (*mtp_cond)(PMTP_DEVICE d, uint8_t iface);
bool mtp_wait_for(PMTP_DEVICE d, mtp_cond cond, uint8_t iface, uint32_t ms);

/* buffers.c, under the mailbox's lock: memory out of mtp-buffers, and RTKit's callbacks. */
bool mtp_take(PMTP_DEVICE d, uint64_t size, uint64_t *offset);
extern const struct coproc_rtkit_ops mtp_rtkit_ops;

/* trackpad.c: brings the trackpad up and reads its size into d->dims. */
bool mtp_trackpad_start(PMTP_DEVICE d);
bool mtp_trackpad_dims(PMTP_DEVICE d);

/* hidio.c */
EVT_WDF_IO_QUEUE_IO_INTERNAL_DEVICE_CONTROL mtp_internal_ioctl;
void mtp_hid_reset(PMTP_DEVICE d);
void mtp_hid_input(PMTP_DEVICE d, uint8_t iface, const uint8_t *data, size_t len);

#endif
