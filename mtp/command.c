/* SPDX-License-Identifier: MIT */
/*
 * Commands to the MTP on the DockChannel and waiting for what it sends back, at
 * PASSIVE_LEVEL. The DockChannel's DPC (driver.c) files the answers and notifications.
 */

#include "mtp.h"

#define MTP_ANSWER_MS 1000 /* as Linux's COMMAND_TIMEOUT_MS */
/*
 * How long a packet waits for room in the DockChannel's send FIFO. A bound of our own: the
 * FIFO holds 2048 bytes and had all of them free whenever labs R42, R43 and R46 read it, and
 * a command packet is at most 64 bytes.
 */
#define MTP_TX_ROOM_MS 1000

/* Writes a packet into the DockChannel, waiting for room up to MTP_TX_ROOM_MS. */
static bool send_bytes(PMTP_DEVICE d, const uint8_t *p, size_t len)
{
    LARGE_INTEGER ms;

    ms.QuadPart = -10000;
    for (uint32_t t = 0;; t++) {
        size_t n = mtp_dc_write(&d->dc, p, len);

        p += n;
        len -= n;
        if (len == 0)
            return true;
        if (t == MTP_TX_ROOM_MS)
            return false;
        KeDelayExecutionThread(KernelMode, FALSE, &ms);
    }
}

NTSTATUS mtp_command(PMTP_DEVICE d, uint8_t iface, uint8_t flags, const uint8_t *payload,
                     uint16_t len, struct mtp_answer *a)
{
    uint8_t pkt[64];
    LARGE_INTEGER timeout;
    NTSTATUS status = STATUS_SUCCESS;
    size_t n;

    RtlZeroMemory(a, sizeof(*a));
    WdfWaitLockAcquire(d->cmd_lock, NULL);
    WdfSpinLockAcquire(d->lock);
    if (d->state != MTP_STARTING && d->state != MTP_RUNNING) {
        WdfSpinLockRelease(d->lock);
        WdfWaitLockRelease(d->cmd_lock);
        return STATUS_DEVICE_NOT_READY;
    }
    d->cmd.due = true;
    d->cmd.iface = iface;
    d->cmd.seq = d->iface[iface].seq;
    d->cmd.flags = flags;
    d->cmd.id = payload[0];
    KeClearEvent(&d->answered);
    n = mtp_build(pkt, sizeof(pkt), iface, d->cmd.seq, flags, payload, len);
    WdfSpinLockRelease(d->lock);

    timeout.QuadPart = -10000LL * MTP_ANSWER_MS;
    if (!n || !send_bytes(d, pkt, n))
        status = STATUS_IO_DEVICE_ERROR;
    else if (KeWaitForSingleObject(&d->answered, Executive, KernelMode, FALSE, &timeout) ==
             STATUS_TIMEOUT)
        status = STATUS_IO_TIMEOUT;

    WdfSpinLockAcquire(d->lock);
    if (status == STATUS_SUCCESS)
        *a = d->cmd.answer;
    d->cmd.due = false;
    d->iface[iface].seq++;
    WdfSpinLockRelease(d->lock);
    WdfWaitLockRelease(d->cmd_lock);
    if (status != STATUS_SUCCESS)
        mtp_log("command %02x to interface %u: no answer (0x%08x)", payload[0], iface, status);
    return status;
}

bool mtp_enable(PMTP_DEVICE d, uint8_t iface)
{
    uint8_t p[2];
    struct mtp_answer a;
    NTSTATUS status;

    status = mtp_command(d, MTP_IFACE_COMM, MTP_FLAGS_SET_FEATURE, p,
                         (uint16_t)mtp_cmd_enable(p, iface), &a);
    if (NT_SUCCESS(status) && a.retcode == 0)
        return true;
    mtp_log("enable interface %u: return code %08x", iface, a.retcode);
    return false;
}

bool mtp_wait_for(PMTP_DEVICE d, mtp_cond cond, uint8_t iface, uint32_t ms)
{
    ULONGLONG end = KeQueryInterruptTime() + 10000ull * ms, now;
    LARGE_INTEGER timeout;
    bool done;

    for (;;) {
        WdfSpinLockAcquire(d->lock);
        done = cond(d, iface);
        WdfSpinLockRelease(d->lock);
        now = KeQueryInterruptTime();
        if (done || now >= end)
            return done;
        timeout.QuadPart = -(LONGLONG)(end - now);
        KeWaitForSingleObject(&d->notified, Executive, KernelMode, FALSE, &timeout);
    }
}
