/* SPDX-License-Identifier: MIT */
/*
 * The HID requests mshidkmdf passes down from hidclass, and the reports for them. The
 * buffers as a KMDF filter under mshidkmdf gets them: descriptors and reads in the output
 * buffer, feature and output reports a HID_XFER_PACKET at Irp->UserBuffer
 * (imbushuo/mac-precision-touchpad 29d27788, src/AmtPtpDeviceSpiKm, MIT).
 */

#include "mtp.h"

#include <hidport.h>

/* The MTP keyboard's output report: the LEDs (its report descriptor, lab R43). */
#define MTP_KBD_LEDS_REPORT 1

/* Under lock: what Windows set goes back to the defaults for a start. */
void mtp_hid_reset(PMTP_DEVICE d)
{
    d->mode = MTP_HID_MODE_MOUSE;
    d->surface = d->button = true;
    RtlZeroMemory(&d->tp, sizeof(d->tp));
    RtlZeroMemory(&d->tp_seq, sizeof(d->tp_seq));
    RtlZeroMemory(&d->sent, sizeof(d->sent));
    d->ring_head = d->ring_tail = 0;
}

static void complete_read(WDFREQUEST req, const uint8_t *data, size_t len)
{
    WDFMEMORY mem;
    NTSTATUS status = WdfRequestRetrieveOutputMemory(req, &mem);

    if (NT_SUCCESS(status))
        status = WdfMemoryCopyFromBuffer(mem, 0, (PVOID)data, len);
    WdfRequestCompleteWithInformation(req, status, NT_SUCCESS(status) ? len : 0);
}

/* Gives a report to the read waiting, else keeps it for the next read. DISPATCH_LEVEL. */
static void mtp_report(PMTP_DEVICE d, const uint8_t *data, size_t len)
{
    WDFREQUEST req = NULL;
    bool kept = true;

    WdfSpinLockAcquire(d->lock);
    if (d->ring_head == d->ring_tail &&
        NT_SUCCESS(WdfIoQueueRetrieveNextRequest(d->reads, &req))) {
        /* completed below, out of the lock */
    } else if (d->ring_tail - d->ring_head < MTP_RING) {
        struct mtp_report *r = &d->ring[d->ring_tail++ % MTP_RING];

        r->len = (uint8_t)len;
        RtlCopyMemory(r->data, data, len);
    } else {
        kept = false;
    }
    WdfSpinLockRelease(d->lock);
    if (req)
        complete_read(req, data, len);
    mtp_log_add(kept ? MTP_LC_REPORTS : MTP_LC_REPORTS_DROPPED, 1);
}

static void mtp_read(PMTP_DEVICE d, WDFREQUEST req)
{
    struct mtp_report r = {0};
    bool have = false;
    NTSTATUS status = STATUS_SUCCESS;

    WdfSpinLockAcquire(d->lock);
    if (d->ring_head != d->ring_tail) {
        r = d->ring[d->ring_head++ % MTP_RING];
        have = true;
    } else {
        status = WdfRequestForwardToIoQueue(req, d->reads);
    }
    WdfSpinLockRelease(d->lock);
    if (have)
        complete_read(req, r.data, r.len);
    else if (!NT_SUCCESS(status))
        WdfRequestComplete(req, status);
}

void mtp_hid_input(PMTP_DEVICE d, uint8_t iface, const uint8_t *data, size_t len)
{
    uint8_t report[MTP_HID_TOUCHPAD_LEN];
    struct mtp_hid_keys keys;
    bool keyboard, consumer;
    size_t n = 0;

    if (iface == d->kbd && mtp_hid_keyboard(data, len, &keys)) {
        WdfSpinLockAcquire(d->lock);
        keyboard = RtlCompareMemory(keys.keyboard, d->sent.keyboard, sizeof(keys.keyboard)) !=
                   sizeof(keys.keyboard);
        consumer = RtlCompareMemory(keys.consumer, d->sent.consumer, sizeof(keys.consumer)) !=
                   sizeof(keys.consumer);
        d->sent = keys;
        WdfSpinLockRelease(d->lock);
        if (keyboard)
            mtp_report(d, keys.keyboard, sizeof(keys.keyboard));
        if (consumer)
            mtp_report(d, keys.consumer, sizeof(keys.consumer));
        return;
    }
    if (iface != d->mt || !len || data[0] != MTP_TP_FRAME_REPORT)
        return;
    mtp_log_add(MTP_LC_FRAMES, 1);
    if (mtp_tp_frames_lost(&d->tp_seq, data, len)) {
        mtp_log_add(MTP_LC_FRAMES_LOST, 1);
        mtp_log("trackpad: frames lost before frame %u", data[1]);
    }
    WdfSpinLockAcquire(d->lock);
    if (d->state == MTP_RUNNING && d->has_tp)
        n = d->mode == MTP_HID_MODE_TOUCHPAD
                ? mtp_hid_touchpad(data, len, &d->dims, d->surface, d->button, &d->tp, report)
                : mtp_hid_mouse(data, len, &d->tp, report);
    WdfSpinLockRelease(d->lock);
    if (n)
        mtp_report(d, report, n);
}

/* The HID_XFER_PACKET of a feature or output report request; NULL when it is too short. */
static PHID_XFER_PACKET xfer_packet(WDFREQUEST req, bool out)
{
    WDF_REQUEST_PARAMETERS params;
    size_t len;

    WDF_REQUEST_PARAMETERS_INIT(&params);
    WdfRequestGetParameters(req, &params);
    len = out ? params.Parameters.DeviceIoControl.OutputBufferLength
              : params.Parameters.DeviceIoControl.InputBufferLength;
    return len < sizeof(HID_XFER_PACKET) ? NULL
                                          : (PHID_XFER_PACKET)WdfRequestWdmGetIrp(req)->UserBuffer;
}

static NTSTATUS get_feature(PMTP_DEVICE d, PHID_XFER_PACKET p, size_t *n)
{
    uint8_t r[MTP_HID_REPORT_MAX];

    r[0] = p->reportId;
    switch (p->reportId) {
        case MTP_HID_ID_CAPS:
            r[1] = MTP_HID_CONTACTS;
            r[2] = 0; /* button type: depressible (click-pad) */
            *n = MTP_HID_CAPS_LEN;
            break;
        case MTP_HID_ID_CERT:
            RtlCopyMemory(r + 1, mtp_hid_cert_blob, sizeof(mtp_hid_cert_blob));
            *n = MTP_HID_CERT_LEN;
            break;
        case MTP_HID_ID_MODE:
            WdfSpinLockAcquire(d->lock);
            r[1] = d->mode;
            WdfSpinLockRelease(d->lock);
            *n = MTP_HID_MODE_LEN;
            break;
        case MTP_HID_ID_SWITCH:
            WdfSpinLockAcquire(d->lock);
            r[1] = (uint8_t)((d->surface ? 1 : 0) | (d->button ? 2 : 0));
            WdfSpinLockRelease(d->lock);
            *n = MTP_HID_SWITCH_LEN;
            break;
        default:
            return STATUS_INVALID_PARAMETER;
    }
    if (p->reportBufferLen < *n)
        return STATUS_BUFFER_TOO_SMALL;
    RtlCopyMemory(p->reportBuffer, r, *n);
    return STATUS_SUCCESS;
}

static NTSTATUS set_feature(PMTP_DEVICE d, PHID_XFER_PACKET p)
{
    uint8_t v;

    if (p->reportBufferLen < 2)
        return STATUS_INVALID_PARAMETER;
    v = p->reportBuffer[1];
    if (p->reportId == MTP_HID_ID_MODE) {
        WdfSpinLockAcquire(d->lock);
        d->mode = v;
        RtlZeroMemory(&d->tp, sizeof(d->tp));
        WdfSpinLockRelease(d->lock);
        mtp_log_set(MTP_LC_INPUT_MODE, v);
        mtp_log("input mode %u (%s)", v, v == MTP_HID_MODE_TOUCHPAD ? "touchpad" : "mouse");
        return STATUS_SUCCESS;
    }
    if (p->reportId == MTP_HID_ID_SWITCH) {
        WdfSpinLockAcquire(d->lock);
        d->surface = (v & 1) != 0;
        d->button = (v & 2) != 0;
        WdfSpinLockRelease(d->lock);
        mtp_log("surface switch %u, button switch %u", v & 1, (v >> 1) & 1);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

/* The keyboard's LEDs go to the MTP's keyboard. */
static NTSTATUS write_leds(PMTP_DEVICE d, PHID_XFER_PACKET p)
{
    uint8_t out[2];
    struct mtp_answer a;
    NTSTATUS status;

    if (p->reportId != MTP_HID_ID_KEYBOARD || p->reportBufferLen < MTP_HID_LEDS_LEN)
        return STATUS_INVALID_PARAMETER;
    out[0] = MTP_KBD_LEDS_REPORT;
    out[1] = p->reportBuffer[1];
    status = mtp_command(d, d->kbd, MTP_FLAGS_SET_OUTPUT, out, sizeof(out), &a);
    return NT_SUCCESS(status) && a.retcode ? STATUS_IO_DEVICE_ERROR : status;
}

static NTSTATUS copy_out(WDFREQUEST req, const void *data, size_t len)
{
    WDFMEMORY mem;
    NTSTATUS status = WdfRequestRetrieveOutputMemory(req, &mem);

    if (NT_SUCCESS(status))
        status = WdfMemoryCopyFromBuffer(mem, 0, (PVOID)data, len);
    if (NT_SUCCESS(status))
        WdfRequestSetInformation(req, len);
    return status;
}

void mtp_internal_ioctl(WDFQUEUE queue, WDFREQUEST req, size_t out_len, size_t in_len, ULONG code)
{
    WDFDEVICE device = WdfIoQueueGetDevice(queue);
    PMTP_DEVICE d = mtp_get(device);
    HID_DESCRIPTOR desc = {sizeof(HID_DESCRIPTOR), HID_HID_DESCRIPTOR_TYPE, 0x0100, 0, 1,
                           {HID_REPORT_DESCRIPTOR_TYPE, (USHORT)d->desc_len}};
    HID_DEVICE_ATTRIBUTES attributes = {sizeof(HID_DEVICE_ATTRIBUTES), 0, 0, 1};
    WDF_REQUEST_SEND_OPTIONS options;
    PHID_XFER_PACKET p;
    size_t n = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(out_len);
    UNREFERENCED_PARAMETER(in_len);
    switch (code) {
        case IOCTL_HID_GET_DEVICE_DESCRIPTOR:
            status = copy_out(req, &desc, sizeof(desc));
            break;
        case IOCTL_HID_GET_DEVICE_ATTRIBUTES:
            status = copy_out(req, &attributes, sizeof(attributes));
            break;
        case IOCTL_HID_GET_REPORT_DESCRIPTOR:
            status = copy_out(req, d->desc, d->desc_len);
            break;
        case IOCTL_HID_READ_REPORT:
            mtp_read(d, req);
            return;
        case IOCTL_HID_WRITE_REPORT:
        case IOCTL_HID_SET_OUTPUT_REPORT:
            p = xfer_packet(req, false);
            status = p ? write_leds(d, p) : STATUS_INVALID_PARAMETER;
            break;
        case IOCTL_HID_GET_FEATURE:
            p = xfer_packet(req, true);
            status = p ? get_feature(d, p, &n) : STATUS_INVALID_PARAMETER;
            if (NT_SUCCESS(status))
                WdfRequestSetInformation(req, n);
            break;
        case IOCTL_HID_SET_FEATURE:
            p = xfer_packet(req, false);
            status = p ? set_feature(d, p) : STATUS_INVALID_PARAMETER;
            break;
        case IOCTL_HID_GET_STRING:
        case IOCTL_HID_GET_INPUT_REPORT:
        case IOCTL_HID_ACTIVATE_DEVICE:
        case IOCTL_HID_DEACTIVATE_DEVICE:
        case IOCTL_HID_SEND_IDLE_NOTIFICATION_REQUEST:
            status = STATUS_NOT_SUPPORTED;
            break;
        default:
            /* not a HID request: for the drivers below */
            WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);
            if (WdfRequestSend(req, WdfDeviceGetIoTarget(device), &options))
                return;
            status = WdfRequestGetStatus(req);
    }
    WdfRequestComplete(req, status);
}
