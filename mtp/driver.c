/* SPDX-License-Identifier: MIT */
/*
 * mtp.sys: a KMDF filter driver under mshidkmdf on ACPI\SLNT0002. It owns the MTP, the
 * coprocessor of the keyboard and the trackpad, and gives Windows one HID device
 * (docs/design/keyboard-trackpad.md).
 *
 * Start (EvtDeviceD0EntryPostInterruptsEnabled), by the ASC's RUN bit:
 *   - Clear: the cold start. DAPF, the page tables in "mtp-buffers", RTKit boots the MTP
 *     and gets its buffers out of "mtp-buffers"; the interfaces' initialization messages
 *     come, their numbers and names go into the device's registry key; STM is enabled, then
 *     the keyboard, then the trackpad (trackpad.c).
 *   - Set: a driver before this one left the MTP running (findings/0189). The DockChannel
 *     is read empty, the numbers come from the registry key, AP power goes back to ON.
 * Either way the trackpad's size is read before the start returns, so the report
 * descriptor can have it.
 * Stop (EvtDeviceD0ExitPreInterruptsDisabled, also on the way to D3Final): AP power IDLE
 * only. The MTP runs on; its DART stream, page tables and buffers stay.
 */

#include "mtp.h"

#include <acpiioct.h>

/* "_DSD", as ACPI wants a method name in a ULONG. */
#define ACPI_METHOD_DSD ((ULONG)('_' | ('D' << 8) | ('S' << 16) | ('D' << 24)))

#define MTP_ANSWER_MS 1000 /* as Linux's COMMAND_TIMEOUT_MS */
#define MTP_START_MS  2000 /* for the initialization messages and STM to be ready */
/* At most this much is read away at a takeover: the MTP's ring is 16 KiB (findings/0189) */
#define MTP_DRAIN_MAX (64u * 1024u)

DRIVER_INITIALIZE DriverEntry;
static EVT_WDF_DRIVER_UNLOAD mtp_unload;
static EVT_WDF_DRIVER_DEVICE_ADD mtp_device_add;
static EVT_WDF_DEVICE_PREPARE_HARDWARE mtp_prepare_hardware;
static EVT_WDF_DEVICE_RELEASE_HARDWARE mtp_release_hardware;
static EVT_WDF_DEVICE_D0_ENTRY_POST_INTERRUPTS_ENABLED mtp_d0_entry;
static EVT_WDF_DEVICE_D0_EXIT_PRE_INTERRUPTS_DISABLED mtp_d0_exit;
static EVT_WDF_INTERRUPT_ISR mtp_mbox_isr;
static EVT_WDF_INTERRUPT_DPC mtp_mbox_dpc;
static EVT_WDF_INTERRUPT_ISR mtp_dc_isr;
static EVT_WDF_INTERRUPT_DPC mtp_dc_dpc;
static EVT_WDF_INTERRUPT_ISR mtp_dart_isr;

/* --------------------------------------------------------------------------------- */
/* The buffers RTKit asks for; under the mailbox's lock                                */

bool mtp_take(PMTP_DEVICE d, uint64_t size, uint64_t *offset)
{
    uint64_t need = (size + MTP_PAGE - 1) & ~(uint64_t)(MTP_PAGE - 1);

    if (need > d->layout.buf_size - d->used) {
        mtp_log("mtp-buffers: no room for 0x%llx bytes; 0x%llx of 0x%llx given out",
                (unsigned long long)need, (unsigned long long)d->used,
                (unsigned long long)d->layout.buf_size);
        return false;
    }
    *offset = d->used;
    d->used += need;
    return true;
}

static enum coproc_rtkit_given mtp_buffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    PMTP_DEVICE d = ctx;
    uint64_t off;

    if (buf->iova) {
        mtp_log("buffer at the MTP's own address %016llx: not in mtp-buffers",
                (unsigned long long)buf->iova);
        return COPROC_RTKIT_REFUSED;
    }
    if (!mtp_take(d, buf->size, &off))
        return COPROC_RTKIT_REFUSED;
    buf->iova = MTP_IOVA_BASE + off;
    buf->dma.va = (char *)d->region.va + d->layout.buf_offset + off;
    buf->dma.dva = d->region.dva + d->layout.buf_offset + off;
    buf->dma.size = buf->size;
    return COPROC_RTKIT_TELL;
}

/* The buffers stay with the MTP while it runs: nothing to undo. */
static bool mtp_unbuffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(buf);
    return true;
}

static const struct coproc_rtkit_ops mtp_rtkit_ops = {mtp_buffer, mtp_unbuffer, NULL};

/* --------------------------------------------------------------------------------- */
/* Commands; PASSIVE_LEVEL                                                             */

/* Writes a packet into the DockChannel, waiting for room up to MTP_ANSWER_MS. */
static bool mtp_send_bytes(PMTP_DEVICE d, const uint8_t *p, size_t len)
{
    LARGE_INTEGER ms;

    ms.QuadPart = -10000;
    for (uint32_t t = 0;; t++) {
        size_t n = mtp_dc_write(&d->dc, p, len);

        p += n;
        len -= n;
        if (len == 0)
            return true;
        if (t == MTP_ANSWER_MS)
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
    if (!n || !mtp_send_bytes(d, pkt, n))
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

bool mtp_wait_for(PMTP_DEVICE d, mtp_cond cond, uint32_t ms)
{
    ULONGLONG end = KeQueryInterruptTime() + 10000ull * ms, now;
    LARGE_INTEGER timeout;
    bool done;

    for (;;) {
        WdfSpinLockAcquire(d->lock);
        done = cond(d);
        WdfSpinLockRelease(d->lock);
        now = KeQueryInterruptTime();
        if (done || now >= end)
            return done;
        timeout.QuadPart = -(LONGLONG)(end - now);
        KeWaitForSingleObject(&d->event, Executive, KernelMode, FALSE, &timeout);
    }
}

/* --------------------------------------------------------------------------------- */
/* Receiving; the DockChannel's DPC                                                    */

static void mtp_handle_answer(PMTP_DEVICE d, const struct mtp_packet *p)
{
    bool wanted;

    WdfSpinLockAcquire(d->lock);
    wanted = d->cmd.due && mtp_is_answer(p, d->cmd.iface, d->cmd.seq, d->cmd.flags, d->cmd.id);
    if (wanted) {
        struct mtp_answer *a = &d->cmd.answer;

        a->retcode = p->retcode;
        a->len = p->len < sizeof(a->data) ? p->len : (uint16_t)sizeof(a->data);
        RtlCopyMemory(a->data, p->data, a->len);
        d->cmd.due = false;
    }
    WdfSpinLockRelease(d->lock);
    if (wanted) {
        KeSetEvent(&d->answered, IO_NO_INCREMENT, FALSE);
        return;
    }
    mtp_log_add(MTP_LC_ANSWERS_UNWANTED, 1);
    mtp_log("answer nobody waits for: interface %u, sequence %u, flags %02x, %u bytes", p->iface,
            p->seq, p->flags, p->len);
}

static void mtp_handle_event(PMTP_DEVICE d, const uint8_t *data, size_t len)
{
    struct mtp_init init;
    struct mtp_gpio gpio;
    uint8_t iface;

    if (mtp_parse_init(data, len, &init) && init.iface < MTP_IFACES) {
        WdfSpinLockAcquire(d->lock);
        RtlCopyMemory(d->iface[init.iface].name, init.name, sizeof(init.name));
        if (init.last)
            d->iface[init.iface].inited = true;
        WdfSpinLockRelease(d->lock);
        mtp_log("interface %u %s: report descriptor of %u bytes%s", init.iface, init.name,
                init.desc_len, init.last ? "" : ", more to come");
    } else if (mtp_parse_ready(data, len, &iface) && iface < MTP_IFACES) {
        WdfSpinLockAcquire(d->lock);
        d->iface[iface].ready = true;
        WdfSpinLockRelease(d->lock);
        mtp_log("interface %u ready", iface);
    } else if (mtp_parse_gpio(data, len, &gpio) && len <= sizeof(d->gpio)) {
        WdfSpinLockAcquire(d->lock);
        RtlCopyMemory(d->gpio, data, len);
        d->gpio_len = (uint8_t)len;
        d->gpio_due = true;
        WdfSpinLockRelease(d->lock);
        mtp_log("GPIO request: interface %u, GPIO %u, command %u", gpio.iface, gpio.gpio, gpio.cmd);
    } else {
        mtp_log("notification %02x of %u bytes", len ? data[0] : 0, (unsigned)len);
        return;
    }
    KeSetEvent(&d->event, IO_NO_INCREMENT, FALSE);
}

static void mtp_handle_packet(PMTP_DEVICE d, const struct mtp_packet *p)
{
    mtp_log_add(MTP_LC_PACKETS, 1);
    if (p->channel == MTP_CH_CMD)
        mtp_handle_answer(d, p);
    else if (p->flags != MTP_FLAGS_INPUT)
        mtp_log("packet with flags %02x from interface %u", p->flags, p->iface);
    else if (p->iface == MTP_IFACE_COMM)
        mtp_handle_event(d, p->data, p->len);
    else
        mtp_hid_input(d, p->iface, p->data, p->len);
}

/* Reads what has come and handles every whole packet in it. */
static void mtp_receive(PMTP_DEVICE d)
{
    struct mtp_packet pkt;
    size_t got, at, used;

    do {
        got = mtp_dc_read(&d->dc, d->rx + d->rx_len, sizeof(d->rx) - d->rx_len);
        d->rx_len += got;
        for (at = 0;;) {
            enum mtp_parse_result r = mtp_parse(d->rx + at, d->rx_len - at, &pkt, &used);

            if (r == MTP_PARSE_MORE)
                break;
            if (r == MTP_PARSE_BAD) {
                /* look for the next packet from the next byte on */
                mtp_log_add(MTP_LC_BYTES_SKIPPED, 1);
                at++;
                continue;
            }
            if (r == MTP_PARSE_DROP)
                mtp_log_add(MTP_LC_PACKETS_DROPPED, 1);
            else
                mtp_handle_packet(d, &pkt);
            at += used;
        }
        RtlMoveMemory(d->rx, d->rx + at, d->rx_len - at);
        d->rx_len -= at;
    } while (got);
}

/* --------------------------------------------------------------------------------- */
/* Interrupts                                                                          */

/* Moves the mailbox's messages into the ring; the DPC handles them. */
static BOOLEAN mtp_mbox_isr(WDFINTERRUPT irq, ULONG message)
{
    PMTP_DEVICE d = mtp_get(WdfInterruptGetDevice(irq));

    UNREFERENCED_PARAMETER(message);
    if (!coproc_rtkit_drain(&d->rtk))
        return FALSE;
    mtp_log_add(MTP_LC_MBOX_IRQS, 1);
    WdfInterruptQueueDpcForIsr(irq);
    return TRUE;
}

/* Answers the MTP's messages at any time: the buffers it asks for come out of mtp-buffers. */
static void mtp_mbox_dpc(WDFINTERRUPT irq, WDFOBJECT device)
{
    PMTP_DEVICE d = mtp_get(device);

    WdfInterruptAcquireLock(irq);
    coproc_rtkit_service(&d->rtk, true);
    mtp_log_set(MTP_LC_RTKIT_IGNORED, (long)d->rtk.ignored);
    mtp_log_set(MTP_LC_RTKIT_REFUSED, (long)d->rtk.refused);
    mtp_log_set(MTP_LC_MBOX_LOST, (long)d->rtk.asc.lost_all);
    WdfInterruptReleaseLock(irq);
    KeSetEvent(&d->env.wake, IO_NO_INCREMENT, FALSE);
}

/* Masks the receive interrupt; the DPC reads and unmasks it. */
static BOOLEAN mtp_dc_isr(WDFINTERRUPT irq, ULONG message)
{
    PMTP_DEVICE d = mtp_get(WdfInterruptGetDevice(irq));

    UNREFERENCED_PARAMETER(message);
    if (!mtp_dc_rx_fired(&d->dc))
        return FALSE;
    mtp_dc_rx_irq(&d->dc, false);
    mtp_log_add(MTP_LC_DC_IRQS, 1);
    WdfInterruptQueueDpcForIsr(irq);
    return TRUE;
}

static void mtp_dc_dpc(WDFINTERRUPT irq, WDFOBJECT device)
{
    PMTP_DEVICE d = mtp_get(device);
    bool on;

    WdfInterruptAcquireLock(irq);
    on = d->rx_on;
    WdfInterruptReleaseLock(irq);
    if (on)
        mtp_receive(d);
    WdfInterruptAcquireLock(irq);
    if (d->rx_on)
        mtp_dc_rx_irq(&d->dc, true);
    WdfInterruptReleaseLock(irq);
}

static BOOLEAN mtp_dart_isr(WDFINTERRUPT irq, ULONG message)
{
    PMTP_DEVICE d = mtp_get(WdfInterruptGetDevice(irq));
    uint64_t addr = 0;
    uint32_t error;

    UNREFERENCED_PARAMETER(message);
    error = mtp_dart_take_error(&d->regs[MTP_RGN_DART], d->dsd.stream, &addr);
    if (!error)
        return FALSE;
    mtp_log_add(MTP_LC_DART_ERRORS, 1);
    mtp_log("dart-mtp: error %08x at %016llx", error, (unsigned long long)addr);
    return TRUE;
}

/* Lets the DockChannel's DPC read, and its interrupt come; or neither. */
static void mtp_rx(PMTP_DEVICE d, bool on)
{
    WdfInterruptAcquireLock(d->irq_dc);
    d->rx_on = on;
    mtp_dc_rx_irq(&d->dc, on);
    WdfInterruptReleaseLock(d->irq_dc);
}

/* --------------------------------------------------------------------------------- */
/* The interfaces' numbers in the registry                                             */

/*
 * "Interfaces" under the device's hardware key, created volatile: Windows does not keep it
 * across a restart (REG_OPTION_VOLATILE, ZwCreateKey), and a restart finds the MTP stopped.
 */
static NTSTATUS mtp_ifaces_key(PMTP_DEVICE d, bool create, WDFKEY *key)
{
    UNICODE_STRING name;
    WDFKEY parent;
    NTSTATUS status;

    RtlInitUnicodeString(&name, L"Interfaces");
    status = WdfDeviceOpenRegistryKey(d->device, PLUGPLAY_REGKEY_DEVICE,
                                      create ? KEY_READ | KEY_WRITE : KEY_READ,
                                      WDF_NO_OBJECT_ATTRIBUTES, &parent);
    if (!NT_SUCCESS(status))
        return status;
    if (create)
        status = WdfRegistryCreateKey(parent, &name, KEY_WRITE, REG_OPTION_VOLATILE, NULL,
                                      WDF_NO_OBJECT_ATTRIBUTES, key);
    else
        status = WdfRegistryOpenKey(parent, &name, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, key);
    WdfRegistryClose(parent);
    return status;
}

static void widen(const char *s, WCHAR *w, UNICODE_STRING *u)
{
    size_t i = 0;

    for (; s[i]; i++)
        w[i] = (WCHAR)(unsigned char)s[i];
    w[i] = 0;
    RtlInitUnicodeString(u, w);
}

/* Each interface's number under its name, as the MTP told it at the cold start. */
static void mtp_save_ifaces(PMTP_DEVICE d)
{
    struct mtp_iface ifaces[MTP_IFACES];
    WCHAR w[17];
    UNICODE_STRING u;
    WDFKEY key;
    NTSTATUS status;

    WdfSpinLockAcquire(d->lock);
    RtlCopyMemory(ifaces, d->iface, sizeof(ifaces));
    WdfSpinLockRelease(d->lock);
    status = mtp_ifaces_key(d, true, &key);
    for (ULONG i = 1; NT_SUCCESS(status) && i < MTP_IFACES; i++) {
        if (!ifaces[i].inited)
            continue;
        widen(ifaces[i].name, w, &u);
        status = WdfRegistryAssignULong(key, &u, i);
    }
    if (!NT_SUCCESS(status))
        mtp_log("registry: interface numbers not written (0x%08x); a takeover will fail", status);
    else
        WdfRegistryClose(key);
}

static uint8_t mtp_load_iface(WDFKEY key, const char *name)
{
    WCHAR w[17];
    UNICODE_STRING u;
    ULONG v;

    widen(name, w, &u);
    return NT_SUCCESS(WdfRegistryQueryULong(key, &u, &v)) && v && v < MTP_IFACES ? (uint8_t)v
                                                                                  : 0;
}

/* --------------------------------------------------------------------------------- */
/* Start and stop                                                                      */

/* The interface of that name whose initialization is complete; 0 when there is none. */
static uint8_t iface_named(PMTP_DEVICE d, const char *name)
{
    for (uint8_t i = 1; i < MTP_IFACES; i++) {
        if (d->iface[i].inited && strcmp(d->iface[i].name, name) == 0)
            return i;
    }
    return 0;
}

static bool inits_done(PMTP_DEVICE d)
{
    return iface_named(d, "stm") && iface_named(d, "keyboard") && iface_named(d, "multi-touch");
}

static bool waited_iface_ready(PMTP_DEVICE d)
{
    return d->iface[d->wait_iface].ready;
}

/* The MTP's ASC is stopped: start it and its interfaces, Linux's order (STM first). */
static bool mtp_cold_start(PMTP_DEVICE d)
{
    uint8_t stm;
    int r;

    mtp_dapf_write(&d->regs[MTP_RGN_DAPF], d->dsd.dapf, d->dsd.dapf_entries);
    if (!mtp_dart_start(&d->env, &d->regs[MTP_RGN_DART], d->dsd.stream, &d->region,
                        &d->layout)) {
        mtp_log("start: dart-mtp did not flush its TLB");
        return false;
    }
    WdfInterruptAcquireLock(d->env.irq);
    d->used = 0;
    coproc_rtkit_init(&d->rtk);
    r = coproc_rtkit_boot(&d->rtk);
    WdfInterruptReleaseLock(d->env.irq);
    if (r != COPROC_OK) {
        mtp_log("start: RTKit did not boot (%d)", r);
        return false;
    }
    mtp_rx(d, true);
    if (!mtp_wait_for(d, inits_done, MTP_START_MS)) {
        mtp_log("start: no initialization of stm, keyboard and multi-touch");
        return false;
    }
    WdfSpinLockAcquire(d->lock);
    stm = iface_named(d, "stm");
    d->kbd = iface_named(d, "keyboard");
    d->mt = iface_named(d, "multi-touch");
    d->wait_iface = stm;
    WdfSpinLockRelease(d->lock);
    mtp_save_ifaces(d);
    if (!mtp_enable(d, stm))
        return false;
    if (!mtp_wait_for(d, waited_iface_ready, MTP_START_MS)) {
        mtp_log("start: stm not ready");
        return false;
    }
    if (!mtp_enable(d, d->kbd))
        return false;
    d->has_tp = mtp_trackpad_start(d);
    return true;
}

/* The MTP runs with AP power IDLE, left so by the driver before: take it over. */
static bool mtp_adopt(PMTP_DEVICE d)
{
    size_t drained = 0, n;
    WDFKEY key;
    NTSTATUS status;
    int r;

    /* what came while no one listened goes; a command into a full ring stops the MTP */
    do {
        n = mtp_dc_read(&d->dc, d->rx, sizeof(d->rx));
        drained += n;
    } while (n && drained < MTP_DRAIN_MAX);
    status = mtp_ifaces_key(d, false, &key);
    if (NT_SUCCESS(status)) {
        d->kbd = mtp_load_iface(key, "keyboard");
        d->mt = mtp_load_iface(key, "multi-touch");
        WdfRegistryClose(key);
    }
    mtp_log("takeover: %u bytes read away; keyboard %u, multi-touch %u from the registry (0x%08x)",
            (unsigned)drained, d->kbd, d->mt, status);
    if (!d->kbd)
        return false;
    mtp_rx(d, true);
    WdfInterruptAcquireLock(d->env.irq);
    coproc_rtkit_init(&d->rtk);
    r = coproc_rtkit_adopt(&d->rtk);
    WdfInterruptReleaseLock(d->env.irq);
    if (r != COPROC_OK) {
        mtp_log("takeover: AP power did not go to ON (%d)", r);
        return false;
    }
    d->has_tp = d->mt && mtp_trackpad_dims(d);
    return true;
}

/* AP power IDLE, when RTKit runs; the MTP runs on. */
static int mtp_idle(PMTP_DEVICE d)
{
    int r = COPROC_ERR_FAILED;

    WdfInterruptAcquireLock(d->env.irq);
    if (d->rtk.phase == RTKIT_RUNNING)
        r = coproc_rtkit_idle(&d->rtk);
    WdfInterruptReleaseLock(d->env.irq);
    return r;
}

static void mtp_set_state(PMTP_DEVICE d, enum mtp_state s)
{
    WdfSpinLockAcquire(d->lock);
    d->state = s;
    WdfSpinLockRelease(d->lock);
    mtp_log_set(MTP_LC_STATE, s);
}

static NTSTATUS mtp_d0_entry(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    PMTP_DEVICE d = mtp_get(device);
    bool running, ok;

    UNREFERENCED_PARAMETER(previous);
    WdfSpinLockAcquire(d->lock);
    RtlZeroMemory(d->iface, sizeof(d->iface));
    d->kbd = d->mt = 0;
    d->cmd.due = false;
    d->gpio_due = false;
    d->has_tp = false;
    mtp_hid_reset(d);
    WdfSpinLockRelease(d->lock);
    d->rx_len = 0;
    mtp_set_state(d, MTP_STARTING);

    running = coproc_asc_cpu_running(&d->rtk.asc);
    mtp_log("start: the MTP is %s", running ? "running" : "stopped");
    ok = running ? mtp_adopt(d) : mtp_cold_start(d);
    if (ok) {
        d->desc_len = mtp_hid_descriptor(d->desc, sizeof(d->desc), d->has_tp ? &d->dims : NULL);
        ok = d->desc_len != 0;
    }
    if (!ok) {
        mtp_set_state(d, MTP_BROKEN);
        mtp_rx(d, false);
        /* a next start takes the MTP over; it must find AP power IDLE */
        mtp_log("start failed; AP idle: %d", mtp_idle(d));
        mtp_log_keep();
        return STATUS_DEVICE_NOT_READY;
    }
    mtp_set_state(d, MTP_RUNNING);
    mtp_log("start: keyboard on interface %u; %s", d->kbd,
            d->has_tp ? "trackpad on" : "no trackpad");
    return STATUS_SUCCESS;
}

static NTSTATUS mtp_d0_exit(WDFDEVICE device, WDF_POWER_DEVICE_STATE target)
{
    PMTP_DEVICE d = mtp_get(device);
    int r;

    WdfWaitLockAcquire(d->cmd_lock, NULL);
    mtp_set_state(d, MTP_OFF);
    WdfWaitLockRelease(d->cmd_lock);
    mtp_rx(d, false);
    r = mtp_idle(d);
    mtp_log("stop (WDF_POWER_DEVICE_STATE %d): AP %s (%d)", target, r == COPROC_OK ? "idle" : "not idle",
            r);
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------------------------- */
/* Resources                                                                           */

/* Evaluates _DSD and reads it into d->dsd. */
static NTSTATUS mtp_read_dsd(PMTP_DEVICE d)
{
    ACPI_EVAL_INPUT_BUFFER in;
    WDF_MEMORY_DESCRIPTOR in_desc, out_desc;
    ULONG_PTR returned = 0;
    PVOID buf;
    NTSTATUS status;
    enum mtp_dsd_result r;

    buf = ExAllocatePool2(POOL_FLAG_PAGED, MTP_DSD_SIZE, MTP_POOL_TAG);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(&in, sizeof(in));
    in.Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE;
    in.MethodNameAsUlong = ACPI_METHOD_DSD;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&in_desc, &in, sizeof(in));
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&out_desc, buf, MTP_DSD_SIZE);
    status = WdfIoTargetSendIoctlSynchronously(WdfDeviceGetIoTarget(d->device), NULL,
                                               IOCTL_ACPI_EVAL_METHOD, &in_desc, &out_desc,
                                               NULL, &returned);
    if (NT_SUCCESS(status)) {
        r = mtp_dsd_parse(buf, (uint32_t)returned, &d->dsd);
        if (r) {
            mtp_log("resources: _DSD (%u bytes) not understood (%d)", (unsigned)returned, r);
            status = STATUS_DEVICE_CONFIGURATION_ERROR;
        }
    } else {
        mtp_log("resources: _DSD could not be evaluated (0x%08x)", status);
    }
    ExFreePoolWithTag(buf, MTP_POOL_TAG);
    return status;
}

static NTSTATUS mtp_interrupt(PMTP_DEVICE d, PFN_WDF_INTERRUPT_ISR isr,
                              PFN_WDF_INTERRUPT_DPC dpc, PCM_PARTIAL_RESOURCE_DESCRIPTOR raw,
                              PCM_PARTIAL_RESOURCE_DESCRIPTOR translated, WDFINTERRUPT *irq)
{
    WDF_INTERRUPT_CONFIG config;

    WDF_INTERRUPT_CONFIG_INIT(&config, isr, dpc);
    config.InterruptRaw = raw;
    config.InterruptTranslated = translated;
    return WdfInterruptCreate(d->device, &config, WDF_NO_OBJECT_ATTRIBUTES, irq);
}

static NTSTATUS mtp_prepare_hardware(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    PMTP_DEVICE d = mtp_get(device);
    ULONG mem = 0, line = 0;
    NTSTATUS status = mtp_read_dsd(d);

    if (!NT_SUCCESS(status))
        return status;
    for (ULONG i = 0; NT_SUCCESS(status) && i < WdfCmResourceListGetCount(translated); i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(raw, i);

        if (t->Type == CmResourceTypeMemory) {
            for (ULONG k = 0; k < MTP_RGN_COUNT; k++) {
                PVOID va;

                if (d->dsd.range[k] != mem)
                    continue;
                va = MmMapIoSpaceEx(t->u.Memory.Start, t->u.Memory.Length,
                                    PAGE_READWRITE | PAGE_NOCACHE);
                if (!va) {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                } else if (k == MTP_RGN_BUFFERS) {
                    d->region.va = va;
                    d->region.dva = (uint64_t)t->u.Memory.Start.QuadPart;
                    d->region.size = t->u.Memory.Length;
                } else {
                    d->regs[k].base = va;
                    d->reg_size[k] = t->u.Memory.Length;
                }
            }
            mem++;
        } else if (t->Type == CmResourceTypeInterrupt) {
            if (line == d->dsd.line[MTP_LINE_MBOX])
                status = mtp_interrupt(d, mtp_mbox_isr, mtp_mbox_dpc, r, t, &d->env.irq);
            else if (line == d->dsd.line[MTP_LINE_DC])
                status = mtp_interrupt(d, mtp_dc_isr, mtp_dc_dpc, r, t, &d->irq_dc);
            else if (line == d->dsd.line[MTP_LINE_DART])
                status = mtp_interrupt(d, mtp_dart_isr, NULL, r, t, &d->irq_dart);
            line++;
        }
    }
    if (!NT_SUCCESS(status))
        return status;
    for (ULONG k = 0; k < MTP_RGN_BUFFERS; k++) {
        if (!d->regs[k].base)
            status = STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    if (!NT_SUCCESS(status) || !d->region.va || !d->env.irq || !d->irq_dc || !d->irq_dart) {
        mtp_log("resources: %u ranges, %u lines; one the driver needs is not among them", mem, line);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    if (!mtp_pt_layout(d->region.size, &d->layout)) {
        mtp_log("resources: mtp-buffers of 0x%llx bytes has no room for the page tables",
                (unsigned long long)d->region.size);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    mtp_log("resources: mtp-buffers at %016llx, 0x%llx bytes of buffers; DART stream %u, %u DAPF "
            "entries, %s",
            (unsigned long long)d->region.dva, (unsigned long long)d->layout.buf_size,
            d->dsd.stream, d->dsd.dapf_entries,
            d->dsd.has_reset ? "trackpad reset pin" : "no trackpad reset pin");
    d->dc.irq = &d->regs[MTP_RGN_DC_IRQ];
    d->dc.config = &d->regs[MTP_RGN_DC_CONFIG];
    d->dc.data = &d->regs[MTP_RGN_DC_DATA];
    coproc_rtkit_bind(&d->rtk, &d->env, &d->regs[MTP_RGN_ASC], &mtp_rtkit_ops, d);
    return STATUS_SUCCESS;
}

/* The interrupt objects go with the device (WdfInterruptCreate's parent). */
static NTSTATUS mtp_release_hardware(WDFDEVICE device, WDFCMRESLIST translated)
{
    PMTP_DEVICE d = mtp_get(device);

    UNREFERENCED_PARAMETER(translated);
    for (ULONG k = 0; k < MTP_RGN_BUFFERS; k++) {
        if (d->regs[k].base)
            MmUnmapIoSpace(d->regs[k].base, d->reg_size[k]);
        d->regs[k].base = NULL;
    }
    if (d->region.va)
        MmUnmapIoSpace(d->region.va, d->region.size);
    d->region.va = NULL;
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------------------------- */
/* Driver and device                                                                   */

static NTSTATUS mtp_device_add(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_IO_QUEUE_CONFIG queue;
    WDFDEVICE device;
    PMTP_DEVICE d;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(driver);
    WdfFdoInitSetFilter(init);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = mtp_prepare_hardware;
    pnp.EvtDeviceReleaseHardware = mtp_release_hardware;
    pnp.EvtDeviceD0EntryPostInterruptsEnabled = mtp_d0_entry;
    pnp.EvtDeviceD0ExitPreInterruptsDisabled = mtp_d0_exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, MTP_DEVICE);
    status = WdfDeviceCreate(&init, &attributes, &device);
    if (!NT_SUCCESS(status))
        return status;
    d = mtp_get(device);
    d->device = device;
    KeInitializeEvent(&d->env.wake, SynchronizationEvent, FALSE);
    KeInitializeEvent(&d->answered, NotificationEvent, FALSE);
    KeInitializeEvent(&d->event, SynchronizationEvent, FALSE);
    status = WdfSpinLockCreate(WDF_NO_OBJECT_ATTRIBUTES, &d->lock);
    if (NT_SUCCESS(status))
        status = WdfWaitLockCreate(WDF_NO_OBJECT_ATTRIBUTES, &d->cmd_lock);
    if (!NT_SUCCESS(status))
        return status;

    /* HID requests from mshidkmdf; writing the LEDs waits for the MTP: PASSIVE_LEVEL */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchParallel);
    queue.EvtIoInternalDeviceControl = mtp_internal_ioctl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ExecutionLevel = WdfExecutionLevelPassive;
    status = WdfIoQueueCreate(device, &queue, &attributes, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status))
        return status;
    /* reads wait here for a report */
    WDF_IO_QUEUE_CONFIG_INIT(&queue, WdfIoQueueDispatchManual);
    queue.PowerManaged = WdfFalse;
    return WdfIoQueueCreate(device, &queue, WDF_NO_OBJECT_ATTRIBUTES, &d->reads);
}

static void mtp_unload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    mtp_log_release();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;

    if (!mtp_log_init())
        return STATUS_INSUFFICIENT_RESOURCES;
    WDF_DRIVER_CONFIG_INIT(&config, mtp_device_add);
    config.EvtDriverUnload = mtp_unload;
    status = WdfDriverCreate(driver, registry, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status))
        mtp_log_release();
    return status;
}
