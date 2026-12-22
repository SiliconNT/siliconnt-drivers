/* SPDX-License-Identifier: MIT */
/*
 * smc.sys: owns the SMC (ACPI\SLNT0003) and reads and writes its keys for other drivers
 * (smc_ioctl.h).
 *
 * Before the interrupt is connected (EvtDeviceD0Entry), what is waiting in the mailbox is
 * thrown away, as the SiliconNT m1n1's rtkit_boot() does: iBoot leaves the SMC running
 * (SiliconNT findings/0067), and a message waiting when the line is connected keeps the line
 * high from the moment it is connected (findings/0186).
 *
 * Start (EvtDeviceD0EntryPostInterruptsEnabled), as m1n1 v1.9.9 src/smc.c smc_init()
 * does: RTKit wakes the SMC and boots it; the buffers it asks for, while booting and after,
 * are in its SRAM ("smc-region"), and are taken as named, with no answer. Then endpoint 0x20
 * is started and INITIALIZE sent; the answer is the address of the shared area, which must
 * lie in "smc-region". Stop (EvtDeviceD0ExitPreInterruptsDisabled, also on the way to D3Final at
 * removal and shutdown): RTKit quiesces the SMC, as m1n1's smc_shutdown() does.
 *
 * Keys: one command at a time, and the SMC has 500 ms to answer each. Reading a key asks for
 * its information first, because the SMC refuses a read of any other size than the key's.
 *
 * Events: once the SMC is up, writing 1 to NTAP has it send notifications, each an event
 * number. The DPC gives the numbers to the drivers that asked for them. NTAP is written 0
 * before RTKit quiesces the SMC, so that none comes to the next user of the mailbox.
 *
 * The battery: a child device, SILICONNT\SMC_BATTERY, for as long as the SMC says there is
 * one; looked at whenever the SMC has come up.
 */

#include "smc.h"

#include <acpiioct.h>
#include <initguid.h> /* defines the GUID in smc_ioctl.h */

#include "../coproc/acpi_dsd.h"
#include "proto.h"
#include "smc_ioctl.h"

#define SMC_POOL_TAG ((ULONG)('S' | ('m' << 8) | ('c' << 16) | ('d' << 24)))

/*
 * The buffer _DSD is evaluated into: a package of this format has at most 64 KiB (its
 * DataLength is 16 bits), and the properties are one package.
 */
#define SMC_DSD_SIZE (128u * 1024u)

/* "_DSD", as ACPI wants a method name in a ULONG. */
#define ACPI_METHOD_DSD ((ULONG)('_' | ('D' << 8) | ('S' << 16) | ('D' << 24)))

#define SMC_KEY_NTAP 0x4e544150u /* 1: the SMC sends notifications; 0: it does not */
#define SMC_KEY_BPCC 0x42504343u /* high byte: how many battery packs there are */
#define SMC_KEY_B0AV 0x42304156u /* the battery's voltage */

DRIVER_INITIALIZE DriverEntry;
static EVT_WDF_DRIVER_UNLOAD smc_unload;
static EVT_WDF_DRIVER_DEVICE_ADD smc_device_add;
static EVT_WDF_DEVICE_PREPARE_HARDWARE smc_prepare_hardware;
static EVT_WDF_DEVICE_RELEASE_HARDWARE smc_release_hardware;
static EVT_WDF_DEVICE_D0_ENTRY smc_d0_empty_mailbox;
static EVT_WDF_DEVICE_D0_ENTRY_POST_INTERRUPTS_ENABLED smc_d0_entry;
static EVT_WDF_DEVICE_D0_EXIT_PRE_INTERRUPTS_DISABLED smc_d0_exit;
static EVT_WDF_INTERRUPT_ISR smc_isr;
static EVT_WDF_INTERRUPT_DPC smc_dpc;
static EVT_WDF_IO_QUEUE_IO_INTERNAL_DEVICE_CONTROL smc_internal_ioctl;
static EVT_WDF_CHILD_LIST_CREATE_DEVICE smc_create_battery;

static NTSTATUS smc_write_key(PSMC_DEVICE d, ULONG key, UCHAR *data, ULONG size);
static void report_battery(WDFDEVICE device);

/* Every change of state goes through here, so the log's counter follows. */
static void smc_set_state(PSMC_DEVICE d, enum smc_state s)
{
    d->state = s;
    smc_log_set(SMC_LC_STATE, s);
}

/* --------------------------------------------------------------------------------- */
/* The coprocessor layer's callbacks; under the lock                                  */

/*
 * The SMC names its buffers in its SRAM: taken as they are, never answered. Allocates
 * nothing, so it runs at any IRQL, in the DPC too.
 */
static enum coproc_rtkit_given smc_buffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    PSMC_DEVICE d = ctx;

    smc_log("buffer of 0x%llx bytes at %016llx", (unsigned long long)buf->size,
            (unsigned long long)buf->iova);
    if (!smc_region_holds(d->sram_pa, d->sram_size, buf->iova, buf->size)) {
        smc_log("buffer of 0x%llx bytes at %016llx is not in smc-region",
                (unsigned long long)buf->size, (unsigned long long)buf->iova);
        return COPROC_RTKIT_REFUSED;
    }
    buf->dma.va = d->sram + (buf->iova - d->sram_pa);
    return COPROC_RTKIT_SILENT;
}

static bool smc_unbuffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(buf);
    return true;
}

static void smc_recv(void *ctx, uint8_t ep, uint64_t msg)
{
    PSMC_DEVICE d = ctx;

    if (ep != SMC_ENDPOINT) {
        smc_log("message to endpoint 0x%x: %016llx", ep, (unsigned long long)msg);
        return;
    }
    if (d->state == SMC_INITIALIZING) {
        if (smc_region_holds(d->sram_pa, d->sram_size, msg, SILICONNT_SMC_MAX_SIZE)) {
            d->shmem = msg;
            smc_set_state(d, SMC_READY);
        } else if (smc_msg_type(msg) != SMC_MSG_NOTIFICATION) {
            smc_log("shared area at %016llx is not in smc-region", (unsigned long long)msg);
            smc_set_state(d, SMC_BROKEN);
        }
        return;
    }
    if (smc_msg_type(msg) == SMC_MSG_NOTIFICATION) {
        /* in the other states it is not the DPC that handles the messages */
        if (d->state == SMC_READY)
            d->events[d->event_count++] = smc_msg_value(msg);
        return;
    }
    if (!d->reply_due || smc_msg_id(msg) != d->id) {
        smc_log("answer nobody waits for: %016llx", (unsigned long long)msg);
        return;
    }
    d->reply = msg;
    d->reply_due = FALSE;
}

static const struct coproc_rtkit_ops smc_rtkit_ops = {smc_buffer, smc_unbuffer, smc_recv};

/* --------------------------------------------------------------------------------- */
/* Waiting for the SMC; PASSIVE_LEVEL, under the lock                                  */

/*
 * Waits until done() is true, the conversation fails or SMC_TIMEOUT_US runs out. Only the
 * DPC handles the messages, so the state must be SMC_INITIALIZING or SMC_READY.
 */
static bool smc_wait(PSMC_DEVICE d, bool (*done)(PSMC_DEVICE d))
{
    uint32_t left = SMC_TIMEOUT_US;

    for (;;) {
        if (done(d))
            return true;
        if (d->rtk.phase != RTKIT_RUNNING || left == 0)
            return false;
        uint32_t spent = coproc_env_wait(&d->env, left);
        left = spent >= left ? 0 : left - spent;
    }
}

static bool initialized(PSMC_DEVICE d)
{
    return d->state != SMC_INITIALIZING;
}

static bool answered(PSMC_DEVICE d)
{
    return !d->reply_due;
}

/* --------------------------------------------------------------------------------- */
/* Start and stop                                                                      */

/* The interrupt is not connected yet: no lock, and nothing else reads the mailbox. */
static NTSTATUS smc_d0_empty_mailbox(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    UNREFERENCED_PARAMETER(previous);
    coproc_asc_discard(&smc_get(device)->rtk.asc);
    return STATUS_SUCCESS;
}

static NTSTATUS smc_d0_entry(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    PSMC_DEVICE d = smc_get(device);
    UCHAR on = 1;
    bool ready;
    int r;

    UNREFERENCED_PARAMETER(previous);
    smc_lock(d);
    coproc_rtkit_init(&d->rtk);
    smc_set_state(d, SMC_STARTING);
    r = coproc_rtkit_boot(&d->rtk);
    if (r != COPROC_OK) {
        smc_log("start: RTKit did not boot (%d)", r);
        smc_set_state(d, SMC_BROKEN);
    } else {
        smc_set_state(d, SMC_INITIALIZING);
        d->id = 0;
        d->reply_due = FALSE;
        if (!coproc_rtkit_start_ep(&d->rtk, SMC_ENDPOINT) ||
            !coproc_rtkit_send(&d->rtk, SMC_ENDPOINT, smc_msg_initialize(d->id)) ||
            !smc_wait(d, initialized)) {
            smc_log("start: no shared area");
            smc_set_state(d, SMC_BROKEN);
        }
    }
    ready = d->state == SMC_READY;
    smc_unlock(d);
    if (!ready) {
        smc_log_keep();
        return STATUS_DEVICE_NOT_READY;
    }
    smc_log("start: shared area at %016llx", (unsigned long long)d->shmem);
    /* keys are read and written without notifications too; a failure is in the log */
    smc_write_key(d, SMC_KEY_NTAP, &on, sizeof(on));
    report_battery(device);
    return STATUS_SUCCESS;
}

static NTSTATUS smc_d0_exit(WDFDEVICE device, WDF_POWER_DEVICE_STATE target)
{
    PSMC_DEVICE d = smc_get(device);
    UCHAR off = 0;
    int r = COPROC_OK;

    if (d->state == SMC_READY)
        smc_write_key(d, SMC_KEY_NTAP, &off, sizeof(off));
    smc_lock(d);
    if (d->rtk.booted) {
        smc_set_state(d, SMC_STOPPING);
        r = coproc_rtkit_quiesce(&d->rtk);
    }
    coproc_rtkit_free(&d->rtk);
    smc_set_state(d, SMC_OFF);
    smc_unlock(d);
    smc_log("stop (WDF_POWER_DEVICE_STATE %d): %s (%d)", target,
            r == COPROC_OK ? "quiesced" : "not quiesced", r);
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------------------------- */
/* Interrupt and events                                                                */

/* Moves the mailbox's messages into the ring; the DPC handles them. */
static BOOLEAN smc_isr(WDFINTERRUPT irq, ULONG message)
{
    PSMC_DEVICE d = smc_get(WdfInterruptGetDevice(irq));

    UNREFERENCED_PARAMETER(message);
    if (!coproc_rtkit_drain(&d->rtk))
        return FALSE;
    smc_log_add(SMC_LC_IRQS, 1);
    WdfInterruptQueueDpcForIsr(irq);
    return TRUE;
}

static void smc_dpc(WDFINTERRUPT irq, WDFOBJECT device)
{
    PSMC_DEVICE d = smc_get(device);

    UNREFERENCED_PARAMETER(irq);
    KeAcquireSpinLockAtDpcLevel(&d->event_lock);
    d->event_count = 0;
    smc_lock(d);
    if (d->state == SMC_INITIALIZING || d->state == SMC_READY)
        coproc_rtkit_service(&d->rtk, true);
    smc_log_set(SMC_LC_RTKIT_IGNORED, (long)d->rtk.ignored);
    smc_log_set(SMC_LC_RTKIT_REFUSED, (long)d->rtk.refused);
    smc_log_set(SMC_LC_MBOX_LOST, (long)d->rtk.asc.lost_all);
    smc_unlock(d);
    KeSetEvent(&d->env.wake, IO_NO_INCREMENT, FALSE);
    for (ULONG i = 0; i < d->event_count; i++) {
        smc_log("event %08x", d->events[i]);
        for (PLIST_ENTRY e = d->listeners.Flink; e != &d->listeners; e = e->Flink) {
            struct siliconnt_smc_listener *l =
                CONTAINING_RECORD(e, struct siliconnt_smc_listener, link);

            l->event(l->context, d->events[i]);
        }
    }
    smc_log_add(SMC_LC_EVENTS, (long)d->event_count);
    KeReleaseSpinLockFromDpcLevel(&d->event_lock);
}

static void add_listener(PVOID context, struct siliconnt_smc_listener *l)
{
    PSMC_DEVICE d = context;
    KIRQL irql;

    KeAcquireSpinLock(&d->event_lock, &irql);
    InsertTailList(&d->listeners, &l->link);
    KeReleaseSpinLock(&d->event_lock, irql);
}

static void remove_listener(PVOID context, struct siliconnt_smc_listener *l)
{
    PSMC_DEVICE d = context;
    KIRQL irql;

    KeAcquireSpinLock(&d->event_lock, &irql);
    RemoveEntryList(&l->link);
    KeReleaseSpinLock(&d->event_lock, irql);
}

/* --------------------------------------------------------------------------------- */
/* Keys; PASSIVE_LEVEL, one command at a time                                          */

/* The shared area takes only aligned 32-bit accesses, as ../coproc/coproc_util.h says. */
static volatile ULONG *shared_area(PSMC_DEVICE d)
{
    return (volatile ULONG *)(d->sram + (d->shmem - d->sram_pa));
}

static void shared_write(PSMC_DEVICE d, const UCHAR *data, ULONG size)
{
    for (ULONG i = 0; i < size; i += 4) {
        ULONG w = 0;

        RtlCopyMemory(&w, data + i, min(size - i, 4));
        WRITE_REGISTER_ULONG(shared_area(d) + i / 4, w);
    }
}

static void shared_read(PSMC_DEVICE d, UCHAR *data, ULONG size)
{
    for (ULONG i = 0; i < size; i += 4) {
        ULONG w = READ_REGISTER_ULONG(shared_area(d) + i / 4);

        RtlCopyMemory(data + i, &w, min(size - i, 4));
    }
}

/*
 * Sends one command and waits for its answer. data is what WRITE_KEY writes, and where the
 * size bytes that READ_KEY and GET_KEY_INFO answer with go.
 */
static NTSTATUS smc_command(PSMC_DEVICE d, UINT8 type, ULONG key, UCHAR *data, ULONG size)
{
    ULONG asked = type == SMC_MSG_GET_KEY_INFO ? 0 : size;
    UINT8 result = 0;
    NTSTATUS status;

    smc_lock(d);
    if (d->state != SMC_READY || d->rtk.phase != RTKIT_RUNNING) {
        smc_unlock(d);
        return STATUS_DEVICE_NOT_READY;
    }
    if (type == SMC_MSG_WRITE_KEY)
        shared_write(d, data, size);
    coproc_env_wmb(&d->env);
    d->id = (d->id + 1) & 0xf;
    d->reply_due = TRUE;
    if (!coproc_rtkit_send(&d->rtk, SMC_ENDPOINT, smc_msg_command(type, key, asked, d->id))) {
        status = STATUS_IO_DEVICE_ERROR;
    } else if (!smc_wait(d, answered)) {
        status = STATUS_IO_TIMEOUT;
    } else {
        result = smc_msg_result(d->reply);
        status = result == 0                      ? STATUS_SUCCESS
                 : result == SMC_RESULT_NOT_FOUND ? STATUS_OBJECT_NAME_NOT_FOUND
                                                  : STATUS_IO_DEVICE_ERROR;
    }
    d->reply_due = FALSE;
    if (NT_SUCCESS(status) && type == SMC_MSG_READ_KEY && size <= 4) {
        ULONG value = smc_msg_value(d->reply);

        RtlCopyMemory(data, &value, size);
    } else if (NT_SUCCESS(status) && type != SMC_MSG_WRITE_KEY) {
        shared_read(d, data, size);
    }
    smc_unlock(d);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND)
        smc_log_add(SMC_LC_KEYS_MISSING, 1);
    else if (!NT_SUCCESS(status))
        smc_log("command 0x%02x, key %08x: 0x%08x, result 0x%02x", type, key, status, result);
    return status;
}

static NTSTATUS smc_key_info(PSMC_DEVICE d, ULONG key, struct siliconnt_smc_key_info *info)
{
    UCHAR raw[SMC_INFO_BYTES];
    NTSTATUS status = smc_command(d, SMC_MSG_GET_KEY_INFO, key, raw, sizeof(raw));

    if (!NT_SUCCESS(status))
        return status;
    info->type = smc_info_type(raw);
    info->size = raw[SMC_INFO_SIZE];
    info->flags = raw[SMC_INFO_FLAGS];
    return STATUS_SUCCESS;
}

static NTSTATUS smc_read_key(PSMC_DEVICE d, ULONG key, struct siliconnt_smc_value *value)
{
    NTSTATUS status = smc_key_info(d, key, &value->info);

    if (!NT_SUCCESS(status))
        return status;
    if (value->info.size == 0 || value->info.size > SILICONNT_SMC_MAX_SIZE)
        return STATUS_INVALID_BUFFER_SIZE;
    status = smc_command(d, SMC_MSG_READ_KEY, key, value->data, value->info.size);
    if (NT_SUCCESS(status)) {
        smc_swap(value->info.flags, value->data, value->info.size);
        smc_log_add(SMC_LC_READS, 1);
    }
    return status;
}

static NTSTATUS smc_write_key(PSMC_DEVICE d, ULONG key, UCHAR *data, ULONG size)
{
    NTSTATUS status;

    if (size == 0 || size > SILICONNT_SMC_MAX_SIZE)
        return STATUS_INVALID_BUFFER_SIZE;
    status = smc_command(d, SMC_MSG_WRITE_KEY, key, data, size);
    smc_log_add(NT_SUCCESS(status) ? SMC_LC_WRITES : SMC_LC_WRITES_FAILED, 1);
    smc_log("write %08x, %u bytes: 0x%08x", key, size, status);
    return status;
}

/* The key a request asks about, and where its answer goes: the same memory. */
static NTSTATUS key_and_answer(WDFREQUEST request, ULONG *key, size_t size, PVOID *answer)
{
    ULONG *in;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(request, sizeof(*in), (PVOID *)&in, NULL);

    if (!NT_SUCCESS(status))
        return status;
    *key = *in;
    return WdfRequestRetrieveOutputBuffer(request, size, answer, NULL);
}

static void smc_internal_ioctl(WDFQUEUE queue, WDFREQUEST request, size_t out_len,
                               size_t in_len, ULONG code)
{
    PSMC_DEVICE d = smc_get(WdfIoQueueGetDevice(queue));
    struct siliconnt_smc_write *write;
    size_t answered_with = 0;
    PVOID answer;
    ULONG key;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(out_len);
    UNREFERENCED_PARAMETER(in_len);
    switch (code) {
        case IOCTL_SILICONNT_SMC_KEY_INFO:
            answered_with = sizeof(struct siliconnt_smc_key_info);
            status = key_and_answer(request, &key, answered_with, &answer);
            if (NT_SUCCESS(status))
                status = smc_key_info(d, key, answer);
            break;
        case IOCTL_SILICONNT_SMC_READ:
            answered_with = sizeof(struct siliconnt_smc_value);
            status = key_and_answer(request, &key, answered_with, &answer);
            if (NT_SUCCESS(status))
                status = smc_read_key(d, key, answer);
            break;
        case IOCTL_SILICONNT_SMC_WRITE:
            status = WdfRequestRetrieveInputBuffer(request, sizeof(*write), (PVOID *)&write, NULL);
            if (NT_SUCCESS(status))
                status = smc_write_key(d, write->key, write->data, write->size);
            break;
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
    }
    WdfRequestCompleteWithInformation(request, status, NT_SUCCESS(status) ? answered_with : 0);
}

/* --------------------------------------------------------------------------------- */
/* The battery's device                                                                */

/*
 * Reports the battery's device, or that there is none. BPCC has the number of battery packs;
 * older SMC firmware does not have it, and there a battery is taken to be present when the
 * SMC has its voltage, a key that only laptops have (SiliconNT findings/0310). When the SMC
 * does not say, what was reported before stays.
 */
static void report_battery(WDFDEVICE device)
{
    PSMC_DEVICE d = smc_get(device);
    WDFCHILDLIST children = WdfFdoGetDefaultChildList(device);
    WDF_CHILD_IDENTIFICATION_DESCRIPTION_HEADER battery;
    struct siliconnt_smc_value packs;
    struct siliconnt_smc_key_info voltage;
    NTSTATUS status = smc_read_key(d, SMC_KEY_BPCC, &packs);
    bool present = NT_SUCCESS(status) && packs.data[1] != 0;

    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        status = smc_key_info(d, SMC_KEY_B0AV, &voltage);
        present = NT_SUCCESS(status);
    }
    if (!NT_SUCCESS(status) && status != STATUS_OBJECT_NAME_NOT_FOUND) {
        smc_log("battery: the SMC does not say (0x%08x)", status);
        return;
    }
    smc_log("battery: %s", present ? "present" : "none");

    /* what a scan does not report is gone when the scan ends */
    WdfChildListBeginScan(children);
    if (present) {
        WDF_CHILD_IDENTIFICATION_DESCRIPTION_HEADER_INIT(&battery, sizeof(battery));
        status = WdfChildListAddOrUpdateChildDescriptionAsPresent(children, &battery, NULL);
        if (!NT_SUCCESS(status))
            smc_log("battery: not reported (0x%08x)", status);
    }
    WdfChildListEndScan(children);
}

static NTSTATUS smc_create_battery(WDFCHILDLIST children,
                                   PWDF_CHILD_IDENTIFICATION_DESCRIPTION_HEADER battery,
                                   PWDFDEVICE_INIT init)
{
    UNICODE_STRING id, instance;
    WDFDEVICE device;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(children);
    UNREFERENCED_PARAMETER(battery);
    RtlInitUnicodeString(&id, L"SILICONNT\\SMC_BATTERY");
    RtlInitUnicodeString(&instance, L"0");
    status = WdfPdoInitAssignDeviceID(init, &id);
    if (NT_SUCCESS(status))
        status = WdfPdoInitAddHardwareID(init, &id);
    if (NT_SUCCESS(status))
        status = WdfPdoInitAssignInstanceID(init, &instance);
    if (NT_SUCCESS(status))
        status = WdfDeviceCreate(&init, WDF_NO_OBJECT_ATTRIBUTES, &device);
    return status;
}

/* --------------------------------------------------------------------------------- */
/* Resources                                                                           */

/* Evaluates _DSD into paged pool; the caller frees it. */
static NTSTATUS eval_dsd(WDFDEVICE device, PVOID *out, ULONG *got)
{
    ACPI_EVAL_INPUT_BUFFER in;
    WDF_MEMORY_DESCRIPTOR in_desc, out_desc;
    ULONG_PTR returned = 0;
    PVOID buf;
    NTSTATUS status;

    buf = ExAllocatePool2(POOL_FLAG_PAGED, SMC_DSD_SIZE, SMC_POOL_TAG);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(&in, sizeof(in));
    in.Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE;
    in.MethodNameAsUlong = ACPI_METHOD_DSD;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&in_desc, &in, sizeof(in));
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&out_desc, buf, SMC_DSD_SIZE);
    status = WdfIoTargetSendIoctlSynchronously(WdfDeviceGetIoTarget(device), NULL,
                                               IOCTL_ACPI_EVAL_METHOD, &in_desc, &out_desc,
                                               NULL, &returned);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buf, SMC_POOL_TAG);
        return status;
    }
    *out = buf;
    *got = (ULONG)returned;
    return STATUS_SUCCESS;
}

/* The places of "smc-0", "smc-region" and "smc-2" among the node's ranges and lines. */
struct smc_places {
    uint32_t asc, sram, mbox;
};

static NTSTATUS read_places(WDFDEVICE device, struct smc_places *p)
{
    struct coproc_dsd_value names;
    PVOID buf;
    ULONG got;
    NTSTATUS status = eval_dsd(device, &buf, &got);
    enum coproc_dsd_result r;

    if (!NT_SUCCESS(status)) {
        smc_log("resources: _DSD could not be evaluated (0x%08x)", status);
        return status;
    }
    r = coproc_dsd_get(buf, got, "memory-names", &names);
    if (!r)
        r = coproc_dsd_find_name(&names, "smc-0", &p->asc);
    if (!r)
        r = coproc_dsd_find_name(&names, "smc-region", &p->sram);
    if (!r)
        r = coproc_dsd_get(buf, got, "interrupt-names", &names);
    if (!r)
        r = coproc_dsd_find_name(&names, "smc-2", &p->mbox);
    ExFreePoolWithTag(buf, SMC_POOL_TAG);
    if (r) {
        smc_log("resources: _DSD (%u bytes) not understood (%d)", got, r);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS take_resources(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    PSMC_DEVICE d = smc_get(device);
    struct smc_places p;
    ULONG mem = 0, line = 0;
    NTSTATUS status = read_places(device, &p);

    if (!NT_SUCCESS(status))
        return status;
    for (ULONG i = 0; i < WdfCmResourceListGetCount(translated); i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);

        if (t->Type == CmResourceTypeMemory) {
            PHYSICAL_ADDRESS pa = t->u.Memory.Start;
            SIZE_T len = t->u.Memory.Length;

            if (mem == p.asc) {
                d->asc.base = MmMapIoSpaceEx(pa, len, PAGE_READWRITE | PAGE_NOCACHE);
                d->asc_size = len;
                if (!d->asc.base)
                    return STATUS_INSUFFICIENT_RESOURCES;
            } else if (mem == p.sram) {
                d->sram = MmMapIoSpaceEx(pa, len, PAGE_READWRITE | PAGE_NOCACHE);
                d->sram_pa = (ULONGLONG)pa.QuadPart;
                d->sram_size = len;
                if (!d->sram)
                    return STATUS_INSUFFICIENT_RESOURCES;
            }
            mem++;
        } else if (t->Type == CmResourceTypeInterrupt) {
            if (line == p.mbox) {
                WDF_INTERRUPT_CONFIG config;

                WDF_INTERRUPT_CONFIG_INIT(&config, smc_isr, smc_dpc);
                config.InterruptRaw = WdfCmResourceListGetDescriptor(raw, i);
                config.InterruptTranslated = t;
                status = WdfInterruptCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES,
                                            &d->env.irq);
                if (!NT_SUCCESS(status))
                    return status;
            }
            line++;
        }
    }
    if (!d->asc.base || !d->sram || !d->env.irq) {
        smc_log("resources: %u ranges, %u lines; smc-0, smc-region or smc-2 not among them",
                mem, line);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    coproc_rtkit_bind(&d->rtk, &d->env, &d->asc, &smc_rtkit_ops, d);
    return STATUS_SUCCESS;
}

static NTSTATUS smc_prepare_hardware(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    NTSTATUS status = take_resources(device, raw, translated);

    if (!NT_SUCCESS(status)) {
        smc_log("resources: not taken (0x%08x)", status);
        smc_log_keep();
    }
    return status;
}

/* The interrupt object goes with the device (WdfInterruptCreate's parent). */
static NTSTATUS smc_release_hardware(WDFDEVICE device, WDFCMRESLIST translated)
{
    PSMC_DEVICE d = smc_get(device);

    UNREFERENCED_PARAMETER(translated);
    if (d->asc.base)
        MmUnmapIoSpace(d->asc.base, d->asc_size);
    if (d->sram)
        MmUnmapIoSpace(d->sram, d->sram_size);
    d->asc.base = NULL;
    d->sram = NULL;
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------------------------- */
/* Driver and device                                                                   */

static NTSTATUS add_event_interface(WDFDEVICE device)
{
    struct siliconnt_smc_events events = {0};
    WDF_QUERY_INTERFACE_CONFIG config;

    events.header.Size = sizeof(events);
    events.header.Version = SILICONNT_SMC_EVENTS_VERSION;
    events.header.Context = smc_get(device);
    events.header.InterfaceReference = WdfDeviceInterfaceReferenceNoOp;
    events.header.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
    events.add_listener = add_listener;
    events.remove_listener = remove_listener;
    WDF_QUERY_INTERFACE_CONFIG_INIT(&config, &events.header, &GUID_SILICONNT_SMC_EVENTS, NULL);
    return WdfDeviceAddQueryInterface(device, &config);
}

static NTSTATUS smc_device_add(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_CHILD_LIST_CONFIG children;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_IO_QUEUE_CONFIG queue;
    WDFDEVICE device;
    PSMC_DEVICE d;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(driver);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = smc_prepare_hardware;
    pnp.EvtDeviceReleaseHardware = smc_release_hardware;
    pnp.EvtDeviceD0Entry = smc_d0_empty_mailbox;
    pnp.EvtDeviceD0EntryPostInterruptsEnabled = smc_d0_entry;
    pnp.EvtDeviceD0ExitPreInterruptsDisabled = smc_d0_exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &pnp);

    /* there is one battery at most, so nothing tells one child from another */
    WDF_CHILD_LIST_CONFIG_INIT(&children, sizeof(WDF_CHILD_IDENTIFICATION_DESCRIPTION_HEADER),
                               smc_create_battery);
    WdfFdoInitSetDefaultChildListConfig(init, &children, WDF_NO_OBJECT_ATTRIBUTES);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, SMC_DEVICE);
    status = WdfDeviceCreate(&init, &attributes, &device);
    if (!NT_SUCCESS(status))
        return status;
    d = smc_get(device);
    KeInitializeEvent(&d->env.wake, SynchronizationEvent, FALSE);
    KeInitializeSpinLock(&d->event_lock);
    InitializeListHead(&d->listeners);

    /* a command waits for the SMC: PASSIVE_LEVEL, one at a time */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchSequential);
    queue.EvtIoInternalDeviceControl = smc_internal_ioctl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ExecutionLevel = WdfExecutionLevelPassive;
    status = WdfIoQueueCreate(device, &queue, &attributes, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status))
        return status;
    status = add_event_interface(device);
    if (!NT_SUCCESS(status))
        return status;
    return WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_SILICONNT_SMC, NULL);
}

static void smc_unload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    coproc_memlog_release();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;
    static const struct coproc_memlog_desc log = SMC_LOG_DESC;

    if (!coproc_memlog_init(&log))
        return STATUS_INSUFFICIENT_RESOURCES;
    WDF_DRIVER_CONFIG_INIT(&config, smc_device_add);
    config.EvtDriverUnload = smc_unload;
    status = WdfDriverCreate(driver, registry, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status))
        coproc_memlog_release();
    return status;
}
