/* SPDX-License-Identifier: MIT */
/*
 * Bringing the trackpad up at a cold start (SiliconNT docs/design/keyboard-trackpad.md):
 * its two files out of \SystemRoot\System32\drivers\, the reset
 * pin through the SMC driver, the firmware into mtp-buffers, power method 2, else method 1;
 * once ready, its size (report 0xd9). Without a file, or without the SMC driver, only the
 * keyboard comes up. PASSIVE_LEVEL.
 */

#include "mtp.h"

#include <initguid.h> /* defines the GUID in smc_ioctl.h */

#include "../smc/smc_ioctl.h"

#define MTFW_PATH    L"\\SystemRoot\\System32\\drivers\\siliconnt-mtfw.bin"
#define MTPOWER_PATH L"\\SystemRoot\\System32\\drivers\\siliconnt-mtpower.bin"
#define FILE_MAX     (1024u * 1024u)

#define READY_MS 2000 /* after a power cycle, as Linux's START_TIMEOUT_MS */

#define RESET_FUNCTION "function-afe-reset"
#define FUNCTION_PKW4  0x704b5734u /* "pKW4": the function writes an SMC key (findings/0095) */

static void sleep_ms(uint32_t ms)
{
    LARGE_INTEGER t;

    if (!ms)
        return;
    t.QuadPart = -10000LL * ms;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
}

/* Reads a whole file into paged pool; the caller frees it. */
static NTSTATUS read_file(PCWSTR path, uint8_t **out, ULONG *len)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    FILE_STANDARD_INFORMATION info;
    LARGE_INTEGER at;
    HANDLE h;
    NTSTATUS status;

    *out = NULL;
    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                          FILE_SHARE_READ, FILE_OPEN,
                          FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;
    status = ZwQueryInformationFile(h, &io, &info, sizeof(info), FileStandardInformation);
    if (NT_SUCCESS(status) &&
        (info.EndOfFile.QuadPart <= 0 || info.EndOfFile.QuadPart > FILE_MAX))
        status = STATUS_INVALID_BUFFER_SIZE;
    if (NT_SUCCESS(status)) {
        *len = (ULONG)info.EndOfFile.QuadPart;
        *out = ExAllocatePool2(POOL_FLAG_PAGED, *len, MTP_POOL_TAG);
        if (!*out)
            status = STATUS_INSUFFICIENT_RESOURCES;
    }
    if (NT_SUCCESS(status)) {
        at.QuadPart = 0;
        status = ZwReadFile(h, NULL, NULL, NULL, &io, *out, *len, &at, NULL);
        if (NT_SUCCESS(status) && io.Information != *len)
            status = STATUS_END_OF_FILE;
    }
    if (!NT_SUCCESS(status) && *out) {
        ExFreePoolWithTag(*out, MTP_POOL_TAG);
        *out = NULL;
    }
    ZwClose(h);
    return status;
}

/* Opens the SMC driver's device interface (../smc/smc_ioctl.h). */
static NTSTATUS smc_open(PMTP_DEVICE d, WDFIOTARGET *smc)
{
    WDF_IO_TARGET_OPEN_PARAMS params;
    UNICODE_STRING name;
    PWSTR list = NULL;
    NTSTATUS status;

    *smc = NULL;
    status = IoGetDeviceInterfaces(&GUID_DEVINTERFACE_SILICONNT_SMC, NULL, 0, &list);
    if (NT_SUCCESS(status) && !list[0])
        status = STATUS_NOT_FOUND;
    if (NT_SUCCESS(status))
        status = WdfIoTargetCreate(d->device, WDF_NO_OBJECT_ATTRIBUTES, smc);
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&name, list);
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &name, GENERIC_READ | GENERIC_WRITE);
        status = WdfIoTargetOpen(*smc, &params);
    }
    if (list)
        ExFreePool(list);
    if (!NT_SUCCESS(status) && *smc) {
        WdfObjectDelete(*smc);
        *smc = NULL;
    }
    return status;
}

static NTSTATUS smc_write(WDFIOTARGET smc, ULONG key, ULONG value)
{
    struct siliconnt_smc_write_key in;
    WDF_MEMORY_DESCRIPTOR desc;
    WDF_REQUEST_SEND_OPTIONS options;

    in.key = key;
    in.value = value;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&desc, &in, sizeof(in));
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_SEC(2));
    return WdfIoTargetSendInternalIoctlSynchronously(smc, NULL, IOCTL_SILICONNT_SMC_WRITE_KEY,
                                                    &desc, NULL, &options, NULL);
}

/*
 * The reset pin for power off or on: each step of the power sequence writes its level and
 * waits. A step whose function the device tree does not give is skipped, as the design
 * says for function-afe-reset. false when a write failed.
 */
static bool reset_pin(PMTP_DEVICE d, WDFIOTARGET smc, const struct mtp_power *pw, bool on)
{
    const uint32_t *f = d->dsd.reset;

    for (uint32_t i = 0; i < pw->steps; i++) {
        const struct mtp_power_step *s = &pw->step[i];
        uint32_t value;
        NTSTATUS status;

        if (strcmp(s->function, RESET_FUNCTION) || !d->dsd.has_reset || f[1] != FUNCTION_PKW4) {
            mtp_log("trackpad: %s is not an SMC key of multi-touch; not written", s->function);
            continue;
        }
        value = mtp_power_level(f[3], on ? s->on_high : s->off_high);
        status = smc_write(smc, f[2], value);
        mtp_log("trackpad: %s %s: SMC key %08x = %08x (0x%08x)", s->function, on ? "on" : "off",
                f[2], value, status);
        if (!NT_SUCCESS(status))
            return false;
        sleep_ms(on ? s->on_ms : s->off_ms);
    }
    return true;
}

/* A command to interface 0; its return code, or the status when there was no answer. */
static uint32_t comm(PMTP_DEVICE d, const uint8_t *p, size_t len)
{
    struct mtp_answer a;
    NTSTATUS status = mtp_command(d, MTP_IFACE_COMM, MTP_FLAGS_SET_FEATURE, p, (uint16_t)len, &a);

    return NT_SUCCESS(status) ? a.retcode : (uint32_t)status;
}

/* The firmware into mtp-buffers, the interface's number in it, then command 0x95. */
static bool upload(PMTP_DEVICE d, uint8_t *file, const struct mtp_fw *fw)
{
    uint8_t p[16];
    uint64_t off;
    uint32_t ret;
    bool room;

    mtp_fw_set_iface(file, fw, d->mt);
    WdfInterruptAcquireLock(d->env.irq);
    room = mtp_take(d, fw->size, &off);
    WdfInterruptReleaseLock(d->env.irq);
    if (!room)
        return false;
    /* only aligned 32-bit stores into the MTP's memory, as ../coproc/coproc_util.h says */
    for (uint32_t i = 0; i < fw->size; i += 4) {
        uint32_t w = 0;

        for (uint32_t b = 0; b < 4 && i + b < fw->size; b++)
            w |= (uint32_t)file[fw->offset + i + b] << (8 * b);
        WRITE_REGISTER_ULONG((volatile ULONG *)((PUCHAR)d->region.va + d->layout.buf_offset +
                                                off + i),
                             w);
    }
    coproc_env_wmb(&d->env);
    ret = comm(d, p, mtp_cmd_firmware(p, d->mt, MTP_IOVA_BASE + off, fw->size));
    mtp_log("trackpad: firmware of %u bytes at %016llx: %08x", fw->size,
            (unsigned long long)(MTP_IOVA_BASE + off), ret);
    return ret == 0;
}

/* Power method 2: off and on, each "about to change", the reset pin, "has changed". */
static bool power2(PMTP_DEVICE d, WDFIOTARGET smc, const struct mtp_power *pw)
{
    uint8_t p[9], mt = d->mt;
    uint32_t r[4];
    bool off, on;

    r[0] = comm(d, p, mtp_cmd_power2(p, mt, MTP_POWER_OFF, MTP_POWER_WILL, 0));
    if (r[0]) {
        mtp_log("trackpad: power method 2 refused: %08x", r[0]);
        return false;
    }
    off = reset_pin(d, smc, pw, false);
    r[1] = comm(d, p, mtp_cmd_power2(p, mt, MTP_POWER_OFF, MTP_POWER_HAS,
                                       off ? 0 : MTP_HOST_STEP_FAILED));
    if (!off)
        return false;
    r[2] = comm(d, p, mtp_cmd_power2(p, mt, MTP_POWER_ON, MTP_POWER_WILL, 0));
    on = reset_pin(d, smc, pw, true);
    r[3] = comm(d, p, mtp_cmd_power2(p, mt, MTP_POWER_ON, MTP_POWER_HAS,
                                       on ? 0 : MTP_HOST_STEP_FAILED));
    mtp_log("trackpad: power method 2: %08x %08x %08x %08x", r[0], r[1], r[2], r[3]);
    return on;
}

static bool ready_or_gpio(PMTP_DEVICE d, uint8_t iface)
{
    return d->iface[iface].ready || d->gpio_due;
}

/*
 * Waits up to READY_MS for the trackpad to be ready. A GPIO request meanwhile (power
 * method 1) has the reset pin pulsed, off then on, and is answered.
 */
static bool wait_ready(PMTP_DEVICE d, WDFIOTARGET smc, const struct mtp_power *pw)
{
    ULONGLONG end = KeQueryInterruptTime() + 10000ull * READY_MS, now;
    struct mtp_gpio gpio;
    uint8_t req[16], p[5 + 16];
    uint8_t len;
    uint32_t ret;
    bool ready, ok;

    while ((now = KeQueryInterruptTime()) < end) {
        if (!mtp_wait_for(d, ready_or_gpio, d->mt, (uint32_t)((end - now) / 10000) + 1))
            return false;
        WdfSpinLockAcquire(d->lock);
        ready = d->iface[d->mt].ready;
        len = d->gpio_len;
        RtlCopyMemory(req, d->gpio, len);
        d->gpio_due = false;
        WdfSpinLockRelease(d->lock);
        if (ready)
            return true;
        ok = mtp_parse_gpio(req, len, &gpio) && gpio.iface == d->mt && gpio.cmd == 3 &&
             reset_pin(d, smc, pw, false) && reset_pin(d, smc, pw, true);
        ret = comm(d, p, mtp_cmd_gpio_ack(p, ok ? 0 : MTP_HOST_STEP_FAILED, req, len));
        mtp_log("trackpad: GPIO request answered: %08x", ret);
    }
    return false;
}

bool mtp_trackpad_dims(PMTP_DEVICE d)
{
    uint8_t p[1] = {MTP_TP_DIMS_REPORT};
    struct mtp_answer a;
    NTSTATUS status = mtp_command(d, d->mt, MTP_FLAGS_GET_FEATURE, p, 1, &a);

    if (!NT_SUCCESS(status) || a.retcode || !mtp_tp_dims_parse(a.data, a.len, &d->dims)) {
        mtp_log("trackpad: no size (0x%08x, return code %08x, %u bytes)", status, a.retcode,
                a.len);
        return false;
    }
    mtp_log("trackpad: %u x %u (0.01 mm), x %d..%d, y %d..%d", d->dims.width, d->dims.height,
            d->dims.min_x, d->dims.max_x, d->dims.min_y, d->dims.max_y);
    return true;
}

static void expect_ready(PMTP_DEVICE d)
{
    WdfSpinLockAcquire(d->lock);
    d->iface[d->mt].ready = false;
    d->gpio_due = false;
    WdfSpinLockRelease(d->lock);
}

bool mtp_trackpad_start(PMTP_DEVICE d)
{
    uint8_t *fw_file = NULL, *pw_file = NULL;
    ULONG fw_len = 0, pw_len = 0;
    struct mtp_fw fw;
    struct mtp_power pw;
    WDFIOTARGET smc = NULL;
    uint8_t p[4];
    uint32_t off, on;
    NTSTATUS status;
    bool up = false;

    status = read_file(MTFW_PATH, &fw_file, &fw_len);
    if (NT_SUCCESS(status))
        status = read_file(MTPOWER_PATH, &pw_file, &pw_len);
    if (!NT_SUCCESS(status)) {
        mtp_log("trackpad: siliconnt-mtfw.bin or siliconnt-mtpower.bin not read (0x%08x)", status);
        goto out;
    }
    if (!mtp_fw_check(fw_file, fw_len, &fw) || !mtp_power_parse(pw_file, pw_len, &pw)) {
        mtp_log("trackpad: siliconnt-mtfw.bin or siliconnt-mtpower.bin not understood");
        goto out;
    }
    status = smc_open(d, &smc);
    if (!NT_SUCCESS(status)) {
        mtp_log("trackpad: no SMC driver (0x%08x)", status);
        goto out;
    }
    if (!mtp_enable(d, d->mt) || !upload(d, fw_file, &fw))
        goto out;

    expect_ready(d);
    up = power2(d, smc, &pw) && wait_ready(d, smc, &pw);
    if (!up) {
        expect_ready(d);
        off = comm(d, p, mtp_cmd_power1(p, d->mt, 0));
        on = comm(d, p, mtp_cmd_power1(p, d->mt, 2));
        mtp_log("trackpad: power method 1: %08x %08x", off, on);
        up = wait_ready(d, smc, &pw);
    }
    if (!up)
        mtp_log("trackpad: not ready");
    up = up && mtp_trackpad_dims(d);
out:
    if (smc)
        WdfObjectDelete(smc);
    if (fw_file)
        ExFreePoolWithTag(fw_file, MTP_POOL_TAG);
    if (pw_file)
        ExFreePoolWithTag(pw_file, MTP_POOL_TAG);
    return up;
}
