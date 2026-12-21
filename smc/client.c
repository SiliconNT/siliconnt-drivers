/* SPDX-License-Identifier: MIT */
/* The SMC driver's requests as functions; see client.h. */

#include <ntddk.h>
#include <wdf.h>

#include <initguid.h> /* defines the GUID in smc_ioctl.h */

#include "client.h"

NTSTATUS smc_client_open(WDFDEVICE device, WDFIOTARGET *smc)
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
        status = WdfIoTargetCreate(device, WDF_NO_OBJECT_ATTRIBUTES, smc);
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

/* answer is NULL for a request that has none. */
static NTSTATUS send(WDFIOTARGET smc, ULONG code, PVOID in, ULONG in_size, PVOID answer,
                     ULONG answer_size)
{
    WDF_MEMORY_DESCRIPTOR in_desc, answer_desc;
    WDF_REQUEST_SEND_OPTIONS options;

    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&in_desc, in, in_size);
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&answer_desc, answer, answer_size);
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_SEC(2));
    return WdfIoTargetSendInternalIoctlSynchronously(smc, NULL, code, &in_desc,
                                                    answer ? &answer_desc : NULL, &options, NULL);
}

NTSTATUS smc_client_key_info(WDFIOTARGET smc, ULONG key, struct siliconnt_smc_key_info *info)
{
    return send(smc, IOCTL_SILICONNT_SMC_KEY_INFO, &key, sizeof(key), info, sizeof(*info));
}

NTSTATUS smc_client_read(WDFIOTARGET smc, ULONG key, struct siliconnt_smc_value *value)
{
    return send(smc, IOCTL_SILICONNT_SMC_READ, &key, sizeof(key), value, sizeof(*value));
}

NTSTATUS smc_client_write(WDFIOTARGET smc, ULONG key, const VOID *data, ULONG size)
{
    struct siliconnt_smc_write in = {key, size, {0}};

    if (size > sizeof(in.data))
        return STATUS_INVALID_BUFFER_SIZE;
    RtlCopyMemory(in.data, data, size);
    return send(smc, IOCTL_SILICONNT_SMC_WRITE, &in, sizeof(in), NULL, 0);
}
