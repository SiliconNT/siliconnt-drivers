/* SPDX-License-Identifier: MIT */
/*
 * The SMC driver's requests (smc_ioctl.h) as functions, for the KMDF drivers that use the
 * SMC: they build client.c in. PASSIVE_LEVEL. Each request waits for its answer, for at most
 * 2 s; the statuses are those of smc_ioctl.h, or STATUS_IO_TIMEOUT when the 2 s ran out.
 */
#ifndef SMC_CLIENT_H
#define SMC_CLIENT_H

#include <ntddk.h>
#include <wdf.h>

#include "smc_ioctl.h"

/*
 * Opens the SMC driver's device interface as an I/O target of device; the caller deletes it
 * with WdfObjectDelete(). STATUS_NOT_FOUND when the SMC is not up.
 */
NTSTATUS smc_client_open(WDFDEVICE device, WDFIOTARGET *smc);

NTSTATUS smc_client_key_info(WDFIOTARGET smc, ULONG key, struct siliconnt_smc_key_info *info);
NTSTATUS smc_client_read(WDFIOTARGET smc, ULONG key, struct siliconnt_smc_value *value);
/* Writes the size bytes at data as they are. */
NTSTATUS smc_client_write(WDFIOTARGET smc, ULONG key, const VOID *data, ULONG size);

#endif
