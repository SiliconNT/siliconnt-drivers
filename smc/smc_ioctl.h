/* SPDX-License-Identifier: MIT */
/*
 * What the SMC driver offers other kernel-mode drivers: writing an SMC key.
 *
 * While the SMC is up, the driver's device interface GUID_DEVINTERFACE_SILICONNT_SMC is
 * enabled. A driver opens it as a remote I/O target and sends
 * IOCTL_SILICONNT_SMC_WRITE_KEY as an internal device control request, with a struct
 * siliconnt_smc_write_key as its input buffer and no output buffer. One request at a time
 * goes to the SMC; each completes once the SMC has answered, or after about 500 ms:
 *
 *   STATUS_SUCCESS            the SMC wrote the key
 *   STATUS_BUFFER_TOO_SMALL   the input buffer is smaller than the structure
 *   STATUS_DEVICE_NOT_READY   the SMC is not up
 *   STATUS_IO_TIMEOUT         the SMC did not answer in time; it may have written the key
 *   STATUS_IO_DEVICE_ERROR    the SMC refused the key, or the message could not be sent
 *
 * Include <initguid.h> before this header in one source file to define the GUID.
 */
#ifndef SILICONNT_SMC_IOCTL_H
#define SILICONNT_SMC_IOCTL_H

/* {f2f3d274-2095-4c59-98c1-a1fdb1af8591} */
DEFINE_GUID(GUID_DEVINTERFACE_SILICONNT_SMC, 0xf2f3d274, 0x2095, 0x4c59, 0x98, 0xc1, 0xa1, 0xfd,
            0xb1, 0xaf, 0x85, 0x91);

#define IOCTL_SILICONNT_SMC_WRITE_KEY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*
 * key    the key's four characters, the first in the top byte: "gP1c" is 0x67503163
 * value  the 4 bytes written, little endian
 */
struct siliconnt_smc_write_key {
    ULONG key;
    ULONG value;
};

#endif
