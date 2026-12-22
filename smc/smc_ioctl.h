/* SPDX-License-Identifier: MIT */
/*
 * What the SMC driver offers other kernel-mode drivers: an SMC key's information, reading a
 * key, writing one, and the SMC's events. client.h has the requests as functions.
 *
 * While the SMC is up, the driver's device interface GUID_DEVINTERFACE_SILICONNT_SMC is
 * enabled. A driver opens it as a remote I/O target and sends internal device control
 * requests:
 *
 *   IOCTL_SILICONNT_SMC_KEY_INFO  input: the key, a ULONG; output: struct
 *                                 siliconnt_smc_key_info
 *   IOCTL_SILICONNT_SMC_READ      input: the key, a ULONG; output: struct siliconnt_smc_value
 *   IOCTL_SILICONNT_SMC_WRITE     input: struct siliconnt_smc_write; no output
 *
 * A key is its four characters, the first in the top byte: "gP1c" is 0x67503163. The driver
 * does not restrict which keys are read or written, and does not interpret them. One request
 * at a time goes to the SMC, which has 500 ms to answer; READ asks it twice:
 *
 *   STATUS_SUCCESS                the SMC did it
 *   STATUS_OBJECT_NAME_NOT_FOUND  the SMC has no such key
 *   STATUS_BUFFER_TOO_SMALL       a buffer is smaller than its structure
 *   STATUS_INVALID_BUFFER_SIZE    the value is not 1 to SILICONNT_SMC_MAX_SIZE bytes long
 *   STATUS_DEVICE_NOT_READY       the SMC is not up
 *   STATUS_IO_TIMEOUT             the SMC did not answer in time; it may have written the key
 *   STATUS_IO_DEVICE_ERROR        the SMC refused, or the message could not be sent
 *
 * The events are a query interface, GUID_SILICONNT_SMC_EVENTS, struct siliconnt_smc_events:
 * WdfIoTargetQueryForInterface() on the target opened above gives it.
 *
 * Include <initguid.h> before this header in one source file to define the GUIDs.
 */
#ifndef SILICONNT_SMC_IOCTL_H
#define SILICONNT_SMC_IOCTL_H

/* {f2f3d274-2095-4c59-98c1-a1fdb1af8591} */
DEFINE_GUID(GUID_DEVINTERFACE_SILICONNT_SMC, 0xf2f3d274, 0x2095, 0x4c59, 0x98, 0xc1, 0xa1, 0xfd,
            0xb1, 0xaf, 0x85, 0x91);

/* 0x800 was the request that wrote 4 bytes, up to version 0.4; its structure was another. */
#define IOCTL_SILICONNT_SMC_KEY_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SILICONNT_SMC_READ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SILICONNT_SMC_WRITE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* The longest value, as in macOS (SiliconNT findings/0260). */
#define SILICONNT_SMC_MAX_SIZE 120u

struct siliconnt_smc_key_info {
    ULONG type;  /* four characters, as a key: "ui16" is 0x75693136 */
    UCHAR size;  /* of the value, in bytes */
    UCHAR flags; /* as the SMC gives them */
};

/*
 * data holds info.size bytes. A value of 2 to 8 bytes is little endian, whatever the SMC's
 * order for the key; a longer one is as the SMC gives it.
 */
struct siliconnt_smc_value {
    struct siliconnt_smc_key_info info;
    UCHAR data[SILICONNT_SMC_MAX_SIZE];
};

/* The size bytes of data are written as they are: the caller knows the key's byte order. */
struct siliconnt_smc_write {
    ULONG key;
    ULONG size;
    UCHAR data[SILICONNT_SMC_MAX_SIZE];
};

/* {a7521e8c-b97e-47b5-bcab-d2499daa7e66} */
DEFINE_GUID(GUID_SILICONNT_SMC_EVENTS, 0xa7521e8c, 0xb97e, 0x47b5, 0xbc, 0xab, 0xd2, 0x49, 0x9d,
            0xaa, 0x7e, 0x66);

#define SILICONNT_SMC_EVENTS_VERSION 1

/*
 * One driver's callback, in nonpaged memory of that driver, which sets event and context.
 * event is called for every event of the SMC, with the number as the SMC gives it, at
 * DISPATCH_LEVEL and under a spin lock: it must be short, and must not wait, send the SMC
 * driver a request, or add or remove a listener. To read keys it queues a work item. Events
 * are not kept: one that came before the listener was added is not told.
 */
struct siliconnt_smc_listener {
    LIST_ENTRY link; /* the SMC driver's */
    void (*event)(PVOID context, ULONG number);
    PVOID context;
};

/*
 * Both take header.Context first, and run at up to DISPATCH_LEVEL. Once remove_listener()
 * has returned, the callback is not running and is not called again. Every listener is
 * removed before the target is closed.
 */
struct siliconnt_smc_events {
    INTERFACE header;
    void (*add_listener)(PVOID context, struct siliconnt_smc_listener *listener);
    void (*remove_listener)(PVOID context, struct siliconnt_smc_listener *listener);
};

#endif
