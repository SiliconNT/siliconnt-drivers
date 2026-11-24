/* SPDX-License-Identifier: MIT */
/*
 * Windows's NVMe requests to the miniport: the SRB_IO_CONTROL requests behind
 * IOCTL_STORAGE_QUERY_PROPERTY and _SET_PROPERTY (protocol-specific data, temperature,
 * endurance), the firmware requests, and SRB_FUNCTION_PROTOCOL_COMMAND (any NVMe command,
 * from IOCTL_STORAGE_PROTOCOL_COMMAND). Each is answered as stornvme.sys answers it
 * (SiliconNT findings/0090 conclusion 6, findings/0092): the same checks, the same NVMe
 * commands, the same replies. No command is refused for what it does; which ones
 * applications may send is for Storport to say, as on any NVMe disk.
 *
 * Every NVMe command goes through a buffer of the miniport's own (the request's buffer
 * also holds the request's header, which the CPU writes: findings/0090 conclusion 6). The
 * miniport runs the command (struct ans_proto_reply.cmd) where it may wait, then calls
 * ans_proto_done(), which copies the data and writes the reply, or asks for the next
 * command.
 *
 * Layouts (offsets from the start of the request's buffer; little endian):
 *   SRB_IO_CONTROL (ntddscsi.h): 0 HeaderLength, 4 Signature[8], 12 Timeout,
 *     16 ControlCode, 20 ReturnCode, 24 Length; the request follows at 28.
 *   STORAGE_PROTOCOL_SPECIFIC_DATA at 36 (ntddstor.h): 36 ProtocolType, 40 DataType,
 *     44 RequestValue, 48 SubValue, 52 DataOffset (from 36), 56 DataLength,
 *     60 FixedProtocolReturnData, 64 SubValue2, 68 SubValue3, 72 SubValue4, 76 SubValue5.
 *   STORAGE_PROTOCOL_COMMAND (ntddstor.h), the whole buffer: 0 Version, 4 Length,
 *     8 ProtocolType, 12 Flags, 16 ReturnStatus, 20 ErrorCode, 24 CommandLength,
 *     28 ErrorInfoLength, 32 DataToDeviceTransferLength, 36 DataFromDeviceTransferLength,
 *     40 TimeOutValue, 44 ErrorInfoOffset, 48 DataToDeviceBufferOffset,
 *     52 DataFromDeviceBufferOffset, 56 CommandSpecific, 64 FixedProtocolReturnData,
 *     68 FixedProtocolReturnData2, 80 Command[64] (an NVMe submission queue entry).
 * The miniport checks these against the WDK's headers when it is built.
 *
 * Pure C, no Storport: built into the miniport and the host test (test/host_test.c).
 */
#ifndef ANS_PROTOCOL_H
#define ANS_PROTOCOL_H

#include "scsi.h"

struct ans_proto_reply {
    bool complete;           /* answered: complete the request with srb_status */
    uint8_t srb_status;
    struct ans_scsi_admin cmd; /* else: run this command (cmd.cmd without PRPs) */
    bool io_queue;           /* on the I/O queue, not the admin queue */
    bool reset_controller;   /* bring the controller down and up before completing */
    uint32_t total, done;    /* a log read in pieces: bytes in all, bytes read so far */
    uint64_t offset;         /* and the offset in the log of the piece being read */
};

/*
 * An SRB_FUNCTION_IO_CONTROL request. buf, len: the request's buffer, mapped, and its
 * transfer length. adapter: the request is for the adapter (SrbFlags bit 0), not for the
 * LUN of ns (NULL: no namespace).
 */
void ans_proto_ioctl(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                     bool adapter, uint8_t *buf, uint32_t len, struct ans_proto_reply *reply);

/* An SRB_FUNCTION_PROTOCOL_COMMAND request; the same arguments. */
void ans_proto_command(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                       bool adapter, uint8_t *buf, uint32_t len, struct ans_proto_reply *reply);

/* A firmware took effect by a reset that did not bring the controller up again. */
void ans_proto_reset_failed(uint8_t *buf, uint32_t len);

/*
 * reply->cmd ended (cqe, with data: its bytes) or could not be run (cqe NULL). Turns reply
 * into the answer, or into the next command. The same arguments as the call that started.
 */
void ans_proto_done(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                    bool adapter, uint8_t *buf, uint32_t len, const struct ans_completion *cqe,
                    const uint8_t *data, struct ans_proto_reply *reply);

#endif
