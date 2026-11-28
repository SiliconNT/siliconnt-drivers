/* SPDX-License-Identifier: MIT */
/*
 * The SCSI layer of the miniport: what each namespace's disk answers to the SCSI
 * commands Storport, classpnp, disk.sys and applications send. It answers as Windows's
 * own NVMe driver, stornvme.sys, does for the same controller (SiliconNT findings/0092,
 * findings/0071): the same commands, the same NVMe commands behind them,
 * the same data and the same errors. No command is refused because of what it does.
 *
 * Pure C, no Storport and no hardware: the miniport hands over the CDB and the mapped
 * buffer and acts on the reply. Built into the miniport and into the host test
 * (test/host_test.c).
 *
 * A command is one of:
 *   - answered here from what the core found (INQUIRY, READ CAPACITY, REPORT LUNS ...);
 *   - an I/O command the miniport hands to the core (READ, WRITE, SYNCHRONIZE CACHE, UNMAP);
 *   - one or two admin commands the miniport runs, one at a time, where it may wait
 *     (MODE SENSE, MODE SELECT, LOG SENSE, WRITE BUFFER, SANITIZE, SECURITY PROTOCOL):
 *     ans_scsi_admin_done() then makes the answer, or the next admin command.
 */
#ifndef ANS_SCSI_H
#define ANS_SCSI_H

#include "core/ans_core.h"

/* SRB status values (srb.h) the layer answers with. */
#define ANS_SRB_SUCCESS                0x01
#define ANS_SRB_ERROR                  0x04
#define ANS_SRB_BUSY                   0x05
#define ANS_SRB_INVALID_REQUEST        0x06
#define ANS_SRB_NO_DEVICE              0x08
#define ANS_SRB_DATA_OVERRUN           0x12
#define ANS_SRB_BAD_SRB_BLOCK_LENGTH   0x15
#define ANS_SRB_ACCESS_DENIED          0x17
#define ANS_SRB_OPERATION_IN_PROGRESS  0x18
#define ANS_SRB_INVALID_LUN            0x20
#define ANS_SRB_INSUFFICIENT_RESOURCES 0x26
#define ANS_SRB_INTERNAL_ERROR         0x30

/* SCSI status bytes. */
#define ANS_SCSI_GOOD                 0x00
#define ANS_SCSI_CHECK_CONDITION      0x02
#define ANS_SCSI_RESERVATION_CONFLICT 0x18
#define ANS_SCSI_COMMAND_TERMINATED   0x22
#define ANS_SCSI_TASK_ABORTED         0x40

/* Sense keys. */
#define ANS_SENSE_NOT_READY       0x02
#define ANS_SENSE_MEDIUM_ERROR    0x03
#define ANS_SENSE_HARDWARE_ERROR  0x04
#define ANS_SENSE_ILLEGAL_REQUEST 0x05
#define ANS_SENSE_UNIT_ATTENTION  0x06
#define ANS_SENSE_DATA_PROTECT    0x07
#define ANS_SENSE_ABORTED_COMMAND 0x0b

/* SrbFlags: the direction of the data. */
#define ANS_SRB_FLAGS_DATA_IN  0x40u
#define ANS_SRB_FLAGS_DATA_OUT 0x80u

/*
 * Whether an NVMe status field (ans_completion.status: bits 0-7 code, 8-10 type, then CRD,
 * More and DNR) says success: the code and its type, as stornvme looks at them (0xc3fc).
 */
static __inline bool ans_nvme_ok(int status)
{
    return (status & 0x7ff) == 0;
}

/*
 * The volatile write cache setting a MODE SELECT made. A controller that cannot save it
 * (ans_scsi_ctrl.wc_saveable) loses it at the next start, so the miniport sets it again
 * then, as stornvme does (findings/0092).
 */
enum ans_write_cache {
    ANS_WC_LEAVE = 0, /* none made: the controller's default stays */
    ANS_WC_OFF,
    ANS_WC_ON,
};

/*
 * What the SCSI layer keeps between commands, as stornvme keeps it in its device extension.
 * The miniport owns it; everything in here changes under the interrupt lock.
 */
struct ans_scsi_state {
    enum ans_write_cache write_cache;
    bool unit_started;   /* START STOP UNIT: the unit is started (set at each start) */
    uint32_t unit_stops; /* STOP UNITs since the last START; the last LUN's stops the unit */
    uint8_t hidden[32];  /* a bit for each LUN REPORT LUNS leaves out: its unit was removed */
};

/* The controller, for every LUN. */
struct ans_scsi_ctrl {
    const struct ans_info *info; /* as ans_start() found it */
    uint32_t max_transfer;       /* the largest command the miniport sends, bytes */
    /* what the commands stornvme sends at every start found (findings/0092): */
    uint16_t temp_threshold;     /* over-temperature threshold, kelvin; 0xffff not known */
    bool wc_saveable;            /* the volatile write cache setting can be saved */
    uint8_t dmrl;                /* identify CNS 06h: most ranges of one dataset management
                                    command; 0: none said */
    uint64_t dmsl;               /* most blocks of one; 0: none said */
    uint32_t nluns;              /* LUNs that have a namespace, ascending */
    const uint8_t *luns;
    struct ans_scsi_state *state;
};

enum ans_scsi_action {
    ANS_SCSI_COMPLETE = 0, /* answered: complete the request as the reply says */
    ANS_SCSI_READ,         /* lba, blocks, fua: hand it to the core */
    ANS_SCSI_WRITE,
    ANS_SCSI_FLUSH,        /* the namespace's volatile cache to the medium */
    ANS_SCSI_UNMAP,        /* nranges ranges were put into the caller's array */
    ANS_SCSI_ADMIN,        /* run admin, then call ans_scsi_admin_done() */
};

/* An admin command for the miniport to run where it may wait. */
struct ans_scsi_admin {
    uint32_t step;           /* the layer's own; ans_scsi_admin_done() reads it back */
    struct ans_nvme_cmd cmd; /* without the PRPs: the miniport points them at its buffer */
    uint32_t bytes;          /* data of the command, 0 if none */
    bool to_device;          /* the data goes to the controller: copy it from buf + buf_offset */
    uint32_t buf_offset;
};

struct ans_scsi_reply {
    enum ans_scsi_action action;
    uint8_t opcode;
    uint8_t srb_status;
    uint8_t status;    /* SCSI status */
    bool sense;        /* fixed-format sense data goes with it (ans_scsi_sense()) */
    uint8_t sense_key;
    uint8_t asc;
    uint8_t ascq;
    bool plain_success; /* the sense goes into the buffer, but the SRB status does not say
                           that there is any (PERSISTENT RESERVE IN) */
    bool set_length;   /* write length into the request's transfer length */
    uint32_t length;
    uint64_t lba;      /* READ, WRITE */
    uint32_t blocks;
    bool fua;
    uint32_t nranges;  /* UNMAP */
    struct ans_scsi_admin admin;
    bool reset_controller; /* bring the controller down and up before completing: a new
                              firmware takes effect (stornvme does the same) */
};

/*
 * Executes one CDB for the LUN whose namespace is ns (nsid); ns is NULL for a LUN without
 * one. srb_flags: the request's SrbFlags (only the data direction is looked at). buf,
 * buf_len: the data buffer, mapped, and the request's transfer length; NULL for a read or
 * a write, whose data goes straight between the disk and the request's memory. ranges,
 * max_ranges: room for the ranges of an UNMAP.
 */
void ans_scsi_execute(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                      const uint8_t *cdb, uint32_t cdb_len, uint32_t srb_flags, uint8_t *buf,
                      uint32_t buf_len, struct ans_range *ranges, uint32_t max_ranges,
                      struct ans_scsi_reply *reply);

/*
 * The admin command of reply->admin ended (cqe, with data: the command's bytes) or could
 * not be run (cqe NULL). Turns reply into the answer, or into the next admin command.
 */
void ans_scsi_admin_done(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns,
                         uint32_t nsid, const uint8_t *cdb, uint32_t cdb_len, uint8_t *buf,
                         uint32_t buf_len, const struct ans_completion *cqe,
                         const uint8_t *data, struct ans_scsi_reply *reply);

/*
 * An NVMe command of a SCSI command failed with status (the NVMe status field: bits 0-7
 * code, 8-10 type): the SRB status, SCSI status and sense stornvme answers with
 * (NVMeMapError; findings/0092).
 */
void ans_scsi_nvme_error(int status, struct ans_scsi_reply *reply);

/*
 * Writes the fixed-format sense data of reply into sense, at most len bytes, and zeroes
 * the rest of it. Returns the bytes of sense data written: 18, or fewer when len is smaller.
 */
uint32_t ans_scsi_sense(const struct ans_scsi_reply *reply, uint8_t *sense, uint32_t len);

/* Fills reply as a failure without sense: the SRB status, no SCSI status. */
void ans_scsi_plain_fail(struct ans_scsi_reply *reply, uint8_t srb_status);

/* Fills reply as a failure with fixed-format sense (also for the miniport's own use). */
void ans_scsi_fail(struct ans_scsi_reply *reply, uint8_t srb_status, uint8_t key, uint8_t asc,
                   uint8_t ascq);

/* Celsius from kelvin as Windows reports temperatures: 0 is "not reported" (0x8000). */
int16_t ans_kelvin_to_celsius(uint16_t kelvin);

#endif
