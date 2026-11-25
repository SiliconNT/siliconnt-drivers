/* SPDX-License-Identifier: MIT */
/*
 * Windows's NVMe requests; see protocol.h. What each check and reply is, and where
 * stornvme.sys does the same (function and address in stornvme.sys 10.0.26100.9457), is
 * in SiliconNT findings/0092.
 */

#include "protocol.h"

/* SRB_IO_CONTROL */
#define IOC_HEADER     0x1c
#define IOC_SIGNATURE  0x04
#define IOC_CODE       0x10
#define IOC_RETURNCODE 0x14
#define IOC_LENGTH     0x18

#define CODE_QUERY_PROPERTY 0x2d1400u /* IOCTL_STORAGE_QUERY_PROPERTY */
#define CODE_SET_PROPERTY   0x2d93fcu /* IOCTL_STORAGE_SET_PROPERTY */
#define CODE_SET_TEMP       0x2dd200u /* IOCTL_STORAGE_SET_TEMPERATURE_THRESHOLD */
#define CODE_STREAMS_OPEN   0x2d2828u /* the streams codes: their signature is not looked at */
#define CODE_STREAMS_QUERY  0x2d282cu
#define CODE_STREAMS_PARAMS 0x2d2830u
#define CODE_FIRMWARE       0x1b0780u /* IOCTL_SCSI_MINIPORT_FIRMWARE */

/* STORAGE_PROTOCOL_SPECIFIC_DATA, from the start of the buffer */
#define PS_BASE       0x24
#define PS_TYPE       0x24
#define PS_DATATYPE   0x28
#define PS_REQUEST    0x2c
#define PS_SUBVALUE   0x30
#define PS_DATAOFFSET 0x34
#define PS_DATALENGTH 0x38
#define PS_FIXED      0x3c
#define PS_SUBVALUE2  0x40
#define PS_SUBVALUE3  0x44
#define PS_SUBVALUE4  0x48
#define PS_SUBVALUE5  0x4c

#define PROTOCOL_NVME 3
#define DT_IDENTIFY   1
#define DT_LOG        2
#define DT_FEATURE    3
#define DT_LOG_EX     4
#define DT_FEATURE_EX 5

/* STORAGE_PROTOCOL_COMMAND */
#define PC_VERSION    0x00
#define PC_LENGTH     0x04
#define PC_TYPE       0x08
#define PC_FLAGS      0x0c
#define PC_RETURN     0x10
#define PC_ERRORCODE  0x14
#define PC_CMDLENGTH  0x18
#define PC_ERRLEN     0x1c
#define PC_TOLEN      0x20
#define PC_FROMLEN    0x24
#define PC_ERROFF     0x2c
#define PC_TOOFF      0x30
#define PC_FROMOFF    0x34
#define PC_SPECIFIC   0x38
#define PC_FIXED      0x40
#define PC_FIXED2     0x44
#define PC_COMMAND    0x50
#define PC_HEADER     0x90 /* header and command */

#define PC_FLAG_ADAPTER 0x80000000u
#define PS_SUCCESS      1 /* STORAGE_PROTOCOL_STATUS_* */
#define PS_ERROR        2
#define PS_INVALID      3

/* NVMe admin opcodes */
#define OP_GET_LOG_PAGE  0x02
#define OP_IDENTIFY      0x06
#define OP_SET_FEATURES  0x09
#define OP_GET_FEATURES  0x0a
#define OP_FW_COMMIT     0x10
#define OP_FW_DOWNLOAD   0x11

/* FIRMWARE_REQUEST_BLOCK at 0x1c; its data at an offset from the start of the buffer */
#define FW_VERSION  0x1c
#define FW_SIZE     0x20
#define FW_FUNCTION 0x24
#define FW_FLAGS    0x28
#define FW_OFFSET   0x2c
#define FW_LENGTH   0x30
#define FW_HEADER   0x34

#define FW_GET_INFO 1
#define FW_DOWNLOAD 2
#define FW_ACTIVATE 3
#define FW_FLAG_CONTROLLER 0x00000001u

/* FIRMWARE_STATUS_* */
#define RC_SUCCESS         0x00
#define RC_ERROR           0x01
#define RC_ILLEGAL_REQUEST 0x03
#define RC_INVALID_PARAM   0x04
#define RC_OUTPUT_TOO_SMALL 0x05
#define RC_INVALID_SLOT    0x06
#define RC_INVALID_IMAGE   0x07
#define RC_CONTROLLER_ERROR 0x10
#define RC_POWER_CYCLE     0x20
#define SRB_BUS_RESET      0x0e /* SRB_STATUS_BUS_RESET: a reset ended the request */

/* STORAGE_TEMPERATURE_DATA_DESCRIPTOR at 0x1c, its entries from 0x34, 16 bytes each */
#define T_VERSION  0x1c
#define T_SIZE     0x20
#define T_CRITICAL 0x24
#define T_WARNING  0x26
#define T_COUNT    0x28
#define T_INFO     0x34
#define T_ENTRY    16

enum pstep {
    P_NONE = 0,
    P_DATA,          /* identify, log page, get features: data into the request */
    P_SETPROTO,
    P_TEMP_LOG,
    P_TEMP_THRESHOLD, /* | sensor << 8 | under << 16 | sensors << 24 */
    P_ENDURANCE,
    P_SETTEMPT,
    P_FW_INFO,
    P_FW_DOWNLOAD,
    P_FW_ACTIVATE,
    P_FW_ACTIVATE_RETRY,
    P_COMMAND,
    P_COMMAND_ERRLOG,
};

#define STEP(s) ((s) & 0xff)
/* with P_DATA */
#define P_LOG     0x100u /* a log read, in pieces (log_start()) */
#define P_KEEPLEN 0x200u /* DataLength stays as the caller wrote it */
#define P_EX      0x400u /* an "Ex" request: the caller's own dwords */

/* ------------------------------------------------------------------------------- */

static uint32_t rd16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p)
{
    return rd16(p) | (rd16(p + 2) << 16);
}

static uint64_t rd64(const uint8_t *p)
{
    return rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static void wr8(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
}

static void wr16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void wr32(uint8_t *p, uint32_t v)
{
    wr16(p, v);
    wr16(p + 2, v >> 16);
}

static void zero(uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        p[i] = 0;
}

static void copy(uint8_t *to, const uint8_t *from, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        to[i] = from[i];
}

static uint32_t min32(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

static bool signature_is(const uint8_t *buf, const char *s)
{
    for (int i = 0; i < 8; i++)
        if (buf[IOC_SIGNATURE + i] != (uint8_t)s[i])
            return false;
    return true;
}

static void answer(struct ans_proto_reply *reply, uint8_t srb_status)
{
    reply->complete = true;
    reply->srb_status = srb_status;
}

static void command(struct ans_proto_reply *reply, uint32_t step, uint8_t opcode, uint32_t nsid,
                    uint32_t cdw10, uint32_t cdw11, uint32_t bytes, uint32_t buf_offset,
                    bool to_device)
{
    struct ans_nvme_cmd *c = &reply->cmd.cmd;

    reply->complete = false;
    reply->cmd.step = step;
    reply->cmd.bytes = bytes;
    reply->cmd.to_device = to_device;
    reply->cmd.buf_offset = buf_offset;
    c->opcode = opcode;
    c->flags = 0;
    c->nsid = nsid;
    c->prp1 = c->prp2 = 0;
    c->cdw10 = cdw10;
    c->cdw11 = cdw11;
    c->cdw12 = c->cdw13 = c->cdw14 = c->cdw15 = 0;
}

static void log_start(const struct ans_scsi_ctrl *ctrl, uint32_t total,
                      struct ans_proto_reply *reply);

static uint32_t max_xfer(const struct ans_scsi_ctrl *ctrl)
{
    uint32_t m = ctrl->info->mdts_bytes ? ctrl->info->mdts_bytes : 2u * 1024u * 1024u;

    m = min32(m, 2u * 1024u * 1024u);
    return min32(m, ctrl->max_transfer);
}

static uint32_t fw_granularity(const struct ans_info *info)
{
    if (info->fwug == 0 || info->fwug == 0xff)
        return 4;
    return (uint32_t)info->fwug * 4096u;
}

/* Whether the command did not end, or ended with an error. */
static bool failed(const struct ans_completion *cqe)
{
    return !cqe || !ans_nvme_ok(cqe->status);
}

/* The SRB status of a failed NVMe command, as stornvme maps it (no sense here). */
static uint8_t mapped(int status)
{
    struct ans_scsi_reply r;

    ans_scsi_nvme_error(status, &r);
    return r.srb_status;
}

/* ------------------------------------------------------------------------------- */
/* PROTOCOL: identify, log page, features (stornvme 0x1b288, 0x21700, 0x21a58, 0x21260) */

/* The SubValue5 rule of the "Ex" requests for the namespace: 0, ~1 and ~0, or the LUN's. */
static bool ex_nsid(bool adapter, uint32_t want, uint32_t lun_nsid, uint32_t *nsid)
{
    if (adapter) {
        if (want != 0 && want != 0xfffffffeu && want != 0xffffffffu)
            return false;
        *nsid = want;
        return true;
    }
    if (want != 0)
        return false;
    *nsid = lun_nsid;
    return true;
}

static void query_identify(const struct ans_scsi_ctrl *ctrl, uint32_t lun_nsid, bool adapter,
                           const uint8_t *buf, struct ans_proto_reply *reply)
{
    uint32_t cns = rd32(buf + PS_REQUEST) & 0xff;
    uint32_t sub = rd32(buf + PS_SUBVALUE);
    uint32_t nsid;

    (void)ctrl;
    /* the CNS and the namespace before the length (0x140021700); namespace 0 only from a LUN */
    switch (cns) {
        case 0x00:
        case 0x03:
        case 0x05:
            nsid = adapter ? sub : lun_nsid;
            if (adapter && nsid == 0) {
                answer(reply, ANS_SRB_INVALID_REQUEST);
                return;
            }
            break;
        case 0x02:
            nsid = adapter ? sub : lun_nsid;
            break;
        case 0x01:
        case 0x06:
            nsid = 0;
            break;
        default: /* 17h needs CTRATT bit 9, which this driver does not report */
            answer(reply, ANS_SRB_INVALID_REQUEST);
            return;
    }
    if (rd32(buf + PS_DATALENGTH) < 0x1000) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    command(reply, P_DATA, OP_IDENTIFY, nsid, cns, 0, 0x1000,
            PS_BASE + rd32(buf + PS_DATAOFFSET), false);
    if (cns == 0x05 || cns == 0x06)
        reply->cmd.cmd.cdw11 = (rd32(buf + PS_SUBVALUE4) & 0xff) << 24; /* CSI */
}

/* Log pages read for the whole controller (stornvme forces NSID FFFFFFFFh for them). */
static bool controller_log(uint32_t lid)
{
    switch (lid) {
        case 0x01: case 0x03: case 0x04: case 0x05: case 0x07: case 0x08: case 0x09:
        case 0x80: case 0x81: case 0xc0: case 0xc1: case 0xc2: case 0xc4: case 0xc5:
        case 0xc8: case 0xc9:
            return true;
    }
    return false;
}

static void query_log(const struct ans_scsi_ctrl *ctrl, uint32_t lun_nsid, bool adapter,
                      const uint8_t *buf, struct ans_proto_reply *reply)
{
    const struct ans_info *info = ctrl->info;
    uint32_t type = rd32(buf + PS_DATATYPE);
    uint32_t req = rd32(buf + PS_REQUEST);
    uint32_t lid = req & 0xff;
    uint32_t dlen = rd32(buf + PS_DATALENGTH);
    uint32_t sub4 = rd32(buf + PS_SUBVALUE4);
    uint32_t at = PS_BASE + rd32(buf + PS_DATAOFFSET);
    uint32_t size, nsid;
    bool gate = true;

    if (type == DT_LOG_EX) {
        /* the caller's own dwords; NUMD from them */
        uint32_t numd = (req >> 16) | ((rd32(buf + PS_SUBVALUE) & 0xffff) << 16);
        if (lid < 0xc0 || (sub4 & 0x800000u) ||
            !ex_nsid(adapter, rd32(buf + PS_SUBVALUE5), lun_nsid, &nsid) ||
            (uint64_t)dlen < 4ull * ((uint64_t)numd + 1)) {
            answer(reply, ANS_SRB_INVALID_REQUEST);
            return;
        }
        command(reply, P_DATA | P_LOG | P_EX, OP_GET_LOG_PAGE, nsid, req,
                rd32(buf + PS_SUBVALUE), 0, at, false);
        reply->cmd.cmd.cdw14 = sub4;
        reply->offset = rd32(buf + PS_SUBVALUE2) | ((uint64_t)rd32(buf + PS_SUBVALUE3) << 32);
        log_start(ctrl, 4 * (numd + 1), reply);
        return;
    }

    switch (lid) {
        case 0x00: size = 0x400; gate = info->version >= 0x20000 && (info->lpa & 0x20); break;
        case 0x01: size = dlen >= 0x40 ? dlen : 0x40; break;
        case 0x02: case 0x03: case 0x09: size = 0x200; break;
        case 0x04: size = 0x1000; break;
        case 0x05: size = 0x1000; gate = (info->lpa & 0x02) != 0; break;
        case 0x06: size = 0x234; break;
        case 0x07: case 0x08: size = dlen >= 0x200 ? dlen : 0x200; gate = (info->lpa & 0x08) != 0;
            break;
        case 0x0d: size = dlen >= 0x200 ? dlen : 0x200; gate = (info->lpa & 0x10) != 0; break;
        case 0x12: size = 0x400; gate = (info->lpa & 0x20) != 0; break;
        case 0x13: size = dlen >= 0x1000 ? dlen : 0x1000; gate = (info->lpa & 0x20) != 0; break;
        case 0x80: size = 0x40; break;
        case 0x81: size = 0x200; break;
        default: size = dlen; break;
    }
    if (!gate) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (dlen == 0 || dlen < size) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    if (controller_log(lid) || adapter || lid == 0x00 || lid == 0x06 || lid == 0x0d ||
        lid == 0x12)
        nsid = 0xffffffffu;
    else if (lid == 0x02)
        nsid = (info->lpa & 1) ? lun_nsid : 0xffffffffu;
    else
        nsid = lun_nsid;
    /* 00h, 05h, 12h stornvme copies from what it read at start: it leaves DataLength alone */
    command(reply,
            P_DATA | P_LOG | ((lid == 0x00 || lid == 0x05 || lid == 0x12) ? P_KEEPLEN : 0),
            OP_GET_LOG_PAGE, nsid, lid | ((sub4 & 1) << 15) | (((sub4 >> 1) & 0xf) << 8),
            rd32(buf + PS_SUBVALUE3) << 16 /* LSI, whatever LPA says (stornvme 0x7ef0) */, 0, at,
            false);
    reply->offset = rd32(buf + PS_SUBVALUE) | ((uint64_t)rd32(buf + PS_SUBVALUE2) << 32);
    log_start(ctrl, size, reply);
}

/*
 * The next piece of a log read, as stornvme builds it (0x7ef0, and its completion
 * 0x20e60): as much as one command takes of what is left of reply->total, the reply->done
 * bytes read so far lying before reply->cmd.buf_offset; after the first piece the offset
 * and the place in the request move on by the piece before. The count is the piece's
 * dwords minus one, so 1 to 3 bytes give all ones. An "Ex" request, and a controller that
 * takes an offset (LPA bit 2), get NUMDL, NUMDU and the offset; another gets the count
 * in CDW10 bits 27:16 only and no offset, so it sends the log's first part each time
 * (user's decision to do as stornvme does, findings/0092).
 */
static void log_chunk(const struct ans_scsi_ctrl *ctrl, struct ans_proto_reply *reply)
{
    struct ans_nvme_cmd *c = &reply->cmd.cmd;
    bool ex = (reply->cmd.step & P_EX) != 0;
    uint32_t n = min32(reply->total - reply->done, max_xfer(ctrl));
    uint64_t numd = (uint64_t)(n / 4) - 1u;

    if (reply->done) {
        reply->offset += reply->cmd.bytes;
        reply->cmd.buf_offset += reply->cmd.bytes;
    }
    reply->cmd.bytes = n;
    if (ex || (ctrl->info->lpa & 0x04)) {
        c->cdw10 = (c->cdw10 & 0xffffu) | (((uint32_t)numd & 0xffffu) << 16);
        c->cdw11 = (c->cdw11 & 0xffff0000u) | ((uint32_t)(numd >> 16) & 0xffffu);
        c->cdw12 = (uint32_t)reply->offset & (ex ? 0xffffffffu : 0xfffffffcu);
        c->cdw13 = (uint32_t)(reply->offset >> 32);
    } else {
        c->cdw10 = (c->cdw10 & 0xf000ffffu) | (((uint32_t)numd & 0xfffu) << 16);
    }
}

/* A log read of total bytes from reply->offset, in pieces when one command does not take it. */
static void log_start(const struct ans_scsi_ctrl *ctrl, uint32_t total,
                      struct ans_proto_reply *reply)
{
    reply->total = total;
    reply->done = 0;
    log_chunk(ctrl, reply);
}

static void query_feature(const struct ans_scsi_ctrl *ctrl, uint32_t lun_nsid, bool adapter,
                          const uint8_t *buf, struct ans_proto_reply *reply)
{
    uint32_t type = rd32(buf + PS_DATATYPE);
    uint32_t req = rd32(buf + PS_REQUEST);
    uint32_t fid = req & 0xff;
    uint32_t sub = rd32(buf + PS_SUBVALUE);
    uint32_t dlen = rd32(buf + PS_DATALENGTH);
    uint32_t off = rd32(buf + PS_DATAOFFSET);
    uint32_t bytes, nsid;

    if (req >= 0x800 || (type == DT_FEATURE_EX && fid < 0xc0) || fid == 0x07) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (type == DT_FEATURE_EX) {
        bytes = dlen;
        nsid = 0;
    } else {
        switch (fid) {
            case 0x01: case 0x02: case 0x03: case 0x05: case 0x06: case 0x08: case 0x09:
            case 0x0a: case 0x0b: case 0x0c: case 0x0d: case 0x0e: case 0x10: case 0x11:
            case 0x80: case 0x82: case 0x83:
                if (sub != 0) {
                    answer(reply, ANS_SRB_INVALID_REQUEST);
                    return;
                }
                break;
        }
        switch (fid) {
            case 0x01: case 0x02: case 0x04: case 0x05: case 0x06: case 0x08: case 0x09:
            case 0x0a: case 0x0b: case 0x10: case 0x11: case 0x80:
                bytes = 0; nsid = 0xffffffffu; break;
            case 0x0c: bytes = 0x100; nsid = 0xffffffffu; break;
            case 0x0d: case 0x7d: case 0x7e: bytes = 0x1000; nsid = 0xffffffffu; break;
            case 0x0e: bytes = 8; nsid = 0xffffffffu; break;
            case 0x81: bytes = 0x10; nsid = 0xffffffffu; break;
            case 0x82: case 0x83: bytes = 0; nsid = adapter ? 0xffffffffu : lun_nsid; break;
            default: bytes = 0x1000; nsid = adapter ? 0xffffffffu : lun_nsid; break;
        }
    }
    if (bytes && (off < 0x28 || dlen < bytes)) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    /* the "Ex" namespace after the data, as stornvme (0x140021260) */
    if (type == DT_FEATURE_EX && !ex_nsid(adapter, rd32(buf + PS_SUBVALUE5), lun_nsid, &nsid)) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    /*
     * No limit of its own on the length: stornvme takes a DMA buffer that long and answers
     * 04h, writing nothing else, if it gets none (0x140021564, 0x1400236e4). Here the buffer
     * is the miniport's: one longer than that is not to be had.
     */
    if (bytes > ctrl->max_transfer) {
        answer(reply, ANS_SRB_ERROR);
        return;
    }
    command(reply, P_DATA, OP_GET_FEATURES, nsid, req, sub, bytes, PS_BASE + off, false);
    if (type == DT_FEATURE_EX) {
        reply->cmd.cmd.cdw12 = rd32(buf + PS_SUBVALUE2);
        reply->cmd.cmd.cdw13 = rd32(buf + PS_SUBVALUE3);
        reply->cmd.cmd.cdw14 = rd32(buf + PS_SUBVALUE4);
        reply->cmd.cmd.cdw15 = rd32(buf + PS_SUBVALUE5);
    }
}

static void query_protocol(const struct ans_scsi_ctrl *ctrl, uint32_t lun_nsid, bool adapter,
                           uint8_t *buf, uint32_t len, struct ans_proto_reply *reply)
{
    uint32_t off, dlen, type;
    uint64_t end;

    if (len < 0x4c) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    off = rd32(buf + PS_DATAOFFSET);
    dlen = rd32(buf + PS_DATALENGTH);
    type = rd32(buf + PS_DATATYPE);
    end = (uint64_t)PS_BASE + off + dlen;
    if (end > len) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    if ((off != 0 && ((off + PS_BASE) & 7)) || rd32(buf + PS_TYPE) != PROTOCOL_NVME || type == 0) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if ((dlen != 0 && end != len) ||
        len - dlen - PS_BASE < ((type == DT_LOG_EX || type == DT_FEATURE_EX) ? 0x40u : 0x28u)) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    switch (type) {
        case DT_IDENTIFY:
            query_identify(ctrl, lun_nsid, adapter, buf, reply);
            return;
        case DT_LOG:
        case DT_LOG_EX:
            query_log(ctrl, lun_nsid, adapter, buf, reply);
            return;
        case DT_FEATURE:
        case DT_FEATURE_EX:
            query_feature(ctrl, lun_nsid, adapter, buf, reply);
            return;
        default:
            answer(reply, ANS_SRB_INVALID_REQUEST);
            return;
    }
}

/* SETPROTO (stornvme 0x1b808, 0x23458) */
static void set_protocol(const struct ans_scsi_ctrl *ctrl, uint32_t lun_nsid, bool adapter,
                         uint8_t *buf, uint32_t len, struct ans_proto_reply *reply)
{
    uint32_t off, dlen, type, req, fid, bytes, nsid;
    uint64_t end;

    if (len < 0x64) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    off = rd32(buf + PS_DATAOFFSET);
    dlen = rd32(buf + PS_DATALENGTH);
    type = rd32(buf + PS_DATATYPE);
    req = rd32(buf + PS_REQUEST);
    fid = req & 0xff;
    end = (uint64_t)PS_BASE + off + dlen;
    /* in stornvme's order: PROTOCOL's rows 2-5, then its own (findings/0092) */
    if (end > len) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    if ((off != 0 && ((off + PS_BASE) & 7)) || rd32(buf + PS_TYPE) != PROTOCOL_NVME) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (dlen != 0 && end != len) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    if (type != DT_FEATURE && type != DT_FEATURE_EX) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (len - dlen - PS_BASE < 0x40) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    if (req & 0x7fffff00u) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (type == DT_FEATURE_EX) {
        if (fid < 0xc0) {
            answer(reply, ANS_SRB_INVALID_REQUEST);
            return;
        }
        bytes = dlen;
        nsid = 0;
    } else if (fid == 0x10) {
        bytes = 0; nsid = 0xffffffffu;
    } else if (fid == 0x81) {
        bytes = 0x10; nsid = 0xffffffffu;
    } else if (fid == 0x82 || fid == 0x83) {
        bytes = 0; nsid = adapter ? 0xffffffffu : lun_nsid;
    } else {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (bytes && (off < 0x40 || dlen < bytes)) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    /* as in query_feature(): the "Ex" namespace after the data, then the buffer (0x23458) */
    if (type == DT_FEATURE_EX && !ex_nsid(adapter, rd32(buf + PS_SUBVALUE5), lun_nsid, &nsid)) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (bytes > ctrl->max_transfer) {
        answer(reply, ANS_SRB_ERROR);
        return;
    }
    command(reply, P_SETPROTO, OP_SET_FEATURES, nsid, req, rd32(buf + PS_SUBVALUE), bytes,
            PS_BASE + off, true);
    reply->cmd.cmd.cdw12 = rd32(buf + PS_SUBVALUE2);
    reply->cmd.cmd.cdw13 = rd32(buf + PS_SUBVALUE3);
    reply->cmd.cmd.cdw14 = rd32(buf + PS_SUBVALUE4);
    reply->cmd.cmd.cdw15 = rd32(buf + PS_SUBVALUE5);
}

/* ------------------------------------------------------------------------------- */
/* TEMPERAT, ENDURINF, SETTEMPT (stornvme 0x1b628, 0x1b070, 0x1b8e8)                  */

static void health_log(struct ans_proto_reply *reply, uint32_t step)
{
    command(reply, step, OP_GET_LOG_PAGE, 0xffffffffu, 0x02 | (0x7fu << 16), 0, 512, 0, false);
}

static void temperature(const struct ans_scsi_ctrl *ctrl, uint8_t *buf, uint32_t len,
                        struct ans_proto_reply *reply)
{
    if (len < 0x44) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    zero(buf + IOC_HEADER, len - IOC_HEADER);
    wr32(buf + T_VERSION, 0x28);
    wr32(buf + T_SIZE, 0x28);
    wr16(buf + T_CRITICAL, (uint16_t)ans_kelvin_to_celsius(ctrl->info->cctemp));
    wr16(buf + T_WARNING, (uint16_t)ans_kelvin_to_celsius(ctrl->info->wctemp));
    health_log(reply, P_TEMP_LOG);
}

/* The next threshold to read after sensor s (under: its under-temperature one). */
static void temp_next(const struct ans_scsi_ctrl *ctrl, uint32_t n, uint32_t s, uint32_t under,
                      struct ans_proto_reply *reply)
{
    if (under == 0 && (s != 0 || ctrl->info->wctemp != 0)) {
        under = 1;
    } else {
        s++;
        under = 0;
    }
    if (s >= n) {
        answer(reply, ANS_SRB_SUCCESS);
        return;
    }
    command(reply, P_TEMP_THRESHOLD | (s << 8) | (under << 16) | (n << 24), OP_GET_FEATURES, 0,
            0x04, (s << 16) | (under << 20), 0, 0, false);
}

static void endurance(const struct ans_ns *ns, uint8_t *buf, uint32_t len,
                      struct ans_proto_reply *reply)
{
    if (len < 0x24) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (len < 0x54) { /* the caller asks how big the answer is */
        wr32(buf + IOC_LENGTH, 8);
        wr32(buf + 0x1c, 0x38);
        wr32(buf + 0x20, 0x38);
        answer(reply, ANS_SRB_SUCCESS);
        return;
    }
    /* zeroed and filled in at the start, the length only when it ends (0x1b250) */
    zero(buf + 0x1c, len - 0x1c);
    wr32(buf + 0x1c, 0x38);
    wr32(buf + 0x20, 0x38);
    wr32(buf + IOC_LENGTH, 0);
    /* the namespace's endurance group as the log's LSI, as stornvme (0x14001b1c8) */
    command(reply, P_ENDURANCE, OP_GET_LOG_PAGE, 0xffffffffu, 0x09 | (0x7fu << 16),
            ns ? (uint32_t)ns->endgid << 16 : 0, 512, 0, false);
}

static void set_temperature(const struct ans_scsi_ctrl *ctrl, const uint8_t *buf, uint32_t len,
                            struct ans_proto_reply *reply)
{
    uint32_t flags, index, over;
    int32_t threshold;

    if (len < 0x2c) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    flags = rd16(buf + 0x24);
    index = rd16(buf + 0x26);
    threshold = (int16_t)rd16(buf + 0x28);
    over = buf[0x2a];
    if (!(flags & 1) || index > 8 || (index == 0 && over == 0 && ctrl->info->wctemp == 0) ||
        threshold < -273) {
        answer(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    command(reply, P_SETTEMPT, OP_SET_FEATURES, 0, 0x04,
            (uint32_t)(threshold + 273) | (index << 16) | ((over ? 0u : 1u) << 20), 0, 0, false);
}

/* ------------------------------------------------------------------------------- */
/* FIRMWARE (stornvme 0x1ae78, 0x19908, 0x194d0, 0x192c0)                             */

static void firmware(const struct ans_scsi_ctrl *ctrl, uint8_t *buf, uint32_t len,
                     struct ans_proto_reply *reply)
{
    const struct ans_info *info = ctrl->info;
    uint32_t version, size, function, flags, off, dlen;

    if (len < FW_HEADER) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    version = rd32(buf + FW_VERSION);
    function = rd32(buf + FW_FUNCTION);
    flags = rd32(buf + FW_FLAGS);
    off = rd32(buf + FW_OFFSET);
    dlen = rd32(buf + FW_LENGTH);
    if ((uint64_t)off + dlen > len || version == 0 || !(flags & FW_FLAG_CONTROLLER) ||
        off < FW_HEADER || (off & 3)) {
        wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    switch (function) {
        case FW_GET_INFO:
            if (dlen < 0x10) { /* before the header is read: it may not be there */
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            version = rd32(buf + off);
            size = rd32(buf + off + 4);
            if (version == 2 && (size < 0x18 || dlen < 0x18)) {
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            command(reply, P_FW_INFO, OP_GET_LOG_PAGE, 0xffffffffu, 0x03 | (0x7fu << 16), 0, 512,
                    0, false);
            return;
        case FW_DOWNLOAD: {
            bool v2;
            uint32_t head, gran = fw_granularity(info);
            uint64_t offset, bytes;
            if (dlen < 0x18) { /* before the header is read: it may not be there */
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            v2 = rd32(buf + off) == 2 && rd32(buf + off + 4) >= 0x20;
            head = v2 ? 0x20 : 0x18;
            offset = rd64(buf + off + 8);
            bytes = rd64(buf + off + 0x10);
            if (dlen < head || bytes == 0 || head + bytes > dlen || (offset & 3) || (bytes & 3) ||
                offset / 4 > 0xffffffffull) {
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            if (bytes > max_xfer(ctrl)) {
                wr32(buf + IOC_RETURNCODE, RC_INVALID_PARAM);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            if (bytes % gran) {
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            command(reply, P_FW_DOWNLOAD, OP_FW_DOWNLOAD, 0, (uint32_t)(bytes / 4 - 1),
                    (uint32_t)(offset / 4), (uint32_t)bytes, off + head, true);
            return;
        }
        case FW_ACTIVATE: {
            uint32_t slot, ca;
            if (dlen < 0x0c) {
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
                return;
            }
            slot = buf[off + 8];
            if (slot > (uint32_t)((info->frmw >> 1) & 7)) {
                wr32(buf + IOC_RETURNCODE, RC_ILLEGAL_REQUEST);
                answer(reply, 0x28); /* SRB_STATUS_INVALID_PARAMETER */
                return;
            }
            if (flags & 0x40000000u) /* replace the image, do not activate */
                ca = 0;
            else if (flags & 0x80000000u) /* switch to the image already in the slot */
                ca = 2;
            else if ((flags & 0x10000000u) || (info->frmw & 0x10))
                ca = 3;
            else
                ca = 1;
            command(reply, P_FW_ACTIVATE, OP_FW_COMMIT, 0, (slot & 7) | (ca << 3), 0, 0, 0, false);
            return;
        }
        default:
            answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
            return;
    }
}

/* GET_INFO from the firmware slot log (stornvme 0x1d650). */
static void firmware_info(const struct ans_scsi_ctrl *ctrl, uint8_t *buf, const uint8_t *log,
                          struct ans_proto_reply *reply)
{
    const struct ans_info *info = ctrl->info;
    uint32_t off = rd32(buf + FW_OFFSET), dlen = rd32(buf + FW_LENGTH);
    uint8_t *o = buf + off;
    bool v2 = rd32(o) == 2 && rd32(o + 4) >= 0x18;
    uint32_t head = v2 ? 0x18 : 0x10, slot_size = v2 ? 0x18 : 0x10;
    uint32_t slots = (info->frmw >> 1) & 7;
    uint32_t align = fw_granularity(info);
    uint32_t pending = (log[0] >> 4) & 7;

    zero(o, dlen);
    wr32(o, v2 ? 2 : 1);
    wr32(o + 4, head);
    wr8(o + 8, (info->oacs >> 2) & 1);
    wr8(o + 9, slots);
    wr8(o + 10, log[0] & 7);
    wr8(o + 11, pending ? pending : 0xff);
    if (v2) {
        wr8(o + 12, 1); /* FirmwareShared */
        wr32(o + 16, align);
        wr32(o + 20, max_xfer(ctrl) / align * align);
    }
    for (uint32_t i = 0; i < slots; i++) {
        uint8_t *s = o + head + slot_size * i;
        /*
         * stornvme (0x14001d914) asks 16 x (i + 2) bytes for either layout, so a version 2
         * slot can end past the buffer (user's decision, findings/0092).
         */
        if (dlen < 16 * (i + 2)) {
            wr32(buf + FW_LENGTH, 16 * (slots + 1));
            wr32(buf + IOC_RETURNCODE, RC_OUTPUT_TOO_SMALL);
            answer(reply, ANS_SRB_SUCCESS);
            return;
        }
        wr8(s, i + 1);
        wr8(s + 1, i == 0 ? (info->frmw & 1) : 0);
        copy(s + 8, log + 8 + 8 * i, 8);
    }
    wr32(buf + IOC_RETURNCODE, RC_SUCCESS);
    answer(reply, ANS_SRB_SUCCESS);
}

/* How an activation ended (stornvme 0x1cb90). */
static void firmware_activated(const struct ans_scsi_ctrl *ctrl, const struct ans_completion *cqe,
                               uint8_t *buf, struct ans_proto_reply *reply)
{
    uint32_t sc = (uint32_t)cqe->status & 0xff, sct = ((uint32_t)cqe->status >> 8) & 7;
    uint32_t ca = (reply->cmd.cmd.cdw10 >> 3) & 7;
    uint32_t slot = reply->cmd.cmd.cdw10 & 7;
    bool retry = STEP(reply->cmd.step) == P_FW_ACTIVATE_RETRY;

    if (ans_nvme_ok(cqe->status)) {
        wr32(buf + IOC_RETURNCODE, RC_SUCCESS);
        answer(reply, ANS_SRB_SUCCESS);
        /*
         * A reset unless the image was only put into the slot (CA 0), or the controller
         * can activate without one (FRMW bit 4) and this is not the second try (0x1cb90). The
         * return code becomes 20h when the reset does not bring it up again (0x1ce50).
         */
        reply->reset_controller = ca != 0 && !((ctrl->info->frmw & 0x10) && !retry);
        return;
    }
    if (sct == 1) {
        if (sc == 0x07) {
            wr32(buf + IOC_RETURNCODE, RC_INVALID_IMAGE);
            answer(reply, ANS_SRB_ERROR);
            return;
        }
        if (sc == 0x0b) { /* activation requires a conventional reset */
            wr32(buf + IOC_RETURNCODE, RC_POWER_CYCLE);
            answer(reply, ANS_SRB_SUCCESS);
            return;
        }
        if (sc == 0x10 && !((ctrl->info->cap >> 36) & 1)) {
            /* a subsystem reset, and the controller cannot (CAP.NSSRS): that fails (0x17098) */
            wr32(buf + IOC_RETURNCODE, RC_POWER_CYCLE);
            answer(reply, ANS_SRB_SUCCESS);
            return;
        }
        if (sc == 0x10 || sc == 0x11) { /* requires a controller or subsystem reset */
            wr32(buf + IOC_RETURNCODE, RC_SUCCESS);
            answer(reply, ANS_SRB_SUCCESS);
            reply->reset_controller = true;
            return;
        }
        if (ca == 3 && STEP(reply->cmd.step) == P_FW_ACTIVATE) {
            command(reply, P_FW_ACTIVATE_RETRY, OP_FW_COMMIT, 0, slot | (1u << 3), 0, 0, 0,
                    false);
            return;
        }
        wr32(buf + IOC_RETURNCODE, sc == 0x06 ? RC_INVALID_SLOT : RC_CONTROLLER_ERROR);
        answer(reply, ANS_SRB_ERROR);
        return;
    }
    wr32(buf + IOC_RETURNCODE, RC_CONTROLLER_ERROR);
    answer(reply, ANS_SRB_ERROR);
}

/* ------------------------------------------------------------------------------- */

/*
 * The streams codes on a controller without directives (OACS bit 5 clear, as this one):
 * stornvme 0x14001bc28, 0x14001ba20, 0x14001bf90. LUN FFh is not a LUN of a namespace.
 */
static void streams(uint32_t nsid, const struct ans_ns *ns, uint32_t code, uint8_t *buf,
                    uint32_t len, struct ans_proto_reply *reply)
{
    bool no_lun = nsid == 0x100 || !ns;

    if (code == CODE_STREAMS_OPEN) {
        if (no_lun)
            answer(reply, ANS_SRB_INVALID_LUN);
        else if (len < 0x24)
            answer(reply, ANS_SRB_INVALID_REQUEST);
        else if (len < 0x4c) {
            wr32(buf + IOC_HEADER, 1);
            wr32(buf + 0x20, 0x30);
            wr32(buf + IOC_LENGTH, 8);
            answer(reply, ANS_SRB_DATA_OVERRUN);
        } else if (rd32(buf + IOC_HEADER) != 1)
            answer(reply, ANS_SRB_INVALID_REQUEST);
        else
            answer(reply, ANS_SRB_ERROR); /* the streams cannot be set up */
        return;
    }
    if (len < (code == CODE_STREAMS_QUERY ? 0x24u : 0x28u))
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
    else if (code == CODE_STREAMS_PARAMS &&
             (rd32(buf + 0x20) < 0x0c || rd32(buf + IOC_HEADER) != 1))
        answer(reply, ANS_SRB_INVALID_REQUEST);
    else if (nsid == 0x100)
        answer(reply, ANS_SRB_INVALID_LUN);
    else {
        wr32(buf + IOC_LENGTH, 0);
        answer(reply, ANS_SRB_INVALID_REQUEST);
    }
}

void ans_proto_ioctl(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                     bool adapter, uint8_t *buf, uint32_t len, struct ans_proto_reply *reply)
{
    uint32_t code;
    uint32_t lun_nsid = ns ? nsid : 0;

    reply->complete = true;
    reply->srb_status = ANS_SRB_INVALID_REQUEST;
    reply->io_queue = false;
    reply->reset_controller = false;
    reply->cmd.step = P_NONE;
    if (!buf || len < IOC_HEADER) {
        answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    code = rd32(buf + IOC_CODE);
    if (code == CODE_FIRMWARE) { /* the signature is not looked at */
        firmware(ctrl, buf, len, reply);
        return;
    }
    if (code == CODE_QUERY_PROPERTY && signature_is(buf, "PROTOCOL")) {
        query_protocol(ctrl, lun_nsid, adapter, buf, len, reply);
        return;
    }
    if (code == CODE_QUERY_PROPERTY && signature_is(buf, "TEMPERAT")) {
        temperature(ctrl, buf, len, reply);
        return;
    }
    if (code == CODE_QUERY_PROPERTY && signature_is(buf, "ENDURINF")) {
        endurance(ns, buf, len, reply);
        return;
    }
    if (code == CODE_QUERY_PROPERTY && signature_is(buf, "QUEUEINF")) {
        answer(reply, ANS_SRB_SUCCESS); /* no reserved queues to tell of (0x14001b3a8) */
        return;
    }
    if (code == CODE_STREAMS_OPEN || code == CODE_STREAMS_QUERY || code == CODE_STREAMS_PARAMS) {
        streams(nsid, ns, code, buf, len, reply);
        return;
    }
    if (code == CODE_SET_PROPERTY && signature_is(buf, "SETPROTO")) {
        set_protocol(ctrl, lun_nsid, adapter, buf, len, reply);
        return;
    }
    if (code == CODE_SET_TEMP && signature_is(buf, "SETTEMPT")) {
        set_temperature(ctrl, buf, len, reply);
        return;
    }
    answer(reply, ANS_SRB_INVALID_REQUEST);
}

/* The controller did not come up after a firmware's reset: return code 20h (0x1ce50). */
void ans_proto_reset_failed(uint8_t *buf, uint32_t len)
{
    if (buf && len >= FW_HEADER)
        wr32(buf + IOC_RETURNCODE, RC_POWER_CYCLE);
}

/* ------------------------------------------------------------------------------- */
/* PROTOCOL_COMMAND (stornvme 0x1fee8, 0x20a68, 0x208a0)                              */

/* A part of the buffer: offset and length must lie inside it, 8-aligned, after the header. */
static bool part_ok(uint32_t off, uint32_t n, uint32_t len)
{
    return off >= PC_HEADER && !(off & 7) && (uint64_t)off + n <= len;
}

void ans_proto_command(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                       bool adapter, uint8_t *buf, uint32_t len, struct ans_proto_reply *reply)
{
    uint32_t errlen, tolen, fromlen, erroff, tooff, fromoff, specific, flags, opcode;
    uint32_t lun_nsid = ns ? nsid : 0;
    const uint8_t *c;

    (void)adapter;
    reply->complete = true;
    reply->srb_status = ANS_SRB_SUCCESS; /* the result is in ReturnStatus */
    reply->io_queue = false;
    reply->reset_controller = false;
    reply->cmd.step = P_NONE;
    if (!buf || len < 0x14 || rd32(buf + PC_TYPE) != PROTOCOL_NVME)
        return;
    /*
     * From 54h bytes on the command (50h-8Fh) is read whatever the length, as stornvme
     * (0x14001ff30) reads it (user's decision, findings/0092).
     */
    if (len < 0x54 || rd32(buf + PC_VERSION) != 1 || rd32(buf + PC_LENGTH) != 0x54 ||
        rd32(buf + PC_CMDLENGTH) != 0x40) {
        wr32(buf + PC_RETURN, PS_INVALID);
        return;
    }
    errlen = rd32(buf + PC_ERRLEN);
    tolen = rd32(buf + PC_TOLEN);
    fromlen = rd32(buf + PC_FROMLEN);
    erroff = rd32(buf + PC_ERROFF);
    tooff = rd32(buf + PC_TOOFF);
    fromoff = rd32(buf + PC_FROMOFF);
    specific = rd32(buf + PC_SPECIFIC);
    flags = rd32(buf + PC_FLAGS);
    c = buf + PC_COMMAND;
    opcode = c[0];

    if ((errlen && !part_ok(erroff, errlen, len)) || (tolen && !part_ok(tooff, tolen, len)) ||
        (fromlen && !part_ok(fromoff, fromlen, len)) ||
        (errlen && tolen && erroff + errlen > tooff) ||
        (fromlen && ((errlen && erroff + errlen > fromoff) || (tolen && tooff + tolen > fromoff))) ||
        (specific != 1 && specific != 2) ||
        ((opcode & 3) == 0 && (tolen || fromlen)) ||
        ((opcode & 3) == 1 && (!tolen || fromlen)) ||
        ((opcode & 3) == 2 && (tolen || !fromlen))) {
        wr32(buf + PC_RETURN, PS_INVALID);
        return;
    }
    {
        /*
         * With data both ways stornvme gives the controller the part "from the device"
         * only: it is sent as it is, and the answer comes back into it.
         */
        uint32_t bytes = fromlen ? fromlen : tolen;
        uint32_t at = fromlen ? fromoff : tooff;

        if (bytes > max_xfer(ctrl)) {
            wr32(buf + PC_RETURN, PS_INVALID);
            answer(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
            return;
        }
        command(reply, P_COMMAND, (uint8_t)opcode,
                (flags & PC_FLAG_ADAPTER) ? rd32(c + 4) : lun_nsid, rd32(c + 0x28),
                rd32(c + 0x2c), bytes, at, tolen != 0);
        reply->cmd.cmd.flags = c[1] & 3; /* FUSE */
        reply->cmd.cmd.cdw12 = rd32(c + 0x30);
        reply->cmd.cmd.cdw13 = rd32(c + 0x34);
        reply->cmd.cmd.cdw14 = rd32(c + 0x38);
        reply->cmd.cmd.cdw15 = rd32(c + 0x3c);
        reply->io_queue = specific == 2;
        wr32(buf + PC_RETURN, 0);
    }
}

void ans_proto_done(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                    bool adapter, uint8_t *buf, uint32_t len, const struct ans_completion *cqe,
                    const uint8_t *data, struct ans_proto_reply *reply)
{
    uint32_t step = reply->cmd.step;

    (void)ns;
    (void)nsid;
    (void)adapter;
    switch (STEP(step)) {
        case P_DATA:
            if (failed(cqe)) {
                /*
                 * A later piece of a log read refused as an invalid field (SCT 0, SC 02h):
                 * what was read so far (stornvme 0x20e60, 0x2122c).
                 */
                if ((step & P_LOG) && reply->done && cqe && (cqe->status & 0x7ff) == 0x002) {
                    wr32(buf + PS_DATALENGTH, reply->done);
                    answer(reply, ANS_SRB_SUCCESS);
                    return;
                }
                wr32(buf + PS_DATALENGTH, 0);
                answer(reply, cqe ? mapped(cqe->status) : ANS_SRB_ERROR);
                return;
            }
            if (reply->cmd.cmd.opcode == OP_GET_FEATURES)
                wr32(buf + PS_FIXED, cqe->result);
            copy(buf + reply->cmd.buf_offset, data, reply->cmd.bytes);
            if (step & P_LOG) {
                reply->done += reply->cmd.bytes;
                if (reply->done < reply->total) {
                    log_chunk(ctrl, reply); /* the next piece; reply->complete stays false */
                    return;
                }
            }
            if (!(step & P_KEEPLEN))
                wr32(buf + PS_DATALENGTH, (step & P_LOG) ? reply->done : reply->cmd.bytes);
            answer(reply, ANS_SRB_SUCCESS);
            return;

        case P_SETPROTO:
            if (failed(cqe)) {
                wr32(buf + PS_DATALENGTH, 0);
                answer(reply, cqe ? mapped(cqe->status) : SRB_BUS_RESET);
                return;
            }
            copy(buf + reply->cmd.buf_offset, data, reply->cmd.bytes);
            wr32(buf + PS_DATALENGTH, reply->cmd.bytes);
            answer(reply, ANS_SRB_SUCCESS);
            return;

        case P_TEMP_LOG: {
            uint32_t n = 1, size;
            if (failed(cqe)) {
                answer(reply, cqe ? mapped(cqe->status) : SRB_BUS_RESET);
                return;
            }
            for (uint32_t i = 1; i <= 8; i++)
                if (rd16(data + 0xc8 + 2 * (i - 1)))
                    n = i + 1;
            wr16(buf + T_COUNT, n);
            size = rd32(buf + T_SIZE);
            if (0x18 + T_ENTRY * n > size)
                wr32(buf + T_SIZE, 0x18 + T_ENTRY * n);
            /*
             * As stornvme (0x140022434-0x140022474): entry i (from 1) is written while
             * 28h + 16 i fits the request, though the entry ends 14h further on; then the
             * thresholds of the entries written (user's decision, findings/0092).
             */
            uint32_t written = 0;
            for (uint32_t i = 0; i < n; i++) {
                uint8_t *e = buf + T_INFO + T_ENTRY * i;
                uint32_t k = i == 0 ? rd16(data + 1) : rd16(data + 0xc8 + 2 * (i - 1));
                if (i > 0 && 0x28 + T_ENTRY * i > len)
                    break;
                wr16(e, i);
                wr16(e + 2, (uint16_t)ans_kelvin_to_celsius((uint16_t)k));
                wr16(e + 4, 0x8000);
                wr16(e + 6, 0x8000);
                written++;
            }
            /* the over-temperature threshold of sensor 0 first */
            command(reply, P_TEMP_THRESHOLD | (written << 24), OP_GET_FEATURES, 0, 0x04, 0, 0,
                    0, false);
            return;
        }
        case P_TEMP_THRESHOLD: {
            uint32_t s = (step >> 8) & 0xff, under = (step >> 16) & 1, n = step >> 24;
            uint8_t *e = buf + T_INFO + T_ENTRY * s;
            if (failed(cqe)) {
                answer(reply, cqe ? mapped(cqe->status) : ANS_SRB_ERROR);
                return;
            }
            {
                /* into an entry written above, wherever it ends (stornvme 0x1400225f4) */
                int16_t t = ans_kelvin_to_celsius((uint16_t)(cqe->result & 0xffff));
                if (under) {
                    wr16(e + 6, (uint16_t)t);
                    wr8(e + 9, 1);
                } else {
                    wr16(e + 4, (uint16_t)t);
                    wr8(e + 8, 1);
                    wr8(e + 10, 1); /* EventGenerated, as stornvme sets it */
                }
            }
            temp_next(ctrl, n, s, under, reply);
            return;
        }
        case P_ENDURANCE:
            wr32(buf + IOC_LENGTH, 0x38); /* also when it fails (0x140020e40) */
            if (failed(cqe)) {
                answer(reply, cqe ? mapped(cqe->status) : SRB_BUS_RESET);
                return;
            }
            /* as stornvme (0x140020dc4): GroupId is the namespace's NVM set */
            wr32(buf + 0x24, 0x1d);
            wr32(buf + 0x28, ns ? ns->nvmsetid : 0);
            wr32(buf + 0x30, data[5]);
            copy(buf + 0x34, data + 0x30, 16);
            copy(buf + 0x44, data + 0x40, 16);
            answer(reply, ANS_SRB_SUCCESS);
            return;

        case P_SETTEMPT:
            answer(reply, !cqe ? SRB_BUS_RESET
                          : ans_nvme_ok(cqe->status) ? ANS_SRB_SUCCESS : mapped(cqe->status));
            return;

        case P_FW_INFO:
            if (failed(cqe)) {
                wr32(buf + IOC_RETURNCODE, RC_ERROR);
                answer(reply, cqe ? mapped(cqe->status) : ANS_SRB_ERROR);
                return;
            }
            firmware_info(ctrl, buf, data, reply);
            return;

        case P_FW_DOWNLOAD:
            if (!cqe) {
                wr32(buf + IOC_RETURNCODE, RC_CONTROLLER_ERROR);
                answer(reply, ANS_SRB_ERROR);
            } else if (ans_nvme_ok(cqe->status)) {
                wr32(buf + IOC_RETURNCODE, RC_SUCCESS);
                answer(reply, ANS_SRB_SUCCESS);
            } else {
                uint32_t sc = (uint32_t)cqe->status & 0xff;
                wr32(buf + IOC_RETURNCODE,
                     sc == 0x06 ? RC_INVALID_SLOT : sc == 0x07 ? RC_INVALID_IMAGE
                                                               : RC_CONTROLLER_ERROR);
                answer(reply, mapped(cqe->status));
            }
            return;

        case P_FW_ACTIVATE:
        case P_FW_ACTIVATE_RETRY:
            if (!cqe) {
                wr32(buf + IOC_RETURNCODE, RC_CONTROLLER_ERROR);
                answer(reply, ANS_SRB_ERROR);
                return;
            }
            firmware_activated(ctrl, cqe, buf, reply);
            return;

        case P_COMMAND:
            if (!cqe) {
                answer(reply, ANS_SRB_ERROR); /* ReturnStatus stays 0 */
                return;
            }
            wr32(buf + PC_FIXED, cqe->result);
            wr32(buf + PC_FIXED2, cqe->result1);
            if (ans_nvme_ok(cqe->status)) {
                /* the part from the device; with data both ways it went to the device too */
                if (rd32(buf + PC_FROMLEN))
                    copy(buf + reply->cmd.buf_offset, data, reply->cmd.bytes);
                wr32(buf + PC_RETURN, PS_SUCCESS); /* 64 bits in stornvme (0x20938): */
                wr32(buf + PC_ERRORCODE, 0);       /* the error code too */
                answer(reply, ANS_SRB_SUCCESS);
                return;
            }
            wr32(buf + PC_RETURN, PS_ERROR);
            /* dword 3 bits 31:16, the phase tag in bit 0, as stornvme */
            wr32(buf + PC_ERRORCODE, ((uint32_t)cqe->status << 1) | (cqe->phase & 1u));
            if (rd32(buf + PC_ERRLEN)) { /* the error information log, 64 bytes */
                command(reply, P_COMMAND_ERRLOG, OP_GET_LOG_PAGE, 0xffffffffu,
                        0x01 | (0x0fu << 16), 0, 64, rd32(buf + PC_ERROFF), false);
                reply->io_queue = false;
                return;
            }
            answer(reply, ANS_SRB_SUCCESS);
            return;

        case P_COMMAND_ERRLOG:
            if (!failed(cqe))
                copy(buf + reply->cmd.buf_offset, data, min32(rd32(buf + PC_ERRLEN), 64));
            answer(reply, ANS_SRB_SUCCESS);
            return;

        default:
            answer(reply, ANS_SRB_ERROR);
            return;
    }
}
