/* SPDX-License-Identifier: MIT */
/*
 * The SCSI layer; see scsi.h. What each command answers, and where stornvme.sys does the
 * same (function and address in stornvme.sys 10.0.26100.9457), is in SiliconNT
 * findings/0092; the tables there are the list. Byte layouts: SPC-4, SBC-3.
 */

#include "scsi.h"

/* Operation codes. */
#define OP_TEST_UNIT_READY     0x00
#define OP_INQUIRY             0x12
#define OP_MODE_SELECT6        0x15
#define OP_MODE_SENSE6         0x1a
#define OP_START_STOP_UNIT     0x1b
#define OP_READ_CAPACITY10     0x25
#define OP_READ10              0x28
#define OP_WRITE10             0x2a
#define OP_VERIFY10            0x2f
#define OP_SYNCHRONIZE_CACHE10 0x35
#define OP_WRITE_BUFFER        0x3b
#define OP_UNMAP               0x42
#define OP_SANITIZE            0x48
#define OP_LOG_SENSE           0x4d
#define OP_MODE_SELECT10       0x55
#define OP_PERSISTENT_RESERVE_IN  0x5e
#define OP_PERSISTENT_RESERVE_OUT 0x5f
#define OP_MODE_SENSE10        0x5a
#define OP_READ16              0x88
#define OP_READ_BUFFER16       0x9b
#define OP_WRITE16             0x8a
#define OP_VERIFY16            0x8f
#define OP_SERVICE_ACTION_IN16 0x9e
#define OP_REPORT_LUNS         0xa0
#define OP_SECURITY_IN         0xa2
#define OP_SECURITY_OUT        0xb5

#define SA_READ_CAPACITY16 0x10

/* Additional sense codes. */
#define ASC_INVALID_OPCODE      0x20
#define ASC_LBA_OUT_OF_RANGE    0x21
#define ASC_INVALID_FIELD_CDB   0x24
#define ASC_LU_NOT_SUPPORTED    0x25

/* NVMe admin and I/O opcodes behind SCSI commands. */
#define NVME_ADMIN_GET_LOG_PAGE   0x02
#define NVME_ADMIN_SET_FEATURES   0x09
#define NVME_ADMIN_GET_FEATURES   0x0a
#define NVME_ADMIN_FW_COMMIT      0x10
#define NVME_ADMIN_FW_DOWNLOAD    0x11
#define NVME_ADMIN_FORMAT_NVM     0x80
#define NVME_ADMIN_SECURITY_SEND  0x81
#define NVME_ADMIN_SECURITY_RECV  0x82
#define NVME_ADMIN_SANITIZE       0x84

#define LOG_HEALTH   0x02
#define FEAT_POWER   0x02
#define FEAT_VWC     0x06
#define FEAT_RESERVATION 0x83 /* what the host's reservation may do */
#define FEAT_SAVE    0x80000000u /* Set Features CDW10 bit 31, SV */
#define HEALTH_BYTES 512

/* The steps of the commands that need the admin queue (struct ans_scsi_admin.step). */
enum step {
    STEP_NONE = 0,
    STEP_MODE_SENSE_LOG,
    STEP_MODE_SENSE_CACHE,
    STEP_MODE_SELECT,
    STEP_LOG_SENSE,
    STEP_FW_DOWNLOAD,
    STEP_FW_COMMIT,
    STEP_FW_COMMIT_RETRY,
    STEP_SANITIZE,
    STEP_SECURITY_IN,
    STEP_SECURITY_OUT,
    STEP_RESERVE_IN, /* PERSISTENT RESERVE IN, REPORT CAPABILITIES */
    STEP_UNIT_POWER, /* START STOP UNIT */
};

#define MAX_TRANSFER_CAP (2u * 1024u * 1024u) /* stornvme: MDTS, at most 2 MiB */

/* ------------------------------------------------------------------------------- */
/* Helpers                                                                           */

static uint32_t be16(const uint8_t *p)
{
    return ((uint32_t)p[0] << 8) | p[1];
}

static uint32_t be24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | be16(p + 1);
}

static uint32_t be32(const uint8_t *p)
{
    return (be16(p) << 16) | be16(p + 2);
}

static uint64_t be64(const uint8_t *p)
{
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

static void put_be16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)v);
}

static void zero(uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        p[i] = 0;
}

/* Copies an identify string into a fixed field, padded with spaces. */
static void put_ascii(uint8_t *field, uint32_t width, const char *s)
{
    uint32_t i = 0;

    for (; s && s[i] && i < width; i++)
        field[i] = (uint8_t)s[i];
    for (; i < width; i++)
        field[i] = ' ';
}

static const char hexdigits[] = "0123456789ABCDEF";

static void put_hex(uint8_t *p, uint64_t v, uint32_t digits)
{
    for (uint32_t i = 0; i < digits; i++)
        p[i] = (uint8_t)hexdigits[(v >> (4 * (digits - 1 - i))) & 0xf];
}

static bool all_zero(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        if (p[i])
            return false;
    return true;
}

static uint32_t min32(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

/* Copies data into the buffer, as much as fits. */
static uint32_t copy_out(uint8_t *buf, uint32_t buf_len, const uint8_t *data, uint32_t len)
{
    uint32_t n = buf ? min32(buf_len, len) : 0;

    for (uint32_t i = 0; i < n; i++)
        buf[i] = data[i];
    return n;
}

void ans_scsi_plain_fail(struct ans_scsi_reply *reply, uint8_t srb_status)
{
    reply->action = ANS_SCSI_COMPLETE;
    reply->srb_status = srb_status;
    reply->status = ANS_SCSI_GOOD;
    reply->sense = false;
}

void ans_scsi_fail(struct ans_scsi_reply *reply, uint8_t srb_status, uint8_t key, uint8_t asc,
                   uint8_t ascq)
{
    reply->action = ANS_SCSI_COMPLETE;
    reply->srb_status = srb_status;
    reply->status = ANS_SCSI_CHECK_CONDITION;
    reply->sense = true;
    reply->sense_key = key;
    reply->asc = asc;
    reply->ascq = ascq;
}

/* stornvme's usual refusal: INVALID REQUEST, ILLEGAL REQUEST and an ASC. */
static void refuse(struct ans_scsi_reply *reply, uint8_t srb_status, uint8_t asc)
{
    ans_scsi_fail(reply, srb_status, ANS_SENSE_ILLEGAL_REQUEST, asc, 0);
}

static void good(struct ans_scsi_reply *reply)
{
    reply->action = ANS_SCSI_COMPLETE;
    reply->srb_status = ANS_SRB_SUCCESS;
    reply->status = ANS_SCSI_GOOD;
    reply->sense = false;
}

static void good_length(struct ans_scsi_reply *reply, uint32_t length)
{
    good(reply);
    reply->set_length = true;
    reply->length = length;
}

/* An admin command to run; data, if any, is the command's own bytes. */
static void admin(struct ans_scsi_reply *reply, enum step step, uint8_t opcode, uint32_t nsid,
                  uint32_t cdw10, uint32_t cdw11, uint32_t bytes)
{
    struct ans_nvme_cmd *c = &reply->admin.cmd;

    reply->action = ANS_SCSI_ADMIN;
    reply->admin.step = step;
    reply->admin.bytes = bytes;
    reply->admin.to_device = false;
    reply->admin.buf_offset = 0;
    c->opcode = opcode;
    c->flags = 0;
    c->nsid = nsid;
    c->prp1 = c->prp2 = 0;
    c->cdw10 = cdw10;
    c->cdw11 = cdw11;
    c->cdw12 = c->cdw13 = c->cdw14 = c->cdw15 = 0;
}

/* Get Log Page: 512 bytes of the health log (stornvme's GLP(02h)). */
static void get_health_log(struct ans_scsi_reply *reply, enum step step)
{
    admin(reply, step, NVME_ADMIN_GET_LOG_PAGE, 0xffffffffu,
          LOG_HEALTH | ((HEALTH_BYTES / 4 - 1) << 16), 0, HEALTH_BYTES);
}

int16_t ans_kelvin_to_celsius(uint16_t kelvin)
{
    if (kelvin == 0)
        return (int16_t)(-32767 - 1); /* 0x8000 */
    return (int16_t)((int32_t)kelvin - 273);
}

/* LOG SENSE's temperature byte from kelvin (stornvme 0x23a90). */
static uint8_t log_celsius(uint32_t k)
{
    if (k == 0xffff)
        return 0xff;
    if (k > 0x20f)
        return 0xfe;
    if (k > 0x111)
        return (uint8_t)(k - 0x111);
    return 0;
}

/* The largest data of one command: MDTS, at most 2 MiB and the miniport's limit. */
static uint32_t max_xfer(const struct ans_scsi_ctrl *ctrl)
{
    uint32_t m = ctrl->info->mdts_bytes ? ctrl->info->mdts_bytes : MAX_TRANSFER_CAP;

    m = min32(m, MAX_TRANSFER_CAP);
    return min32(m, ctrl->max_transfer);
}

static bool vwc(const struct ans_scsi_ctrl *ctrl)
{
    return (ctrl->info->vwc & 1) != 0;
}

/* stornvme 0x140008978: ONCS bit 2, or a limit from identify CNS 06h (DMRL) */
static bool deallocate_supported(const struct ans_scsi_ctrl *ctrl)
{
    return (ctrl->info->oncs & 4) != 0 || ctrl->info->dmrl != 0;
}

/* The most ranges of one dataset management command: DMRL, else the 256 of NVMe. */
static uint32_t most_ranges(const struct ans_scsi_ctrl *ctrl)
{
    return ctrl->info->dmrl ? ctrl->info->dmrl : ANS_MAX_RANGES;
}

/* Whether the namespace can be read and written (stornvme NVMeIsLunValid 0x8c58). */
static bool ns_valid(const struct ans_ns *ns)
{
    return ns->usable;
}

/* ------------------------------------------------------------------------------- */
/* NVMe errors (stornvme NVMeMapError 0xd9a8)                                         */

void ans_scsi_nvme_error(int status, struct ans_scsi_reply *reply)
{
    uint32_t sc = (uint32_t)status & 0xff;
    uint32_t sct = ((uint32_t)status >> 8) & 7;
    uint8_t srb = ANS_SRB_ERROR, q = ANS_SCSI_CHECK_CONDITION, key = 0, asc = 0, ascq = 0;

    reply->action = ANS_SCSI_COMPLETE;
    if (ans_nvme_ok(status)) {
        good(reply);
        return;
    }
    if (sct == 0) {
        switch (sc) {
            case 0x01: case 0x12: case 0x15:
                key = 5; asc = 0x20;
                break;
            case 0x02: case 0x13: case 0x14: case 0x16: case 0x18: case 0x1a: case 0x1e:
                key = 5; asc = 0x24;
                break;
            case 0x03:
                key = 5; asc = 0x23;
                break;
            case 0x04: case 0x81:
                key = 3;
                break;
            case 0x05:
                q = ANS_SCSI_TASK_ABORTED; key = 0xb; asc = 0x0b; ascq = 0x08;
                break;
            case 0x06:
                key = 4; asc = 0x44;
                break;
            case 0x07: case 0x08: case 0x09: case 0x0a:
                q = ANS_SCSI_TASK_ABORTED; key = 0xb;
                break;
            case 0x0b:
                key = 5; asc = 0x20; ascq = 0x09;
                break;
            case 0x0c:
                key = 5; asc = 0x2c;
                break;
            case 0x0d: case 0x0e: case 0x0f: case 0x10: case 0x11:
                key = 5;
                break;
            case 0x19:
                key = 5; asc = 0x2a;
                break;
            case 0x1b:
                q = ANS_SCSI_COMMAND_TERMINATED; key = 0xb;
                break;
            case 0x1c:
                key = 4;
                break;
            case 0x1d: /* sanitize in progress */
                srb = ANS_SRB_OPERATION_IN_PROGRESS; key = 2; asc = 0x04; ascq = 0x04;
                break;
            case 0x23:
                srb = ANS_SRB_ACCESS_DENIED; key = 5; asc = 0x20; ascq = 0x02;
                break;
            case 0x80: /* LBA out of range */
                key = 5; asc = 0x21;
                break;
            case 0x82: /* namespace not ready: becoming ready unless DNR (0xe6f8) */
                key = 2; asc = 0x04; ascq = ((uint32_t)status & 0x4000) ? 0 : 0x01;
                break;
            case 0x83:
                q = ANS_SCSI_RESERVATION_CONFLICT;
                break;
            default:
                q = ANS_SCSI_GOOD;
                break;
        }
    } else if (sct == 1) {
        switch (sc) {
            case 0x01:
                key = 5; asc = 0x26;
                break;
            case 0x0a:
                key = 5; asc = 0x31; ascq = 0x01;
                break;
            case 0x0b: case 0x10: case 0x11: case 0x12: case 0x1a:
                key = 6;
                break;
            case 0x82: /* write to a read-only range */
                key = 7; asc = 0x24;
                break;
            case 0x00: case 0x02: case 0x03: case 0x05: case 0x07: case 0x18: case 0x19:
                key = 5;
                break;
            case 0x06: case 0x08: case 0x09: case 0x0c: case 0x0d: case 0x0e: case 0x0f:
            case 0x13: case 0x14: case 0x15: case 0x16: case 0x1b: case 0x1c: case 0x1e:
            case 0x1f: case 0x20: case 0x21: case 0x22: case 0x80: case 0x81: case 0x83:
                key = 5; asc = 0x24;
                break;
            default:
                q = ANS_SCSI_GOOD;
                break;
        }
    } else if (sct == 2) {
        switch (sc) {
            case 0x80:
                key = 3; asc = 0x03;
                break;
            case 0x81:
                key = 3; asc = 0x11;
                break;
            case 0x82: case 0x83: case 0x84:
                key = 3; asc = 0x10; ascq = (uint8_t)(sc - 0x81);
                break;
            case 0x85:
                key = 0xe; asc = 0x1d;
                break;
            case 0x86:
                key = 7; asc = 0x20; ascq = 0x09;
                break;
            default:
                q = ANS_SCSI_GOOD;
                break;
        }
    } else {
        q = ANS_SCSI_GOOD; /* vendor and unknown types: no sense */
    }

    reply->srb_status = srb;
    reply->status = q;
    reply->sense = q != ANS_SCSI_GOOD; /* a reservation conflict too: 0/00/00 (0xe748) */
    reply->sense_key = key;
    reply->asc = asc;
    reply->ascq = ascq;
}

/* An admin command could not be run, or failed: the answer. */
static bool admin_failed(const struct ans_completion *cqe, struct ans_scsi_reply *reply)
{
    if (!cqe) {
        reply->action = ANS_SCSI_COMPLETE;
        reply->srb_status = ANS_SRB_ERROR;
        reply->status = ANS_SCSI_GOOD;
        reply->sense = false;
        return true;
    }
    if (!ans_nvme_ok(cqe->status)) {
        ans_scsi_nvme_error(cqe->status, reply);
        return true;
    }
    return false;
}

/* ------------------------------------------------------------------------------- */
/* INQUIRY (stornvme ScsiInquiryRequest 0x8fb8)                                       */

/* The unit serial number, as stornvme makes it (0x19fe8). Returns its length. */
static uint32_t serial_string(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns,
                              uint32_t nsid, uint8_t *out)
{
    uint32_t n = 0;

    if (!all_zero(ns->nguid, 16)) {
        for (uint32_t i = 0; i < 16; i++) {
            put_hex(out + n, ns->nguid[i], 2);
            n += 2;
            if ((i & 1) && i != 15)
                out[n++] = '_';
        }
        out[n++] = '.';
        return n; /* 40 */
    }
    if (!all_zero(ns->eui64, 8)) {
        for (uint32_t i = 0; i < 8; i++) {
            put_hex(out + n, ns->eui64[i], 2);
            n += 2;
            if ((i & 1) && i != 7)
                out[n++] = '_';
        }
        out[n++] = '.';
        return n; /* 20 */
    }
    put_ascii(out, 20, ctrl->info->serial);
    n = 20;
    out[n++] = '_';
    put_hex(out + n, nsid, 8);
    n += 8;
    out[n++] = '.';
    return n; /* 30 */
}

/* The last four printable characters of the firmware revision, blanks left out (0x1cb10). */
static void put_revision(uint8_t *field, const char *firmware)
{
    char s[9];
    uint32_t n = 0;

    for (uint32_t i = 0; firmware[i] && i < 8; i++)
        if (firmware[i] > 0x20 && firmware[i] < 0x7f)
            s[n++] = firmware[i];
    s[n] = '\0';
    put_ascii(field, 4, n > 4 ? s + n - 4 : s);
}

static void inquiry(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                    const uint8_t *cdb, uint8_t *buf, uint32_t buf_len,
                    struct ans_scsi_reply *reply)
{
    uint8_t d[0x4c];
    uint32_t need;

    zero(d, sizeof(d));
    if (!(cdb[1] & 1)) {
        if (cdb[2] != 0) {
            refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
            return;
        }
        if (!buf || buf_len == 0) {
            refuse(reply, ANS_SRB_INTERNAL_ERROR, ASC_INVALID_FIELD_CDB);
            return;
        }
        d[0] = 0x00; /* direct-access block device */
        d[2] = 0x06; /* SPC-4 */
        d[3] = 0x12; /* HISUP, response data format 2 */
        d[4] = 0x37;
        d[5] = ns->dps ? 1 : 0; /* PROTECT */
        d[7] = 0x02;            /* CmdQue */
        put_ascii(d + 8, 8, "NVMe");
        put_ascii(d + 16, 16, ctrl->info->model);
        put_revision(d + 32, ctrl->info->firmware);
        if (ctrl->info->oacs & 1)
            put_be16(d + 58, 0xffc0); /* IEEE 1667 */
        copy_out(buf, buf_len, d, 0x3c);
        good(reply);
        if (buf_len >= 0x3c) {
            reply->set_length = true;
            reply->length = 0x3c;
        }
        return;
    }

    if (buf)
        zero(buf, buf_len);
    d[1] = cdb[2];
    switch (cdb[2]) {
        case 0x00:
            d[3] = 6;
            d[4] = 0x00;
            d[5] = 0x80;
            d[6] = 0x83;
            d[7] = 0xb0;
            d[8] = 0xb1;
            d[9] = 0xb2;
            need = 0x0b;
            break;
        case 0x80: {
            uint32_t n = serial_string(ctrl, ns, nsid, d + 4);
            d[3] = (uint8_t)n;
            need = n + 4;
            break;
        }
        case 0x83: {
            /* one designator: UTF-8, association 0, SCSI name string */
            uint32_t n = 0;
            uint8_t *s = d + 8;
            d[4] = 0x03;
            d[5] = 0x08;
            if (!all_zero(ns->nguid, 16)) {
                put_ascii(s, 4, "eui.");
                for (uint32_t i = 0; i < 16; i++)
                    put_hex(s + 4 + 2 * i, ns->nguid[i], 2);
                n = 0x24;
            } else if (!all_zero(ns->eui64, 8)) {
                put_ascii(s, 4, "eui.");
                for (uint32_t i = 0; i < 8; i++)
                    put_hex(s + 4 + 2 * i, ns->eui64[i], 2);
                n = 0x14;
            } else {
                put_hex(s, ctrl->info->vid, 4);
                put_ascii(s + 4, 40, ctrl->info->model);
                put_hex(s + 44, nsid, 4);
                put_ascii(s + 48, 20, ctrl->info->serial);
                n = 0x44;
            }
            d[7] = (uint8_t)n;
            d[3] = (uint8_t)(n + 4);
            need = n + 8;
            break;
        }
        case 0xb0:
        case 0xb1:
        case 0xb2:
            if (!buf || buf_len < (cdb[2] == 0xb0 ? 0x40u : 8u)) {
                refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
                return;
            }
            if (cdb[2] == 0xb0) {
                /* block limits (0x81d8) */
                uint8_t b0[0x40];
                uint32_t bs = ns->block_size ? ns->block_size : 1;
                zero(b0, sizeof(b0));
                b0[1] = 0xb0;
                b0[3] = 0x3c;
                if (ns->nsfeat & 0x10) { /* OPTPERF */
                    put_be16(b0 + 6, (uint32_t)ns->npwg + 1);
                    put_be32(b0 + 12, (uint32_t)ns->nows + 1);
                }
                put_be32(b0 + 8, max_xfer(ctrl) / bs);
                if (deallocate_supported(ctrl)) {
                    uint64_t lbas = ctrl->info->dmsl ? ctrl->info->dmsl : (64ull << 30) / bs;
                    put_be32(b0 + 20, lbas > 0xffffffffull ? 0xffffffffu : (uint32_t)lbas);
                    put_be32(b0 + 24, most_ranges(ctrl));
                    if (ns->nsfeat & 0x10) {
                        put_be32(b0 + 28, (uint32_t)ns->npdg + 1);
                        put_be32(b0 + 32, 0x80000000u | ((uint32_t)ns->npda + 1));
                    }
                }
                copy_out(buf, buf_len, b0, sizeof(b0));
                good(reply); /* stornvme leaves the transfer length */
                return;
            }
            if (cdb[2] == 0xb1) {
                static const uint8_t b1[8] = {0x00, 0xb1, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00};
                copy_out(buf, buf_len, b1, sizeof(b1));
                good(reply);
                return;
            }
            /* logical block provisioning (0x19b88) */
            d[3] = 4;
            if (deallocate_supported(ctrl))
                d[5] = 0x80; /* LBPU */
            d[6] = (ns->nsfeat & 1) ? 2 : deallocate_supported(ctrl) ? 1 : 0;
            copy_out(buf, buf_len, d, 8);
            good_length(reply, 8);
            return;
        default:
            refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
            return;
    }
    if (!buf || buf_len < need) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    copy_out(buf, buf_len, d, need);
    good_length(reply, need);
}

/* ------------------------------------------------------------------------------- */
/* READ CAPACITY (0x9488), REPORT LUNS (0x22cb8)                                     */

static void read_capacity(const struct ans_ns *ns, const uint8_t *cdb, uint32_t cdb_len,
                          uint8_t *buf, uint32_t buf_len, struct ans_scsi_reply *reply)
{
    bool sixteen = cdb_len == 16 && cdb[0] == OP_SERVICE_ACTION_IN16;
    uint64_t last = ns_valid(ns) ? ns->blocks - 1 : 0;
    uint8_t d[32];

    if (!buf || buf_len < 8 || (cdb_len == 16 && buf_len < 12)) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    if (sixteen && (cdb[1] & 0x1f) != SA_READ_CAPACITY16) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_OPCODE);
        return;
    }
    zero(d, sizeof(d));
    if (!sixteen) {
        put_be32(d, last >= 0xffffffffull ? 0xffffffffu : (uint32_t)last);
        put_be32(d + 4, ns->block_size);
        copy_out(buf, buf_len, d, 8);
        good_length(reply, 8);
        return;
    }
    put_be64(d, last);
    put_be32(d + 8, ns->block_size);
    /* logical blocks per physical block: from the preferred write granularity, if any */
    uint64_t g = (ns->nsfeat & 0x10) ? ((uint64_t)ns->npwg + 1) * ns->block_size : 0;
    uint8_t exponent = 0;
    if (g == 0) {
        exponent = ns->block_size == 512 ? 3 : 0;
    } else {
        uint64_t p = 1, q; /* g < 2^49: ends */
        while (p < g)
            p <<= 1;
        q = ns->block_size ? p / ns->block_size : 0;
        while (q > 1) {
            q >>= 1;
            exponent++;
        }
    }
    d[13] = exponent & 0xf;
    d[14] = (ns->nsfeat & 1) ? 0x80 : 0; /* LBPME; LBPRZ never */
    copy_out(buf, buf_len, d, 32);
    good_length(reply, buf_len >= 32 ? 32 : buf_len >= 16 ? 16 : 12);
}

/*
 * As stornvme lays it out (0x22cb8): one entry for every namespace number up to the highest
 * that is a LUN, each at its number's place; the places of numbers that are not LUNs, and
 * bytes 4-7 of the header, keep what the caller had there.
 */
static void report_luns(const struct ans_scsi_ctrl *ctrl, uint8_t *buf, uint32_t buf_len,
                        struct ans_scsi_reply *reply)
{
    uint32_t list = ctrl->nluns ? 8 * ((uint32_t)ctrl->luns[ctrl->nluns - 1] + 1) : 0;

    if (!buf || buf_len < 8 + list) {
        /* the list length only: Storport asks again with a bigger buffer */
        ans_scsi_plain_fail(reply, ANS_SRB_DATA_OVERRUN);
        if (buf && buf_len >= 4)
            put_be32(buf, list);
        return;
    }
    /* bytes 4-7 and the places of numbers that are not LUNs are left as they are */
    put_be32(buf, list);
    for (uint32_t i = 0; i < ctrl->nluns; i++) {
        uint8_t lun = ctrl->luns[i];
        uint8_t *e = buf + 8 + 8 * (uint32_t)lun;

        if (ctrl->state && (ctrl->state->hidden[lun / 8] >> (lun % 8) & 1))
            continue; /* not active (0x1e460); it still answers everything else */
        zero(e, 8);
        e[1] = lun; /* peripheral: 00 LL */
    }
    good(reply); /* the transfer length stays */
}

/* ------------------------------------------------------------------------------- */
/* MODE SENSE (0x9100), MODE SELECT (0x22798)                                         */

static uint32_t mode_header(const uint8_t *cdb)
{
    return (cdb[0] == OP_MODE_SENSE10 || cdb[0] == OP_MODE_SELECT10) ? 8u : 4u;
}

static void mode_sense(const uint8_t *cdb, uint8_t *buf, uint32_t buf_len,
                       struct ans_scsi_reply *reply)
{
    uint32_t head = mode_header(cdb);
    uint8_t page = cdb[2] & 0x3f;

    if (cdb[2] >= 0x40 || !buf || buf_len < head || (page != 0x08 && page != 0x3f)) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    if (buf_len - head < 12) {
        refuse(reply, ANS_SRB_DATA_OVERRUN, ASC_INVALID_FIELD_CDB);
        return;
    }
    get_health_log(reply, STEP_MODE_SENSE_LOG);
}

/* The mode data, from the health log; WCE comes later. */
static void mode_sense_fill(const uint8_t *cdb, uint8_t *buf, uint32_t buf_len,
                            const uint8_t *health)
{
    uint32_t head = mode_header(cdb);
    uint8_t dev = 0x10 | ((health[0] & 0x08) ? 0x80 : 0); /* DPOFUA; WP: read-only media */

    zero(buf, buf_len);
    if (head == 4) {
        buf[0] = buf_len >= 0x18 ? 0x17 : 0x0f;
        buf[2] = dev;
    } else {
        buf[1] = buf_len >= 0x1c ? 0x1a : 0x12;
        buf[3] = dev;
    }
    buf[head] = 0x08;      /* caching page */
    buf[head + 1] = 0x0a;
}

static uint32_t mode_sense_length(const uint8_t *cdb, uint32_t buf_len)
{
    uint32_t head = mode_header(cdb);

    return buf_len >= head + 20 ? head + 20 : head + 12;
}

static void mode_select(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb, uint8_t *buf,
                        uint32_t buf_len, struct ans_scsi_reply *reply)
{
    uint32_t head = mode_header(cdb);
    uint32_t bdl, at, left;

    if (!(cdb[1] & 0x10) || !buf || buf_len < head) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    bdl = head == 4 ? buf[3] : be16(buf + 6);
    at = head + bdl;
    left = buf_len > at ? buf_len - at : 0;
    if (left < 12 || (buf[at] & 0x3f) != 0x08 || buf[at + 1] != 0x0a || !vwc(ctrl)) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    /*
     * Kept when the command is built, whatever comes of it, as stornvme (0x22884): set
     * again at each later start when the controller cannot save it.
     */
    if (ctrl->state) {
        ctrl->state->wce_set = true;
        ctrl->state->wce_on = ((buf[at + 2] >> 2) & 1) != 0;
    }
    /* SV as stornvme sets it: when the controller said the feature can be saved */
    admin(reply, STEP_MODE_SELECT, NVME_ADMIN_SET_FEATURES, 0,
          FEAT_VWC | (ctrl->info->wc_saveable ? FEAT_SAVE : 0), (buf[at + 2] >> 2) & 1, 0);
}

/* ------------------------------------------------------------------------------- */
/* LOG SENSE (0x226e0)                                                               */

static void log_sense(uint8_t *buf, const uint8_t *cdb, uint32_t buf_len,
                      struct ans_scsi_reply *reply)
{
    uint8_t page = cdb[2] & 0x3f;
    uint32_t min_len = page == 0x00 ? 7 : page == 0x0d ? 10 : 12;

    if ((cdb[1] & 1) || (cdb[2] >> 6) != 1 || cdb[3] != 0 ||
        (page != 0x00 && page != 0x0d && page != 0x2f) || !buf || buf_len < min_len) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    zero(buf, buf_len);
    if (page == 0x00) {
        static const uint8_t p0[7] = {0x00, 0x00, 0x00, 0x03, 0x00, 0x0d, 0x2f};
        copy_out(buf, buf_len, p0, sizeof(p0));
        good(reply); /* stornvme leaves the transfer length */
        return;
    }
    get_health_log(reply, STEP_LOG_SENSE);
}

static void log_sense_fill(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb, uint8_t *buf,
                           uint32_t buf_len, const uint8_t *health)
{
    uint8_t t = log_celsius((uint32_t)health[1] | ((uint32_t)health[2] << 8));

    if ((cdb[2] & 0x3f) == 0x0d) {
        uint8_t p[16] = {0x0d, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00,
                         0x00, 0x01, 0x03, 0x02, 0x00, 0x00};
        p[9] = t;
        p[15] = log_celsius(ctrl->temp_threshold);
        copy_out(buf, buf_len, p, buf_len >= 16 ? 16 : 10);
    } else {
        uint8_t p[12] = {0x2f, 0x00, 0x00, 0x08, 0x00, 0x00, 0x23, 0x04, 0x00, 0x00, 0x00, 0x00};
        p[10] = t;
        copy_out(buf, buf_len, p, sizeof(p));
    }
}

/* ------------------------------------------------------------------------------- */
/* WRITE BUFFER (0x23260): firmware download and commit                              */

static uint32_t fw_granularity(const struct ans_info *info)
{
    if (info->fwug == 0xff)
        return 4;
    return (uint32_t)info->fwug * 4096u; /* 0: no rule */
}

static uint8_t fw_commit_action(const struct ans_info *info)
{
    return (info->frmw & 0x10) ? 3 : 1; /* activate at once if it can, else at the reset */
}

static void write_buffer(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb, uint32_t buf_len,
                         struct ans_scsi_reply *reply)
{
    uint8_t mode = cdb[1] & 0x1f;
    const struct ans_info *info = ctrl->info;

    if (mode == 0x0e) {
        uint32_t offset = be24(cdb + 3), length = be24(cdb + 6);
        uint32_t gran = fw_granularity(info);

        /*
         * length 0 is sent as stornvme sends it: NUMD FFFFFFFFh. The length is not held
         * against the request's (stornvme 0x140020558): the controller takes what the request
         * has, then whatever the bounce buffer holds (user's decisions, findings/0092).
         */
        (void)buf_len;
        if ((offset & 3) || (length & 3)) {
            refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
            return;
        }
        if (length > max_xfer(ctrl) || (gran && length % gran)) {
            refuse(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH, ASC_INVALID_FIELD_CDB);
            return;
        }
        admin(reply, STEP_FW_DOWNLOAD, NVME_ADMIN_FW_DOWNLOAD, 0, length / 4 - 1, offset / 4,
              length);
        reply->admin.to_device = true;
        return;
    }
    if (mode == 0x0f) {
        if (cdb[2] > ((info->frmw >> 1) & 7)) {
            refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
            return;
        }
        admin(reply, STEP_FW_COMMIT, NVME_ADMIN_FW_COMMIT, 0,
              (cdb[2] & 7) | ((uint32_t)fw_commit_action(info) << 3), 0, 0);
        return;
    }
    refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
}

/* How a firmware commit ended (0x202b0): may need the controller reset to take effect. */
static void fw_commit_done(const struct ans_info *info, const uint8_t *cdb,
                           const struct ans_completion *cqe, struct ans_scsi_reply *reply)
{
    uint32_t sc = (uint32_t)cqe->status & 0xff, sct = ((uint32_t)cqe->status >> 8) & 7;
    uint32_t ca = (reply->admin.cmd.cdw10 >> 3) & 7;

    if (ans_nvme_ok(cqe->status)) {
        good(reply);
        reply->reset_controller = ca != 3;
        return;
    }
    if (sct == 1 && sc == 0x0b) { /* firmware activation requires a conventional reset */
        good(reply);
        return;
    }
    if (sct == 1 && (sc == 0x10 || sc == 0x11)) { /* requires a subsystem or controller reset */
        good(reply);
        /* a subsystem reset needs CAP.NSSRS: without it there is none (0x17098) */
        reply->reset_controller = sc == 0x11 || ((info->cap >> 36) & 1) != 0;
        return;
    }
    if (sct == 1 && sc != 0x07 && ca == 3 && reply->admin.step == STEP_FW_COMMIT) {
        /* not at once: try again, to be activated at the next reset */
        admin(reply, STEP_FW_COMMIT_RETRY, NVME_ADMIN_FW_COMMIT, 0, (cdb[2] & 7) | (1u << 3),
              0, 0);
        return;
    }
    ans_scsi_plain_fail(reply, ANS_SRB_ERROR);
}

/* ------------------------------------------------------------------------------- */
/* SANITIZE (0x22dd0), SECURITY PROTOCOL IN/OUT (0x22ff0, 0x23128)                    */

static void sanitize(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                     const uint8_t *cdb, struct ans_scsi_reply *reply)
{
    const struct ans_info *info = ctrl->info;
    uint8_t sa = cdb[1] & 0x1f;
    uint32_t ause = (cdb[1] >> 5) & 1;
    bool crypto = sa == 3;

    if ((cdb[1] & 0x80) || (sa != 2 && sa != 3)) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    /* SANICAP: bit 0 crypto erase, bit 1 block erase */
    if ((!crypto && (info->sanicap & 2)) || (crypto && (info->sanicap & 1))) {
        admin(reply, STEP_SANITIZE, NVME_ADMIN_SANITIZE, 0, (crypto ? 4u : 2u) | (ause << 3),
              0, 0);
        return;
    }
    /* else Format NVM with secure erase, when it would not reach other namespaces */
    if ((info->oacs & 2) && (info->nn == 1 || !(info->fna & 2)) && (!crypto || (info->fna & 4))) {
        admin(reply, STEP_SANITIZE, NVME_ADMIN_FORMAT_NVM, (info->fna & 2) ? 0xffffffffu : nsid,
              (ns->lbaf & 0xf) | ((uint32_t)(crypto ? 2 : 1) << 9), 0, 0);
        return;
    }
    refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
}

static void security(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb, uint32_t buf_len,
                     struct ans_scsi_reply *reply)
{
    bool in = cdb[0] == OP_SECURITY_IN;
    uint32_t len = be32(cdb + 6);

    if (!(ctrl->info->oacs & 1)) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    if (cdb[4] & 0x80) /* INC_512, in 32 bits as stornvme computes it */
        len <<= 9;
    /* a buffer shorter than the length, either way: 06h (stornvme 0x140022ff0, 0x140023128) */
    if (len > buf_len) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    admin(reply, in ? STEP_SECURITY_IN : STEP_SECURITY_OUT,
          in ? NVME_ADMIN_SECURITY_RECV : NVME_ADMIN_SECURITY_SEND, 0,
          ((uint32_t)cdb[1] << 24) | (be16(cdb + 2) << 8), len, len);
    reply->admin.to_device = !in;
}

/* ------------------------------------------------------------------------------- */
/* START STOP UNIT (0xa1e0), PERSISTENT RESERVE IN/OUT (0x22920, 0x22a40), READ BUFFER(16) */

/*
 * The unit is the controller: its power state is set with the last LUN's STOP and the next
 * START. Only IMMED and START are looked at.
 */
static void start_stop(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb,
                       struct ans_scsi_reply *reply)
{
    struct ans_scsi_state *st = ctrl->state;

    if (cdb[1] & 1) { /* IMMED, as the class driver's power-down STOP has it */
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    if (cdb[4] & 1) {
        if (!st || st->unit_started) {
            good(reply);
            return;
        }
        st->unit_started = true;
        st->unit_stops = 0;
        admin(reply, STEP_UNIT_POWER, NVME_ADMIN_SET_FEATURES, 0, FEAT_POWER, 0, 0);
        return;
    }
    if (!st || ++st->unit_stops < ctrl->nluns) {
        good(reply);
        return;
    }
    st->unit_started = false;
    admin(reply, STEP_UNIT_POWER, NVME_ADMIN_SET_FEATURES, 0, FEAT_POWER, ctrl->info->npss, 0);
}

/*
 * REPORT CAPABILITIES is answered without looking at ONCS or RESCAP, from the namespace's
 * RESCAP and Get Features 83h, whatever that answers (0x1ed20); the other service actions
 * need reservations, which no Apple controller has.
 */
static void reserve_in(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                       const uint8_t *cdb, uint8_t *buf, uint32_t buf_len,
                       struct ans_scsi_reply *reply)
{
    uint32_t alloc = be16(cdb + 7);
    uint8_t sa = cdb[1] & 0x1f;

    if (buf_len < alloc) {
        ans_scsi_plain_fail(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (sa == 2) {
        if (alloc < 8 || !buf) {
            ans_scsi_plain_fail(reply, ANS_SRB_INVALID_REQUEST);
            return;
        }
        admin(reply, STEP_RESERVE_IN, NVME_ADMIN_GET_FEATURES, nsid, FEAT_RESERVATION, 0, 0);
        return;
    }
    (void)ns;
    if ((ctrl->info->oncs & 0x20) && sa != 0 && sa != 1 && sa != 3)
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
    else
        ans_scsi_plain_fail(reply, ANS_SRB_INVALID_REQUEST); /* no reservations here */
}

static void reserve_in_done(const struct ans_ns *ns, uint8_t *buf, uint32_t buf_len,
                            const struct ans_completion *cqe, struct ans_scsi_reply *reply)
{
    uint8_t rescap = ns ? ns->rescap : 0;

    if (!cqe) {
        ans_scsi_plain_fail(reply, ANS_SRB_ERROR);
        return;
    }
    if (!ans_nvme_ok(cqe->status)) {
        /* what the error made of the request stays; the status is set to success over it */
        ans_scsi_nvme_error(cqe->status, reply);
        reply->srb_status = ANS_SRB_SUCCESS;
        reply->plain_success = true;
    } else {
        good(reply);
    }
    if (!buf || buf_len < 6)
        return;
    buf[0] = 0x00;
    buf[1] = 0x08;
    buf[2] = (uint8_t)((buf[2] & 0x62) | 0x04 | (rescap & 1));
    buf[3] = (uint8_t)((buf[3] & 0x0e) | 0x80 | (cqe->result & 1));
    buf[4] = (uint8_t)((buf[4] & 0x15) | ((rescap >> 1 & 1) << 1) | ((rescap >> 2 & 1) << 3) |
                       ((rescap >> 3 & 1) << 5) | ((rescap >> 4 & 1) << 6) |
                       ((rescap >> 5 & 1) << 7));
    buf[5] = (uint8_t)((buf[5] & 0xfe) | (rescap >> 6 & 1));
}

static void reserve_out(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns,
                        const uint8_t *cdb, const uint8_t *buf, uint32_t buf_len,
                        struct ans_scsi_reply *reply)
{
    uint8_t type = cdb[2] & 0x0f, sa = cdb[1] & 0x1f;
    bool known_type = type == 1 || type == 3 || (type >= 5 && type <= 8);

    (void)buf;
    (void)buf_len;
    if (!known_type && (sa == 1 || sa == 2 || sa == 4 || sa == 5)) {
        ans_scsi_plain_fail(reply, ANS_SRB_INVALID_REQUEST);
        return;
    }
    if (!(ctrl->info->oncs & 0x20) || !ns || !ns->rescap) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    /* reservations, which no Apple controller has */
    refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
}

/* Telemetry (mode 1Ch) only, with the log pages this controller does not have (LPA bit 3). */
static void read_buffer16(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb,
                          const uint8_t *buf, uint32_t buf_len, struct ans_scsi_reply *reply)
{
    if ((cdb[1] & 0x1f) == 0x1c && cdb[14] == 0 && (!buf || buf_len < 0x30)) {
        ans_scsi_plain_fail(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        return;
    }
    (void)ctrl;
    ans_scsi_plain_fail(reply, ANS_SRB_INVALID_REQUEST);
}

/* ------------------------------------------------------------------------------- */
/* READ, WRITE (0x97a0), UNMAP (0xaee0)                                              */

/*
 * stornvme's checks (0x97a0), no others: the CDB's length, its TRANSFER LENGTH and whether
 * the SRB's direction is the opcode's are not looked at (user's decision, findings/0092).
 */
static void read_write(const struct ans_ns *ns, const uint8_t *cdb, uint32_t cdb_len,
                       uint32_t srb_flags, uint32_t buf_len, struct ans_scsi_reply *reply)
{
    bool write = cdb[0] == OP_WRITE10 || cdb[0] == OP_WRITE16;
    bool sixteen = cdb_len == 16; /* not the opcode */

    if (ns->block_size == 0 || ns->blocks == 0 ||
        !(srb_flags & (ANS_SRB_FLAGS_DATA_IN | ANS_SRB_FLAGS_DATA_OUT)) || buf_len == 0 ||
        (buf_len & (ns->block_size - 1))) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    /* the block count is the transfer length's, as stornvme takes it */
    reply->lba = sixteen ? be64(cdb + 2) : be32(cdb + 2);
    reply->blocks = buf_len / ns->block_size;
    reply->fua = (cdb[1] & 0x08) != 0;
    /*
     * Blocks past the namespace's end are sent too, and the controller answers (80h, which
     * ans_scsi_nvme_error() makes 5/21h), as stornvme does (user's decision, findings/0092).
     */
    if (!ns_valid(ns)) {
        ans_scsi_fail(reply, ANS_SRB_ERROR, ANS_SENSE_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE, 0);
        return;
    }
    reply->action = write ? ANS_SCSI_WRITE : ANS_SCSI_READ;
}

/*
 * As stornvme (sub_14000aee0, findings/0092): every descriptor becomes a range as it is,
 * those of no blocks and those past the namespace's end too (the controller answers);
 * none is sent as well (NR FFh). The limit is DMRL of identify CNS 06h, 256 without it.
 */
static void unmap(const struct ans_scsi_ctrl *ctrl, const uint8_t *cdb, const uint8_t *buf,
                  uint32_t buf_len, struct ans_range *ranges, uint32_t max_ranges,
                  struct ans_scsi_reply *reply)
{
    uint32_t n;

    if (!deallocate_supported(ctrl) || (cdb[1] & 1)) {
        refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_FIELD_CDB);
        return;
    }
    if (!buf || buf_len < 0x18) {
        refuse(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH, ASC_INVALID_FIELD_CDB);
        return;
    }
    n = be16(buf + 2) >> 4;
    /*
     * stornvme reads the descriptors without looking where the parameters end
     * (0x14000b270); so does this (user's decision, findings/0092).
     */
    if (n > most_ranges(ctrl) || n > max_ranges) {
        refuse(reply, ANS_SRB_BAD_SRB_BLOCK_LENGTH, ASC_INVALID_FIELD_CDB);
        return;
    }
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *d = buf + 8 + 16 * i;
        ranges[i].lba = be64(d);
        ranges[i].blocks = be32(d + 8);
    }
    reply->nranges = n;
    reply->action = ANS_SCSI_UNMAP;
}

/* ------------------------------------------------------------------------------- */
/* The two entry points                                                              */

static void reply_init(struct ans_scsi_reply *reply, uint8_t op)
{
    reply->action = ANS_SCSI_COMPLETE;
    reply->opcode = op;
    reply->srb_status = ANS_SRB_SUCCESS;
    reply->status = ANS_SCSI_GOOD;
    reply->sense = false;
    reply->sense_key = reply->asc = reply->ascq = 0;
    reply->plain_success = false;
    reply->set_length = false;
    reply->length = 0;
    reply->lba = 0;
    reply->blocks = 0;
    reply->fua = false;
    reply->nranges = 0;
    reply->admin.step = STEP_NONE;
    reply->admin.bytes = 0;
    reply->admin.to_device = false;
    reply->admin.buf_offset = 0;
    reply->reset_controller = false;
}

/*
 * The CDB as 16 bytes: those after cdb_len read as zero. A handler may look at a field of
 * the longest form of its command (stornvme reads the SRB's 16-byte CDB array as it is).
 */
static const uint8_t *pad_cdb(const uint8_t *cdb, uint32_t cdb_len, uint8_t *padded)
{
    if (cdb_len >= 16)
        return cdb;
    for (uint32_t i = 0; i < 16; i++)
        padded[i] = i < cdb_len ? cdb[i] : 0;
    return padded;
}

void ans_scsi_execute(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns, uint32_t nsid,
                      const uint8_t *cdb, uint32_t cdb_len, uint32_t srb_flags, uint8_t *buf,
                      uint32_t buf_len, struct ans_range *ranges, uint32_t max_ranges,
                      struct ans_scsi_reply *reply)
{
    uint8_t op, padded[16];

    reply_init(reply, cdb && cdb_len ? cdb[0] : 0);
    if (!cdb || cdb_len < 6) {
        refuse(reply, ANS_SRB_NO_DEVICE, ASC_INVALID_OPCODE);
        return;
    }
    cdb = pad_cdb(cdb, cdb_len, padded);
    op = cdb[0];

    /* a LUN without a namespace answers only these */
    if (op != OP_REPORT_LUNS && op != OP_SECURITY_IN && op != OP_SECURITY_OUT &&
        (!ns || ns->block_size == 0)) {
        ans_scsi_fail(reply, ANS_SRB_NO_DEVICE, ANS_SENSE_ILLEGAL_REQUEST, ASC_LU_NOT_SUPPORTED,
                      0);
        return;
    }

    switch (op) {
        case OP_TEST_UNIT_READY:
        case OP_VERIFY10:
        case OP_VERIFY16:
            good(reply);
            return;
        case OP_START_STOP_UNIT:
            start_stop(ctrl, cdb, reply);
            return;
        case OP_PERSISTENT_RESERVE_IN:
            reserve_in(ctrl, ns, nsid, cdb, buf, buf_len, reply);
            return;
        case OP_PERSISTENT_RESERVE_OUT:
            reserve_out(ctrl, ns, cdb, buf, buf_len, reply);
            return;
        case OP_READ_BUFFER16:
            read_buffer16(ctrl, cdb, buf, buf_len, reply);
            return;
        case OP_INQUIRY:
            inquiry(ctrl, ns, nsid, cdb, buf, buf_len, reply);
            return;
        case OP_READ_CAPACITY10:
        case OP_SERVICE_ACTION_IN16:
            read_capacity(ns, cdb, cdb_len, buf, buf_len, reply);
            return;
        case OP_READ10:
        case OP_READ16:
        case OP_WRITE10:
        case OP_WRITE16:
            read_write(ns, cdb, cdb_len, srb_flags, buf_len, reply);
            return;
        case OP_SYNCHRONIZE_CACHE10:
            if (vwc(ctrl))
                reply->action = ANS_SCSI_FLUSH;
            return;
        case OP_UNMAP:
            unmap(ctrl, cdb, buf, buf_len, ranges, max_ranges, reply);
            return;
        case OP_MODE_SENSE6:
        case OP_MODE_SENSE10:
            mode_sense(cdb, buf, buf_len, reply);
            return;
        case OP_MODE_SELECT6:
        case OP_MODE_SELECT10:
            mode_select(ctrl, cdb, buf, buf_len, reply);
            return;
        case OP_LOG_SENSE:
            log_sense(buf, cdb, buf_len, reply);
            return;
        case OP_WRITE_BUFFER:
            write_buffer(ctrl, cdb, buf_len, reply);
            return;
        case OP_SANITIZE:
            sanitize(ctrl, ns, nsid, cdb, reply);
            return;
        case OP_SECURITY_IN:
        case OP_SECURITY_OUT:
            security(ctrl, cdb, buf_len, reply);
            return;
        case OP_REPORT_LUNS:
            report_luns(ctrl, buf, buf_len, reply);
            return;
        default:
            refuse(reply, ANS_SRB_INVALID_REQUEST, ASC_INVALID_OPCODE);
            return;
    }
}

void ans_scsi_admin_done(const struct ans_scsi_ctrl *ctrl, const struct ans_ns *ns,
                         uint32_t nsid, const uint8_t *cdb, uint32_t cdb_len, uint8_t *buf,
                         uint32_t buf_len, const struct ans_completion *cqe,
                         const uint8_t *data, struct ans_scsi_reply *reply)
{
    uint8_t padded[16];

    (void)nsid;
    if (!cdb || cdb_len == 0) {
        reply->action = ANS_SCSI_COMPLETE;
        reply->srb_status = ANS_SRB_ERROR;
        return;
    }
    cdb = pad_cdb(cdb, cdb_len, padded);

    switch (reply->admin.step) {
        case STEP_MODE_SENSE_LOG:
            if (admin_failed(cqe, reply))
                return;
            mode_sense_fill(cdb, buf, buf_len, data);
            if (vwc(ctrl)) {
                admin(reply, STEP_MODE_SENSE_CACHE, NVME_ADMIN_GET_FEATURES, 0, FEAT_VWC, 0, 0);
                return;
            }
            good_length(reply, mode_sense_length(cdb, buf_len));
            return;
        case STEP_MODE_SENSE_CACHE:
            if (admin_failed(cqe, reply))
                return;
            if (cqe->result & 1)
                buf[mode_header(cdb) + 2] |= 0x04; /* WCE */
            good_length(reply, mode_sense_length(cdb, buf_len));
            return;
        case STEP_LOG_SENSE:
            if (admin_failed(cqe, reply))
                return;
            log_sense_fill(ctrl, cdb, buf, buf_len, data);
            good(reply);
            return;
        case STEP_SECURITY_IN:
            if (admin_failed(cqe, reply))
                return;
            copy_out(buf, buf_len, data, reply->admin.bytes);
            good(reply); /* the transfer length stays */
            return;
        case STEP_RESERVE_IN:
            reserve_in_done(ns, buf, buf_len, cqe, reply);
            return;
        case STEP_FW_COMMIT:
        case STEP_FW_COMMIT_RETRY:
            if (!cqe) {
                admin_failed(cqe, reply);
                return;
            }
            fw_commit_done(ctrl->info, cdb, cqe, reply);
            return;
        case STEP_SANITIZE:
            if (admin_failed(cqe, reply)) {
                /* Sanitize has a completion of its own (0x1f7b0), Format NVM has not */
                if (reply->admin.cmd.opcode == NVME_ADMIN_SANITIZE)
                    ans_scsi_plain_fail(reply, cqe && ((uint32_t)cqe->status & 0xff) == 0x1d
                                                   ? ANS_SRB_BUSY
                                                   : ANS_SRB_ERROR);
                return;
            }
            good(reply);
            return;
        case STEP_MODE_SELECT:
        case STEP_UNIT_POWER:
        case STEP_FW_DOWNLOAD:
        case STEP_SECURITY_OUT:
        default:
            if (admin_failed(cqe, reply))
                return;
            good(reply);
            return;
    }
}

uint32_t ans_scsi_sense(const struct ans_scsi_reply *reply, uint8_t *sense, uint32_t len)
{
    uint8_t data[18];
    uint32_t n = len < sizeof(data) ? len : (uint32_t)sizeof(data);
    uint32_t i;

    zero(data, sizeof(data));
    data[0] = 0xf0; /* current error, fixed format, as stornvme */
    data[2] = reply->sense_key;
    data[7] = sizeof(data) - 8;
    data[12] = reply->asc;
    data[13] = reply->ascq;
    for (i = 0; i < n; i++)
        sense[i] = data[i];
    for (; i < len; i++)
        sense[i] = 0;
    return n;
}
