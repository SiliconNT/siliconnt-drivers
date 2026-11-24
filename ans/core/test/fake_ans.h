/* SPDX-License-Identifier: MIT */
/*
 * A fake disk controller for the model test: the coprocessor and its mailbox, the
 * SART, the NVMe controller with its NVMMU, the power state register, and the memory
 * the controller reaches by DMA. It follows what m1n1 and Linux show the real one
 * does, as far as the core depends on it, and it checks every access the core makes.
 * Anything the core does that the real controller would not take, or that the project
 * forbids, is counted as a violation. A command the fake does not implement is answered
 * as a controller answers one it does not know (Invalid Command Opcode), not counted.
 */

#ifndef FAKE_ANS_H
#define FAKE_ANS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Region sizes as the ACPI node gives them on the M4 (findings/0062 conclusion 1). */
#define FAKE_NVME_SIZE 0x60000u
#define FAKE_ASC_SIZE  0x88000u
#define FAKE_SART_SIZE 0xc000u
#define FAKE_PMGR_SIZE 4u

#define FAKE_MAX_BLOCKS 512
#define FAKE_MAX_CMDS   4096
#define FAKE_FIFO       64
#define FAKE_MAX_NS     8     /* namespaces 1..7 */
#define FAKE_WBLOCKS    160   /* blocks written, each kept */
#define FAKE_RANGES     512   /* deallocate ranges kept */

struct fake_msg {
    uint64_t msg0;
    uint32_t msg1;
};

/* Memory the controller can reach, at made-up physical addresses above 2^40. */
struct fake_block {
    uint64_t dva;
    size_t size;
    void *va;
    bool live;
    bool from_env; /* allocated through ans_env_dma_alloc() */
};

/* What the coprocessor is doing. */
enum fake_cp {
    CP_OFF = 0,      /* RUN clear */
    CP_DEAD,         /* RUN set but it will never answer (needs a reset, or told not to) */
    CP_WAIT_WAKE,    /* RUN set, waiting for the wakeup message */
    CP_HELLO_SENT,
    CP_EPMAP_SENT,   /* first endpoint map message sent */
    CP_EPMAP_SENT2,  /* second (last) endpoint map message sent */
    CP_STARTING_EPS, /* map done, endpoints being started */
    CP_WAIT_BUFFERS, /* buffer requests sent */
    CP_WAIT_AP_ON,   /* IOP power "on" reported */
    CP_RUNNING,
    CP_QUIESCED,
    CP_ASLEEP,
    CP_CRASHED,
};

struct fake_cmd_record {
    int queue; /* 0 admin, 1 I/O */
    uint32_t slot;
    uint8_t opcode;
    uint8_t flags;   /* FUSE, PSDT */
    uint32_t nsid;
    uint32_t cdw10, cdw11, cdw12, cdw13;
    uint32_t status; /* what the fake answered */
};

/* A block a write put on the disk. */
struct fake_wblock {
    bool used;
    uint32_t nsid;
    uint64_t lba;
    uint8_t data[4096];
};

struct fake_range {
    uint32_t nsid;
    uint32_t cattr;
    uint32_t blocks;
    uint64_t lba;
};

struct fake {
    /* --- set by the test before the core starts --- */
    uint32_t sart_version;   /* register layout of the SART */
    bool secure_bar;         /* expects 0x1200/0x1208 after the I/O queues (M4) */
    uint8_t mdts;            /* identify controller byte 77 */
    uint64_t nsze;           /* namespace 1 size in blocks */
    uint32_t lbads;          /* log2 of the block size */
    uint32_t nn;             /* namespaces; R47: 3 */
    uint64_t ns_blocks[FAKE_MAX_NS];   /* sizes of namespaces 2.. (1 is nsze); 0 inactive */
    uint16_t ns_metadata[FAKE_MAX_NS]; /* metadata bytes per block of a namespace */
    uint8_t ns_dps[FAKE_MAX_NS];       /* protection type of a namespace */
    uint16_t ns_nvmsetid[FAKE_MAX_NS]; /* identify namespace bytes 100-101 */
    uint16_t ns_endgid[FAKE_MAX_NS];   /* identify namespace bytes 102-103 */
    uint32_t ns_status[FAKE_MAX_NS];   /* identify of this namespace fails with it */
    uint8_t vwc, frmw, lpa;            /* identify controller fields (R47) */
    uint16_t oacs, oncs;
    uint32_t sanicap;
    uint32_t vs;             /* the version register, NVMe offset 8 */
    uint64_t cap;            /* the capabilities register, offset 0 */
    uint32_t rtd3e;          /* identify controller bytes 88-91 */
    uint8_t rab;             /* identify controller byte 72 */
    uint16_t cntlid;         /* identify controller bytes 78-79 */
    uint32_t cs_status;      /* what identify CNS 06h is answered with */
    uint8_t cs_data[16];     /* its first bytes, when that is success */
    uint32_t silent_starts;  /* the next this many starts get no HELLO */
    bool hang_io;            /* no I/O command completes */
    bool nvme_dead;          /* CSTS.CFS: the controller does nothing, until RUN is cleared */
    uint32_t features[256];  /* Get Features answers this; Set Features sets it */
    uint32_t feature_caps[256]; /* Get Features with SEL 3 (capabilities) answers this */
    bool needs_reset;        /* RUN was cleared without a reset since: no HELLO */
    bool silent;             /* the coprocessor never answers */
    bool bad_version;        /* HELLO offers versions the core does not speak */
    bool never_ready;        /* CSTS.RDY never comes */
    bool never_boot_status;  /* 0x1300 never shows the OK value */
    int hang_admin_opcode;   /* admin opcode that never completes, -1 none */
    int hang_feature;        /* feature whose Get/Set Features never completes, -1 none */
    int fail_feature;        /* feature whose Get/Set Features completes with an error */
    bool hang_cs;            /* identify CNS 06h never completes */
    int fail_admin_opcode;   /* admin opcode that completes with an error, -1 none */
    bool hang_reads;         /* reads never complete */
    int fail_read_status;    /* status for reads, 0 success */
    bool no_sleep;           /* never acknowledges going to sleep */
    bool crash_at_boot;      /* crashes right after its buffers are given */
    bool buffer_at_own_addr; /* asks for a buffer at an address of its own */
    uint32_t tcb_stat;       /* value of NVMMU_TCB_STAT */
    uint32_t a2i_capacity;   /* how many messages the host-to-coprocessor FIFO holds */
    bool wedged;             /* stopped while running: never answers again in this boot (R47) */
    bool pmgr_inactive;      /* the power state register does not say "active" */
    bool pmgr_all_ones;      /* the power state register reads as all ones */
    bool extra_messages;     /* sends syslog and ioreport messages that must be acked */
    bool no_ioreport_buffer; /* does not ask for the ioreport buffer while booting */

    /* --- registers --- */
    uint32_t cpu_control;
    struct fake_msg a2i[FAKE_FIFO];
    uint32_t a2i_n;
    uint64_t a2i_send0;
    bool a2i_send0_written;
    struct fake_msg i2a[FAKE_FIFO];
    uint32_t i2a_head, i2a_n;
    bool i2a_recv0_read;
    uint32_t nvme_cc, nvme_csts, nvme_aqa;
    uint64_t nvme_asq, nvme_acq;
    uint32_t linear_sq_ctrl, max_pend, nvmmu_num;
    uint64_t nvmmu_asq_base, nvmmu_iosq_base;
    uint64_t ioq_cmds, ioq_cqes;
    uint32_t sart[FAKE_SART_SIZE / 4];
    uint32_t sart_at_start[FAKE_SART_SIZE / 4];
    uint32_t pmgr;

    /* --- coprocessor --- */
    enum fake_cp cp;
    uint32_t eps_started;
    uint32_t buffers_answered;
    uint64_t crashlog_dva;
    bool crash_now; /* set by a test: crash on the next tick */
    uint32_t acks_expected, acks_seen;

    /* --- NVMe --- */
    bool iocq_made, iosq_made;
    uint64_t iocq_dva, iosq_dva;
    uint32_t cq_tail[2];
    uint32_t cq_phase[2];
    uint32_t cq_head[2];
    int pending[2][64];   /* tags rung and not yet executed, in order; -1 empty */
    uint32_t npending[2];
    uint64_t busy[2];     /* tags handed to the controller and not completed */
    uint32_t last_inval;
    bool irq;             /* a completion was posted since the test last looked */
    uint32_t cq_doorbells[2];
    uint32_t last_doorbell[2];
    bool shutdown_done;   /* CC.SHN was honoured since the last start */
    uint32_t flushes;
    uint32_t fua_writes;
    struct fake_wblock wblocks[FAKE_WBLOCKS];
    struct fake_range ranges[FAKE_RANGES];
    uint32_t nranges;

    /* --- power manager --- */
    int reset_step;
    uint64_t reset_t0;
    uint32_t resets;

    /* --- memory --- */
    struct fake_block blocks[FAKE_MAX_BLOCKS];
    uint32_t nblocks;
    uint64_t next_dva;

    /* --- clock and records --- */
    uint64_t now_us;
    uint32_t violations;
    char first_violation[512];
    struct fake_cmd_record cmds[FAKE_MAX_CMDS];
    uint32_t ncmds;
    uint32_t doorbells;
    uint32_t reg_writes;
    uint32_t run_sets;       /* times the RUN bit went from 0 to 1 */
};

void fake_init(struct fake *f, uint32_t sart_version);
void fake_violation(struct fake *f, const char *fmt, ...);

uint64_t fake_reg_read(struct fake *f, int rgn, uint32_t off, unsigned width);
void fake_reg_write(struct fake *f, int rgn, uint32_t off, unsigned width, uint64_t val);

void fake_tick(struct fake *f);
void fake_post_cqe(struct fake *f, int q, uint32_t tag, uint32_t status);
void fake_post_cqe_result(struct fake *f, int q, uint32_t tag, uint32_t status, uint32_t result);
void fake_advance(struct fake *f, uint32_t usec);

bool fake_mem_alloc(struct fake *f, size_t size, bool from_env, void **va, uint64_t *dva);
void fake_mem_free(struct fake *f, uint64_t dva);
void *fake_mem_at(struct fake *f, uint64_t dva, size_t len);
uint32_t fake_live_env_blocks(const struct fake *f);

bool fake_sart_covers(struct fake *f, uint64_t dva, uint64_t size);
uint32_t fake_sart_entries_in_use(struct fake *f);
bool fake_sart_unchanged_iboot(struct fake *f);

uint8_t fake_disk_byte(uint64_t lba, uint32_t block_size, uint32_t i);
/* What the disk holds now: written data, or else fake_disk_byte() (shifted per namespace). */
uint8_t fake_ns_byte(struct fake *f, uint32_t nsid, uint64_t lba, uint32_t i);
uint32_t fake_count_cmds(struct fake *f, int queue, uint8_t opcode);
const struct fake_cmd_record *fake_last_cmd(struct fake *f, int queue, uint8_t opcode);

#endif
