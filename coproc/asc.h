/* SPDX-License-Identifier: MIT */
/*
 * Taken from m1n1 v1.9.9 (809541515659) src/asc.h; see LICENSE.m1n1.
 * Changed for SiliconNT: no device tree, registers through the environment, receive
 * and send rings. What m1n1 does: SiliconNT findings/0072.
 */

#ifndef COPROC_ASC_H
#define COPROC_ASC_H

#include "coproc_env.h"

struct asc_message {
    uint64_t msg0;
    uint32_t msg1;
};

/* Sizes of the rings; powers of two. */
#define ASC_RX_RING 64
#define ASC_TX_RING 16

/*
 * A coprocessor's control register and mailbox, the register range regs: control at +0,
 * mailbox at +0x8000. Messages from the coprocessor are moved from the hardware FIFO into
 * rx by coproc_asc_drain() (in the interrupt handler) and handled later. Messages to the
 * coprocessor that find the hardware FIFO full wait in tx. head is where the next message
 * is taken, tail where the next one is put; both only grow, and the index is the value
 * modulo the ring size.
 */
struct coproc_asc {
    struct coproc_env *env;
    struct coproc_regs *regs;
    struct asc_message rx[ASC_RX_RING];
    uint32_t rx_head, rx_tail;
    bool lost;         /* a message was dropped (rx full) or not sent (tx full) since init */
    uint32_t lost_all; /* messages dropped or not sent, ever; never reset */
    struct asc_message tx[ASC_TX_RING];
    uint32_t tx_head, tx_tail;
};

/* Empties both rings. */
void coproc_asc_init(struct coproc_asc *asc);

void coproc_asc_cpu_start(struct coproc_asc *asc);
void coproc_asc_cpu_stop(struct coproc_asc *asc);
bool coproc_asc_cpu_running(struct coproc_asc *asc);

uint32_t coproc_asc_drain(struct coproc_asc *asc);
uint32_t coproc_asc_discard(struct coproc_asc *asc);
bool coproc_asc_recv(struct coproc_asc *asc, struct asc_message *msg);

bool coproc_asc_send(struct coproc_asc *asc, const struct asc_message *msg);
void coproc_asc_flush(struct coproc_asc *asc);

#endif
