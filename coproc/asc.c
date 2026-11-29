/* SPDX-License-Identifier: MIT */
/*
 * Taken from m1n1 v1.9.9 (809541515659) src/asc.c; see LICENSE.m1n1.
 * Changed for SiliconNT: no device tree, registers through the environment, receive
 * and send rings. What m1n1 does: SiliconNT findings/0072.
 */

#include "asc.h"
#include "coproc_util.h"

#define ASC_CPU_CONTROL       0x44
#define ASC_CPU_CONTROL_START 0x10

#define ASC_MBOX_CONTROL_FULL  BIT(16)
#define ASC_MBOX_CONTROL_EMPTY BIT(17)

/* The mailbox registers, from the start of the range (mailbox at +0x8000). */
#define ASC_MBOX              0x8000
#define ASC_MBOX_A2I_CONTROL  (ASC_MBOX + 0x110)
#define ASC_MBOX_A2I_SEND0    (ASC_MBOX + 0x800)
#define ASC_MBOX_A2I_SEND1    (ASC_MBOX + 0x808)

#define ASC_MBOX_I2A_CONTROL  (ASC_MBOX + 0x114)
#define ASC_MBOX_I2A_RECV0    (ASC_MBOX + 0x830)
#define ASC_MBOX_I2A_RECV1    (ASC_MBOX + 0x838)

void coproc_asc_init(struct coproc_asc *asc)
{
    asc->rx_head = asc->rx_tail = 0;
    asc->lost = false;
    asc->tx_head = asc->tx_tail = 0;
}

void coproc_asc_cpu_start(struct coproc_asc *asc)
{
    coproc_env_write32(asc->regs, ASC_CPU_CONTROL,
                       coproc_env_read32(asc->regs, ASC_CPU_CONTROL) | ASC_CPU_CONTROL_START);
}

void coproc_asc_cpu_stop(struct coproc_asc *asc)
{
    coproc_env_write32(asc->regs, ASC_CPU_CONTROL,
                       coproc_env_read32(asc->regs, ASC_CPU_CONTROL) & ~ASC_CPU_CONTROL_START);
}

bool coproc_asc_cpu_running(struct coproc_asc *asc)
{
    return (coproc_env_read32(asc->regs, ASC_CPU_CONTROL) & ASC_CPU_CONTROL_START) != 0;
}

static bool asc_can_recv(struct coproc_asc *asc)
{
    return !(coproc_env_read32(asc->regs, ASC_MBOX_I2A_CONTROL) & ASC_MBOX_CONTROL_EMPTY);
}

static bool asc_can_send(struct coproc_asc *asc)
{
    return !(coproc_env_read32(asc->regs, ASC_MBOX_A2I_CONTROL) & ASC_MBOX_CONTROL_FULL);
}

/* Takes one message out of the hardware FIFO. */
static bool asc_fifo_recv(struct coproc_asc *asc, struct asc_message *msg)
{
    if (!asc_can_recv(asc))
        return false;

    msg->msg0 = coproc_env_read64(asc->regs, ASC_MBOX_I2A_RECV0);
    msg->msg1 = (uint32_t)coproc_env_read64(asc->regs, ASC_MBOX_I2A_RECV1);
    coproc_env_rmb(asc->env);
    return true;
}

/*
 * Empties the hardware FIFO into the receive ring. The "message received" line stays
 * high while the FIFO is not empty and the mailbox has no interrupt mask, so the
 * interrupt handler must empty it every time (findings/0072). When the
 * ring is full the message is dropped, counted and logged, and the conversation with
 * the coprocessor fails (rtkit.c). Returns how many were taken out.
 */
uint32_t coproc_asc_drain(struct coproc_asc *asc)
{
    struct asc_message msg;
    uint32_t n = 0;

    while (asc_fifo_recv(asc, &msg)) {
        n++;
        if (asc->rx_tail - asc->rx_head == ASC_RX_RING) {
            asc->lost = true;
            asc->lost_all++;
            coproc_env_log(asc->env, "asc: receive ring full, dropped message %016llx ep 0x%x",
                           (unsigned long long)msg.msg0, msg.msg1);
            continue;
        }
        asc->rx[asc->rx_tail % ASC_RX_RING] = msg;
        asc->rx_tail++;
    }
    return n;
}

/* Empties the hardware FIFO and throws the messages away (nobody is listening). */
uint32_t coproc_asc_discard(struct coproc_asc *asc)
{
    struct asc_message msg;
    uint32_t n = 0;

    while (asc_fifo_recv(asc, &msg)) {
        coproc_env_log(asc->env, "asc: discarded message %016llx ep 0x%x",
                       (unsigned long long)msg.msg0, msg.msg1);
        n++;
    }
    return n;
}

/* Takes the oldest message out of the receive ring. */
bool coproc_asc_recv(struct coproc_asc *asc, struct asc_message *msg)
{
    if (asc->rx_head == asc->rx_tail)
        return false;
    *msg = asc->rx[asc->rx_head % ASC_RX_RING];
    asc->rx_head++;
    return true;
}

static void asc_fifo_send(struct coproc_asc *asc, const struct asc_message *msg)
{
    coproc_env_wmb(asc->env);
    coproc_env_write64(asc->regs, ASC_MBOX_A2I_SEND0, msg->msg0);
    coproc_env_write64(asc->regs, ASC_MBOX_A2I_SEND1, msg->msg1);
}

/* Sends what waits in the send ring, as far as the hardware FIFO takes it. */
void coproc_asc_flush(struct coproc_asc *asc)
{
    while (asc->tx_head != asc->tx_tail && asc_can_send(asc)) {
        asc_fifo_send(asc, &asc->tx[asc->tx_head % ASC_TX_RING]);
        asc->tx_head++;
    }
}

/*
 * Sends a message, in order after any that are still waiting. When the hardware FIFO
 * is full the message waits in the send ring and goes out on a later flush; nothing
 * here spins (m1n1 waited up to 200 ms). Fails only when the send ring is full too;
 * that message is counted as lost and the conversation fails (rtkit.c).
 */
bool coproc_asc_send(struct coproc_asc *asc, const struct asc_message *msg)
{
    coproc_asc_flush(asc);
    if (asc->tx_head == asc->tx_tail && asc_can_send(asc)) {
        asc_fifo_send(asc, msg);
        return true;
    }

    if (asc->tx_tail - asc->tx_head == ASC_TX_RING) {
        asc->lost = true;
        asc->lost_all++;
        coproc_env_log(asc->env,
                       "asc: mailbox full and send ring full, message %016llx ep 0x%x not sent",
                       (unsigned long long)msg->msg0, msg->msg1);
        return false;
    }
    asc->tx[asc->tx_tail % ASC_TX_RING] = *msg;
    asc->tx_tail++;
    return true;
}
