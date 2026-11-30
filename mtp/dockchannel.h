/* SPDX-License-Identifier: MIT */
/*
 * The DockChannel the MTP talks on: "dockchannel-mtp-1" holds the interrupt mask and
 * flags, "-2" the thresholds, "-3" the FIFOs. Registers as Linux uses them (AsahiLinux/linux
 * asahi-wip 201be96df565 drivers/soc/apple/dockchannel.c lines 25-43, 107-185, 285-308;
 * only the registers are taken). This channel's receive interrupt is bit 3 of the mask and
 * flags, its send interrupt bit 2 (the same in Linux's t8112.dtsi and t8132.dtsi).
 *
 * Only the receive interrupt is used: the driver sends little and waits for room.
 */
#ifndef MTP_DOCKCHANNEL_H
#define MTP_DOCKCHANNEL_H

#include "../coproc/coproc_env.h"

struct mtp_dc {
    struct coproc_regs *irq;    /* "dockchannel-mtp-1" */
    struct coproc_regs *config; /* "dockchannel-mtp-2" */
    struct coproc_regs *data;   /* "dockchannel-mtp-3" */
};

/*
 * Interrupt when a byte has come: clears the flag, then unmasks; or masks, then clears the
 * flag, as Linux does for each interrupt of the block (handle_level_irq() masks and acks,
 * kernel/irq/chip.c lines 420-430, 689-692; the ack clears the flag, dockchannel.c lines
 * 285-291). Other bits of the mask are left as they are; the caller holds the interrupt's
 * lock.
 */
void mtp_dc_rx_irq(struct mtp_dc *dc, bool on);

/* For the interrupt handler: whether the receive interrupt is unmasked and flagged. */
bool mtp_dc_rx_fired(struct mtp_dc *dc);

/* Reads what has come, up to room bytes; returns how many. */
size_t mtp_dc_read(struct mtp_dc *dc, uint8_t *buf, size_t room);

/* Writes as much of len bytes (a multiple of 4) as there is room for; returns how many. */
size_t mtp_dc_write(struct mtp_dc *dc, const uint8_t *buf, size_t len);

#endif
