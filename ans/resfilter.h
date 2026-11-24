/* SPDX-License-Identifier: MIT */
/*
 * Keeps only the interrupts the miniport uses in the device's resource requirements.
 *
 * The ACPI node lists every interrupt of the controller (SiliconNT findings/0092): the
 * controller's line and the mailbox's "message received" first, then the mailbox's other
 * three. Those three are level triggered and stay high whenever the mailbox FIFO they watch
 * is empty, and the mailbox has no mask of its own (Linux drivers/soc/apple/mailbox.c,
 * has_irq_controls = false); Storport connects either all of a device's interrupts or the
 * first one only. So the miniport asks Storport, through
 * HwAdapterControl(ScsiAdapterFilterResourceRequirements), to leave out every interrupt
 * after the first ANS_RES_KEEP_INTERRUPTS: storport.h's way to "remove a requirement".
 * The resources stay in the ACPI node for any other driver.
 *
 * Works on the bytes of an IO_RESOURCE_REQUIREMENTS_LIST (wdm.h), whose layout is written
 * out here so the filter builds without kernel headers and runs in the host test; the
 * miniport checks the offsets against wdm.h when it is built:
 *
 *   list:        u32 ListSize, u32 InterfaceType, u32 BusNumber, u32 SlotNumber,
 *                u32 Reserved[3], u32 AlternativeLists (at 28), then the alternative lists
 *   alternative: u16 Version, u16 Revision, u32 Count, then Count descriptors (at 8)
 *   descriptor:  32 bytes; u8 Option (0), u8 Type (1); the next one follows straight after
 *
 * A descriptor whose Option has IO_RESOURCE_ALTERNATIVE (8) belongs to the one before it.
 * Pure C, no Storport: built into the miniport and the host test (test/host_test.c).
 */
#ifndef ANS_RESFILTER_H
#define ANS_RESFILTER_H

#include "core/ans_env.h"

#define ANS_RES_KEEP_INTERRUPTS 2

#define ANS_RES_HEADER       32u
#define ANS_RES_LIST_HEADER  8u
#define ANS_RES_DESCRIPTOR   32u
#define ANS_RES_TYPE_INTERRUPT 2
#define ANS_RES_ALTERNATIVE  0x08

struct ans_res_result {
    uint32_t lists;      /* alternative lists looked at */
    uint32_t kept;       /* interrupts kept, in all lists */
    uint32_t removed;    /* interrupt descriptors taken out, in all lists */
};

/*
 * Filters the list at buf in place: in every alternative list, keeps the first `keep`
 * interrupts (with their alternatives) and everything that is not an interrupt; moves what
 * follows up over what was taken out, and lowers Count and ListSize. len is the size of the
 * buffer. Returns false, changing nothing, when the list does not fit into len or into its
 * own ListSize.
 */
bool ans_res_filter(void *buf, uint32_t len, uint32_t keep, struct ans_res_result *result);

#endif
