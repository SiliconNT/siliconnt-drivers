/* SPDX-License-Identifier: MIT */
/*
 * Keeps only the interrupts the miniport uses in the device's resource requirements.
 *
 * The ACPI node lists every interrupt line of the controller, in the order of the device
 * tree: the controller's own, the mailbox's "message received", and the mailbox's other
 * lines, which stay high whenever the FIFO they watch is empty, with no mask in the
 * mailbox (findings/0072, findings/0086). Storport connects every line of a device to the
 * one HwInterrupt (findings/0071). So the miniport asks Storport, through
 * HwAdapterControl(ScsiAdapterFilterResourceRequirements), to leave out every interrupt
 * but the two it uses, which _DSD names (dsd.h): storport.h's way to "remove a
 * requirement". The resources stay in the ACPI node for any other driver.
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
 * Filters the list at buf in place: in every alternative list, keeps the interrupts whose
 * place among the list's interrupts (counted from 0, alternatives not counted) is in
 * keep[0..nkeep-1], with their alternatives, and everything that is not an interrupt; moves
 * what follows up over what was taken out, and lowers Count and ListSize.
 */
void ans_res_filter(void *buf, const uint32_t *keep, uint32_t nkeep,
                    struct ans_res_result *result);

#endif
