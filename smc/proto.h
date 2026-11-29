/* SPDX-License-Identifier: MIT */
/*
 * The SMC's messages on its RTKit endpoint 0x20, from m1n1 v1.9.9 (809541515659) src/smc.c;
 * see ../coproc/LICENSE.m1n1.
 *
 * A command is one 64-bit message: type in bits 7..0, a 4-bit id in bits 15..12, the size of
 * the data in bits 23..16 and the key in bits 63..32. The data to write goes into the
 * shared area first. The SMC answers each command with one message: result in bits 7..0
 * (0 is success), the command's id in bits 15..12. Notifications (type 0x18) come at any
 * time. The answer to INITIALIZE is the address of the shared area.
 *
 * Pure C, no Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef SMC_PROTO_H
#define SMC_PROTO_H

#include "../coproc/coproc_env.h"

#define SMC_ENDPOINT 0x20

#define SMC_MSG_WRITE_KEY    0x11
#define SMC_MSG_INITIALIZE   0x17
#define SMC_MSG_NOTIFICATION 0x18

/* How long the SMC has to answer one message, as Linux waits (macsmc.c SMC_TIMEOUT_MS). */
#define SMC_TIMEOUT_US 500000u

uint64_t smc_msg_initialize(uint8_t id);
uint64_t smc_msg_write_key(uint32_t key, uint32_t size, uint8_t id);

uint8_t smc_msg_type(uint64_t msg);   /* SMC_MSG_NOTIFICATION or an answer */
uint8_t smc_msg_result(uint64_t msg); /* an answer's result: 0 is success */
uint8_t smc_msg_id(uint64_t msg);

/* Whether len bytes at addr lie within the size bytes at base. */
bool smc_region_holds(uint64_t base, uint64_t size, uint64_t addr, uint64_t len);

#endif
