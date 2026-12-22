/* SPDX-License-Identifier: MIT */
/*
 * The SMC's messages on its RTKit endpoint 0x20, from m1n1 v1.9.9 (809541515659) src/smc.c;
 * see ../coproc/LICENSE.m1n1.
 *
 * A command is one 64-bit message: type in bits 7..0, a 4-bit id in bits 15..12, the size of
 * the data in bits 23..16 and the key in bits 63..32. The data to write goes into the
 * shared area first. The SMC answers each command with one message: result in bits 7..0
 * (0 is success), the command's id in bits 15..12. A value read is in bits 63..32 of the
 * answer when it has up to 4 bytes, else in the shared area. Notifications (type 0x18) come
 * at any time while the key NTAP is 1, the event's number in bits 63..32. The answer to
 * INITIALIZE is the address of the shared area.
 *
 * GET_KEY_INFO has size 0 and leaves SMC_INFO_BYTES bytes in the shared area: the size of
 * the key's value, its type (four characters) and its flags (SiliconNT findings/0259, 0260).
 *
 * Pure C, no Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef SMC_PROTO_H
#define SMC_PROTO_H

#include "../coproc/coproc_env.h"

#define SMC_ENDPOINT 0x20

#define SMC_MSG_READ_KEY     0x10
#define SMC_MSG_WRITE_KEY    0x11
#define SMC_MSG_GET_KEY_INFO 0x13
#define SMC_MSG_INITIALIZE   0x17
#define SMC_MSG_NOTIFICATION 0x18

#define SMC_RESULT_NOT_FOUND 0x84 /* there is no such key */

#define SMC_INFO_BYTES 6
#define SMC_INFO_SIZE  0 /* the byte with the size, and the one with the flags */
#define SMC_INFO_FLAGS 5

#define SMC_FLAG_LITTLE_ENDIAN 0x04

/* How long the SMC has to answer one message, as Linux waits (macsmc.c SMC_TIMEOUT_MS). */
#define SMC_TIMEOUT_US 500000u

uint64_t smc_msg_initialize(uint8_t id);
uint64_t smc_msg_command(uint8_t type, uint32_t key, uint32_t size, uint8_t id);

uint8_t smc_msg_type(uint64_t msg);   /* SMC_MSG_NOTIFICATION or an answer */
uint8_t smc_msg_result(uint64_t msg); /* an answer's result: 0 is success */
uint8_t smc_msg_id(uint64_t msg);
uint32_t smc_msg_value(uint64_t msg); /* the value read, its first byte in bits 7..0; or a
                                         notification's event number */

/* The key's type; the first character is in the top byte, as in a key. */
uint32_t smc_info_type(const uint8_t info[SMC_INFO_BYTES]);

/* Puts a value of 2 to 8 bytes into the host's byte order; a longer one stays as it is. */
void smc_swap(uint8_t flags, uint8_t *value, uint32_t size);

/* Whether len bytes at addr lie within the size bytes at base. */
bool smc_region_holds(uint64_t base, uint64_t size, uint64_t addr, uint64_t len);

#endif
