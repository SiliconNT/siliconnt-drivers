/* SPDX-License-Identifier: MIT */
/* The SMC's messages; see proto.h. */

#include "proto.h"
#include "../coproc/coproc_util.h"

#define SMC_MSG_TYPE   GENMASK(7, 0)
#define SMC_MSG_RESULT GENMASK(7, 0) /* m1n1's SMC_RESULT_RESULT */
#define SMC_MSG_ID     GENMASK(15, 12)
#define SMC_MSG_SIZE GENMASK(23, 16)
#define SMC_MSG_KEY  GENMASK(63, 32)

uint64_t smc_msg_initialize(uint8_t id)
{
    return FIELD_PREP(SMC_MSG_TYPE, SMC_MSG_INITIALIZE) | FIELD_PREP(SMC_MSG_ID, id);
}

uint64_t smc_msg_write_key(uint32_t key, uint32_t size, uint8_t id)
{
    return FIELD_PREP(SMC_MSG_TYPE, SMC_MSG_WRITE_KEY) | FIELD_PREP(SMC_MSG_ID, id) |
           FIELD_PREP(SMC_MSG_SIZE, size) | FIELD_PREP(SMC_MSG_KEY, key);
}

uint8_t smc_msg_type(uint64_t msg)
{
    return (uint8_t)FIELD_GET(SMC_MSG_TYPE, msg);
}

uint8_t smc_msg_result(uint64_t msg)
{
    return (uint8_t)FIELD_GET(SMC_MSG_RESULT, msg);
}

uint8_t smc_msg_id(uint64_t msg)
{
    return (uint8_t)FIELD_GET(SMC_MSG_ID, msg);
}

bool smc_region_holds(uint64_t base, uint64_t size, uint64_t addr, uint64_t len)
{
    return addr >= base && len <= size && addr - base <= size - len;
}
