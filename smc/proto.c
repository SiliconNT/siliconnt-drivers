/* SPDX-License-Identifier: MIT */
/* The SMC's messages; see proto.h. */

#include "proto.h"
#include "../coproc/coproc_util.h"

#define SMC_MSG_TYPE   GENMASK(7, 0)
#define SMC_MSG_RESULT GENMASK(7, 0) /* m1n1's SMC_RESULT_RESULT */
#define SMC_MSG_ID     GENMASK(15, 12)
#define SMC_MSG_SIZE   GENMASK(23, 16)
#define SMC_MSG_KEY    GENMASK(63, 32)
#define SMC_MSG_VALUE  GENMASK(63, 32)

uint64_t smc_msg_initialize(uint8_t id)
{
    return FIELD_PREP(SMC_MSG_TYPE, SMC_MSG_INITIALIZE) | FIELD_PREP(SMC_MSG_ID, id);
}

uint64_t smc_msg_command(uint8_t type, uint32_t key, uint32_t size, uint8_t id)
{
    return FIELD_PREP(SMC_MSG_TYPE, type) | FIELD_PREP(SMC_MSG_ID, id) |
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

uint32_t smc_msg_value(uint64_t msg)
{
    return (uint32_t)FIELD_GET(SMC_MSG_VALUE, msg);
}

uint32_t smc_info_type(const uint8_t info[SMC_INFO_BYTES])
{
    return (uint32_t)info[1] << 24 | (uint32_t)info[2] << 16 | (uint32_t)info[3] << 8 | info[4];
}

void smc_swap(uint8_t flags, uint8_t *value, uint32_t size)
{
    if ((flags & SMC_FLAG_LITTLE_ENDIAN) || size > 8)
        return;
    for (uint32_t i = 0; i < size / 2; i++) {
        uint8_t b = value[i];

        value[i] = value[size - 1 - i];
        value[size - 1 - i] = b;
    }
}

bool smc_region_holds(uint64_t base, uint64_t size, uint64_t addr, uint64_t len)
{
    return addr >= base && len <= size && addr - base <= size - len;
}
