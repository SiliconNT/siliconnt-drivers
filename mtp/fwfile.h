/* SPDX-License-Identifier: MIT */
/*
 * The two files the trackpad needs, as SiliconNT's tools/mtfw_convert.py writes them and
 * the boot disk puts them under \SystemRoot\System32\drivers\
 * (SiliconNT docs/design/keyboard-trackpad.md):
 *
 * siliconnt-mtfw.bin, the trackpad's firmware: a header of 32-bit little-endian words,
 * "HIDF", version 1, header length, data length, the offset in the data of the byte that
 * gets the interface's number (0: none), then the data, which goes to the MTP. Checked as
 * Linux checks it (AsahiLinux/linux asahi-wip 201be96df565,
 * drivers/hid/dockchannel-hid/dockchannel-hid.c lines 125-134, 419-442).
 *
 * siliconnt-mtpower.bin, the trackpad's power sequence out of the MTP's firmware package:
 * steps of a function name (the device tree property of multi-touch, as
 * "function-afe-reset"), a NUL, then 4 bytes: milliseconds to wait after it on power on,
 * after it on power off, and the level on power on, on power off (0 low, 1 high)
 * (findings/0087). High writes the function's value with bit 0 set, low the value as it is.
 *
 * Pure C, no Windows: built into the driver and the host test (test/host_test.c).
 */
#ifndef MTP_FWFILE_H
#define MTP_FWFILE_H

#include "../coproc/coproc_env.h"

/* Where the data is in a firmware file. */
struct mtp_fw {
    uint32_t offset;       /* header length */
    uint32_t size;         /* data length */
    uint32_t iface_offset; /* in the data; 0: no byte gets the interface's number */
};

/* Checks the header of the len bytes at file. */
bool mtp_fw_check(const uint8_t *file, size_t len, struct mtp_fw *fw);

/* Writes the interface's number into the data, where the header says. */
void mtp_fw_set_iface(uint8_t *file, const struct mtp_fw *fw, uint8_t iface);

#define MTP_POWER_STEPS    4
#define MTP_POWER_NAME_MAX 32

struct mtp_power_step {
    char function[MTP_POWER_NAME_MAX]; /* NUL-terminated */
    uint8_t on_ms;
    uint8_t off_ms;
    bool on_high;
    bool off_high;
};

struct mtp_power {
    struct mtp_power_step step[MTP_POWER_STEPS];
    uint32_t steps;
};

/* Reads a power sequence file; false when it is not one of 1..MTP_POWER_STEPS steps. */
bool mtp_power_parse(const uint8_t *file, size_t len, struct mtp_power *pw);

/* What the step writes: value with bit 0 set for high, as it is for low. */
uint32_t mtp_power_level(uint32_t value, bool high);

#endif
