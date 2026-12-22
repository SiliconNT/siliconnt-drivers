# SiliconNT drivers

Windows drivers for Apple silicon Macs, part of SiliconNT: booting unmodified ARM64
Windows on those machines. Windows finds and installs these drivers the normal way,
from their INF files. The firmware describes the Apple devices in ACPI; the design is in
the SiliconNT repository (`docs/design/`).

| Directory | Device | Driver |
|---|---|---|
| `ans/` | Internal disk controller, `ACPI\SLNT0001` | Storport miniport. It starts the controller's coprocessor, shows every namespace to Windows as a disk, reads, writes, flushes and deallocates, and answers SCSI and NVMe pass-through requests as Windows's own NVMe driver does. After a command times out, it brings the controller down and up again. For a crash dump, a second copy of the driver brings the controller down and up again by polling and writes through it. Hibernation is not supported. |
| `smc/` | System Management Controller (SMC), `ACPI\SLNT0003` | KMDF function driver, demand-start. Windows starts it before `mtp.sys` because the firmware's MTP0 node names SMC0 in `_DEP`. It starts the SMC's coprocessor and quiesces it when the device stops, including at shutdown. Other kernel-mode drivers read and write SMC keys, and get the SMC's events, through its device interface. When the machine has a battery, it reports a child device for `battery/`. |
| `battery/` | Internal battery, `SILICONNT\SMC_BATTERY`, the child device of `smc/` | KMDF function driver and miniport of Windows's battery class driver, `battc.sys`. It gives Windows the battery's charge, state and information, and says when the charger is too weak. It reads all of it from the SMC's keys. |
| `mtp/` | Internal keyboard and trackpad, behind the MTP coprocessor, `ACPI\SLNT0002` | KMDF lower filter under Windows's `mshidkmdf`. It starts the MTP, or takes over an MTP that an earlier copy of the driver left running, and gives Windows one HID device: keyboard, consumer control, precision touchpad, its configuration, and a mouse. When the device stops, the MTP keeps running with its buffers. The trackpad needs two files from the boot disk and the SMC driver; without them only the keyboard works. |

`coproc/` is not a driver. It holds the code that the drivers share for Apple's coprocessors: the control register and mailbox (`asc.c`) and the RTKit protocol (`rtkit.c`), rewritten from m1n1 v1.9.9's MIT files (`LICENSE.m1n1`). These two are plain C with no operating system in them. Each driver, and the firmware, implements `coproc_env.h` for them. The caller makes the buffers the coprocessor asks for and talks to the coprocessor's application endpoints (`rtkit.h`). `acpi_dsd.c` reads a node's `_DSD`, where the firmware names each register range and interrupt line; `ans/`, `smc/` and `mtp/` use it. `memlog.c` is the log that `smc/`, `mtp/` and `battery/` keep in memory; it runs only in the Windows kernel.

`ans/` in more detail:

| Path | What |
|---|---|
| `ans/core/` | Everything that talks to the controller (SART, NVMe queues, reset; the coprocessor through `coproc/`), rewritten from m1n1 v1.9.9's MIT files (`LICENSE.m1n1`). Plain C with no operating system in it: the same code runs in this driver and in the firmware. It sends any NVMe command its caller gives it. At a start it sends only what every owner needs; the caller adds its own admin commands before the I/O queues are made (`ans_config.before_queues`) and says what the start identifies again (`ans_config.identify`). `ans_takeover()` lets the crash dump's copy take over a core the other copy left anywhere. `ans_core.h` is its interface; the environment implements `ans_env.h` and `coproc/coproc_env.h`. |
| `ans/miniport.c` | Storport's entry points, the commands Windows's own NVMe driver sends at every start, the worker that runs admin commands and recovers the controller, and the crash dump's copy. |
| `ans/env_storport.c` | The core's environment on Windows (registers, memory for the device, waiting, the log). |
| `ans/scsi.c` | What each namespace's disk answers to SCSI commands, as `stornvme.sys` answers. |
| `ans/protocol.c` | NVMe requests from Windows: protocol-specific queries, temperature, firmware, `IOCTL_STORAGE_PROTOCOL_COMMAND`. |
| `ans/resfilter.c` | Keeps only the two interrupts the driver uses in the device's resource requirements. |
| `ans/dsd.c` | Reads the ACPI node's `_DSD`: where the register ranges and interrupts the driver uses are, by their names, and `sart-version` and `nvme-secure-bar`. |
| `ans/log.c`, `format.c` | The driver's log: a ring in the driver's own memory, readable without a debugger (see below). |
| `ans/test/` | The host test of `scsi.c`, `protocol.c`, `resfilter.c`, `dsd.c` and `format.c`. |

`mtp/` in more detail:

| Path | What |
|---|---|
| `mtp/driver.c` | KMDF entry points: resources, interrupts, receiving packets, the start (cold or takeover) and the stop. A cold start writes each interface's number into the volatile registry key `Interfaces` under the device's hardware key; a takeover reads them back. |
| `mtp/command.c`, `buffers.c` | Commands to the MTP and their answers; the memory every buffer of the MTP comes out of. |
| `mtp/trackpad.c` | Brings the trackpad up at a cold start: `siliconnt-mtfw.bin` and `siliconnt-mtpower.bin` from `\SystemRoot\System32\drivers\`, the reset pin through the SMC driver, power method 2, then method 1, and the trackpad's size. |
| `mtp/hidio.c` | The HID requests `mshidkmdf` passes down: descriptors, reads, feature reports, the keyboard's LEDs. |
| `mtp/dart.c`, `dockchannel.c` | The MTP's DART and DAPF, rewritten from m1n1 v1.9.9's MIT files (`coproc/LICENSE.m1n1`), and its DockChannel. The page tables and every buffer the MTP gets are in `mtp-buffers`, memory the firmware keeps for the MTP. |
| `mtp/proto.c`, `fwfile.c`, `dsd.c` | Packets on the DockChannel, the two trackpad files, and the ACPI node's `_DSD`. |
| `mtp/hid/` | The translation into HID: the report descriptor, the keyboard and its Fn key, and the trackpad's frames as touchpad or mouse reports. |
| `mtp/log.c` | The driver's log, the way the disk driver keeps its own (see below). |
| `mtp/test/` | The host test of `dsd.c`, `proto.c`, `fwfile.c`, `dart.c` and `hid/`. |

`smc/` in more detail:

| Path | What |
|---|---|
| `smc/smc_ioctl.h` | What the driver offers other kernel-mode drivers. Requests give a key's information, read a key and write one. A query interface calls the caller back for every event of the SMC. |
| `smc/client.c` | The requests as functions. `mtp/` and `battery/` build it in. |
| `smc/driver.c` | KMDF entry points, commands to the SMC and their answers, the events, and the battery's child device. |
| `smc/proto.c` | The SMC's messages, and the byte order of a value. |
| `smc/env_kmdf.c` | The environment of `coproc/` on Windows. |
| `smc/test/` | The host test of `proto.c`. |

`battery/` in more detail:

| Path | What |
|---|---|
| `battery/driver.c` | KMDF entry points, the registration with `battc.sys`, the SMC's events and the timer. |
| `battery/query.c` | Answers `battc.sys` from the SMC's keys, and reads what `charger.c` needs. |
| `battery/keys.c` | What the keys' values and the SMC's events mean, and what Windows is told of them. |
| `battery/charger.c` | Whether the charger is too weak. |
| `battery/test/` | The host test of `keys.c` and `charger.c`. |

The drivers are test-signed. A machine runs them only with test signing turned on in its
boot configuration; the SiliconNT boot disk does that.

## What you need

- An x64 Windows machine. No administrator rights are needed.
- The Enterprise WDK ISO `EWDK_ge_release_svc_prod1_26100_250904-1728.iso`
  (20002537472 bytes, SHA-256
  `9F48251DD24AD31AAC206D8256E95BDA5F90A9783982C45A8AAFEB9054562379`),
  by default in your `Downloads` folder (`-IsoPath` to point elsewhere). The scripts check
  it, mount it, use its compiler and tools, and unmount it again. Nothing else is
  installed or used for building.
- Only to check the code without building it, with clangd or the SiliconNT repository's
  `tools/c_check.py`: the WDK 10.0.26100.0, installed in its default folder.
  `compile_flags.txt` points at that WDK's kernel-mode headers.

## Once per machine: a test certificate

```powershell
powershell -ExecutionPolicy Bypass -File .\new-test-cert.ps1
```

This writes `siliconnt-test.pfx` (certificate and private key, no password) and
`siliconnt-test.cer` (certificate only) to `%USERPROFILE%\SiliconNT-build\signing\`
(`-SigningDir` to choose another place). Keep that folder outside every repository and
never share the `.pfx`. Nothing is put into any certificate or key store.

## Build and sign

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File .\sign.ps1
```

`build.ps1` builds `Release|ARM64` with the EWDK's MSBuild and checks each INF with
`infverif /w`. `mtp.inf` names Windows's own `mshidkmdf.sys` as the function driver and
copies nothing of it, which `infverif /w` reports as error 2084; for `mtp.inf` that one
error, and no other, is let through. `sign.ps1` signs each `.sys`, makes its catalog with `Inf2Cat`
(`/os:10_GE_ARM64`) and signs the catalog. Both print the SHA-256 of what they made.
`build.ps1` writes the commit into the driver (it shows in the driver's log), with
`_dirty` after it when the working tree has changes: build packages that go onto a Mac
from a clean, committed tree. It also writes the build time (UTC): the driver's crash
dump copy takes over only from a running copy of the same build, commit and build time
alike. Every build gives a `.sys` with a different SHA-256.

Output, all under `out\` (deleted and remade by every build):

| Path | What |
|---|---|
| `out\ans\` | The disk driver package: `ans.sys` (signature embedded), `ans.inf`, `ans.cat` (signed) |
| `out\smc\` | The SMC driver package: `smc.sys`, `smc.inf`, `smc.cat`, likewise |
| `out\mtp\` | The keyboard and trackpad driver package: `mtp.sys`, `mtp.inf`, `mtp.cat`, likewise |
| `out\battery\` | The battery driver package: `battery.sys`, `battery.inf`, `battery.cat`, likewise |
| `out\siliconnt-test.cer` | The certificate the packages are signed with |
| `out\build\` | Intermediate files, the `.pdb` files, the MSBuild logs |

Windows has a `battery.inf` of its own. To install the battery driver, give `pnputil` the
full path of this one, and don't run it from the folder that holds the file:

```powershell
pnputil /add-driver C:\drivers\battery\battery.inf /install
```

To look at the result, with the EWDK mounted (here as `G:`):

```powershell
& 'G:\Program Files\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe' verify /v /pa .\out\ans\ans.sys
```

The chain ends in the test certificate, which this machine does not trust, so `signtool`
reports an untrusted root. That is expected.

## Test

```powershell
powershell -ExecutionPolicy Bypass -File .\test.ps1
```

Builds and runs the host test of the miniport's SCSI layer, protocol requests, resource
filter, `_DSD` parser and formatter (`out\test\host_test.exe`) with the EWDK's compiler
(x64, AddressSanitizer). The test prints one line per test and a summary; the script
ends with `Host test passed`. The core (`ans/core/`) talks to the hardware and has no
host test: it is tested on a Mac. The same script builds and runs the MTP driver's host
test (`out\test\mtp_host_test.exe`), the SMC driver's (`out\test\smc_host_test.exe`) and
the battery driver's (`out\test\battery_host_test.exe`), which test only the parts that do
not touch the hardware.

## The `ans` log

`ans.sys` keeps its log in memory of its own until the device is stopped or removed, so
the log is still there after Windows unloads a driver whose device did not start. The log
is 4 KiB pages that each start with the 16 bytes `SiliconNTansLog1`: one page of counters
and a ring of text lines. The layout is at the top of `ans/log.h`. It is there to be read without a debugger,
from a copy of the machine's physical memory taken after the guest is stopped; with a
debugger it is `dx *ans!g_ans_log`, and each line also goes to the debugger. The log never
holds the disk's serial number or anything read from the disk.

## The `mtp` log

`mtp.sys` keeps its log the same way, in pages that start with `SiliconNTmtpLog1`; the
layout is at the top of `mtp/log.h`. The memory is taken when the driver loads and given
back when it unloads, unless a start of the device failed meanwhile. With a debugger it
is `dx *mtp!g_mtp_log`. The log never holds the keys typed or where the trackpad was touched.

## The `smc` log

`smc.sys` keeps its log the same way as `mtp.sys`, in pages that start with
`SiliconNTsmcLog1`; the counters are in `smc/log.h`. Every event of the SMC has a line. With
a debugger it is `dx *smc!g_coproc_memlog`.

## The `bat` log

`battery.sys` keeps its log the same way as `mtp.sys`, in pages that start with
`SiliconNTbatLog1`; the counters are in `battery/log.h`. A line is written when the battery's
power state, its full capacity or its charger changes, and when something fails. With a
debugger it is `dx *battery!g_coproc_memlog`.

## License

MIT, see `LICENSE`.
