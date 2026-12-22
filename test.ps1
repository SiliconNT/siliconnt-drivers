<#
.SYNOPSIS
    Runs the host tests of the drivers' pure parts with the EWDK.

.DESCRIPTION
    Checks the EWDK ISO, mounts it and sets up its build environment, as build.ps1
    does (both use ewdk.ps1). Then builds each host test as an x64 console program with
    the EWDK's MSVC, warnings as errors and AddressSanitizer, and runs it:
      ans\test   the miniport's SCSI layer, protocol requests, resource filter, _DSD
                 parser and log formatter (ans\scsi.c, protocol.c, resfilter.c, dsd.c,
                 format.c)
      mtp\test   the MTP driver's _DSD, packets, trackpad files, DAPF entries and page
                 tables, and its translation to HID (mtp\dsd.c, proto.c, fwfile.c, dart.c,
                 hid\*.c)
      smc\test   the SMC driver's messages and values (smc\proto.c)
      battery\test  what the battery keys' values mean, what Windows is told, and when a
                 charger is too weak (battery\keys.c, charger.c)
    The first two also build in the _DSD reader the drivers share (coproc\acpi_dsd.c).
    Nothing else is installed or used.

    Output (everything under out\test\ is generated and deleted at the start of each run):
      out\test\host_test.exe       the miniport's host test (host_test.exe <name> runs the
                                   tests whose name contains <name>)
      out\test\mtp_host_test.exe   the MTP driver's host test
      out\test\smc_host_test.exe   the SMC driver's host test
      out\test\battery_host_test.exe  the battery driver's host test

.PARAMETER IsoPath
    The EWDK ISO. Default: EWDK_ge_release_svc_prod1_26100_250904-1728.iso in Downloads.
#>
[CmdletBinding()]
param(
    [string]$IsoPath = (Join-Path $env:USERPROFILE 'Downloads\EWDK_ge_release_svc_prod1_26100_250904-1728.iso')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'ewdk.ps1')

$repo = $PSScriptRoot
$out  = Join-Path $repo 'out\test'
$ans  = Join-Path $repo 'ans'
$hobj = Join-Path $out 'host-obj'
$hexe = Join-Path $out 'host_test.exe'
$mtp  = Join-Path $repo 'mtp'
$coproc = Join-Path $repo 'coproc'
$mobj = Join-Path $out 'mtp-obj'
$mexe = Join-Path $out 'mtp_host_test.exe'
$smc  = Join-Path $repo 'smc'
$sobj = Join-Path $out 'smc-obj'
$sexe = Join-Path $out 'smc_host_test.exe'
$battery = Join-Path $repo 'battery'
$bobj = Join-Path $out 'battery-obj'
$bexe = Join-Path $out 'battery_host_test.exe'

if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
New-Item -ItemType Directory -Path $hobj | Out-Null
New-Item -ItemType Directory -Path $mobj | Out-Null
New-Item -ItemType Directory -Path $sobj | Out-Null
New-Item -ItemType Directory -Path $bobj | Out-Null

Use-Ewdk $IsoPath {
    param($root)
    $cmdFile = Join-Path $out 'test.cmd'
    # A batch file, because SetupBuildEnv.cmd only sets up a cmd.exe environment.
    # The host test is an ordinary x64 program: it needs the SDK's user-mode headers
    # and libraries, which SetupBuildEnv.cmd does not put on INCLUDE and LIB.
    @"
@echo off
call "${root}BuildEnv\SetupBuildEnv.cmd" amd64 >nul 2>&1
@echo off
where cl >nul 2>&1 || (echo cl.exe not found after SetupBuildEnv.cmd & exit /b 1)
set "INCLUDE=%VCToolsInstallDir%include;%WindowsSdkDir%Include\%Version_Number%\ucrt;%WindowsSdkDir%Include\%Version_Number%\um;%WindowsSdkDir%Include\%Version_Number%\shared"
set "LIB=%VCToolsInstallDir%lib\x64;%WindowsSdkDir%Lib\%Version_Number%\ucrt\x64;%WindowsSdkDir%Lib\%Version_Number%\um\x64"
echo === host test of the miniport's SCSI layer, protocol requests, resource filter, _DSD parser and formatter (x64, AddressSanitizer)
cl /nologo /std:c11 /W4 /WX /O1 /Zi /fsanitize=address /I"$ans" /Fo"$hobj\\" /Fd"$hobj\\" /Fe"$hexe" "$ans\scsi.c" "$ans\protocol.c" "$ans\resfilter.c" "$ans\dsd.c" "$ans\format.c" "$coproc\acpi_dsd.c" "$ans\test\host_test.c" >"$hobj\cl.log" || (type "$hobj\cl.log" & exit /b 1)
"$hexe" || exit /b 1
echo === host test of the MTP driver's _DSD, packets, trackpad files, page tables and HID translation (x64, AddressSanitizer)
cl /nologo /std:c11 /W4 /WX /O1 /Zi /fsanitize=address /Fo"$mobj\\" /Fd"$mobj\\" /Fe"$mexe" "$mtp\dsd.c" "$coproc\acpi_dsd.c" "$mtp\proto.c" "$mtp\fwfile.c" "$mtp\dart.c" "$mtp\hid\descriptor.c" "$mtp\hid\keyboard.c" "$mtp\hid\touchpad.c" "$mtp\test\host_test.c" >"$mobj\cl.log" || (type "$mobj\cl.log" & exit /b 1)
"$mexe" || exit /b 1
echo === host test of the SMC driver's messages and values (x64, AddressSanitizer)
cl /nologo /std:c11 /W4 /WX /O1 /Zi /fsanitize=address /Fo"$sobj\\" /Fd"$sobj\\" /Fe"$sexe" "$smc\proto.c" "$smc\test\host_test.c" >"$sobj\cl.log" || (type "$sobj\cl.log" & exit /b 1)
"$sexe" || exit /b 1
echo === host test of the battery driver's keys, status, information and charger (x64, AddressSanitizer)
cl /nologo /std:c11 /W4 /WX /O1 /Zi /fsanitize=address /Fo"$bobj\\" /Fd"$bobj\\" /Fe"$bexe" "$battery\keys.c" "$battery\charger.c" "$battery\test\host_test.c" >"$bobj\cl.log" || (type "$bobj\cl.log" & exit /b 1)
"$bexe" || exit /b 1
"@ | Set-Content -LiteralPath $cmdFile -Encoding Ascii
    Invoke-Checked 'cmd.exe' @('/d', '/c', $cmdFile)
}

Write-Host 'Host test passed.'
