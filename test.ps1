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
      smc\test   the SMC driver's _DSD lookup and messages (smc\dsd.c, proto.c)
    Nothing else is installed or used.

    Output (everything under out\test\ is generated and deleted at the start of each run):
      out\test\host_test.exe       the miniport's host test (host_test.exe <name> runs the
                                   tests whose name contains <name>)
      out\test\smc_host_test.exe   the SMC driver's host test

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
$smc  = Join-Path $repo 'smc'
$sobj = Join-Path $out 'smc-obj'
$sexe = Join-Path $out 'smc_host_test.exe'

if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
New-Item -ItemType Directory -Path $hobj | Out-Null
New-Item -ItemType Directory -Path $sobj | Out-Null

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
cl /nologo /std:c11 /W4 /WX /O1 /Zi /fsanitize=address /I"$ans" /Fo"$hobj\\" /Fd"$hobj\\" /Fe"$hexe" "$ans\scsi.c" "$ans\protocol.c" "$ans\resfilter.c" "$ans\dsd.c" "$ans\format.c" "$ans\test\host_test.c" >"$hobj\cl.log" || (type "$hobj\cl.log" & exit /b 1)
"$hexe" || exit /b 1
echo === host test of the SMC driver's _DSD lookup and messages (x64, AddressSanitizer)
cl /nologo /std:c11 /W4 /WX /O1 /Zi /fsanitize=address /Fo"$sobj\\" /Fd"$sobj\\" /Fe"$sexe" "$smc\dsd.c" "$smc\proto.c" "$smc\test\host_test.c" >"$sobj\cl.log" || (type "$sobj\cl.log" & exit /b 1)
"$sexe" || exit /b 1
"@ | Set-Content -LiteralPath $cmdFile -Encoding Ascii
    Invoke-Checked 'cmd.exe' @('/d', '/c', $cmdFile)
}

Write-Host 'Host test passed.'
