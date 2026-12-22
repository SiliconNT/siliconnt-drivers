<#
.SYNOPSIS
    Builds every driver in this repository for Release|ARM64 with the EWDK.

.DESCRIPTION
    Checks the EWDK ISO (size and SHA-256), mounts it, sets up its build environment
    (BuildEnv\SetupBuildEnv.cmd amd64), runs its MSBuild and checks each INF with its
    infverif. WDK test signing and Inf2Cat are turned off in the projects; sign.ps1 does
    the signing.

    mtp.inf names Windows's own mshidkmdf.sys as the function driver and copies nothing of
    it; infverif /w reports that as error 2084. For mtp.inf that one error, and no other,
    is let through.

    The disk driver's log names the build: the commit of this repository (12 hex digits),
    with "_dirty" appended when the working tree has changes. Without git it is left out.
    The time of the build (UTC) goes into the disk driver too: its crash dump copy compares
    it with the running copy's, so two builds of one commit are told apart (findings/0093).

    Output (everything under out\ is generated and deleted at the start of each build):
      out\ans\ans.sys, out\ans\ans.inf    the unsigned disk driver package
      out\smc\smc.sys, out\smc\smc.inf    the unsigned SMC driver package
      out\mtp\mtp.sys, out\mtp\mtp.inf    the unsigned keyboard and trackpad driver package
      out\battery\battery.sys, out\battery\battery.inf  the unsigned battery driver package
      out\build\                          intermediate files, .pdb and msbuild logs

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

$repo  = $PSScriptRoot
$out   = Join-Path $repo 'out'
$build = Join-Path $out 'build'
$drivers = @('ans', 'smc', 'mtp', 'battery')

if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
New-Item -ItemType Directory -Path $build | Out-Null

# The build id that goes into the driver's log (see above).
$buildId = ''
if (Get-Command git -ErrorAction SilentlyContinue) {
    $commit = (& git -C $repo rev-parse --short=12 HEAD 2>$null)
    if ($LASTEXITCODE -eq 0 -and $commit -match '^[0-9a-f]{12}$') {
        $buildId = $commit
        if (& git -C $repo status --porcelain 2>$null) { $buildId += '_dirty' }
    }
}
$buildIdArg = if ($buildId) { "`"/p:AnsBuildId=$buildId`"" } else { '' }
Write-Host "Build id: $(if ($buildId) { $buildId } else { '(none)' })"
# The build time (see above). The WDK compiles with /d1nodatetime: no __DATE__, __TIME__.
$buildTime = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
Write-Host "Build time: $buildTime"

Use-Ewdk $IsoPath {
    param($root)
    foreach ($name in $drivers) {
        $project = Join-Path $repo "$name\$name.vcxproj"
        $cmdFile = Join-Path $build "msbuild-$name.cmd"
        # A batch file, because SetupBuildEnv.cmd only sets up a cmd.exe environment.
        # Arguments that contain '=' or ';' are quoted for cmd.exe.
        @"
@echo off
call "${root}BuildEnv\SetupBuildEnv.cmd" amd64 >nul 2>&1
@echo off
where msbuild >nul 2>&1 || (echo msbuild.exe not found after SetupBuildEnv.cmd & exit /b 1)
msbuild "$project" /nologo /m:1 /v:minimal "/p:Configuration=Release" "/p:Platform=ARM64" "/p:OutDir=$build\bin\$name\\" "/p:IntDir=$build\obj\$name\\" "/p:PackageDir=$out\$name\\" "/flp:LogFile=$build\msbuild-$name.log;Verbosity=normal" "/p:AnsBuildTime=$buildTime" $buildIdArg
exit /b %ERRORLEVEL%
"@ | Set-Content -LiteralPath $cmdFile -Encoding Ascii
        Invoke-Checked 'cmd.exe' @('/d', '/c', $cmdFile)

        # The WDK's own InfVerif step does not run for this project type; check the INF
        # here against the Windows Driver requirements (/w).
        $infverif = Join-Path $root "Program Files\Windows Kits\10\Tools\$EwdkKitVersion\x64\infverif.exe"
        $inf = Join-Path $out "$name\$name.inf"
        if ($name -ne 'mtp') {
            Invoke-Checked $infverif @('/v', '/w', $inf)
            continue
        }
        $report = & $infverif '/v' '/w' $inf 2>&1 | ForEach-Object { "$_" }
        $report | Write-Host
        $errors = @($report | Select-String -Pattern 'ERROR\((\d+)\)' -AllMatches |
            ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value })
        if ($LASTEXITCODE -ne 0 -and -not ($errors.Count -eq 1 -and $errors[0] -eq '2084')) {
            throw "infverif /w on mtp.inf: errors $($errors -join ', '); only 2084 is let through"
        }
    }
}

foreach ($name in $drivers) {
    $package = Join-Path $out $name
    foreach ($file in @("$name.sys", "$name.inf")) {
        $path = Join-Path $package $file
        if (-not (Test-Path -LiteralPath $path)) { throw "The build did not produce $path" }
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        Write-Host "$hash  $path"
    }
}
Write-Host 'Build done. Next: sign.ps1'
