#requires -Version 7.4
<#
.SYNOPSIS
  Puts the experimental cdsbx microVM CLI into the full installer's files: <Output>\bin\cdsbx.exe next to its runtime.

.DESCRIPTION
  Only tauri.full.conf.json bundles <Output>; the UI-only installer never carries cdsbx. Expects the runtime in
  <Output>\bin\cdsbx-runtime and its notices in <Output>\licenses\cdsbx (build.ps1 -Runtime -Licenses), and the
  system disk's licenses\sources.txt (backend\build-rootfs.ps1). Builds cdsbx.exe, checks the runtime against its
  runtime.json and moves the runtime's source links to the end of licenses\sources.txt.

.EXAMPLE
  pwsh -File scripts\cdsbx\stage.ps1 -Output backend\dist
#>
param([string]$Output = 'backend/dist')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '../..')
$bin = Join-Path $Output bin
$runtime = Join-Path $bin cdsbx-runtime
$manifest = Get-Content (Join-Path $runtime runtime.json) -Raw | ConvertFrom-Json -AsHashtable
foreach ($name in $manifest.Keys) {
    if ((Get-FileHash (Join-Path $runtime $name)).Hash -ne $manifest[$name]) { throw "cdsbx-runtime\$name does not match runtime.json" }
}

# The release has bumped the workspace version, which Cargo.lock does not record yet.
cargo build --release -p cdsbx
Copy-Item target/release/cdsbx.exe (Join-Path $bin cdsbx.exe) -Force

$sources = Join-Path $Output licenses/sources.txt
$section = Join-Path $Output licenses/cdsbx/sources.txt
if (Test-Path $section) {
    if (!(Test-Path $sources)) { throw "$sources is missing; build the system disk first" }
    [IO.File]::AppendAllText((Resolve-Path $sources).Path, [IO.File]::ReadAllText((Resolve-Path $section).Path))
    Remove-Item $section
} elseif (!(Select-String -Quiet -SimpleMatch '== cdsbx' $sources)) {
    throw "$section is missing; run build.ps1 -Licenses first"
}
$size = (Get-ChildItem $runtime -File | Measure-Object Length -Sum).Sum
Write-Host ("{0}: cdsbx.exe {1:N1} MiB, cdsbx-runtime {2:N1} MiB" -f $bin, ((Get-Item (Join-Path $bin cdsbx.exe)).Length / 1MB), ($size / 1MB))
