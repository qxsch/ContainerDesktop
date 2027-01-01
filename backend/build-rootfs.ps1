<#
.SYNOPSIS
  Builds the Container Desktop backend: the system disk that the full installer ships.

.DESCRIPTION
  Builds backend\Dockerfile with `docker buildx` and exports its "systemdisk" stage: the root file system
  as an ext4 file system on a dynamic VHDX of systemDiskGiB GiB. It compresses the disk and writes a
  manifest next to it. The installer carries both files, and the app registers the disk as the
  "container-desktop" WSL distribution on first start. Versions come from backend\versions.json.

  It also exports the disk's third-party notices (backend\third-party.sh): the license and NOTICE files of
  the engine components and the list of Alpine packages, which the installer ships in licenses\system, and
  sources.txt, the links to the source code of everything in the full installer, which goes next to that
  folder (licenses\sources.txt) and which each release attaches.

  Needs a Docker engine on the build machine (Linux, or a Docker engine on Windows) and runs under
  Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  pwsh -File backend\build-rootfs.ps1 -Output backend\dist\backend
#>
[CmdletBinding()]
param(
  [string] $Output,
  # Where the notices go; licenses\system next to the output folder when not given. sources.txt goes to its parent.
  [string] $Licenses,
  [ValidateSet('x64', 'arm64')] [string] $Arch = 'x64'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Output) { $Output = Join-Path $here 'dist\backend' }

$versions = Get-Content (Join-Path $here 'versions.json') -Raw | ConvertFrom-Json
$disk = 'container-desktop-system.vhdx'
$name = "$disk.gz"

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  $rd = Join-Path $env:ProgramFiles 'Rancher Desktop\resources\resources\win32\bin'
  if ($env:ProgramFiles -and (Test-Path $rd)) { $env:PATH = "$rd$([IO.Path]::PathSeparator)$env:PATH" }
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'docker is not on PATH. The backend is built with docker buildx.' }

New-Item -ItemType Directory -Force $Output | Out-Null
$Output = (Resolve-Path $Output).Path
if (-not $Licenses) { $Licenses = Join-Path (Split-Path -Parent $Output) 'licenses\system' }
$build = Join-Path $Output 'build'
$gz = Join-Path $Output $name
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
# What an older version of this script wrote.
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Output 'container-desktop-rootfs.tar.gz')

if ($Arch -eq 'arm64') {
  $platform = 'linux/arm64'
  $emulators = $versions.binfmt.arm64Platforms
  $engineHash = $versions.docker.linuxArm64TgzSha256
} else {
  $platform = 'linux/amd64'
  $emulators = $versions.binfmt.platforms
  $engineHash = $versions.docker.linuxTgzSha256
}
$common = @(
  'buildx', 'build', $here,
  '--platform', $platform,
  '--build-arg', "ALPINE_VERSION=$($versions.alpine)",
  '--build-arg', "SYSTEM_DISK_GIB=$($versions.systemDiskGiB)",
  '--build-arg', "BINFMT_IMAGE=$($versions.binfmt.image)",
  '--build-arg', "RUST_IMAGE=$($versions.rust.image)",
  '--build-context', "imds-agent=$(Join-Path (Split-Path -Parent $here) 'crates\imds-agent')",
  '--build-arg', "BINFMT_PLATFORMS=$emulators",
  '--build-arg', "DOCKER_VERSION=$($versions.docker.version)",
  '--build-arg', "DOCKER_LINUX_SHA256=$engineHash",
  '--build-arg', "COMPOSE_VERSION=$($versions.compose.version)",
  '--build-arg', "BUILDX_VERSION=$($versions.buildx.version)",
  '--build-arg', "CREDENTIAL_HELPER_VERSION=$($versions.credentialHelper.version)"
)
function Invoke-Build([string] $Target, [string] $Destination) {
  & docker @common --target $Target --output $Destination
  if ($LASTEXITCODE -ne 0) { throw "docker buildx build --target $Target failed with exit code $LASTEXITCODE" }
}

Write-Host "Building the $platform backend (Alpine $($versions.alpine), Docker $($versions.docker.version), $($versions.systemDiskGiB) GiB system disk)"
Invoke-Build 'systemdisk' "type=local,dest=$build"
$vhdx = Join-Path $build $disk
if (-not (Test-Path $vhdx)) { throw "the build did not produce $disk" }

Write-Host 'Compressing'
$in = [IO.File]::OpenRead($vhdx)
try {
  $out = [IO.File]::Create($gz)
  try {
    $zip = New-Object IO.Compression.GZipStream($out, [IO.Compression.CompressionLevel]::Optimal)
    try { $in.CopyTo($zip, 1MB) } finally { $zip.Dispose() }
  }
  finally { $out.Dispose() }
}
finally { $in.Dispose() }
$diskBytes = (Get-Item $vhdx).Length
Remove-Item -Recurse -Force $build

$hash = (Get-FileHash $gz -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
  format        = 2
  arch          = $Arch.ToLowerInvariant()
  system        = $name
  sha256        = $hash
  size          = (Get-Item $gz).Length
  systemDiskGiB = $versions.systemDiskGiB
  docker        = $versions.docker.version
  alpine        = $versions.alpine
}
$manifestPath = Join-Path $Output 'manifest.json'
[IO.File]::WriteAllText($manifestPath, (($manifest | ConvertTo-Json) + "`n"), (New-Object Text.UTF8Encoding($false)))

Write-Host ("{0} ({1:N1} MiB, {2:N1} MiB unpacked) sha256 {3}" -f $name, ((Get-Item $gz).Length / 1MB), ($diskBytes / 1MB), $hash)

Write-Host "Writing the third-party notices to $Licenses"
if (Test-Path $Licenses) { Remove-Item -Recurse -Force $Licenses }
New-Item -ItemType Directory -Force $Licenses | Out-Null
Invoke-Build 'notices' "type=local,dest=$Licenses"
foreach ($file in 'packages.txt', 'sources.txt') {
  if (-not (Test-Path (Join-Path $Licenses $file))) { throw "the build wrote no $file" }
}
$sourcesList = Join-Path (Split-Path -Parent $Licenses) 'sources.txt'
Move-Item -Force (Join-Path $Licenses 'sources.txt') $sourcesList
Write-Host ("{0} ({1:N1} KiB)" -f $sourcesList, ((Get-Item $sourcesList).Length / 1KB))
