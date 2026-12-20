<#
.SYNOPSIS
  Builds the Container Desktop backend: the root file system that the full installer ships.

.DESCRIPTION
  Builds backend\Dockerfile with `docker buildx`, exports its "rootfs" stage as a tarball, compresses it
  and writes a manifest next to it. The installer carries both files, and the app imports the tarball as
  the "container-desktop" WSL distribution on first start. Versions come from backend\versions.json.

  Needs a Docker engine on the build machine (Linux, or Docker or Rancher Desktop on Windows) and
  runs under Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  pwsh -File backend\build-rootfs.ps1 -Output backend\dist\backend
#>
[CmdletBinding()]
param(
  [string] $Output
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Output) { $Output = Join-Path $here 'dist\backend' }

$versions = Get-Content (Join-Path $here 'versions.json') -Raw | ConvertFrom-Json
$name = 'container-desktop-rootfs.tar.gz'

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  $rd = Join-Path $env:ProgramFiles 'Rancher Desktop\resources\resources\win32\bin'
  if ($env:ProgramFiles -and (Test-Path $rd)) { $env:PATH = "$rd$([IO.Path]::PathSeparator)$env:PATH" }
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'docker is not on PATH. The backend is built with docker buildx.' }

New-Item -ItemType Directory -Force $Output | Out-Null
$Output = (Resolve-Path $Output).Path
$tar = Join-Path $Output 'rootfs.tar'
$gz = Join-Path $Output $name

$buildArgs = @(
  'buildx', 'build', $here,
  '--target', 'rootfs',
  '--platform', 'linux/amd64',
  '--build-arg', "ALPINE_VERSION=$($versions.alpine)",
  '--build-arg', "BINFMT_IMAGE=$($versions.binfmt.image)",
  '--build-arg', "BINFMT_PLATFORMS=$($versions.binfmt.platforms)",
  '--build-arg', "DOCKER_VERSION=$($versions.docker.version)",
  '--build-arg', "DOCKER_LINUX_SHA256=$($versions.docker.linuxTgzSha256)",
  '--output', "type=tar,dest=$tar"
)
Write-Host "Building the backend (Alpine $($versions.alpine), Docker $($versions.docker.version))"
& docker @buildArgs
if ($LASTEXITCODE -ne 0) { throw "docker buildx build failed with exit code $LASTEXITCODE" }

Write-Host 'Compressing'
$in = [IO.File]::OpenRead($tar)
try {
  $out = [IO.File]::Create($gz)
  try {
    $zip = New-Object IO.Compression.GZipStream($out, [IO.Compression.CompressionLevel]::Optimal)
    try { $in.CopyTo($zip, 1MB) } finally { $zip.Dispose() }
  }
  finally { $out.Dispose() }
}
finally { $in.Dispose() }
Remove-Item $tar

$hash = (Get-FileHash $gz -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
  format = 1
  rootfs = $name
  sha256 = $hash
  size   = (Get-Item $gz).Length
  docker = $versions.docker.version
  alpine = $versions.alpine
}
$manifestPath = Join-Path $Output 'manifest.json'
[IO.File]::WriteAllText($manifestPath, (($manifest | ConvertTo-Json) + "`n"), (New-Object Text.UTF8Encoding($false)))

Write-Host ("{0} ({1:N1} MiB) sha256 {2}" -f $name, ((Get-Item $gz).Length / 1MB), $hash)
