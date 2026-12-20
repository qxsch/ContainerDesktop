<#
.SYNOPSIS
  Downloads the Windows command line tools that the full installer ships: docker, Compose, buildx and
  the Windows credential helper.

.DESCRIPTION
  Versions and SHA-256 checksums come from backend\versions.json; a download that does not match is
  rejected. The tools land in <Output>\bin, which the installer puts on PATH. Compose and buildx are
  Docker CLI plugins, so they go to <Output>\bin\cli-plugins, a folder the app registers with the CLI.
  Also writes <Output>\licenses: the app's license, the third-party notice and, in licenses\windows,
  the license and NOTICE files of each tool at the version shipped.

.EXAMPLE
  pwsh -File scripts\fetch-cli-tools.ps1 -Output backend\dist
#>
[CmdletBinding()]
param(
  [string] $Output
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Output) { $Output = Join-Path $root 'backend\dist' }
$versions = Get-Content (Join-Path $root 'backend\versions.json') -Raw | ConvertFrom-Json

New-Item -ItemType Directory -Force $Output | Out-Null
$Output = (Resolve-Path $Output).Path
$bin = Join-Path $Output 'bin'
$plugins = Join-Path $bin 'cli-plugins'
$licenses = Join-Path $Output 'licenses'
New-Item -ItemType Directory -Force $bin, $plugins, $licenses | Out-Null
$work = Join-Path ([IO.Path]::GetTempPath()) ("cd-cli-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null

function Get-Verified([string] $Url, [string] $Sha256, [string] $Path) {
  Write-Host "Downloading $Url"
  Invoke-WebRequest $Url -OutFile $Path -UseBasicParsing
  $actual = (Get-FileHash $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $Sha256.ToLowerInvariant()) {
    Remove-Item $Path -Force
    throw "Checksum mismatch for $Url`n  expected $Sha256`n  actual   $actual"
  }
}

try {
  $docker = $versions.docker.version
  $zip = Join-Path $work 'docker.zip'
  Get-Verified "https://download.docker.com/win/static/stable/x86_64/docker-$docker.zip" $versions.docker.windowsZipSha256 $zip
  $archive = [IO.Compression.ZipFile]::OpenRead($zip)
  try {
    $entry = $archive.Entries | Where-Object { $_.FullName -eq 'docker/docker.exe' }
    if (-not $entry) { throw 'docker/docker.exe is not in the Docker archive' }
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $bin 'docker.exe'), $true)
  }
  finally { $archive.Dispose() }

  $compose = $versions.compose.version
  Get-Verified "https://github.com/docker/compose/releases/download/$compose/docker-compose-windows-x86_64.exe" $versions.compose.windowsSha256 (Join-Path $plugins 'docker-compose.exe')

  $buildx = $versions.buildx.version
  Get-Verified "https://github.com/docker/buildx/releases/download/$buildx/buildx-$buildx.windows-amd64.exe" $versions.buildx.windowsSha256 (Join-Path $plugins 'docker-buildx.exe')

  $helper = $versions.credentialHelper.version
  Get-Verified "https://github.com/docker/docker-credential-helpers/releases/download/$helper/docker-credential-wincred-$helper.windows-amd64.exe" $versions.credentialHelper.windowsSha256 (Join-Path $bin 'docker-credential-wincred.exe')

  Copy-Item (Join-Path $root 'backend\THIRD-PARTY.md') (Join-Path $licenses 'THIRD-PARTY.md') -Force
  Copy-Item (Join-Path $root 'LICENSE') (Join-Path $licenses 'LICENSE') -Force

  # The tools' license and NOTICE files, from their source at the versions shipped.
  $notices = @(
    @{ Name = 'docker-cli'; Base = "https://raw.githubusercontent.com/docker/cli/v$docker"; Files = @('LICENSE', 'NOTICE') }
    @{ Name = 'compose'; Base = "https://raw.githubusercontent.com/docker/compose/$compose"; Files = @('LICENSE', 'NOTICE') }
    @{ Name = 'buildx'; Base = "https://raw.githubusercontent.com/docker/buildx/$buildx"; Files = @('LICENSE') }
    @{ Name = 'docker-credential-helpers'; Base = "https://raw.githubusercontent.com/docker/docker-credential-helpers/$helper"; Files = @('LICENSE') }
  )
  foreach ($notice in $notices) {
    $dir = Join-Path $licenses "windows\$($notice.Name)"
    New-Item -ItemType Directory -Force $dir | Out-Null
    foreach ($file in $notice.Files) {
      Write-Host "Downloading $($notice.Base)/$file"
      Invoke-WebRequest "$($notice.Base)/$file" -OutFile (Join-Path $dir $file) -UseBasicParsing
    }
  }
}
finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

Get-ChildItem $bin, $licenses -Recurse -File | ForEach-Object {
  $size = if ($_.Length -ge 1MB) { '{0,8:N1} MiB' -f ($_.Length / 1MB) } else { '{0,8:N1} KiB' -f ($_.Length / 1KB) }
  '{0,-60} {1}' -f $_.FullName.Substring($Output.Length).TrimStart('\'), $size
}
