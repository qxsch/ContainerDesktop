#requires -Version 7.4
<#
.SYNOPSIS
  Builds the experimental cdsbx microVM CLI: its runtime pack (OpenVMM, Linux kernels, initramfs and guest images) and,
  on Windows, cdsbx.exe.

.DESCRIPTION
  Versions and SHA-256 checksums come from backend\versions.json. On Windows the Linux steps run in the WSL distribution
  "Ubuntu"; on Linux they run directly, the guest image steps as root. -Licenses also writes the runtime's third-party
  notices and source links to <Licenses>\cdsbx, which needs network access and root. Only the full installer bundles
  cdsbx; scripts\cdsbx\stage.ps1 puts it into backend\dist.

.EXAMPLE
  .\scripts\cdsbx\build.ps1

.EXAMPLE
  ./scripts/cdsbx/build.ps1 -Runtime backend/dist/bin/cdsbx-runtime -Licenses backend/dist/licenses
#>
param(
    [string]$Runtime = 'target/release/cdsbx-runtime',
    [string]$Licenses,
    [switch]$RebuildImages,
    [switch]$RebuildKernel
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '../..')
$pins = Get-Content backend/versions.json -Raw | ConvertFrom-Json
$release = $pins.cdsbx.nvxRelease
$cache = 'target/cdsbx'
$nvx = "$cache/nvx-0.1.0-windows-whp"
New-Item -ItemType Directory -Force $cache, $Runtime | Out-Null
$curl = if ($IsWindows) { 'curl.exe' } else { 'curl' }
function Fetch($url, $path, $sha256) {
    if (!(Test-Path -LiteralPath $path)) {
        & $curl -fsSL --retry 3 $url -o "$path.partial"
        Move-Item "$path.partial" $path
    }
    if ((Get-FileHash $path).Hash -ne $sha256) { throw "Digest mismatch for $path" }
}
function Linux([string]$script, [switch]$root) {
    if ($IsWindows) {
        if ($root) { wsl -d Ubuntu -u root -- bash $script @args } else { wsl -d Ubuntu -- bash $script @args }
    } elseif ($root -and (id -u) -ne '0') {
        sudo bash $script @args
    } else {
        bash $script @args
    }
}
# WSL runs in the same directory; it needs a relative path with forward slashes.
function Relative([string]$path) {
    [IO.Path]::GetRelativePath((Get-Location).Path, (New-Item -ItemType Directory -Force $path).FullName) -replace '\\', '/'
}

Fetch "https://github.com/microsoft/nvx/releases/download/$release/nvx-0.1.0-windows-whp.zip" "$cache/nvx.zip" $pins.cdsbx.nvxWindowsZipSha256
$stamp = "$nvx/.zip-sha256"
if (!(Test-Path $stamp) -or (Get-Content $stamp) -ne $pins.cdsbx.nvxWindowsZipSha256) {
    [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path "$cache/nvx.zip").Path, (Resolve-Path $cache).Path, $true)
    Set-Content $stamp $pins.cdsbx.nvxWindowsZipSha256
}
$openvmm = (Get-Content "$nvx/SOURCE-MANIFEST.json" -Raw | ConvertFrom-Json).openvmm.source_revision
if ($openvmm -notmatch '^[0-9a-f]{40}$') { throw "Unexpected OpenVMM revision in the NVX source manifest: $openvmm" }
$commit = if ($env:GITHUB_SHA) { $env:GITHUB_SHA } else { git rev-parse HEAD }
# The Linux scripts read the pins from here.
(@(
    "NVX_RELEASE=$release"
    "NVX_COMMIT=$($pins.cdsbx.nvxCommit)"
    "OPENVMM_COMMIT=$openvmm"
    "LINUX_VERSION=$($pins.cdsbx.linux)"
    "LINUX_SHA256=$($pins.cdsbx.linuxTarSha256)"
    "DOCKER_VERSION=$($pins.docker.version)"
    "COMPOSE_VERSION=$($pins.compose.version)"
    "BUILDX_VERSION=$($pins.buildx.version)"
    "REPO_COMMIT=$commit"
) -join "`n") + "`n" | Set-Content "$cache/pins.sh" -NoNewline -Encoding utf8NoBOM

$linux = $pins.cdsbx.linux
Fetch "https://cdn.kernel.org/pub/linux/kernel/v$($linux.Split('.')[0]).x/linux-$linux.tar.xz" "$cache/linux.tar.xz" $pins.cdsbx.linuxTarSha256
$missingKernels = 'vmlinux', 'vmlinux-docker' | Where-Object { !(Test-Path "$cache/$_") -or !(Test-Path "$cache/$_.config") }
$kernelFormat = (Get-FileHash scripts/cdsbx/kernel.sh).Hash
$kernelStamp = "$cache/kernel-format"
if ($RebuildKernel -or $missingKernels -or !(Test-Path $kernelStamp) -or (Get-Content $kernelStamp -Raw) -ne $kernelFormat) {
    if (!(Test-Path target/nvx-src)) {
        git clone --quiet --depth 1 --branch $release https://github.com/microsoft/nvx.git target/nvx-src
    }
    if ((git -C target/nvx-src rev-parse HEAD) -ne $pins.cdsbx.nvxCommit) { throw 'NVX source mismatch' }
    Linux scripts/cdsbx/kernel.sh
    Set-Content $kernelStamp $kernelFormat -NoNewline
}
$missingImages = 'base', 'dev', 'docker' | Where-Object { !(Test-Path "$cache/$_.erofs") -or !(Test-Path "$cache/$_.apk-installed") }
$imageFormat = (Get-FileHash scripts/cdsbx/images.sh).Hash
$formatPath = "$cache/erofs-format"
$dockerTgz = { Fetch "https://download.docker.com/linux/static/stable/x86_64/docker-$($pins.docker.version).tgz" "$cache/docker.tgz" $pins.docker.linuxTgzSha256 }
if ($RebuildImages -or $missingImages -or !(Test-Path $formatPath) -or (Get-Content $formatPath -Raw) -ne $imageFormat) {
    & $dockerTgz
    Fetch "https://github.com/docker/compose/releases/download/$($pins.compose.version)/docker-compose-linux-x86_64" "$cache/docker-compose" $pins.compose.linuxSha256
    Fetch "https://github.com/docker/buildx/releases/download/$($pins.buildx.version)/buildx-$($pins.buildx.version).linux-amd64" "$cache/docker-buildx" $pins.buildx.linuxSha256
    Linux scripts/cdsbx/images.sh -root
    Set-Content $formatPath $imageFormat -NoNewline
}
if ($IsWindows) { $env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = 'rust-lld' }
cargo build --locked -p cdsbx-init --target x86_64-unknown-linux-musl --release
Linux scripts/cdsbx/initramfs.sh
Copy-Item "$nvx/bin/openvmm.exe", "$cache/vmlinux", "$cache/vmlinux-docker", "$cache/initramfs.gz", "$cache/base.erofs", "$cache/dev.erofs", "$cache/docker.erofs" $Runtime -Force
$manifest = [ordered]@{}
Get-ChildItem $Runtime -File | Where-Object Name -ne runtime.json | Sort-Object Name | ForEach-Object {
    $manifest[$_.Name] = (Get-FileHash $_.FullName).Hash.ToLowerInvariant()
}
$manifest | ConvertTo-Json | Set-Content "$Runtime/runtime.json" -Encoding utf8NoBOM
if ($Licenses) {
    & $dockerTgz
    Linux scripts/cdsbx/notices.sh -root (Relative $Licenses)
}
if ($IsWindows) { cargo build --locked --release -p cdsbx }
