# Inspect the packaged files, not just Cargo's output or the release asset name. WiX
# ships dark.exe alongside the candle.exe and light.exe Tauri used for this build.
param(
    [Parameter(Mandatory)] [string]$Path,
    [ValidateSet('ui', 'full')] [string]$Edition = 'ui'
)
$ErrorActionPreference = 'Stop'

function Test-Arm64Binary([string]$FilePath, [string]$Name) {
    $stream = [IO.File]::OpenRead($FilePath)
    try {
        $pe = [System.Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            $machine = $pe.PEHeaders.CoffHeader.Machine
            if ($machine -ne 'Arm64') { throw "$Name is $machine, not ARM64" }
            Write-Host "${Name}: $machine"
        } finally { $pe.Dispose() }
    } finally { $stream.Dispose() }
}

$dark = Join-Path $env:LOCALAPPDATA 'tauri\WixTools-3.14.1\dark.exe'
$Path = (Resolve-Path -LiteralPath $Path).Path
$installer = New-Object -ComObject WindowsInstaller.Installer
if ($installer.SummaryInformation($Path, 0).Property(7) -notmatch '^Arm64;') { throw 'Expected an ARM64 MSI' }
$work = [IO.Directory]::CreateTempSubdirectory('cd-arm64-msi-').FullName
try {
    $source = Join-Path $work 'installer.wxs'
    # dark folds the stock WixUI dialogs into a UIRef. It then prints DARK1059 for the 7 ControlEvent rows that match no stock
    # row (3 are Tauri's own, 4 differ from a stock row by a resolved WiX variable), because it folded their Control rows away.
    # The MSI has them all. The warnings stay visible. Only the File, Directory and Binary tables are read here.
    & $dark -nologo -x $work -o $source $Path
    if ($LASTEXITCODE) { throw "Could not inspect $Path" }
    [xml]$wix = Get-Content -Raw -LiteralPath $source
    $files = @($wix.GetElementsByTagName('File'))
    $expected = 'containerdesktop.exe', 'cd-mcp.exe'
    if ($Edition -eq 'full') {
        $expected += 'docker.exe', 'docker-compose.exe', 'docker-buildx.exe', 'docker-credential-wincred.exe'
        Test-Arm64Binary (Join-Path $work 'Binary\CdWslSetup') 'cd-wsl-setup.exe'
        $metadata = @($files | Where-Object Name -EQ 'manifest.json')
        if ($metadata.Count -ne 1) { throw 'Expected a single backend manifest' }
        $manifest = Get-Content -Raw -LiteralPath (Join-Path $work "File\$($metadata[0].Id)") | ConvertFrom-Json
        $disk = @($files | Where-Object Name -EQ 'container-desktop-system.vhdx.gz')
        if ($manifest.arch -ne 'arm64' -or $manifest.format -ne 2 -or $disk.Count -ne 1 -or $disk[0].Name -ne $manifest.system) {
            throw 'Expected the ARM64 WSL system disk and manifest'
        }
        $hash = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $work "File\$($disk[0].Id)")
        if ($hash.Hash -ne $manifest.sha256) { throw 'The WSL disk does not match the packaged manifest' }
    } elseif (Test-Path -LiteralPath (Join-Path $work 'Binary\CdWslSetup')) {
        throw 'Unexpected WSL installer in the UI edition'
    }
    $executables = @($files | Where-Object Name -Like '*.exe')
    $payload = if ($Edition -eq 'ui') { $files.Name } else { $executables.Name }
    if (Compare-Object $expected $payload) { throw "Unexpected $Edition installer payload: $($payload -join ', ')" }
    if ($wix.GetElementsByTagName('Directory').Name -contains 'cdsbx-runtime') { throw 'Unexpected cdsbx runtime' }
    foreach ($file in $executables) {
        Test-Arm64Binary (Join-Path $work "File\$($file.Id)") $file.Name
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
