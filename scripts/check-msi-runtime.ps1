# Fails when an executable in the MSI needs the Visual C++ runtime (vcruntime140.dll, msvcp140.dll), which is
# not part of Windows. A clean machine cannot start such a program, and the full installer runs cd-wsl-setup.exe
# during setup. .cargo\config.toml links the runtime statically. WiX ships dark.exe alongside the candle.exe
# and light.exe Tauri used for this build.
param([Parameter(Mandatory)] [string]$Path)
$ErrorActionPreference = 'Stop'

function Get-ImportedDlls([string]$FilePath) {
    $stream = [IO.File]::OpenRead($FilePath)
    try {
        $pe = [System.Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if (-not $pe.PEHeaders.IsExe -and -not $pe.PEHeaders.IsDll) { return }
            $table = $pe.PEHeaders.PEHeader.ImportTableDirectory
            if ($table.Size -eq 0) { return }
            for ($rva = $table.RelativeVirtualAddress; ; $rva += 20) {
                $descriptor = $pe.GetSectionData($rva).GetReader()
                $lookup = $descriptor.ReadUInt32(); $null = $descriptor.ReadUInt64(); $name = $descriptor.ReadUInt32()
                if ($lookup -eq 0 -and $name -eq 0) { break }
                $reader = $pe.GetSectionData([int]$name).GetReader()
                $bytes = [Collections.Generic.List[byte]]::new()
                while (($b = $reader.ReadByte()) -ne 0) { $bytes.Add($b) }
                [Text.Encoding]::ASCII.GetString($bytes.ToArray())
            }
        } finally { $pe.Dispose() }
    } catch [BadImageFormatException] {
        return
    } finally { $stream.Dispose() }
}

$dark = Join-Path $env:LOCALAPPDATA 'tauri\WixTools-3.14.1\dark.exe'
$Path = (Resolve-Path -LiteralPath $Path).Path
$work = [IO.Directory]::CreateTempSubdirectory('cd-msi-runtime-').FullName
try {
    $source = Join-Path $work 'installer.wxs'
    & $dark -nologo -x $work -o $source $Path | Out-Null
    if ($LASTEXITCODE) { throw "Could not inspect $Path" }
    [xml]$wix = Get-Content -Raw -LiteralPath $source
    $programs = @($wix.GetElementsByTagName('File') | Where-Object Name -Like '*.exe' |
        ForEach-Object { [pscustomobject]@{ Name = $_.Name; Path = Join-Path $work "File\$($_.Id)" } })
    $programs += @(Get-ChildItem -LiteralPath (Join-Path $work 'Binary') -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike 'Wix*' } | ForEach-Object { [pscustomobject]@{ Name = "Binary $($_.Name)"; Path = $_.FullName } })
    $failed = @()
    foreach ($program in $programs) {
        $runtime = @(Get-ImportedDlls $program.Path | Where-Object { $_ -match '^(vcruntime|msvcp)\d+' })
        if ($runtime) { $failed += "$($program.Name): $($runtime -join ', ')" } else { Write-Host "$($program.Name): no Visual C++ runtime" }
    }
    if ($failed) { throw "These programs need the Visual C++ runtime, which Windows does not include:`n$($failed -join "`n")" }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
