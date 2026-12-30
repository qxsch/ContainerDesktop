#requires -Version 7.4
<#
.SYNOPSIS
  Writes the winget manifests of both editions for a release and checks them against winget's schema.

.DESCRIPTION
  winget installs Container Desktop; the app's own updater keeps it current. Each edition is its own package:
  qxsch.ContainerDesktop (full) and qxsch.ContainerDesktop.UI. This writes a version, an installer and an en-US locale
  manifest (schema 1.28.0) for each to <Output>\<PackageIdentifier>\<Version>, and lists them in
  <Output>\packages.json for submit.ps1. The installer URLs point at the release assets of -Tag.

  RequireExplicitUpgrade keeps `winget upgrade --all` away from the app, which updates itself. Both MSIs share an
  UpgradeCode, so installing one edition replaces the other and they are never installed side by side. The manifests
  therefore name each build by its own ProductCode only: winget gives up on an installed app that two packages claim by
  the same UpgradeCode (microsoft/winget-cli#6717). Both name the same Apps & Features entry, so a build that winget
  does not know matches both packages and is left alone instead of being taken for the wrong edition.

  Reads the MSIs with Windows Installer, so it runs on Windows only.

.EXAMPLE
  pwsh -File scripts\winget\manifests.ps1 -Tag v1.0.0 -Version 1.0.0 -Installers dist-release
#>
param(
    [Parameter(Mandatory)] [string]$Tag,
    [Parameter(Mandatory)] [string]$Version,
    # Holds the two x64 MSIs and any ARM64 MSIs, each with its .sha256 file.
    [Parameter(Mandatory)] [string]$Installers,
    [string]$Output = 'target/winget',
    [string]$ReleaseDate = (Get-Date -AsUTC -Format 'yyyy-MM-dd')
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$Installers = (Resolve-Path $Installers).Path
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)

$repo = 'qxsch/ContainerDesktop'
$privacyUrl = "https://github.com/$repo/blob/main/PRIVACY.md"
$manifestVersion = '1.28.0'
# winget-cli's JSON schemas for manifest 1.28.0, at the commit that last changed them.
$schemaCommit = 'dafe5e7795c6b36e2a8cea86aa9fddec898df795'
$schemaSha256 = [ordered]@{
    version       = '5c9fa37ebe70dd410114157d31e4d9e84451b2bb8890e1c4345b4c690406ee1a'
    installer     = '2caa4cd3a630c284b5ef750522e2e5861f751f376180b89cd29873eb30504ef4'
    defaultLocale = '734c069c82470e3436d274fb381bfbe03e22f8fbfae2d2dd50df7dc055a3e061'
}

$app = Get-Content (Join-Path $root 'src-tauri/tauri.conf.json') -Raw | ConvertFrom-Json
$full = Get-Content (Join-Path $root 'src-tauri/tauri.full.conf.json') -Raw | ConvertFrom-Json
$name = $app.productName
$publisher = $app.bundle.publisher
$editions = @(
    @{
        Id               = 'qxsch.ContainerDesktop'
        Asset            = 'full'
        PackageName      = $name
        Short            = $full.bundle.shortDescription
        Description      = $full.bundle.longDescription
        # WSL 2 needs Windows 10 version 2004.
        MinimumOSVersion = '10.0.19041.0'
        # Setup enables Virtual Machine Platform (and Hypervisor Platform on x64) where they are off and then exits
        # with 3010, which winget would otherwise report as a warning.
        SuccessCodes     = @(3010)
        # Setup chains the WSL MSI, which installs a service. The MSI is unsigned, so Windows Installer asks for a
        # second elevation for that package, which a silent install from a non-elevated process cannot grant. winget's
        # validation installs as a standard user; elevationRequired makes winget start msiexec elevated instead.
        Elevation        = 'elevationRequired'
        Tags             = 'containers', 'docker', 'docker-compose', 'buildx', 'kubernetes', 'moby', 'wsl', 'cdsbx', 'microvm'
    }
    @{
        Id          = 'qxsch.ContainerDesktop.UI'
        Asset       = 'ui'
        PackageName = "$name (UI only)"
        Short       = $app.bundle.shortDescription
        Description = $app.bundle.longDescription
        Tags        = 'containers', 'docker', 'kubernetes', 'moby', 'rancher-desktop', 'wsl'
    }
)

function Get-MsiProperties([string]$Path) {
    $msi = New-Object -ComObject WindowsInstaller.Installer
    $db = $msi.OpenDatabase($Path, 0)
    try {
        $properties = @{}
        $properties.Architecture = ($db.SummaryInformation(0).Property(7) -split ';')[0]
        foreach ($property in 'ProductName', 'ProductVersion', 'Manufacturer', 'ProductCode', 'ALLUSERS') {
            $view = $db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$property'")
            $view.Execute()
            $record = $view.Fetch()
            $properties[$property] = if ($record) { $record.StringData(1) }
            $view.Close()
        }
        $properties
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($msi)
    }
}

# Plain YAML where that is unambiguous, single quotes otherwise: GUIDs, versions, dates, hashes and
# anything YAML could read as another type.
function Format-Scalar($Value) {
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [int]) { return [string]$Value }
    $text = [string]$Value
    $plain = $text -match '^[A-Za-z][^\r\n]*$' -and $text -notmatch ': |:$| #|\s$' -and
        $text -notmatch '^(?i:true|false|yes|no|on|off|null|y|n)$'
    if ($plain) { $text } else { "'" + $text.Replace("'", "''") + "'" }
}

function ConvertTo-WingetYaml([Collections.IDictionary]$Map) {
    foreach ($key in $Map.Keys) {
        $value = $Map[$key]
        if ($value -is [array]) {
            "${key}:"
            foreach ($item in $value) {
                if ($item -is [Collections.IDictionary]) {
                    $lines = @(ConvertTo-WingetYaml $item)
                    "- $($lines[0])"
                    $lines | Select-Object -Skip 1 | ForEach-Object { "  $_" }
                } else {
                    "- $(Format-Scalar $item)"
                }
            }
        } else {
            "${key}: $(Format-Scalar $value)"
        }
    }
}

$schemaDir = Join-Path ([IO.Path]::GetTempPath()) "cd-winget-schema-$schemaCommit"
New-Item -ItemType Directory -Force $schemaDir | Out-Null
$schemas = @{}
foreach ($type in $schemaSha256.Keys) {
    $file = Join-Path $schemaDir "$type.json"
    if (!(Test-Path $file) -or (Get-FileHash $file).Hash -ne $schemaSha256[$type]) {
        Invoke-WebRequest "https://raw.githubusercontent.com/microsoft/winget-cli/$schemaCommit/schemas/JSON/manifests/v$manifestVersion/manifest.$type.$manifestVersion.json" -OutFile $file
        if ((Get-FileHash $file).Hash -ne $schemaSha256[$type]) { throw "The winget $type schema does not match its pinned SHA-256" }
    }
    $schemas[$type] = Get-Content $file -Raw
}

function Get-Installer($edition, [string]$arch) {
    $asset = "ContainerDesktop-$Version-$arch-$($edition.Asset).msi"
    $msiPath = Join-Path $Installers $asset
    if (!(Test-Path -LiteralPath $msiPath)) { throw "$asset is missing in $Installers" }
    $sha256 = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash
    $checksum = "$msiPath.sha256"
    if (!(Test-Path -LiteralPath $checksum)) { throw "$asset.sha256 is missing in $Installers" }
    if ((Get-Content -LiteralPath $checksum -Raw).Trim() -cne "$($sha256.ToLowerInvariant())  $asset") {
        throw "$asset does not match $asset.sha256"
    }
    $msiInfo = Get-MsiProperties $msiPath
    if ($msiInfo.Architecture -ne $arch) { throw "$asset targets $($msiInfo.Architecture), not $arch" }
    if ($msiInfo.ProductVersion -ne $Version) { throw "$asset is version $($msiInfo.ProductVersion), not $Version" }
    if ($msiInfo.ProductName -cne $name -or $msiInfo.Manufacturer -cne $publisher) {
        throw "$asset registers as '$($msiInfo.ProductName)' by '$($msiInfo.Manufacturer)', not '$name' by '$publisher'"
    }
    if ($msiInfo.ALLUSERS -ne '1') { throw "$asset is not a per-machine installer" }
    if ($msiInfo.ProductCode -notmatch '^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$') { throw "$asset has no valid ProductCode" }
    $url = "https://github.com/$repo/releases/download/$Tag/$asset"
    Write-Host "$asset (ProductCode $($msiInfo.ProductCode), SHA-256 $sha256)"
    [ordered]@{
        Architecture           = $arch
        InstallerUrl           = $url
        InstallerSha256        = $sha256
        ProductCode            = $msiInfo.ProductCode
        AppsAndFeaturesEntries = @([ordered]@{
                DisplayName = $name
                Publisher   = $publisher
                ProductCode = $msiInfo.ProductCode
            })
    }
}

$packages = foreach ($edition in $editions) {
    $id = $edition.Id
    $entries = @(Get-Installer $edition 'x64')
    if (Test-Path -LiteralPath (Join-Path $Installers "ContainerDesktop-$Version-arm64-$($edition.Asset).msi")) {
        $entries += Get-Installer $edition 'arm64'
    }
    $installer = [ordered]@{
        PackageIdentifier      = $id
        PackageVersion         = $Version
        InstallerType          = 'wix'
        Scope                  = 'machine'
        InstallModes           = @('interactive', 'silent', 'silentWithProgress')
        UpgradeBehavior        = 'install'
        RequireExplicitUpgrade = $true
        ReleaseDate            = $ReleaseDate
        Installers             = $entries
        ManifestType           = 'installer'
        ManifestVersion        = $manifestVersion
    }
    if ($edition.SuccessCodes) { $installer.Insert(5, 'InstallerSuccessCodes', @($edition.SuccessCodes)) }
    if ($edition.Elevation) { $installer.Insert(4, 'ElevationRequirement', $edition.Elevation) }
    if ($edition.MinimumOSVersion) { $installer.Insert(2, 'MinimumOSVersion', $edition.MinimumOSVersion) }
    $manifests = [ordered]@{
        version       = [ordered]@{
            PackageIdentifier = $id
            PackageVersion    = $Version
            DefaultLocale     = 'en-US'
            ManifestType      = 'version'
            ManifestVersion   = $manifestVersion
        }
        installer     = $installer
        defaultLocale = [ordered]@{
            PackageIdentifier   = $id
            PackageVersion      = $Version
            PackageLocale       = 'en-US'
            Publisher           = $publisher
            PublisherUrl        = 'https://github.com/qxsch'
            PublisherSupportUrl = "https://github.com/$repo/issues"
            PrivacyUrl          = $privacyUrl
            Author              = $publisher
            PackageName         = $edition.PackageName
            PackageUrl          = "https://github.com/$repo"
            License             = $app.bundle.license
            LicenseUrl          = "https://github.com/$repo/blob/$Tag/LICENSE"
            ShortDescription    = $edition.Short
            Description         = $edition.Description
            Tags                = @($edition.Tags)
            ReleaseNotesUrl     = "https://github.com/$repo/releases/tag/$Tag"
            ManifestType        = 'defaultLocale'
            ManifestVersion     = $manifestVersion
        }
    }

    $dir = Join-Path $Output $id $Version
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    New-Item -ItemType Directory -Force $dir | Out-Null
    foreach ($type in $manifests.Keys) {
        $manifest = $manifests[$type]
        $errors = $null
        if (!(Test-Json -Json ($manifest | ConvertTo-Json -Depth 10) -Schema $schemas[$type] -ErrorVariable errors -ErrorAction SilentlyContinue)) {
            throw "The $type manifest of $id does not match winget's schema: $($errors -join '; ')"
        }
        $file = switch ($type) {
            version { "$id.yaml" }
            installer { "$id.installer.yaml" }
            defaultLocale { "$id.locale.en-US.yaml" }
        }
        $lines = @(
            "# yaml-language-server: `$schema=https://aka.ms/winget-manifest.$type.$manifestVersion.schema.json"
            "# Created by scripts/winget/manifests.ps1 in https://github.com/$repo"
            ''
            ConvertTo-WingetYaml $manifest
        )
        # The schema makes PrivacyUrl optional, but winget policy 1.5.1 applies to both editions.
        if ($type -eq 'defaultLocale' -and $lines -cnotcontains "PrivacyUrl: $privacyUrl") {
            throw "$file must link to the product privacy policy at $privacyUrl"
        }
        [IO.File]::WriteAllText((Join-Path $dir $file), ($lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    }
    Write-Host "$id $Version`: $dir"
    [ordered]@{ id = $id; version = $Version; path = "$id/$Version"; url = $entries[0].InstallerUrl; sha256 = $entries[0].InstallerSha256 }
}
ConvertTo-Json @($packages) -Depth 3 | Set-Content (Join-Path $Output 'packages.json') -Encoding utf8NoBOM
