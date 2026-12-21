<#
  Sets the app version from a release tag such as v1.2.3 (or 1.2.3). A missing patch means 0.

  Every crate inherits the app version from [workspace.package] in Cargo.toml. Keep a numeric
  pre-release suffix for the updater, but give Windows Installer only MAJOR.MINOR.PATCH.

    pwsh scripts\set-version.ps1 -Tag v1.0.0
#>
param(
  [Parameter(Mandatory)] [string] $Tag,
  [string] $Manifest = (Join-Path $PSScriptRoot '..\Cargo.toml')
)
$ErrorActionPreference = 'Stop'

if ($Tag -notmatch '^v?(?<major>[0-9]+)\.(?<minor>[0-9]+)(?:\.(?<patch>[0-9]+))?(?:-(?<pre>0|[1-9][0-9]*))?\z') {
  throw "'$Tag' is not a release version. Use v1.2 or v1.2.3, optionally with a numeric pre-release suffix such as v1.2.3-1."
}
$major = [int64] $Matches.major
$minor = [int64] $Matches.minor
$patch = if ($Matches.patch) { [int64] $Matches.patch } else { 0 }
$pre = if ($Matches.pre) { [int64] $Matches.pre } else { $null }
if ($major -gt 255 -or $minor -gt 255 -or $patch -gt 65535 -or ($null -ne $pre -and $pre -gt 65535)) {
  throw "'$Tag' does not fit an MSI version: major and minor go up to 255, patch and pre-release up to 65535."
}
$msiVersion = "$major.$minor.$patch"
$version = $msiVersion
if ($null -ne $pre) { $version += "-$pre" }

$text = Get-Content $Manifest -Raw
$pattern = '(?ms)(^\[workspace\.package\][^\[]*?^version\s*=\s*)"[^"]*"'
if ($text -notmatch $pattern) {
  throw "No version under [workspace.package] in $Manifest"
}
$text = ([regex] $pattern).Replace($text, "`${1}`"$version`"", 1)
[System.IO.File]::WriteAllText((Resolve-Path $Manifest), $text)

Write-Host "Version $version (MSI $msiVersion)"
if ($env:GITHUB_OUTPUT) {
  "version=$version" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
  "msi_version=$msiVersion" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
}
