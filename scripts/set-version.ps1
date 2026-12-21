<#
  Accepts a version tag in the form vX.Y or vX.Y.Z. A missing patch means 0.

  Every crate and the MSI inherit the stable version from [workspace.package] in Cargo.toml.

    pwsh scripts\set-version.ps1 -Tag v1.0.0
#>
param(
  [Parameter(Mandatory)] [string] $Tag,
  [string] $Manifest = (Join-Path $PSScriptRoot '..\Cargo.toml')
)
$ErrorActionPreference = 'Stop'

if ($Tag -cnotmatch '^v(?<major>[0-9]+)\.(?<minor>[0-9]+)(?:\.(?<patch>[0-9]+))?\z') {
  throw "'$Tag' is not a stable release version. Use v1.2 or v1.2.3 without a pre-release suffix."
}
$major = [int64] $Matches.major
$minor = [int64] $Matches.minor
$patch = if ($Matches.patch) { [int64] $Matches.patch } else { 0 }
if ($major -gt 255 -or $minor -gt 255 -or $patch -gt 65535) {
  throw "'$Tag' does not fit an MSI version: major and minor go up to 255, patch up to 65535."
}
$version = "$major.$minor.$patch"

$text = Get-Content $Manifest -Raw
$pattern = '(?ms)(^\[workspace\.package\][^\[]*?^version\s*=\s*)"[^"]*"'
if ($text -notmatch $pattern) {
  throw "No version under [workspace.package] in $Manifest"
}
$text = ([regex] $pattern).Replace($text, "`${1}`"$version`"", 1)
[System.IO.File]::WriteAllText((Resolve-Path $Manifest), $text)

Write-Host "Version $version"
if ($env:GITHUB_OUTPUT) {
  "version=$version" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
}
