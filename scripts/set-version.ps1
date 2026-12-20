<#
  Sets the app version from a release tag such as v1.2.3 (or 1.2.3).

  The version lives in [workspace.package] in Cargo.toml. Every crate inherits it, and so do the
  exe, the version shown in Settings and the MSI. MSI versions allow MAJOR and MINOR up to 255,
  PATCH up to 65535 and an optional numeric pre-release (v1.2.3-1).

    pwsh scripts\set-version.ps1 -Tag v1.0.0
#>
param(
  [Parameter(Mandatory)] [string] $Tag,
  [string] $Manifest = (Join-Path $PSScriptRoot '..\Cargo.toml')
)
$ErrorActionPreference = 'Stop'

if ($Tag -notmatch '^v?(?<major>0|[1-9]\d*)\.(?<minor>0|[1-9]\d*)\.(?<patch>0|[1-9]\d*)(?:-(?<pre>0|[1-9]\d*))?$') {
  throw "'$Tag' is not a release version. Use semantic versioning like v1.2.3 (an MSI also allows a numeric pre-release such as v1.2.3-1)."
}
$major = [int64] $Matches.major
$minor = [int64] $Matches.minor
$patch = [int64] $Matches.patch
$pre = if ($Matches.pre) { [int64] $Matches.pre } else { $null }
if ($major -gt 255 -or $minor -gt 255 -or $patch -gt 65535 -or ($null -ne $pre -and $pre -gt 65535)) {
  throw "'$Tag' does not fit an MSI version: major and minor go up to 255, patch and pre-release up to 65535."
}
$version = $Tag -replace '^v', ''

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
  "prerelease=$(if ($null -ne $pre) { 'true' } else { 'false' })" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
}
