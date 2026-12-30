#requires -Version 7.4
<#
.SYNOPSIS
  Submits the manifests that manifests.ps1 wrote to microsoft/winget-pkgs, one pull request per package.

.DESCRIPTION
  Reads <Manifests>\packages.json and opens a pull request with wingetcreate for each package version that
  winget-pkgs neither has nor has an open pull request for, so running it again for the same release submits nothing
  twice; versions older than one winget-pkgs has are skipped too. A package's first version goes in as "New package",
  every later one as "New version". <Manifests> can also be the winget-manifests artifact of a winget.yml run, to
  submit by hand.

  wingetcreate takes the GitHub token from WINGET_CREATE_GITHUB_TOKEN: a classic personal access token with the
  public_repo scope (fine-grained tokens do not work). The Microsoft Open Source enterprise, which owns winget-pkgs,
  rejects classic tokens of its members that live longer than 8 days. wingetcreate forks winget-pkgs to the token's
  account when that has no fork yet, and that account authors the pull requests. The lookups in winget-pkgs use gh, with
  GH_TOKEN or gh's login.

  -DryRun does all of that except the submission, and needs no WINGET_CREATE_GITHUB_TOKEN. -Package limits the
  submission to the given package identifiers, for example to resubmit one edition.

.EXAMPLE
  $env:WINGET_CREATE_GITHUB_TOKEN = '<token>'; pwsh -File scripts\winget\submit.ps1 -Manifests target\winget
#>
param(
    [string]$Manifests = 'target/winget',
    [string[]]$Package,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

$wingetcreateUrl = 'https://github.com/microsoft/winget-create/releases/download/v1.28.1.0/wingetcreate.exe'
$wingetcreateSha256 = '63d980ba79e97042395bd6eb5992c2db9e01e9e7a8a22958a95c288f27310413'

$packages = @(Get-Content (Join-Path $Manifests 'packages.json') -Raw | ConvertFrom-Json)
if (!$packages) { throw "No packages in $Manifests\packages.json" }
if ($Package) {
    $unknown = @($Package | Where-Object { $_ -notin $packages.id })
    if ($unknown) { throw "Not in $Manifests\packages.json: $($unknown -join ', ')" }
    $packages = @($packages | Where-Object id -In $Package)
}
if (!$DryRun -and !$env:WINGET_CREATE_GITHUB_TOKEN) {
    throw 'WINGET_CREATE_GITHUB_TOKEN is not set: a classic GitHub personal access token with the public_repo scope'
}

$wingetcreate = Join-Path ([IO.Path]::GetTempPath()) "wingetcreate-$wingetcreateSha256.exe"
if (!(Test-Path $wingetcreate) -or (Get-FileHash $wingetcreate).Hash -ne $wingetcreateSha256) {
    Invoke-WebRequest $wingetcreateUrl -OutFile $wingetcreate
    if ((Get-FileHash $wingetcreate).Hash -ne $wingetcreateSha256) { throw 'wingetcreate.exe does not match its pinned SHA-256' }
}

# The directory names below manifests/<first letter>/<publisher>/<package>; a 404 means winget-pkgs has none.
function Get-WingetPkgsDirectory([string]$Path) {
    $out = gh api "repos/microsoft/winget-pkgs/contents/$Path" 2>&1
    if ($LASTEXITCODE -eq 0) { return @(($out -join "`n" | ConvertFrom-Json) | Where-Object type -EQ 'dir' | ForEach-Object name) }
    if ("$out" -match 'HTTP 404') { return @() }
    throw "Could not read $Path in microsoft/winget-pkgs: $out"
}

function Write-Summary([string]$Line) {
    Write-Host $Line
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content $env:GITHUB_STEP_SUMMARY $Line }
}

# Once, before the first submission: a rejected token fails here with GitHub's reason rather than in wingetcreate.
$tokenChecked = $false
function Assert-WingetToken {
    if ($script:tokenChecked) { return }
    $saved = $env:GH_TOKEN
    try {
        $env:GH_TOKEN = $env:WINGET_CREATE_GITHUB_TOKEN
        $out = gh api repos/microsoft/winget-pkgs --jq .full_name 2>&1
        $ok = $LASTEXITCODE -eq 0
    } finally {
        $env:GH_TOKEN = $saved
    }
    if (!$ok) {
        $message = "The winget token cannot access microsoft/winget-pkgs: $out. Create a new classic personal access token with the public_repo scope, at most 7 days for members of the Microsoft Open Source enterprise, and store it as WINGET_TOKEN."
        if ($env:GITHUB_ACTIONS) { Write-Host "::error::$message" }
        throw $message
    }
    $script:tokenChecked = $true
}

$failed = @()
foreach ($entry in $packages) {
    $id = $entry.id
    $version = $entry.version
    $path = "manifests/$($id.Substring(0, 1).ToLowerInvariant())/$($id.Replace('.', '/'))"
    # Version folders only: qxsch.ContainerDesktop's folder also holds the UI edition's.
    $versions = @(Get-WingetPkgsDirectory $path | Where-Object { $_ -match '^\d' })
    if ($versions -contains $version) {
        Write-Summary "- ${id} ${version}: already in winget-pkgs"
        continue
    }
    # Never hand winget an older version than it already has, for example when an old run is re-run.
    $newer = @($versions | Where-Object { $v = $null; [version]::TryParse($_, [ref]$v) -and $v -gt [version]$version })
    if ($newer) {
        Write-Summary "- ${id} ${version}: skipped, winget-pkgs already has $($newer -join ', ')"
        continue
    }
    $same = "(?<![\w.])$([regex]::Escape($id))(?![\w.]).*(?<![\w.])$([regex]::Escape($version))(?![\w.])"
    $open = @(gh pr list --repo microsoft/winget-pkgs --state open --search "$id in:title" --json title,url --limit 100 | ConvertFrom-Json |
            Where-Object { $_.title -match $same })
    if ($LASTEXITCODE -ne 0) { throw 'Could not list the open pull requests of microsoft/winget-pkgs' }
    if ($open) {
        Write-Summary "- ${id} ${version}: already submitted in $($open[0].url)"
        continue
    }
    $title = if ($versions) { "New version: $id version $version" } else { "New package: $id version $version" }
    $dir = Join-Path $Manifests $entry.path
    if (!(Test-Path -LiteralPath $dir -PathType Container)) { throw "The manifests of $id $version are missing in $dir" }
    if ($DryRun) {
        Write-Summary "- ${id} ${version}: would submit ""$title"" (dry run)"
        continue
    }
    Assert-WingetToken
    & $wingetcreate submit --prtitle $title --no-open $dir 2>&1 | Tee-Object -Variable log | Out-Host
    $pr = [regex]::Match(($log -join "`n"), 'https://github\.com/microsoft/winget-pkgs/pull/\d+').Value
    if ($LASTEXITCODE -ne 0 -or !$pr) {
        Write-Summary "- ${id} ${version}: submission failed, see the log"
        $failed += $id
        continue
    }
    Write-Summary "- ${id} ${version}: submitted ""$title"" in $pr"
}
if ($failed) { throw "Could not submit $($failed -join ', ') to winget-pkgs" }
