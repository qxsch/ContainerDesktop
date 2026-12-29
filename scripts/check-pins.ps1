<#
.SYNOPSIS
  Warns when a pinned dependency in backend\versions.json is behind its latest stable upstream release.

.DESCRIPTION
  Compares the pinned WSL, Trivy, Grype and Syft releases with each project's latest stable GitHub release (GitHub's
  "latest release" skips drafts and pre-releases). An outdated pin becomes a warning annotation on its line in
  versions.json and a row in the job summary, together with the new release's asset and SHA-256 so the pin is quick to
  update. The check never fails: pins move on purpose, after testing, not automatically.

  GITHUB_TOKEN, when set, raises GitHub's API rate limit; without it the check still works for a handful of runs an hour.

.EXAMPLE
  ./scripts/check-pins.ps1
#>
[CmdletBinding()]
param(
    [string]$Versions = (Join-Path $PSScriptRoot '..\backend\versions.json')
)

$ErrorActionPreference = 'Stop'
$inActions = $env:GITHUB_ACTIONS -eq 'true'
$pins = Get-Content $Versions -Raw | ConvertFrom-Json
$lines = Get-Content $Versions

$checks = @(
    @{ Name = 'WSL'; Section = 'wsl'; Repo = 'microsoft/WSL'; Pinned = $pins.wsl.version; Asset = { param($v) "wsl.$v.0.x64.msi" }; Arm = { param($v) "wsl.$v.0.arm64.msi" }; Keys = 'wsl.version, wsl.x64MsiSha256, wsl.arm64MsiSha256' }
    @{ Name = 'Trivy'; Section = 'trivy'; Repo = 'aquasecurity/trivy'; Pinned = $pins.scanners.trivy.version; Asset = { param($v) "trivy_${v}_windows-64bit.zip" }; Keys = 'scanners.trivy.version, scanners.trivy.windowsZipSha256'; Mac = { param($v) "trivy_${v}_macOS-ARM64.tar.gz", "trivy_${v}_macOS-64bit.tar.gz" } }
    @{ Name = 'Grype'; Section = 'grype'; Repo = 'anchore/grype'; Pinned = $pins.scanners.grype.version; Asset = { param($v) "grype_${v}_windows_amd64.zip" }; Keys = 'scanners.grype.version, scanners.grype.windowsZipSha256'; Mac = { param($v) "grype_${v}_darwin_arm64.tar.gz", "grype_${v}_darwin_amd64.tar.gz" } }
    @{ Name = 'Syft'; Section = 'syft'; Repo = 'anchore/syft'; Pinned = $pins.scanners.syft.version; Asset = { param($v) "syft_${v}_windows_amd64.zip" }; Arm = { param($v) "syft_${v}_windows_arm64.zip" }; Keys = 'scanners.syft.version, scanners.syft.windowsZipSha256, scanners.syft.windowsArm64ZipSha256'; Mac = { param($v) "syft_${v}_darwin_arm64.tar.gz", "syft_${v}_darwin_amd64.tar.gz" } }
)

function ConvertTo-Version([string]$text) {
    $match = [regex]::Match($text.Trim(), '^v?(\d+(?:\.\d+){1,3})$')
    if ($match.Success) { [version]$match.Groups[1].Value } else { $null }
}

# The line of the section's "version" key, so the warning points at the pin itself.
function Find-PinLine([string]$section) {
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match ('^\s*"' + [regex]::Escape($section) + '"\s*:\s*\{')) {
            for ($j = $i + 1; $j -lt $lines.Count; $j++) {
                if ($lines[$j] -match '"version"') { return $j + 1 }
            }
        }
    }
    1
}

function Write-PinWarning([string]$title, [string]$message, [int]$line) {
    if ($inActions) {
        # Workflow commands end at a line break, so the message stays on one line.
        Write-Output "::warning file=backend/versions.json,line=$line,title=$title::$message"
    } else {
        Write-Host "WARNING  $title`: $message" -ForegroundColor Yellow
    }
}

$headers = @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28'; 'User-Agent' = 'ContainerDesktop-pin-check' }
if ($env:GITHUB_TOKEN) { $headers.Authorization = "Bearer $env:GITHUB_TOKEN" }

$rows = @()
$details = @()
foreach ($check in $checks) {
    $line = Find-PinLine $check.Section
    $pinned = ConvertTo-Version $check.Pinned
    if (-not $pinned) {
        Write-PinWarning "Pin check: $($check.Name)" "The pinned version '$($check.Pinned)' in backend/versions.json is not a release version." $line
        $rows += "| $($check.Name) | ``$($check.Pinned)`` | | :warning: not a release version |"
        continue
    }
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$($check.Repo)/releases/latest" -Headers $headers -TimeoutSec 30
    } catch {
        Write-PinWarning "Pin check: $($check.Name)" "Could not read the latest $($check.Name) release from $($check.Repo): $($_.Exception.Message)" $line
        $rows += "| $($check.Name) | ``$pinned`` | | :grey_question: could not check |"
        continue
    }
    $latest = ConvertTo-Version $release.tag_name
    if (-not $latest) {
        $rows += "| $($check.Name) | ``$pinned`` | ``$($release.tag_name)`` | :grey_question: unrecognised tag |"
        continue
    }
    $link = "[$($release.tag_name)]($($release.html_url))"
    if ($latest -gt $pinned) {
        $asset = & $check.Asset $latest.ToString()
        $found = $release.assets | Where-Object name -EQ $asset | Select-Object -First 1
        $sha = if ($found -and $found.digest -match '^sha256:([0-9a-f]{64})$') { $Matches[1] } else { $null }
        $published = ([datetime]$release.published_at).ToString('yyyy-MM-dd')
        Write-PinWarning "Outdated pin: $($check.Name)" "$($check.Name) $pinned is pinned in backend/versions.json, but $latest is the latest stable release (published $published, $($release.html_url))." $line
        $rows += "| $($check.Name) | ``$pinned`` | $link | :warning: outdated |"
        $details += "#### $($check.Name) $latest"
        $details += ''
        $details += "Update ``$($check.Keys)`` in ``backend/versions.json``."
        $details += ''
        if ($found) {
            $details += "- Asset: [$asset]($($found.browser_download_url)) ($([math]::Round($found.size / 1MB, 1)) MiB)"
            $details += $(if ($sha) { "- SHA-256 (as published by GitHub): ``$sha``" } else { '- SHA-256: GitHub publishes no digest for this asset; take it from the release checksums.' })
        } else {
            $details += "- The release has no asset named ``$asset``; the download URL pattern may have changed."
        }
        if ($check.Arm) {
            $name = & $check.Arm $latest.ToString()
            $digest = ($release.assets | Where-Object name -EQ $name | Select-Object -First 1).digest -replace '^sha256:', ''
            $details += "- Windows ARM64: ``$name``: ``$digest``"
        }
        if ($check.Mac) {
            $details += '- macOS (`macArm64TarSha256`, `macX64TarSha256`), which must move with the version:'
            foreach ($name in (& $check.Mac $latest.ToString())) {
                $digest = ($release.assets | Where-Object name -EQ $name | Select-Object -First 1).digest -replace '^sha256:', ''
                $details += "  - ``$name``: ``$digest``"
            }
        }
        $details += ''
        if (-not $inActions) { Write-Host "         $asset $(if ($sha) { "sha256 $sha" })" }
    } elseif ($latest -lt $pinned) {
        $rows += "| $($check.Name) | ``$pinned`` | $link | :information_source: pin is newer than the latest stable release |"
    } else {
        $rows += "| $($check.Name) | ``$pinned`` | $link | :white_check_mark: current |"
        if (-not $inActions) { Write-Host "OK       $($check.Name) $pinned is the latest stable release" -ForegroundColor Green }
    }
}

$summary = @('### Pinned dependencies', '', '| Dependency | Pinned | Latest stable | Status |', '| --- | --- | --- | --- |') + $rows
if ($details) { $summary += @('', 'An outdated pin is a warning, not a failure: update it after testing the new release.', '') + $details }
if ($env:GITHUB_STEP_SUMMARY) {
    $summary -join "`n" | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
} elseif (-not $inActions) {
    Write-Host ''
    $summary | ForEach-Object { Write-Host $_ }
}
exit 0
