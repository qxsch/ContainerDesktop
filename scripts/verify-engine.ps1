<#
.SYNOPSIS
  Checks that the engine behind Container Desktop (its own backend in the full edition, or Rancher Desktop; moby)
  behaves like Docker Desktop.

.DESCRIPTION
  Non-destructive: runs short-lived containers and removes everything it creates (prefix cd-verify).
  Covers the CLI, buildx, Compose, port publishing, host.docker.internal, Windows bind mounts and the
  prerequisites for VS Code dev containers. Exit code is the number of failed checks.

.EXAMPLE
  pwsh -File scripts\verify-engine.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$results = [System.Collections.Generic.List[object]]::new()

$cdBin = Join-Path $env:ProgramFiles 'Container Desktop\bin'
$rdBin = Join-Path $env:ProgramFiles 'Rancher Desktop\resources\resources\win32\bin'
foreach ($bin in $cdBin, $rdBin) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue) -and (Test-Path $bin)) {
        $env:PATH = "$bin;$env:PATH"
    }
}

function Invoke-Docker {
    $out = & docker @args 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "docker $($args -join ' ') failed: $($out.Trim())" }
    $out.Trim()
}

function Step([string]$Name, [scriptblock]$Body, [switch]$Optional) {
    try {
        $detail = & $Body
        $status = 'PASS'
    }
    catch {
        $detail = $_.Exception.Message
        $status = if ($Optional) { 'WARN' } else { 'FAIL' }
    }
    $results.Add([pscustomobject]@{ Status = $status; Check = $Name; Detail = "$detail".Split("`n")[0] })
    $color = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red' }[$status]
    Write-Host ('{0,-5} {1}' -f $status, $Name) -ForegroundColor $color -NoNewline
    Write-Host "  $("$detail".Split("`n")[0])" -ForegroundColor DarkGray
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) "cd-verify-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
New-Item -ItemType Directory -Path $work | Out-Null

try {
    Step 'docker CLI and engine' {
        $v = Invoke-Docker version --format '{{.Server.Version}} (API {{.Server.APIVersion}})'
        $os = Invoke-Docker info --format '{{.OperatingSystem}}'
        "$v on $os"
    }

    Step 'docker context' {
        $ctx = (& docker context show 2>&1 | Out-String).Trim()
        if ($ctx -eq 'desktop-linux') { throw 'context is desktop-linux (Docker Desktop); run: docker context use default' }
        $ctx
    }

    Step 'buildx plugin' { (Invoke-Docker buildx version) }
    Step 'compose plugin' { (Invoke-Docker compose version) }

    Step 'run a container' {
        # Pulled first, so the pull messages of a fresh engine do not end up in the output.
        Invoke-Docker pull -q busybox:latest | Out-Null
        $o = Invoke-Docker run --rm busybox:latest echo ok
        if ($o -ne 'ok') { throw "unexpected output '$o'" }
        'busybox echo'
    }

    Step 'publish a port to localhost' {
        $name = 'cd-verify-web'
        try {
            Invoke-Docker run -d --rm --name $name -p 127.0.0.1::80 nginx:alpine | Out-Null
            $mapping = Invoke-Docker port $name 80/tcp
            $port = ($mapping -split "`n")[0].Split(':')[-1]
            $ok = $false
            foreach ($i in 1..20) {
                try { $ok = (Invoke-WebRequest "http://127.0.0.1:$port" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { Start-Sleep -Milliseconds 500 }
                if ($ok) { break }
            }
            if (-not $ok) { throw "no response on 127.0.0.1:$port" }
            "nginx reachable on 127.0.0.1:$port"
        }
        finally { & docker rm -f $name 2>&1 | Out-Null }
    }

    # Rancher Desktop answers the name in its DNS; the full edition's backend puts it in /etc/hosts, which
    # nslookup does not read.
    Step 'host.docker.internal resolves' {
        $o = Invoke-Docker run --rm busybox:latest sh -c 'grep -w host.docker.internal /etc/hosts || nslookup host.docker.internal'
        ($o -split "`n" | Where-Object { $_ -match 'Address|^\s*[0-9a-f.:]+\s' } | Select-Object -Last 1).Trim()
    }

    Step 'Windows bind mount (read and write)' {
        Set-Content -Path (Join-Path $work 'hello.txt') -Value 'from-windows' -NoNewline
        $o = Invoke-Docker run --rm -v "${work}:/data" busybox:latest sh -c 'cat /data/hello.txt && echo -from-container > /data/back.txt'
        if ($o -ne 'from-windows') { throw "container read '$o'" }
        $back = (Get-Content (Join-Path $work 'back.txt') -Raw).Trim()
        if ($back -ne '-from-container') { throw "write-back mismatch '$back'" }
        'files round-trip between Windows and the container'
    }

    Step 'docker build (BuildKit)' {
        $dir = Join-Path $work 'img'
        New-Item -ItemType Directory -Path $dir | Out-Null
        Set-Content -Path (Join-Path $dir 'Dockerfile') -Value "FROM busybox:latest`nRUN echo built > /marker`nCMD [`"cat`", `"/marker`"]"
        try {
            Invoke-Docker build -q -t cd-verify:test $dir | Out-Null
            $o = Invoke-Docker run --rm cd-verify:test
            if ($o -ne 'built') { throw "unexpected output '$o'" }
            'image built and ran'
        }
        finally { & docker rmi -f cd-verify:test 2>&1 | Out-Null }
    }

    Step 'compose up and down' {
        $file = Join-Path $work 'compose.yaml'
        Set-Content -Path $file -Value "services:`n  app:`n    image: busybox:latest`n    command: sleep 60"
        try {
            Invoke-Docker compose -p cd-verify -f $file up -d | Out-Null
            $state = Invoke-Docker compose -p cd-verify -f $file ps --format '{{.State}}'
            if ($state -ne 'running') { throw "service state '$state'" }
            'project cd-verify running'
        }
        finally { & docker compose -p cd-verify -f $file down -v 2>&1 | Out-Null }
    }

    Step 'multi-platform builds (linux/arm64)' -Optional {
        $ls = Invoke-Docker buildx ls
        if ($ls -notmatch 'linux/arm64') {
            throw 'no builder reports linux/arm64; see the tip on the Builds page (tonistiigi/binfmt + docker-container builder)'
        }
        'a builder reports linux/arm64'
    }

    Step 'VS Code Dev Containers extension' -Optional {
        $code = Get-Command code -ErrorAction SilentlyContinue
        if (-not $code) { throw 'the code command is not on PATH' }
        $ext = (& code --list-extensions 2>&1) -join "`n"
        if ($ext -notmatch 'ms-vscode-remote\.remote-containers') { throw 'install ms-vscode-remote.remote-containers' }
        'ms-vscode-remote.remote-containers installed'
    }

    Step 'docker on the machine or user PATH (new shells)' {
        $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $user = [Environment]::GetEnvironmentVariable('Path', 'User')
        $hit = ("$machine;$user" -split ';') | Where-Object { $_ -match 'Container Desktop\\bin|Rancher Desktop' } | Select-Object -First 1
        if (-not $hit) { throw 'no docker on PATH: install the full edition, or enable PATH in Rancher Desktop preferences' }
        "$hit is on PATH"
    }
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

$failed = @($results | Where-Object Status -eq 'FAIL').Count
$warned = @($results | Where-Object Status -eq 'WARN').Count
Write-Host ''
Write-Host ("{0} passed, {1} warnings, {2} failed" -f (@($results | Where-Object Status -eq 'PASS').Count), $warned, $failed)
exit $failed
