param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [Parameter(Mandatory = $true)]
    [string]$TlsProbe
)

$ErrorActionPreference = "Stop"
$cacheRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot "..\.zig-cache")
)
$testRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $cacheRoot "tls-reload-$PID-$([Guid]::NewGuid().ToString('N'))")
)
if (-not $testRoot.StartsWith(
    $cacheRoot + [System.IO.Path]::DirectorySeparatorChar,
    [System.StringComparison]::OrdinalIgnoreCase
)) {
    throw "unsafe TLS reload test path: $testRoot"
}

function Get-FreeIpv6TcpPort {
    $listener = [System.Net.Sockets.TcpListener]::new(
        [System.Net.IPAddress]::IPv6Loopback,
        0
    )
    $listener.Start()
    try {
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    }
    finally {
        $listener.Stop()
    }
}

function Invoke-TrackerCli {
    param([string[]]$Arguments)
    $output = (& $Executable @Arguments --json 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "CLI failed ($($Arguments -join ' ')): $output"
    }
    return $output
}

function Invoke-TlsProbe {
    param(
        [int]$Port,
        [string]$Certificate
    )
    $output = (& $TlsProbe --port $Port --ca $Certificate 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "TLS probe failed: $output"
    }
    return $output
}

New-Item -ItemType Directory -Path $testRoot | Out-Null
$dataRoot = Join-Path $testRoot "data"
$profileRoot = Join-Path $testRoot "profile"
$certificate = Join-Path $testRoot "tracker-chain.pem"
$privateKey = Join-Path $testRoot "tracker-key.pem"
$initialCertificate = Join-Path $testRoot "tracker-initial-chain.pem"
$nextCertificate = Join-Path $testRoot "tracker-next-chain.pem"
$nextPrivateKey = Join-Path $testRoot "tracker-next-key.pem"
$serverOut = Join-Path $testRoot "server.stdout.log"
$serverErr = Join-Path $testRoot "server.stderr.log"
$heldOut = Join-Path $testRoot "held.stdout.log"
$heldErr = Join-Path $testRoot "held.stderr.log"
$server = $null
$heldProbe = $null

try {
    $initOutput = (& $Executable init --data-dir $dataRoot `
        --admin-name tls-admin --plaintext 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "bootstrap failed: $initOutput"
    }
    $tokenMatch = [regex]::Match(
        $initOutput,
        "admin token \(show once\): ([0-9a-f]{64})"
    )
    if (-not $tokenMatch.Success) {
        throw "bootstrap did not return a one-time admin token"
    }
    $token = $tokenMatch.Groups[1].Value

    $null = Invoke-TrackerCli @(
        "tls", "generate-self-signed",
        "--hostname", "localhost", "--days", "2",
        "--cert-out", $certificate, "--key-out", $privateKey
    )
    Copy-Item -LiteralPath $certificate -Destination $initialCertificate
    $null = Invoke-TrackerCli @(
        "tls", "generate-self-signed",
        "--hostname", "localhost", "--days", "3",
        "--cert-out", $nextCertificate, "--key-out", $nextPrivateKey
    )

    $trackerPort = Get-FreeIpv6TcpPort
    $adminPort = Get-FreeIpv6TcpPort
    while ($adminPort -eq $trackerPort) {
        $adminPort = Get-FreeIpv6TcpPort
    }
    $configPath = Join-Path $dataRoot "zopentracker.json"
    $config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
    $config.network.mode = "ipv6_only"
    $config.network.bind = "::1"
    $config.network.tracker_tcp_port = $trackerPort
    $config.network.tracker_udp_port = $trackerPort
    $config.network | Add-Member -Force -NotePropertyName "tcp_workers" `
        -NotePropertyValue 4
    $config.tracker_tcp.transport = "tls"
    $config.tracker_tcp | Add-Member -Force -NotePropertyName "tls" `
        -NotePropertyValue ([pscustomobject]@{
            certificate_chain_file = $certificate
            private_key_file = $privateKey
            minimum_version = "tls1_2"
            handshake_timeout_seconds = 2
            max_concurrent_handshakes = 4
        })
    $config | Add-Member -Force -NotePropertyName "admin" -NotePropertyValue (
        [pscustomobject]@{
            enabled = $true
            bind = "::1"
            port = $adminPort
        }
    )
    $config | ConvertTo-Json -Depth 16 |
        Set-Content -LiteralPath $configPath -Encoding utf8

    $server = Start-Process -FilePath $Executable `
        -ArgumentList @("--config", $configPath) `
        -RedirectStandardOutput $serverOut `
        -RedirectStandardError $serverErr `
        -WindowStyle Hidden `
        -PassThru

    $endpoint = "http://[::1]:$adminPort"
    $ready = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $null = & curl.exe --silent --show-error --max-time 1 `
            --noproxy "*" -g `
            -H "Authorization: Bearer $token" `
            "$endpoint/admin/v1/health" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) {
        $log = Get-Content -Raw -LiteralPath $serverErr `
            -ErrorAction SilentlyContinue
        throw "management listener did not become ready: $log"
    }

    $env:APPDATA = $profileRoot
    $loginOutput = ($token | & $Executable auth login `
        --endpoint $endpoint --token-stdin --profile tls-reload 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "profile login failed: $loginOutput"
    }

    $initialStatus = Invoke-TrackerCli @(
        "tls", "status", "--profile", "tls-reload"
    )
    if ($initialStatus -notmatch '"enabled":true' -or
        $initialStatus -notmatch '"generation":1') {
        throw "unexpected initial TLS status: $initialStatus"
    }

    $null = Invoke-TlsProbe -Port $trackerPort -Certificate $certificate
    $heldProbe = Start-Process -FilePath $TlsProbe `
        -ArgumentList @(
            "--port", $trackerPort, "--ca", $certificate,
            "--hold-ms", "5000"
        ) `
        -RedirectStandardOutput $heldOut `
        -RedirectStandardError $heldErr `
        -WindowStyle Hidden `
        -PassThru
    $heldReady = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        if ($heldProbe.HasExited) {
            $heldFailure = Get-Content -Raw -LiteralPath $heldErr `
                -ErrorAction SilentlyContinue
            throw "held TLS probe exited before reload: $heldFailure"
        }
        $heldLog = Get-Content -Raw -LiteralPath $heldErr `
            -ErrorAction SilentlyContinue
        if ($heldLog -match "TLS handshake ready") {
            $heldReady = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $heldReady) {
        throw "held TLS probe did not finish its handshake"
    }

    Copy-Item -LiteralPath $nextCertificate -Destination $certificate -Force
    Copy-Item -LiteralPath $nextPrivateKey -Destination $privateKey -Force
    $reload = Invoke-TrackerCli @(
        "tls", "reload", "--profile", "tls-reload",
        "--idempotency-key", "windows-tls-reload"
    )
    if ($reload -notmatch '"operation":"tls.reload"') {
        throw "TLS reload response was incomplete: $reload"
    }
    Wait-Process -Id $heldProbe.Id -Timeout 8
    $heldProbe.Refresh()
    if ($heldProbe.ExitCode -ne 0) {
        $heldFailure = Get-Content -Raw -LiteralPath $heldErr `
            -ErrorAction SilentlyContinue
        throw "pre-reload TLS connection did not survive reload: $heldFailure"
    }
    $heldProbe = $null

    $null = Invoke-TlsProbe -Port $trackerPort `
        -Certificate $nextCertificate
    $oldCertificateOutput = (& $TlsProbe --port $trackerPort `
        --ca $initialCertificate 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "new TLS connection still authenticated as the old certificate"
    }

    $replay = Invoke-TrackerCli @(
        "tls", "reload", "--profile", "tls-reload",
        "--idempotency-key", "windows-tls-reload"
    )
    $statusAfterReplay = Invoke-TrackerCli @(
        "tls", "status", "--profile", "tls-reload"
    )
    if ($replay -ne $reload -or
        $statusAfterReplay -notmatch '"generation":2') {
        throw "TLS reload idempotency replay changed the generation"
    }

    Set-Content -LiteralPath $certificate -Value "not a certificate" `
        -Encoding ascii
    $invalidOutput = (& $Executable tls reload --profile tls-reload `
        --idempotency-key windows-invalid-tls 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0 -or
        $invalidOutput -notmatch 'tls_reload_validation_failed') {
        throw "invalid TLS reload was not rejected: $invalidOutput"
    }
    $null = Invoke-TlsProbe -Port $trackerPort `
        -Certificate $nextCertificate
    $finalStatus = Invoke-TrackerCli @(
        "tls", "status", "--profile", "tls-reload"
    )
    if ($finalStatus -notmatch '"generation":2') {
        throw "failed TLS reload damaged the live TLS generation"
    }

    Write-Host (
        "Windows TLS reload integration passed: certificate rotation, " +
        "in-flight generation retention, idempotent replay, and " +
        "failed-replacement rollback."
    )
}
catch {
    $serverLog = Get-Content -Raw -LiteralPath $serverErr `
        -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace($serverLog)) {
        Write-Host "tracker stderr:`n$serverLog"
    }
    throw
}
finally {
    if ($null -ne $heldProbe -and -not $heldProbe.HasExited) {
        Stop-Process -Id $heldProbe.Id -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $heldProbe.Id -Timeout 2 -ErrorAction SilentlyContinue
    }
    if ($null -ne $heldProbe) {
        $heldProbe.Dispose()
    }
    if ($null -ne $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -ErrorAction SilentlyContinue
        Wait-Process -Id $server.Id -Timeout 5 -ErrorAction SilentlyContinue
        $server.Refresh()
        if (-not $server.HasExited) {
            Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $server.Id -Timeout 2 -ErrorAction SilentlyContinue
        }
    }
    if ($null -ne $server) {
        $server.Dispose()
    }
    if (Test-Path -LiteralPath $testRoot) {
        $removed = $false
        for ($attempt = 0; $attempt -lt 40; $attempt++) {
            try {
                Remove-Item -LiteralPath $testRoot -Recurse -Force `
                    -ErrorAction Stop
                $removed = $true
                break
            }
            catch [System.IO.IOException] {
                Start-Sleep -Milliseconds 50
            }
            catch [System.UnauthorizedAccessException] {
                Start-Sleep -Milliseconds 50
            }
        }
        if (-not $removed -and (Test-Path -LiteralPath $testRoot)) {
            throw "could not remove released TLS test directory: $testRoot"
        }
    }
}
