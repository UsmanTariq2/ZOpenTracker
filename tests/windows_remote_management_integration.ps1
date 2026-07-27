param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [Parameter(Mandatory = $true)]
    [string]$TlsProbe
)

$ErrorActionPreference = "Stop"
$testRoot = Join-Path (
    [System.IO.Path]::GetTempPath()
) ("zopentracker-remote-management-$PID-" +
    [Guid]::NewGuid().ToString("N"))
$testRoot = [System.IO.Path]::GetFullPath($testRoot)
$systemTemp = [System.IO.Path]::GetFullPath(
    [System.IO.Path]::GetTempPath()
).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
if (-not $testRoot.StartsWith(
    $systemTemp + [System.IO.Path]::DirectorySeparatorChar,
    [System.StringComparison]::OrdinalIgnoreCase
) -or
    [System.IO.Path]::GetFileName($testRoot) -notlike
        "zopentracker-remote-management-*") {
    throw "unsafe remote management test path: $testRoot"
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

function Get-MetricValue {
    param(
        [string]$Text,
        [string]$Name
    )
    $match = [regex]::Match(
        $Text,
        "(?m)^" + [regex]::Escape($Name) + " ([0-9]+)\r?$"
    )
    if (-not $match.Success) {
        throw "remote metrics omitted $Name"
    }
    return [UInt64]::Parse($match.Groups[1].Value)
}

New-Item -ItemType Directory -Path $testRoot | Out-Null
$dataRoot = Join-Path $testRoot "data"
$profileRoot = Join-Path $testRoot "profile"
$certificate = Join-Path $testRoot "management-chain.pem"
$privateKey = Join-Path $testRoot "management-key.pem"
$wrongCertificate = Join-Path $testRoot "wrong-chain.pem"
$wrongPrivateKey = Join-Path $testRoot "wrong-key.pem"
$serverOut = Join-Path $testRoot "server.stdout.log"
$serverErr = Join-Path $testRoot "server.stderr.log"
$server = $null
$heldProbes = @()

try {
    $initOutput = (& $Executable init --data-dir $dataRoot `
        --admin-name remote-primary --plaintext 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "bootstrap failed: $initOutput"
    }
    $tokenMatch = [regex]::Match(
        $initOutput,
        "admin token \(show once\): ([0-9a-f]{64})"
    )
    if (-not $tokenMatch.Success) {
        throw "bootstrap did not return the primary administrator token"
    }
    $primaryToken = $tokenMatch.Groups[1].Value

    $null = Invoke-TrackerCli @(
        "tls", "generate-self-signed",
        "--hostname", "localhost", "--days", "2",
        "--cert-out", $certificate, "--key-out", $privateKey
    )
    $null = Invoke-TrackerCli @(
        "tls", "generate-self-signed",
        "--hostname", "wrong.invalid", "--days", "2",
        "--cert-out", $wrongCertificate, "--key-out", $wrongPrivateKey
    )

    $trackerPort = Get-FreeIpv6TcpPort
    $adminPort = Get-FreeIpv6TcpPort
    while ($adminPort -eq $trackerPort) {
        $adminPort = Get-FreeIpv6TcpPort
    }
    $managementPort = Get-FreeIpv6TcpPort
    while ($managementPort -eq $trackerPort -or
        $managementPort -eq $adminPort) {
        $managementPort = Get-FreeIpv6TcpPort
    }

    $configPath = Join-Path $dataRoot "zopentracker.json"
    $config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
    $config.network.mode = "ipv6_only"
    $config.network.bind = "::1"
    $config.network.tracker_tcp_port = $trackerPort
    $config.network.tracker_udp_port = $trackerPort
    $config.network | Add-Member -Force -NotePropertyName "tcp_workers" `
        -NotePropertyValue 2
    $config | Add-Member -Force -NotePropertyName "admin" `
        -NotePropertyValue ([pscustomobject]@{
            enabled = $true
            bind = "::1"
            port = $adminPort
        })
    $config | Add-Member -Force -NotePropertyName "management" `
        -NotePropertyValue ([pscustomobject]@{
            remote_enabled = $true
            bind = "::"
            port = $managementPort
            network_mode = "dual_stack"
            tcp_backlog = 16
            workers = 2
            max_connections = 2
            header_timeout_seconds = 2
            write_timeout_seconds = 2
            requests_per_second = 1
            burst = 64
            max_source_prefixes = 64
            principal_requests_per_second = 1
            principal_burst = 16
            max_principals = 64
            tls = [pscustomobject]@{
                certificate_chain_file = $certificate
                private_key_file = $privateKey
                minimum_version = "tls1_2"
                handshake_timeout_seconds = 2
                max_concurrent_handshakes = 2
            }
        })
    $config | ConvertTo-Json -Depth 16 |
        Set-Content -LiteralPath $configPath -Encoding utf8

    $server = Start-Process -FilePath $Executable `
        -ArgumentList @("--config", $configPath) `
        -RedirectStandardOutput $serverOut `
        -RedirectStandardError $serverErr `
        -WindowStyle Hidden `
        -PassThru

    $endpoint = "https://localhost:$managementPort"
    $ready = $false
    for ($attempt = 0; $attempt -lt 80; $attempt++) {
        $health = (
            & $TlsProbe --port $managementPort --ca $certificate `
                --path "/admin/v1/health" --expect-status 401 `
                2>&1 |
            Out-String
        ).Trim()
        if ($LASTEXITCODE -eq 0) {
            $ready = $true
            break
        }
        if ($server.HasExited) {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) {
        $log = Get-Content -Raw -LiteralPath $serverErr `
            -ErrorAction SilentlyContinue
        throw (
            "remote management listener did not become ready " +
            "(TLS probe '$health'): $log"
        )
    }

    $null = & $TlsProbe --port $managementPort --ca $certificate `
        --path "/announce" --expect-status 404 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "remote management exposed or mishandled the tracker route"
    }
    $null = & $TlsProbe --port $managementPort --ca $certificate `
        --path "/metrics" --expect-status 404 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "remote management exposed a legacy operational route"
    }

    $env:APPDATA = $profileRoot
    $localEndpoint = "http://[::1]:$adminPort"
    $localLogin = (
        $primaryToken |
            & $Executable auth login --endpoint $localEndpoint `
                --token-stdin --profile local-primary 2>&1 |
            Out-String
    ).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "local primary profile login failed: $localLogin"
    }

    $slowClients = @()
    try {
        for ($index = 0; $index -lt 2; $index++) {
            $client = [System.Net.Sockets.TcpClient]::new(
                [System.Net.Sockets.AddressFamily]::InterNetworkV6
            )
            $client.Connect(
                [System.Net.IPAddress]::IPv6Loopback,
                $managementPort
            )
            $slowClients += $client
        }
        Start-Sleep -Milliseconds 250
        $saturatedMetrics = Invoke-TrackerCli @(
            "metrics", "--profile", "local-primary"
        )
        $activeManagementConnections = Get-MetricValue $saturatedMetrics `
            "zopentracker_management_active_connections"
        $activeManagementHandshakes = Get-MetricValue $saturatedMetrics `
            "zopentracker_management_active_tls_handshakes"
        if ($activeManagementConnections -ne 2 -or
            $activeManagementHandshakes -ne 2) {
            throw "slow TLS clients did not occupy the bounded worker set"
        }
        $localHealth = Invoke-TrackerCli @(
            "health", "--profile", "local-primary"
        )
        if ($localHealth -notmatch '"ok":true') {
            throw "local administration stalled with remote workers saturated"
        }
    }
    finally {
        foreach ($client in $slowClients) {
            $client.Dispose()
        }
    }

    for ($index = 0; $index -lt 2; $index++) {
        $heldOut = Join-Path $testRoot "held-$index.stdout.log"
        $heldErr = Join-Path $testRoot "held-$index.stderr.log"
        $heldProbes += Start-Process -FilePath $TlsProbe `
            -ArgumentList @(
                "--port", $managementPort,
                "--ca", $certificate,
                "--path", "/admin/v1/health",
                "--expect-status", "401",
                "--hold-ms", "1500"
            ) `
            -RedirectStandardOutput $heldOut `
            -RedirectStandardError $heldErr `
            -WindowStyle Hidden `
            -PassThru
    }
    $heldReady = $false
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $heldMetrics = Invoke-TrackerCli @(
            "metrics", "--profile", "local-primary"
        )
        $heldConnections = Get-MetricValue $heldMetrics `
            "zopentracker_management_active_connections"
        $heldHandshakes = Get-MetricValue $heldMetrics `
            "zopentracker_management_active_tls_handshakes"
        if ($heldConnections -eq 2 -and $heldHandshakes -eq 0) {
            $heldReady = $true
            break
        }
        Start-Sleep -Milliseconds 50
    }
    if (-not $heldReady) {
        throw "established management connections did not reach capacity"
    }
    $capacityProbe = (
        & $TlsProbe --port $managementPort --ca $certificate `
            --path "/admin/v1/health" --expect-status 401 2>&1 |
        Out-String
    ).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "remote management accepted a connection above its capacity"
    }
    $capacityMetrics = Invoke-TrackerCli @(
        "metrics", "--profile", "local-primary"
    )
    $capacityRejected = Get-MetricValue $capacityMetrics `
        "zopentracker_management_connection_rejected_total"
    if ($capacityRejected -lt 1) {
        throw "management capacity rejection was not counted"
    }
    foreach ($probe in $heldProbes) {
        if (-not $probe.WaitForExit(5000)) {
            throw "held management probe did not finish"
        }
        if ($probe.ExitCode -ne 0) {
            throw "held management connection failed after capacity test"
        }
    }
    $heldProbes = @()

    $null = & $TlsProbe --port $managementPort --ca $certificate `
        --path "/admin/v1/reload" --declared-body-bytes 65537 `
        --expect-status 400 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "oversized remote management body did not fail closed"
    }

    $wrongTrust = (
        & $TlsProbe --port $managementPort --ca $wrongCertificate `
            --path "/admin/v1/health" --expect-status 401 2>&1 |
        Out-String
    ).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "remote management accepted the wrong certificate authority"
    }
    $plainStatus = (
        & curl.exe --silent --show-error --max-time 2 --noproxy "*" `
            --output $null --write-out "%{http_code}" `
            "http://localhost:$managementPort/admin/v1/health" 2>$null |
        Out-String
    ).Trim()
    if ($LASTEXITCODE -eq 0 -and $plainStatus -ne "000") {
        throw "remote management accepted plaintext HTTP"
    }

    $loginOutput = (
        $primaryToken |
            & $Executable auth login --endpoint $endpoint `
                --ca $certificate --token-stdin --profile remote-primary `
                2>&1 |
            Out-String
    ).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "remote primary profile login failed: $loginOutput"
    }
    $primaryHealth = Invoke-TrackerCli @(
        "health", "--profile", "remote-primary"
    )
    if ($primaryHealth -notmatch '"ok":true') {
        throw "remote primary CLI health failed: $primaryHealth"
    }
    $metrics = Invoke-TrackerCli @(
        "metrics", "--profile", "remote-primary"
    )
    if ($metrics -notmatch "zopentracker_uptime_seconds") {
        throw "authenticated remote metrics were unavailable"
    }
    $remoteEnabled = Get-MetricValue $metrics `
        "zopentracker_management_remote_enabled"
    $managementWorkers = Get-MetricValue $metrics `
        "zopentracker_management_workers"
    $managementMaxConnections = Get-MetricValue $metrics `
        "zopentracker_management_max_connections"
    $managementMaxHandshakes = Get-MetricValue $metrics `
        "zopentracker_management_max_tls_handshakes"
    if ($remoteEnabled -ne 1 -or $managementWorkers -ne 2 -or
        $managementMaxConnections -ne 2 -or
        $managementMaxHandshakes -ne 2) {
        throw "remote management capacity metrics did not match configuration"
    }
    $managementRequests = Get-MetricValue $metrics `
        "zopentracker_management_requests_total"
    $managementAuthFailures = Get-MetricValue $metrics `
        "zopentracker_management_auth_failures_total"
    $managementTlsHandshakes = Get-MetricValue $metrics `
        "zopentracker_management_tls_handshakes_total"
    $managementTlsFailures = Get-MetricValue $metrics `
        "zopentracker_management_tls_handshake_failures_total"
    if ($managementRequests -lt 1 -or $managementAuthFailures -lt 1 -or
        $managementTlsHandshakes -lt 1 -or $managementTlsFailures -lt 1) {
        throw "remote management event counters did not observe live traffic"
    }
    $null = Invoke-TrackerCli @(
        "reload", "--profile", "remote-primary",
        "--idempotency-key", "remote-service-reload"
    )
    $null = Invoke-TrackerCli @(
        "reload", "--profile", "remote-primary",
        "--idempotency-key", "remote-service-reload"
    )

    $adminCreated = Invoke-TrackerCli @(
        "admin", "add", "--name", "remote-secondary", "--expires", "1h",
        "--profile", "remote-primary",
        "--idempotency-key", "remote-admin-add"
    )
    $secondaryMatch = [regex]::Match(
        $adminCreated,
        '"token":\{"id":([0-9]+),"value":"([0-9a-f]{64})"'
    )
    if (-not $secondaryMatch.Success) {
        throw "secondary administrator token was not returned: $adminCreated"
    }
    $secondaryTokenId = $secondaryMatch.Groups[1].Value
    $secondaryToken = $secondaryMatch.Groups[2].Value
    $secondaryLogin = (
        $secondaryToken |
            & $Executable auth login --endpoint $endpoint `
                --ca $certificate --token-stdin --profile remote-secondary `
                2>&1 |
            Out-String
    ).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "remote secondary profile login failed: $secondaryLogin"
    }
    $null = Invoke-TrackerCli @(
        "health", "--profile", "remote-secondary"
    )

    $null = Invoke-TrackerCli @(
        "admin", "token", "revoke", $secondaryTokenId,
        "--profile", "remote-primary",
        "--idempotency-key", "remote-admin-token-revoke"
    )
    $revoked = (
        & $Executable health --profile remote-secondary 2>&1 |
        Out-String
    ).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "revoked remote administrator remained authenticated: $revoked"
    }
    $null = Invoke-TrackerCli @(
        "health", "--profile", "remote-primary"
    )
    $audit = Invoke-TrackerCli @(
        "audit", "list", "--profile", "remote-primary"
    )
    if ($audit -notmatch
        '"remote_source_fingerprint":"[0-9a-f]{32}"') {
        throw "remote mutation audit omitted its protected source fingerprint"
    }

    $principalLimited = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $limited = (
            & $Executable health --profile remote-primary 2>&1 |
            Out-String
        ).Trim()
        if ($LASTEXITCODE -ne 0) {
            $principalLimited = $true
        }
    }
    if (-not $principalLimited) {
        throw "remote administrator-token rate limit did not fail closed"
    }
    $rateMetrics = Invoke-TrackerCli @(
        "metrics", "--profile", "local-primary"
    )
    $principalRateLimited = Get-MetricValue $rateMetrics `
        "zopentracker_management_principal_rate_limited_total"
    if ($principalRateLimited -lt 1) {
        throw "principal rate-limit counter did not observe live rejection"
    }

    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $sourceClient = [System.Net.Sockets.TcpClient]::new(
            [System.Net.Sockets.AddressFamily]::InterNetworkV6
        )
        try {
            $sourceClient.Connect(
                [System.Net.IPAddress]::IPv6Loopback,
                $managementPort
            )
        }
        catch {
        }
        finally {
            $sourceClient.Dispose()
        }
    }
    Start-Sleep -Milliseconds 500
    $sourceMetrics = Invoke-TrackerCli @(
        "metrics", "--profile", "local-primary"
    )
    $sourceRateLimited = Get-MetricValue $sourceMetrics `
        "zopentracker_management_source_rate_limited_total"
    if ($sourceRateLimited -lt 1) {
        throw "source-prefix rate limit did not fail closed under a burst"
    }
    Start-Sleep -Seconds 2

    $null = Invoke-TrackerCli @(
        "shutdown", "--profile", "remote-primary",
        "--idempotency-key", "remote-service-shutdown"
    )
    for ($attempt = 0; $attempt -lt 100 -and -not $server.HasExited;
        $attempt++) {
        Start-Sleep -Milliseconds 100
        $server.Refresh()
    }
    if (-not $server.HasExited) {
        throw "authenticated remote shutdown did not stop the service"
    }
    if ($server.ExitCode -ne 0) {
        $log = Get-Content -Raw -LiteralPath $serverErr `
            -ErrorAction SilentlyContinue
        throw "remote shutdown exited with $($server.ExitCode): $log"
    }

    Write-Output (
        "Windows remote management integration passed: separate AF_INET6 " +
        "TLS-only listener, certificate validation, authenticated CLI " +
        "health/metrics, route isolation, equal admins, independent " +
        "revocation, protected audit source fingerprint, idempotent reload, " +
        "dedicated management counters/capacities, bounded oversized bodies, " +
        "slow-handshake isolation, explicit connection-capacity rejection, " +
        "source/principal throttling, and clean authenticated shutdown."
    )
}
finally {
    if ($null -ne $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
        $server.WaitForExit(5000) | Out-Null
    }
    foreach ($probe in $heldProbes) {
        if (-not $probe.HasExited) {
            Stop-Process -Id $probe.Id -Force -ErrorAction SilentlyContinue
            $probe.WaitForExit(5000) | Out-Null
        }
    }
    $env:APPDATA = $null
    if (Test-Path -LiteralPath $testRoot) {
        $resolved = (Resolve-Path -LiteralPath $testRoot).Path
        if (-not $resolved.StartsWith(
            $systemTemp + [System.IO.Path]::DirectorySeparatorChar,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
            [System.IO.Path]::GetFileName($resolved) -notlike
                "zopentracker-remote-management-*") {
            throw "refusing unsafe remote management cleanup: $resolved"
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
