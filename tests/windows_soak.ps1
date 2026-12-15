[CmdletBinding()]
param(
    [string]$ProjectRoot = "",
    [string]$Executable = "",
    [string]$LoadGenerator = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}
$ProjectRoot = [System.IO.Path]::GetFullPath($ProjectRoot)
if ([string]::IsNullOrWhiteSpace($Executable)) {
    $Executable = Join-Path $ProjectRoot "zig-out\bin\zopentracker-test-driver.exe"
}
if ([string]::IsNullOrWhiteSpace($LoadGenerator)) {
    $LoadGenerator = Join-Path $ProjectRoot "zig-out\bin\zopentracker-loadgen.exe"
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw $Message
    }
}

function Write-Json {
    param([string]$Path, [object]$Value)
    [System.IO.File]::WriteAllText(
        $Path,
        ($Value | ConvertTo-Json -Depth 10),
        [System.Text.UTF8Encoding]::new($false)
    )
}

function Invoke-TcpRequest {
    param([int]$Port, [string]$Request, [int]$TimeoutMilliseconds = 3000)
    $client = [System.Net.Sockets.TcpClient]::new(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6
    )
    try {
        $pending = $client.ConnectAsync(
            [System.Net.IPAddress]::IPv6Loopback,
            $Port
        )
        if (-not $pending.Wait($TimeoutMilliseconds) -or $pending.IsFaulted) {
            throw "TCP connect to [::1]:$Port failed"
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMilliseconds
        $stream.WriteTimeout = $TimeoutMilliseconds
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($Request)
        $stream.Write($bytes, 0, $bytes.Length)
        $response = [System.IO.MemoryStream]::new()
        try {
            $buffer = [byte[]]::new(4096)
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -ne 0) {
                $response.Write($buffer, 0, $read)
            }
            return $response.ToArray()
        }
        finally {
            $response.Dispose()
        }
    }
    finally {
        $client.Dispose()
    }
}

function Wait-Healthy {
    $request = (
        "GET /admin/v1/health HTTP/1.1`r`nHost: localhost`r`n" +
        "Authorization: Bearer $adminToken`r`nConnection: close`r`n`r`n"
    )
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    do {
        try {
            $response = Invoke-TcpRequest 19093 $request 1000
            $text = [System.Text.Encoding]::ASCII.GetString($response)
            if ($text.StartsWith("HTTP/1.1 200 OK")) {
                return
            }
        }
        catch {
            Start-Sleep -Milliseconds 100
        }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Soak tracker did not become healthy"
}

function Stop-TestProcess {
    param([System.Diagnostics.Process]$Process)
    if ($null -ne $Process -and -not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
        [void]$Process.WaitForExit(5000)
    }
}

function Invoke-LoadGenerator {
    param(
        [string[]]$Arguments,
        [int]$TimeoutMilliseconds = 30000
    )

    $stdoutPath = Join-Path $temporary ("loadgen-" + [Guid]::NewGuid().ToString("N") + ".out")
    $stderrPath = Join-Path $temporary ("loadgen-" + [Guid]::NewGuid().ToString("N") + ".err")
    $loadProcess = $null
    try {
        $loadProcess = Start-Process `
            -FilePath $LoadGenerator `
            -ArgumentList $Arguments `
            -WorkingDirectory $ProjectRoot `
            -WindowStyle Hidden `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath `
            -PassThru
        if (-not $loadProcess.WaitForExit($TimeoutMilliseconds)) {
            Stop-TestProcess $loadProcess
            throw "UDP load generator exceeded its $TimeoutMilliseconds ms deadline"
        }
        $stdout = if (Test-Path -LiteralPath $stdoutPath) {
            [System.IO.File]::ReadAllText($stdoutPath)
        } else {
            ""
        }
        $stderr = if (Test-Path -LiteralPath $stderrPath) {
            [System.IO.File]::ReadAllText($stderrPath)
        } else {
            ""
        }
        if (-not [string]::IsNullOrWhiteSpace($stdout)) {
            Write-Host $stdout.TrimEnd()
        }
        if (-not [string]::IsNullOrWhiteSpace($stderr)) {
            Write-Host $stderr.TrimEnd()
        }
        Assert-True ($loadProcess.ExitCode -eq 0) `
            "UDP load generator exited with code $($loadProcess.ExitCode)"
    }
    finally {
        Stop-TestProcess $loadProcess
    }
}

Assert-True (Test-Path -LiteralPath $Executable -PathType Leaf) `
    "Tracker executable not found: $Executable"
Assert-True (Test-Path -LiteralPath $LoadGenerator -PathType Leaf) `
    "Load generator not found: $LoadGenerator"

$temporary = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ("zopentracker-soak-" + [Guid]::NewGuid().ToString("N"))
$process = $null
try {
    [void][System.IO.Directory]::CreateDirectory($temporary)
    $initOutput = (& $Executable init --data-dir $temporary --plaintext 2>&1 |
        Out-String)
    Assert-True ($LASTEXITCODE -eq 0) "Soak 0.2 initialization failed"
    $tokenMatch = [regex]::Match(
        $initOutput,
        "admin token \(show once\): ([0-9a-f]{64})"
    )
    Assert-True $tokenMatch.Success "Soak bootstrap omitted admin token"
    $adminToken = $tokenMatch.Groups[1].Value
    $configPath = Join-Path $temporary "soak.json"
    Write-Json $configPath @{
        version = 2
        data = @{
            database_file = "zopentracker.db"
        }
        network = @{
            mode = "dual_stack"
            bind = "::"
            tracker_tcp_port = 16972
            tracker_udp_port = 16972
            tcp_backlog = 128
            max_connections = 128
            header_timeout_seconds = 2
            write_timeout_seconds = 2
            shutdown_grace_seconds = 5
        }
        tracker_tcp = @{
            transport = "plaintext"
        }
        tracker = @{
            shards = 256
            max_swarms = 2048
            max_peers = 32768
            max_numwant = 50
            announce_interval_seconds = 1800
            peer_timeout_seconds = 2700
            empty_swarm_timeout_seconds = 86400
            auto_register_public = $true
        }
        private = @{
            enabled = $false
            allow_udp_bep41_announce = $false
        }
        udp = @{
            connection_slice_seconds = 60
            workers = 4
        }
        admin = @{
            enabled = $true
            bind = "::1"
            port = 19093
        }
        rate_limits = @{
            enabled = $false
        }
        accounting = @{
            enabled = $true
            history_key_file = "accounting-history.key"
        }
    }
    $process = Start-Process `
        -FilePath $Executable `
        -ArgumentList @("--config", $configPath) `
        -WorkingDirectory $ProjectRoot `
        -WindowStyle Hidden `
        -PassThru
    Wait-Healthy

    Invoke-LoadGenerator @(
        "--port", "16972",
        "--requests", "32768",
        "--swarms", "2048",
        "--peers", "32768",
        "--window", "64",
        "--start", "0"
    )
    $process.Refresh()
    $rssAfterFill = $process.WorkingSet64

    Invoke-LoadGenerator @(
        "--port", "16972",
        "--requests", "131072",
        "--swarms", "2048",
        "--peers", "32768",
        "--window", "64",
        "--start", "0"
    )
    $process.Refresh()
    $rssAfterRenew = $process.WorkingSet64
    $allowedGrowth = [Math]::Max(
        16MB,
        [int64]($rssAfterFill * 0.15)
    )
    Assert-True ($rssAfterRenew -le $rssAfterFill + $allowedGrowth) `
        "Tracker RSS did not plateau after established renewals: fill=$rssAfterFill renew=$rssAfterRenew"

    $metricsRequest = (
        "GET /admin/v1/metrics HTTP/1.1`r`nHost: localhost`r`n" +
        "Authorization: Bearer $adminToken`r`nConnection: close`r`n`r`n"
    )
    $metrics = [System.Text.Encoding]::ASCII.GetString(
        (Invoke-TcpRequest 19093 $metricsRequest)
    )
    Assert-True $metrics.Contains("zopentracker_swarms 2048") `
        "Soak did not reach the configured swarm population"
    Assert-True $metrics.Contains("zopentracker_peers 32768") `
        "Soak did not reach the configured peer population"

    $shutdownRequest = (
        "POST /admin/v1/shutdown HTTP/1.1`r`nHost: localhost`r`n" +
        "Authorization: Bearer $adminToken`r`n" +
        "Idempotency-Key: windows-soak-shutdown`r`n" +
        "Content-Type: application/json`r`n" +
        "Content-Length: 2`r`nConnection: close`r`n`r`n{}"
    )
    $shutdown = [System.Text.Encoding]::ASCII.GetString(
        (Invoke-TcpRequest 19093 $shutdownRequest)
    )
    Assert-True $shutdown.StartsWith("HTTP/1.1 202 Accepted") `
        "Soak shutdown was not accepted"
    Assert-True $process.WaitForExit(8000) "Soak tracker did not exit cleanly"
    Assert-True ($process.ExitCode -eq 0) "Soak tracker returned a failure exit code"

    Write-Host (
        "Windows soak passed: 2048 swarms, 32768 peers, 131072 renewals; " +
        "RSS fill={0:N1} MiB renew={1:N1} MiB." -f
        ($rssAfterFill / 1MB),
        ($rssAfterRenew / 1MB)
    )
}
finally {
    Stop-TestProcess $process
    $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    $resolved = [System.IO.Path]::GetFullPath($temporary)
    if (
        $resolved.StartsWith(
            $tempRoot,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -and
        [System.IO.Path]::GetFileName($resolved).StartsWith(
            "zopentracker-soak-"
        )
    ) {
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    }
}
