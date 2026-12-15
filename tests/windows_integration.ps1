[CmdletBinding()]
param(
    [string]$Executable = "",
    [string]$ProjectRoot = ""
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
$Executable = [System.IO.Path]::GetFullPath($Executable)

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
        ($Value | ConvertTo-Json -Depth 12),
        [System.Text.UTF8Encoding]::new($false)
    )
}

function Invoke-TcpRequest {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port,
        [string]$Request,
        [int]$TimeoutMilliseconds = 3000
    )
    $client = [System.Net.Sockets.TcpClient]::new($Family)
    try {
        $pending = $client.ConnectAsync($Address, $Port)
        if (-not $pending.Wait($TimeoutMilliseconds)) {
            throw "TCP connect to [$Address]:$Port timed out"
        }
        if ($pending.IsFaulted) {
            throw $pending.Exception.GetBaseException()
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMilliseconds
        $stream.WriteTimeout = $TimeoutMilliseconds
        $requestBytes = [System.Text.Encoding]::ASCII.GetBytes($Request)
        $stream.Write($requestBytes, 0, $requestBytes.Length)
        $stream.Flush()
        $response = [System.IO.MemoryStream]::new()
        try {
            $buffer = [byte[]]::new(4096)
            while ($true) {
                $read = $stream.Read($buffer, 0, $buffer.Length)
                if ($read -eq 0) {
                    break
                }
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

function Wait-ForHttp {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port,
        [string]$Request
    )
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    do {
        try {
            return Invoke-TcpRequest $Family $Address $Port $Request 1000
        }
        catch {
            Start-Sleep -Milliseconds 100
        }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Tracker did not become ready on [$Address]:$Port"
}

function Test-TcpConnect {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port
    )
    $client = [System.Net.Sockets.TcpClient]::new($Family)
    try {
        try {
            $pending = $client.ConnectAsync($Address, $Port)
            return $pending.Wait(750) -and -not $pending.IsFaulted
        }
        catch {
            return $false
        }
    }
    finally {
        $client.Dispose()
    }
}

function Read-U32BigEndian {
    param([byte[]]$Buffer, [int]$Offset)
    return [uint32](
        ([uint32]$Buffer[$Offset] -shl 24) -bor
        ([uint32]$Buffer[$Offset + 1] -shl 16) -bor
        ([uint32]$Buffer[$Offset + 2] -shl 8) -bor
        [uint32]$Buffer[$Offset + 3]
    )
}

function Invoke-UdpAnnounce {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port
    )
    $client = [System.Net.Sockets.UdpClient]::new($Family)
    try {
        $client.Client.ReceiveTimeout = 3000
        $client.Connect($Address, $Port)
        $connect = [byte[]]@(
            0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80,
            0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x03, 0x04
        )
        [void]$client.Send($connect, $connect.Length)
        $remote = [System.Net.IPEndPoint]::new(
            [System.Net.IPAddress]::IPv6Any,
            0
        )
        $response = $client.Receive([ref]$remote)
        Assert-True ($response.Length -eq 16) "UDP connect response was invalid"
        Assert-True ((Read-U32BigEndian $response 0) -eq 0) `
            "UDP connect action did not match"

        $announce = [byte[]]::new(98)
        [Array]::Copy($response, 8, $announce, 0, 8)
        $announce[11] = 1
        $announce[12] = 1
        $announce[13] = 2
        $announce[14] = 3
        $announce[15] = 4
        for ($i = 16; $i -lt 36; $i++) {
            $announce[$i] = 0x41
        }
        $peer = [System.Text.Encoding]::ASCII.GetBytes(
            "-ZO0001-WINDOWSPEER1"
        )
        [Array]::Copy($peer, 0, $announce, 36, 20)
        $announce[83] = 1
        $announce[92] = 0xff
        $announce[93] = 0xff
        $announce[96] = 0x1a
        $announce[97] = 0xe1
        [void]$client.Send($announce, $announce.Length)
        $announceResponse = $client.Receive([ref]$remote)
        Assert-True ($announceResponse.Length -ge 20) `
            "UDP announce response was too short"
        Assert-True ((Read-U32BigEndian $announceResponse 0) -eq 1) `
            "UDP announce action did not match"
    }
    finally {
        $client.Dispose()
    }
}

function New-CurrentFixture {
    param(
        [string]$Root,
        [string]$Mode,
        [int]$TrackerPort,
        [int]$AdminPort
    )
    [void][System.IO.Directory]::CreateDirectory($Root)
    $initOutput = (& $Executable init --data-dir $Root --plaintext 2>&1 |
        Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "current fixture initialization failed: $initOutput"
    }
    $match = [regex]::Match(
        $initOutput,
        "admin token \(show once\): ([0-9a-f]{64})"
    )
    Assert-True $match.Success "Bootstrap omitted administrator token"
    $configPath = Join-Path $Root "zopentracker.json"
    Write-Json $configPath @{
        version = 2
        data = @{
            database_file = "zopentracker.db"
        }
        network = @{
            mode = $Mode
            bind = if ($Mode -eq "dual_stack") { "::" } else { "::1" }
            tracker_tcp_port = $TrackerPort
            tracker_udp_port = $TrackerPort
            tcp_backlog = 128
            tcp_workers = 4
            max_connections = 16
            header_timeout_seconds = 2
            write_timeout_seconds = 2
            shutdown_grace_seconds = 4
        }
        tracker_tcp = @{
            transport = "plaintext"
        }
        tracker = @{
            shards = 16
            max_swarms = 1000
            max_peers = 1000
            max_peers_per_swarm = 100
            max_sessions = 1000
            max_sessions_per_swarm = 100
            max_numwant = 50
            announce_interval_seconds = 1800
            peer_timeout_seconds = 2700
            empty_swarm_timeout_seconds = 86400
            auto_register_public = $true
        }
        private = @{
            enabled = $false
        }
        udp = @{
            workers = 4
            connection_slice_seconds = 60
        }
        admin = @{
            enabled = $true
            bind = "::1"
            port = $AdminPort
        }
        rate_limits = @{
            enabled = $false
        }
        accounting = @{
            enabled = $true
            history_key_file = "accounting-history.key"
        }
    }
    return @{
        Config = $configPath
        Token = $match.Groups[1].Value
    }
}

function Start-TestTracker {
    param([string]$ConfigPath, [string]$WorkingDirectory)
    return Start-Process `
        -FilePath $Executable `
        -ArgumentList @("--config", $ConfigPath) `
        -WorkingDirectory $WorkingDirectory `
        -WindowStyle Hidden `
        -PassThru
}

function Stop-TestTracker {
    param([System.Diagnostics.Process]$Process)
    if ($null -ne $Process -and -not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
        [void]$Process.WaitForExit(5000)
    }
}

function Request-GracefulStop {
    param(
        [System.Diagnostics.Process]$Process,
        [int]$AdminPort,
        [string]$Token
    )
    $request = (
        "POST /admin/v1/shutdown HTTP/1.1`r`n" +
        "Host: localhost`r`n" +
        "Authorization: Bearer $Token`r`n" +
        "Idempotency-Key: windows-current-shutdown`r`n" +
        "Content-Type: application/json`r`n" +
        "Content-Length: 2`r`nConnection: close`r`n`r`n{}"
    )
    $response = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        ([System.Net.IPAddress]::IPv6Loopback) `
        $AdminPort `
        $request
    $text = [System.Text.Encoding]::ASCII.GetString($response)
    Assert-True $text.StartsWith("HTTP/1.1 202 Accepted") `
        "Authenticated graceful shutdown was not accepted: $text"
    Assert-True $Process.WaitForExit(6000) `
        "Tracker did not exit within its shutdown deadline"
    Assert-True ($Process.ExitCode -eq 0) `
        "Tracker exited unsuccessfully after graceful shutdown"
}

function Remove-Fixture {
    param([string]$Path, [string]$Prefix)
    $tempRoot = [System.IO.Path]::GetFullPath(
        [System.IO.Path]::GetTempPath()
    )
    $resolved = [System.IO.Path]::GetFullPath($Path)
    if (
        $resolved.StartsWith(
            $tempRoot,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -and
        [System.IO.Path]::GetFileName($resolved).StartsWith($Prefix)
    ) {
        Remove-Item -LiteralPath $resolved -Recurse -Force `
            -ErrorAction SilentlyContinue
    }
}

Assert-True (Test-Path -LiteralPath $Executable -PathType Leaf) `
    "Build the tracker first; executable not found at $Executable"

$ipv4 = [System.Net.IPAddress]::Loopback
$ipv6 = [System.Net.IPAddress]::IPv6Loopback
$announceRequest = (
    "GET /announce?info_hash=AAAAAAAAAAAAAAAAAAAA" +
    "&peer_id=-ZO0001-ABCDEFGHIJKL" +
    "&port=6881&uploaded=0&downloaded=0&left=1" +
    "&compact=1&numwant=10 HTTP/1.1`r`n" +
    "Host: localhost`r`nConnection: close`r`n`r`n"
)

$invalidRoot = Join-Path ([System.IO.Path]::GetTempPath()) `
    ("zopentracker-invalid-v1-" + [Guid]::NewGuid().ToString("N"))
$invalidProcess = $null
try {
    [void][System.IO.Directory]::CreateDirectory($invalidRoot)
    $invalidConfig = Join-Path $invalidRoot "invalid.json"
    Write-Json $invalidConfig @{
        version = 1
        network = @{
            mode = "dual_stack"
            bind = "::"
            http_port = 16974
            udp_port = 16974
        }
    }
    $invalidProcess = Start-TestTracker $invalidConfig $invalidRoot
    Assert-True $invalidProcess.WaitForExit(3000) `
        "Obsolete v1 configuration did not terminate promptly"
    Assert-True ($invalidProcess.ExitCode -ne 0) `
        "Obsolete v1 configuration was unexpectedly accepted"
}
finally {
    Stop-TestTracker $invalidProcess
    Remove-Fixture $invalidRoot "zopentracker-invalid-v1-"
}

$dualRoot = Join-Path ([System.IO.Path]::GetTempPath()) `
    ("zopentracker-current-dual-" + [Guid]::NewGuid().ToString("N"))
$dualProcess = $null
try {
    $dual = New-CurrentFixture $dualRoot "dual_stack" 16969 19090
    $dualProcess = Start-TestTracker $dual.Config $dualRoot
    $v4 = Wait-ForHttp `
        ([System.Net.Sockets.AddressFamily]::InterNetwork) `
        $ipv4 16969 $announceRequest
    $v6 = Wait-ForHttp `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16969 $announceRequest
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($v4).StartsWith(
            "HTTP/1.1 200 OK"
        )
    ) "Dual-stack IPv4 HTTP announce failed"
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($v6).StartsWith(
            "HTTP/1.1 200 OK"
        )
    ) "Dual-stack IPv6 HTTP announce failed"
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetwork) $ipv4 16969
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16969

    $healthRequest = (
        "GET /admin/v1/health HTTP/1.1`r`nHost: localhost`r`n" +
        "Authorization: Bearer $($dual.Token)`r`n" +
        "Connection: close`r`n`r`n"
    )
    $health = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 19090 $healthRequest
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($health).StartsWith(
            "HTTP/1.1 200 OK"
        )
    ) "Authenticated local management health failed"

    $legacyHealth = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 19090 `
        "GET /healthz HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($legacyHealth).StartsWith(
            "HTTP/1.1 404 Not Found"
        )
    ) "Legacy unauthenticated health route remains reachable"
    Request-GracefulStop $dualProcess 19090 $dual.Token
}
finally {
    Stop-TestTracker $dualProcess
    Remove-Fixture $dualRoot "zopentracker-current-dual-"
}

$v6Root = Join-Path ([System.IO.Path]::GetTempPath()) `
    ("zopentracker-current-ipv6-" + [Guid]::NewGuid().ToString("N"))
$v6Process = $null
try {
    $v6Fixture = New-CurrentFixture $v6Root "ipv6_only" 16970 19091
    $v6Process = Start-TestTracker $v6Fixture.Config $v6Root
    $response = Wait-ForHttp `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16970 $announceRequest
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($response).StartsWith(
            "HTTP/1.1 200 OK"
        )
    ) "IPv6-only HTTP announce failed"
    Assert-True (-not (
        Test-TcpConnect `
            ([System.Net.Sockets.AddressFamily]::InterNetwork) `
            $ipv4 16970
    )) "IPv6-only listener unexpectedly accepted IPv4"
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16970
    Request-GracefulStop $v6Process 19091 $v6Fixture.Token
}
finally {
    Stop-TestTracker $v6Process
    Remove-Fixture $v6Root "zopentracker-current-ipv6-"
}

Write-Host (
    "Windows 0.2 integration passed: obsolete v1 rejection, one-socket " +
    "dual-stack/IPv6-only HTTP+UDP, authenticated local management, " +
    "legacy-route absence, and graceful shutdown."
)
