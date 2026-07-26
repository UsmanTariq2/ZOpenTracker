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
    $Executable = Join-Path $ProjectRoot "zig-out\bin\zopentracker.exe"
}
$Executable = [System.IO.Path]::GetFullPath($Executable)

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw $Message
    }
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

function Test-TcpConnect {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port,
        [int]$TimeoutMilliseconds = 750
    )

    $client = [System.Net.Sockets.TcpClient]::new($Family)
    try {
        try {
            $pending = $client.ConnectAsync($Address, $Port)
            if (-not $pending.Wait($TimeoutMilliseconds)) {
                return $false
            }
            return -not $pending.IsFaulted
        }
        catch {
            return $false
        }
    }
    finally {
        $client.Dispose()
    }
}

function Write-U32BigEndian {
    param([byte[]]$Buffer, [int]$Offset, [uint32]$Value)
    $Buffer[$Offset] = [byte](($Value -shr 24) -band 0xff)
    $Buffer[$Offset + 1] = [byte](($Value -shr 16) -band 0xff)
    $Buffer[$Offset + 2] = [byte](($Value -shr 8) -band 0xff)
    $Buffer[$Offset + 3] = [byte]($Value -band 0xff)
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
        [int]$Port,
        [string]$UrlData = "",
        [byte]$InfoHashByte = 0x20,
        [bool]$ExpectSuccess = $true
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
        $connected = $client.Receive([ref]$remote)
        Assert-True ($connected.Length -eq 16) "UDP connect response had an invalid length"
        Assert-True ((Read-U32BigEndian $connected 0) -eq 0) "UDP connect action did not match"
        Assert-True ((Read-U32BigEndian $connected 4) -eq 0x01020304) "UDP connect transaction did not match"

        $urlBytes = [System.Text.Encoding]::ASCII.GetBytes($UrlData)
        Assert-True ($urlBytes.Length -le 255) "BEP 41 test URLData chunk is too long"
        $optionsLength = if ($urlBytes.Length -eq 0) { 0 } else { 3 + $urlBytes.Length }
        $announce = [byte[]]::new(98 + $optionsLength)
        [Array]::Copy($connected, 8, $announce, 0, 8)
        Write-U32BigEndian $announce 8 1
        Write-U32BigEndian $announce 12 0x11223344
        for ($i = 0; $i -lt 20; $i++) {
            $announce[16 + $i] = $InfoHashByte
            $announce[36 + $i] = [byte](0x40 + $i)
        }
        $announce[71] = 1
        Write-U32BigEndian $announce 80 2
        Write-U32BigEndian $announce 84 0x55667788
        for ($i = 92; $i -lt 96; $i++) {
            $announce[$i] = 0xff
        }
        $announce[96] = 0x1a
        $announce[97] = 0xe1
        if ($urlBytes.Length -ne 0) {
            $announce[98] = 2
            $announce[99] = [byte]$urlBytes.Length
            [Array]::Copy($urlBytes, 0, $announce, 100, $urlBytes.Length)
            $announce[100 + $urlBytes.Length] = 0
        }

        [void]$client.Send($announce, $announce.Length)
        $announced = $client.Receive([ref]$remote)
        $expectedAction = if ($ExpectSuccess) { 1 } else { 3 }
        Assert-True ($announced.Length -ge 8) "UDP announce response was truncated"
        Assert-True ((Read-U32BigEndian $announced 0) -eq $expectedAction) `
            "UDP announce action did not match"
        Assert-True ((Read-U32BigEndian $announced 4) -eq 0x11223344) "UDP announce transaction did not match"
        if ($ExpectSuccess) {
            Assert-True ($announced.Length -ge 20) "UDP announce response was truncated"
        }
    }
    finally {
        $client.Dispose()
    }
}

function Test-UdpRejected {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port
    )
    $client = [System.Net.Sockets.UdpClient]::new($Family)
    try {
        $client.Client.ReceiveTimeout = 750
        $client.Connect($Address, $Port)
        $connect = [byte[]]@(
            0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80,
            0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x03, 0x04
        )
        [void]$client.Send($connect, $connect.Length)
        $remote = [System.Net.IPEndPoint]::new(
            [System.Net.IPAddress]::Any,
            0
        )
        try {
            [void]$client.Receive([ref]$remote)
        }
        catch [System.Net.Sockets.SocketException] {
            return
        }
        throw "Rejected UDP transport unexpectedly returned a response"
    }
    finally {
        $client.Dispose()
    }
}

function Invoke-UdpScrape {
    param(
        [System.Net.Sockets.AddressFamily]$Family,
        [System.Net.IPAddress]$Address,
        [int]$Port,
        [byte]$InfoHashByte = 0x20
    )
    $client = [System.Net.Sockets.UdpClient]::new($Family)
    try {
        $client.Client.ReceiveTimeout = 3000
        $client.Connect($Address, $Port)
        $connect = [byte[]]@(
            0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80,
            0x00, 0x00, 0x00, 0x00,
            0x21, 0x22, 0x23, 0x24
        )
        [void]$client.Send($connect, $connect.Length)
        $remote = [System.Net.IPEndPoint]::new(
            [System.Net.IPAddress]::IPv6Any,
            0
        )
        $connected = $client.Receive([ref]$remote)
        Assert-True ($connected.Length -eq 16) "UDP scrape connect failed"

        $scrape = [byte[]]::new(36)
        [Array]::Copy($connected, 8, $scrape, 0, 8)
        Write-U32BigEndian $scrape 8 2
        Write-U32BigEndian $scrape 12 0x31323334
        for ($i = 0; $i -lt 20; $i++) {
            $scrape[16 + $i] = $InfoHashByte
        }
        [void]$client.Send($scrape, $scrape.Length)
        $response = $client.Receive([ref]$remote)
        Assert-True ($response.Length -eq 20) "UDP scrape response length was invalid"
        Assert-True ((Read-U32BigEndian $response 0) -eq 2) `
            "UDP scrape action did not match"
        Assert-True ((Read-U32BigEndian $response 4) -eq 0x31323334) `
            "UDP scrape transaction did not match"
        Assert-True ((Read-U32BigEndian $response 16) -ge 2) `
            "UDP scrape omitted announced incomplete peers"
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

function Start-TestTracker {
    param([string]$ConfigPath)
    return Start-Process `
        -FilePath $Executable `
        -ArgumentList @("--config", $ConfigPath) `
        -WorkingDirectory $ProjectRoot `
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
        [int]$AdminPort
    )
    $request = "POST /shutdown HTTP/1.1`r`nHost: localhost`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    $response = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        ([System.Net.IPAddress]::IPv6Loopback) `
        $AdminPort `
        $request
    $text = [System.Text.Encoding]::ASCII.GetString($response)
    Assert-True $text.StartsWith("HTTP/1.1 202 Accepted") "Graceful shutdown was not accepted"
    Assert-True $Process.WaitForExit(5000) "Tracker did not exit within its shutdown deadline"
    Assert-True ($Process.ExitCode -eq 0) "Tracker exited unsuccessfully after graceful shutdown"
}

function Invoke-AdminPost {
    param(
        [int]$AdminPort,
        [string]$Path
    )
    $request = "POST $Path HTTP/1.1`r`nHost: localhost`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    return Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        ([System.Net.IPAddress]::IPv6Loopback) `
        $AdminPort `
        $request
}

function Get-HttpBody {
    param([byte[]]$Response)
    $text = [System.Text.Encoding]::ASCII.GetString($Response)
    $separator = $text.IndexOf("`r`n`r`n")
    Assert-True ($separator -ge 0) "HTTP response had no header terminator"
    return $text.Substring($separator + 4)
}

function Get-Sha256Hex {
    param([string]$Value)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($Value))
        return [Convert]::ToHexString($digest).ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Write-Json {
    param(
        [string]$Path,
        [object]$Value
    )
    $json = $Value | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText(
        $Path,
        $json,
        [System.Text.UTF8Encoding]::new($false)
    )
}

function Test-ConnectionBound {
    param([int]$Port)
    $held = [System.Collections.Generic.List[System.Net.Sockets.TcpClient]]::new()
    $overflow = $null
    try {
        for ($i = 0; $i -lt 4; $i++) {
            $client = [System.Net.Sockets.TcpClient]::new(
                [System.Net.Sockets.AddressFamily]::InterNetworkV6
            )
            $client.Connect([System.Net.IPAddress]::IPv6Loopback, $Port)
            $held.Add($client)
        }
        $overflow = [System.Net.Sockets.TcpClient]::new(
            [System.Net.Sockets.AddressFamily]::InterNetworkV6
        )
        $overflow.Connect([System.Net.IPAddress]::IPv6Loopback, $Port)
        $overflow.Client.ReceiveTimeout = 1500
        $one = [byte[]]::new(1)
        $closed = $false
        try {
            $closed = $overflow.GetStream().Read($one, 0, 1) -eq 0
        }
        catch [System.IO.IOException] {
            $closed = $true
        }
        Assert-True $closed "Connection above max_connections was not closed"
    }
    finally {
        if ($null -ne $overflow) {
            $overflow.Dispose()
        }
        foreach ($client in $held) {
            $client.Dispose()
        }
    }
}

function Test-SlowHeaderTimeout {
    param([int]$Port)
    $client = [System.Net.Sockets.TcpClient]::new(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6
    )
    try {
        $client.Connect([System.Net.IPAddress]::IPv6Loopback, $Port)
        $client.Client.ReceiveTimeout = 1500
        Start-Sleep -Milliseconds 1400
        $closed = $false
        try {
            $one = [byte[]]::new(1)
            $closed = $client.GetStream().Read($one, 0, 1) -eq 0
        }
        catch [System.IO.IOException] {
            $closed = $true
        }
        Assert-True $closed "Slow header connection survived its configured timeout"
    }
    finally {
        $client.Dispose()
    }
}

function Test-GracefulDrain {
    param(
        [System.Diagnostics.Process]$Process,
        [int]$TrackerPort,
        [int]$AdminPort
    )
    $client = [System.Net.Sockets.TcpClient]::new(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6
    )
    try {
        $client.Connect([System.Net.IPAddress]::IPv6Loopback, $TrackerPort)
        $partial = [System.Text.Encoding]::ASCII.GetBytes("GET /announce")
        $client.GetStream().Write($partial, 0, $partial.Length)
        Start-Sleep -Milliseconds 100
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        Request-GracefulStop $Process $AdminPort
        $watch.Stop()
        Assert-True ($watch.Elapsed.TotalSeconds -lt 4.5) `
            "Graceful drain exceeded the configured shutdown bound"
    }
    finally {
        $client.Dispose()
    }
}

Assert-True (Test-Path -LiteralPath $Executable -PathType Leaf) `
    "Build the tracker first; executable not found at $Executable"

$ipv4 = [System.Net.IPAddress]::Loopback
$ipv6 = [System.Net.IPAddress]::IPv6Loopback
$announceQuery = (
    "/announce?info_hash=AAAAAAAAAAAAAAAAAAAA" +
    "&peer_id=-ZO0001-ABCDEFGHIJKL" +
    "&port=6881&uploaded=0&downloaded=0&left=1" +
    "&compact=1&numwant=10"
)
$announceRequest = "GET $announceQuery HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
$fullScrapeRequest = "GET /scrape HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
$healthRequest = "GET /healthz HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
$metricsRequest = "GET /metrics HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
$statsRequest = "GET /stats HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"

$invalidTemp = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ("zopentracker-invalid-config-" + [Guid]::NewGuid().ToString("N"))
$invalidProcess = $null
try {
    [void][System.IO.Directory]::CreateDirectory($invalidTemp)
    $invalidConfig = Join-Path $invalidTemp "invalid.json"
    Write-Json $invalidConfig @{
        version = 1
        network = @{
            mode = "dual_stack"
            bind = "::1"
            http_port = 16974
            udp_port = 16974
        }
    }
    $invalidProcess = Start-TestTracker $invalidConfig
    Assert-True $invalidProcess.WaitForExit(3000) `
        "Invalid configuration did not terminate promptly"
    Assert-True ($invalidProcess.ExitCode -ne 0) `
        "Invalid configuration unexpectedly exited successfully"
    Assert-True (-not (Test-TcpConnect `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16974)) `
        "Invalid configuration opened an IPv6 public listener"
    Assert-True (-not (Test-TcpConnect `
        ([System.Net.Sockets.AddressFamily]::InterNetwork) $ipv4 16974)) `
        "Invalid configuration opened an IPv4 public listener"
}
finally {
    Stop-TestTracker $invalidProcess
    $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    $resolvedInvalidTemp = [System.IO.Path]::GetFullPath($invalidTemp)
    if (
        $resolvedInvalidTemp.StartsWith(
            $tempRoot,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -and
        [System.IO.Path]::GetFileName($resolvedInvalidTemp).StartsWith(
            "zopentracker-invalid-config-"
        )
    ) {
        Remove-Item -LiteralPath $resolvedInvalidTemp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$dualProcess = $null
try {
    $dualConfig = Join-Path $ProjectRoot "examples\windows-test.json"
    $dualProcess = Start-TestTracker $dualConfig

    $v4Http = Wait-ForHttp ([System.Net.Sockets.AddressFamily]::InterNetwork) $ipv4 16969 $announceRequest
    $v6Http = Wait-ForHttp ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16969 $announceRequest
    $fullScrape = Wait-ForHttp ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16969 $fullScrapeRequest
    $health = Wait-ForHttp ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 19090 $healthRequest
    $metrics = Wait-ForHttp ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 19090 $metricsRequest
    $adminStats = Invoke-TcpRequest ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 19090 $statsRequest
    $publicMetrics = Invoke-TcpRequest ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16969 $metricsRequest

    $v4Text = [System.Text.Encoding]::ASCII.GetString($v4Http)
    $v6Text = [System.Text.Encoding]::ASCII.GetString($v6Http)
    $fullScrapeText = [System.Text.Encoding]::ASCII.GetString($fullScrape)
    $healthText = [System.Text.Encoding]::ASCII.GetString($health)
    $metricsText = [System.Text.Encoding]::ASCII.GetString($metrics)
    $adminStatsText = [System.Text.Encoding]::ASCII.GetString($adminStats)
    $publicMetricsText = [System.Text.Encoding]::ASCII.GetString($publicMetrics)
    Assert-True $v4Text.StartsWith("HTTP/1.1 200 OK") "IPv4 HTTP announce failed"
    Assert-True $v6Text.StartsWith("HTTP/1.1 200 OK") "IPv6 HTTP announce failed"
    Assert-True $fullScrapeText.StartsWith("HTTP/1.1 200 OK") "Public full scrape failed"
    Assert-True $fullScrapeText.Contains("d5:filesd20:AAAAAAAAAAAAAAAAAAAA") `
        "Public full scrape omitted the announced swarm"
    Assert-True $fullScrapeText.EndsWith("ee") "Public full scrape was not closed bencode"
    Assert-True $healthText.Contains("`r`n`r`nok`n") "IPv6 health response failed"
    Assert-True $metricsText.Contains("zopentracker_ready 1") "Readiness gauge was not published"
    Assert-True $metricsText.Contains("# ZOpenTracker metrics") `
        "Metrics section heading was not published"
    Assert-True $metricsText.Contains("# ZOpenTracker statistics") `
        "Statistics section heading was not published"
    Assert-True (-not $metricsText.Contains("# TYPE ")) `
        "Prometheus type metadata unexpectedly cluttered the display"
    Assert-True $metricsText.Contains("# Total HTTP requests received") `
        "Descriptive metric headings were not published"
    Assert-True $metricsText.Contains("zopentracker_version_info{version=`"0.1.0`"") `
        "Version information was not published"
    Assert-True $metricsText.Contains("# Uptime: 0d 0h 0m ") `
        "Human-readable uptime was not published"
    Assert-True $metricsText.Contains("zopentracker_http_announces_total 2") `
        "HTTP announce total was not published"
    Assert-True $metricsText.Contains("zopentracker_http_scrapes_total 1") `
        "HTTP scrape total was not published"
    Assert-True $metricsText.Contains("zopentracker_seeds 0") `
        "Seed gauge was not published"
    Assert-True $metricsText.Contains("zopentracker_leechers 2") `
        "Leecher gauge was not published"
    Assert-True $metricsText.Contains("zopentracker_max_swarms 10000") `
        "Maximum swarm count was not published"
    Assert-True $metricsText.Contains("zopentracker_max_peers 100000") `
        "Maximum peer count was not published"
    Assert-True $metricsText.Contains("zopentracker_max_connections 4") `
        "Maximum connection count was not published"
    Assert-True (-not $metricsText.Contains("AAAAAAAAAAAAAAAAAAAA")) `
        "Metrics exposed an attacker-controlled info hash"
    Assert-True $adminStatsText.StartsWith("HTTP/1.1 404 Not Found") `
        "Administrative /stats endpoint unexpectedly exists"
    Assert-True (-not $adminStatsText.Contains("text/html")) `
        "Administrative endpoint unexpectedly served HTML"
    Assert-True $publicMetricsText.StartsWith("HTTP/1.1 404 Not Found") `
        "Public tracker listener exposed administrative metrics"

    Invoke-UdpAnnounce ([System.Net.Sockets.AddressFamily]::InterNetwork) $ipv4 16969
    Invoke-UdpAnnounce ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16969
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16969 `
        -UrlData "/announce" `
        -InfoHashByte 0x21
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16969 `
        -UrlData "/not-announce" `
        -InfoHashByte 0x22 `
        -ExpectSuccess $false
    Invoke-UdpScrape ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16969
    Test-ConnectionBound 16969
    Test-SlowHeaderTimeout 16969
    Test-GracefulDrain $dualProcess 16969 19090
}
finally {
    Stop-TestTracker $dualProcess
}

$ipv6OnlyProcess = $null
try {
    $ipv6OnlyConfig = Join-Path $ProjectRoot "examples\windows-ipv6-only-test.json"
    $ipv6OnlyProcess = Start-TestTracker $ipv6OnlyConfig

    $v6OnlyHttp = Wait-ForHttp ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16970 $announceRequest
    $v6OnlyText = [System.Text.Encoding]::ASCII.GetString($v6OnlyHttp)
    Assert-True $v6OnlyText.StartsWith("HTTP/1.1 200 OK") "IPv6-only HTTP announce failed"
    Assert-True (-not (Test-TcpConnect ([System.Net.Sockets.AddressFamily]::InterNetwork) $ipv4 16970)) `
        "IPv6-only mode unexpectedly accepted an IPv4 connection"
    Invoke-UdpAnnounce ([System.Net.Sockets.AddressFamily]::InterNetworkV6) $ipv6 16970
    Test-UdpRejected ([System.Net.Sockets.AddressFamily]::InterNetwork) $ipv4 16970
    Request-GracefulStop $ipv6OnlyProcess 19091
}
finally {
    Stop-TestTracker $ipv6OnlyProcess
}

$privateTemp = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ("zopentracker-integration-" + [Guid]::NewGuid().ToString("N"))
$privateProcess = $null
try {
    [void][System.IO.Directory]::CreateDirectory($privateTemp)
    $credentialsPath = Join-Path $privateTemp "credentials.json"
    $torrentsPath = Join-Path $privateTemp "torrents.json"
    $configPath = Join-Path $privateTemp "tracker.json"
    $snapshotPath = Join-Path $privateTemp "tracker.state"

    $token1 = "0" * 64
    $token2 = "1" * 64
    $invalidToken = "f" * 64
    $privateHashHex = "42" * 20
    $digest1 = Get-Sha256Hex $token1
    $digest2 = Get-Sha256Hex $token2

    Write-Json $credentialsPath @{
        version = 1
        users = @(
            @{
                id = 1
                enabled = $true
                token_sha256 = @($digest1)
                groups = 1
            }
        )
    }
    Write-Json $torrentsPath @{
        version = 1
        torrents = @(
            @{
                info_hash = $privateHashHex
                access = "private"
                groups = 1
            }
        )
    }
    Write-Json $configPath @{
        version = 1
        network = @{
            mode = "dual_stack"
            bind = "::"
            http_port = 16971
            udp_port = 16971
            tcp_backlog = 128
            max_connections = 32
            header_timeout_seconds = 2
            write_timeout_seconds = 2
            shutdown_grace_seconds = 3
        }
        tracker = @{
            shards = 16
            max_swarms = 1000
            max_peers = 1000
            max_numwant = 50
            announce_interval_seconds = 1800
            peer_timeout_seconds = 2700
            empty_swarm_timeout_seconds = 86400
            auto_register_public = $false
        }
        private = @{
            enabled = $true
            credentials_file = $credentialsPath
            policy_file = $torrentsPath
            allow_udp_bep41_announce = $true
        }
        udp = @{
            connection_slice_seconds = 60
        }
        admin = @{
            enabled = $true
            bind = "::1"
            port = 19092
            shutdown_enabled = $true
            reload_enabled = $true
        }
        persistence = @{
            enabled = $true
            snapshot_file = $snapshotPath
            interval_seconds = 10
        }
        rate_limits = @{
            enabled = $true
            requests_per_second = 1000
            burst = 2000
            max_prefixes = 1000
        }
    }

    $privateProcess = Start-TestTracker $configPath
    $privateQuery = (
        "info_hash=BBBBBBBBBBBBBBBBBBBB" +
        "&peer_id=-ZO0001-PRIVATEPEER1" +
        "&port=6883&uploaded=0&downloaded=0&left=1" +
        "&compact=1&numwant=10"
    )
    $privateRequest1 = "GET /$token1/announce?$privateQuery HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
    $privateRequest2 = "GET /$token2/announce?$privateQuery HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
    $invalidRequest = "GET /$invalidToken/announce?$privateQuery HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
    $publicRequest = "GET /announce?$privateQuery HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
    $absentPublicRequest = "GET /announce?$($privateQuery.Replace('BBBBBBBBBBBBBBBBBBBB', 'CCCCCCCCCCCCCCCCCCCC')) HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"

    $authorized = Wait-ForHttp `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $privateRequest1
    $unauthorized = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $invalidRequest
    $publicDenied = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $publicRequest
    $absentDenied = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $absentPublicRequest
    Assert-True (-not (Get-HttpBody $authorized).Contains("failure reason")) `
        "Authorized private announce failed"
    Assert-True ((Get-HttpBody $unauthorized) -eq (Get-HttpBody $publicDenied)) `
        "Private and public denial responses disclosed different states"
    Assert-True ((Get-HttpBody $publicDenied) -eq (Get-HttpBody $absentDenied)) `
        "Strict policy mode disclosed private versus absent state"
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 `
        -InfoHashByte 0x42 `
        -ExpectSuccess $false
    Invoke-UdpAnnounce `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 `
        -UrlData "/$token1/announce" `
        -InfoHashByte 0x42

    [System.IO.File]::WriteAllText(
        $credentialsPath,
        "{broken",
        [System.Text.UTF8Encoding]::new($false)
    )
    $failedReload = Invoke-AdminPost 19092 "/reload"
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($failedReload).StartsWith(
            "HTTP/1.1 503 Service Unavailable"
        )
    ) "Corrupt policy reload was not rejected"
    $oldStillWorks = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $privateRequest1
    Assert-True (-not (Get-HttpBody $oldStillWorks).Contains("failure reason")) `
        "Failed reload did not retain the previous credential generation"

    Write-Json $credentialsPath @{
        version = 1
        users = @(
            @{
                id = 2
                enabled = $true
                token_sha256 = @($digest2)
                groups = 2
            }
        )
    }
    $crossReferenceReload = Invoke-AdminPost 19092 "/reload"
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($crossReferenceReload).StartsWith(
            "HTTP/1.1 503 Service Unavailable"
        )
    ) "Unreachable private torrent group was not rejected"
    $oldAfterCrossReferenceFailure = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $privateRequest1
    Assert-True (
        -not (Get-HttpBody $oldAfterCrossReferenceFailure).Contains("failure reason")
    ) "Cross-reference failure did not retain the previous policy generation"

    Write-Json $credentialsPath @{
        version = 1
        users = @(
            @{
                id = 2
                enabled = $true
                token_sha256 = @($digest2)
                groups = 1
            }
        )
    }
    $rotatedReload = Invoke-AdminPost 19092 "/reload"
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($rotatedReload).StartsWith(
            "HTTP/1.1 200 OK"
        )
    ) "Valid credential rotation failed"
    $oldRejected = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $privateRequest1
    $newAccepted = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $privateRequest2
    Assert-True (Get-HttpBody $oldRejected).Contains("failure reason") `
        "Rotated-out credential remained active"
    Assert-True (-not (Get-HttpBody $newAccepted).Contains("failure reason")) `
        "Rotated-in credential was not activated"

    Write-Json $torrentsPath @{
        version = 1
        torrents = @(
            @{
                info_hash = $privateHashHex
                access = "public"
                groups = 0
            }
        )
    }
    $transitionReload = Invoke-AdminPost 19092 "/reload"
    Assert-True (
        [System.Text.Encoding]::ASCII.GetString($transitionReload).StartsWith(
            "HTTP/1.1 200 OK"
        )
    ) "Private-to-public policy transition failed"
    $publicScrapeRequest = "GET /scrape?info_hash=BBBBBBBBBBBBBBBBBBBB HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n"
    $publicAfterTransition = Invoke-TcpRequest `
        ([System.Net.Sockets.AddressFamily]::InterNetworkV6) `
        $ipv6 16971 $publicScrapeRequest
    Assert-True (Get-HttpBody $publicAfterTransition).Contains("10:incompletei0e") `
        "Trust-domain transition did not evict private peers"

    Request-GracefulStop $privateProcess 19092
    Assert-True (Test-Path -LiteralPath $snapshotPath -PathType Leaf) `
        "Graceful shutdown did not write the final snapshot"
    Assert-True ((Get-Item -LiteralPath $snapshotPath).Length -ge 50) `
        "Final snapshot was unexpectedly short"
}
finally {
    Stop-TestTracker $privateProcess
    $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    $resolvedPrivateTemp = [System.IO.Path]::GetFullPath($privateTemp)
    if (
        $resolvedPrivateTemp.StartsWith(
            $tempRoot,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -and
        [System.IO.Path]::GetFileName($resolvedPrivateTemp).StartsWith(
            "zopentracker-integration-"
        )
    ) {
        Remove-Item -LiteralPath $resolvedPrivateTemp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Windows integration passed: sockets, bounds, loopback-only metrics, private reload/isolation, and graceful shutdown."
