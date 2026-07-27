param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [Parameter(Mandatory = $true)]
    [string]$StorageFaultHelper
)

$ErrorActionPreference = "Stop"
$cacheRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot "..\.zig-cache")
)
$testRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $cacheRoot "management-torrent-$PID-$([Guid]::NewGuid().ToString('N'))")
)
if (-not $testRoot.StartsWith(
    $cacheRoot + [System.IO.Path]::DirectorySeparatorChar,
    [System.StringComparison]::OrdinalIgnoreCase
)) {
    throw "unsafe management integration test path: $testRoot"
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

function Invoke-UdpPolicyAnnounce {
    param(
        [int]$Port,
        [string]$InfoHash,
        [string]$PeerId,
        [bool]$ExpectSuccess,
        [string]$UrlData = "",
        [uint32]$Event = 2,
        [System.Net.Sockets.AddressFamily]$Family = (
            [System.Net.Sockets.AddressFamily]::InterNetworkV6
        )
    )
    $hashBytes = if (
        $InfoHash.Length -eq 40 -and $InfoHash -match '^[0-9a-fA-F]{40}$'
    ) {
        [Convert]::FromHexString($InfoHash)
    } else {
        [System.Text.Encoding]::ASCII.GetBytes($InfoHash)
    }
    $peerBytes = [System.Text.Encoding]::ASCII.GetBytes($PeerId)
    if ($hashBytes.Length -ne 20 -or $peerBytes.Length -ne 20) {
        throw "UDP policy fixture must use 20-byte hash and peer ID"
    }
    $client = [System.Net.Sockets.UdpClient]::new($Family)
    try {
        $client.Client.ReceiveTimeout = 3000
        $address = if (
            $Family -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        ) {
            [System.Net.IPAddress]::Loopback
        } else {
            [System.Net.IPAddress]::IPv6Loopback
        }
        $client.Connect($address, $Port)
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
        if ($connected.Length -ne 16 -or
            (Read-U32BigEndian $connected 0) -ne 0) {
            throw "UDP policy connect failed"
        }
        $urlBytes = [System.Text.Encoding]::ASCII.GetBytes($UrlData)
        if ($urlBytes.Length -gt 255) {
            throw "UDP policy URLData exceeds one bounded BEP 41 chunk"
        }
        $optionBytes = if ($urlBytes.Length -eq 0) { 0 } else { 3 + $urlBytes.Length }
        $announce = [byte[]]::new(98 + $optionBytes)
        [Array]::Copy($connected, 8, $announce, 0, 8)
        Write-U32BigEndian $announce 8 1
        Write-U32BigEndian $announce 12 0x11223344
        [Array]::Copy($hashBytes, 0, $announce, 16, 20)
        [Array]::Copy($peerBytes, 0, $announce, 36, 20)
        $announce[71] = 1
        Write-U32BigEndian $announce 80 $Event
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
            $announce[$announce.Length - 1] = 0
        }
        [void]$client.Send($announce, $announce.Length)
        $response = $client.Receive([ref]$remote)
        $expectedAction = if ($ExpectSuccess) { 1 } else { 3 }
        if ($response.Length -lt 8 -or
            (Read-U32BigEndian $response 0) -ne $expectedAction) {
            $actualAction = if ($response.Length -ge 4) {
                Read-U32BigEndian $response 0
            } else {
                "truncated"
            }
            throw (
                "UDP policy action $actualAction did not match expected " +
                "$expectedAction for $Family URLData=$($UrlData.Length)"
            )
        }
    }
    finally {
        $client.Dispose()
    }
}

function Assert-UdpPrivateScrapeAbsent {
    param(
        [int]$Port,
        [string]$InfoHash,
        [System.Net.Sockets.AddressFamily]$Family
    )
    $hashBytes = if (
        $InfoHash.Length -eq 40 -and $InfoHash -match '^[0-9a-fA-F]{40}$'
    ) {
        [Convert]::FromHexString($InfoHash)
    } else {
        [System.Text.Encoding]::ASCII.GetBytes($InfoHash)
    }
    if ($hashBytes.Length -ne 20) {
        throw "UDP private scrape fixture must use a 20-byte hash"
    }
    $client = [System.Net.Sockets.UdpClient]::new($Family)
    try {
        $client.Client.ReceiveTimeout = 3000
        $address = if (
            $Family -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        ) {
            [System.Net.IPAddress]::Loopback
        } else {
            [System.Net.IPAddress]::IPv6Loopback
        }
        $client.Connect($address, $Port)
        $connect = [byte[]]@(
            0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80,
            0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x03, 0x04
        )
        [void]$client.Send($connect, $connect.Length)
        $anyAddress = if (
            $Family -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        ) {
            [System.Net.IPAddress]::Any
        } else {
            [System.Net.IPAddress]::IPv6Any
        }
        $remote = [System.Net.IPEndPoint]::new($anyAddress, 0)
        $connected = $client.Receive([ref]$remote)
        if ($connected.Length -ne 16 -or
            (Read-U32BigEndian $connected 0) -ne 0) {
            throw "UDP private scrape connect failed"
        }
        $scrape = [byte[]]::new(36)
        [Array]::Copy($connected, 8, $scrape, 0, 8)
        Write-U32BigEndian $scrape 8 2
        Write-U32BigEndian $scrape 12 0x22334455
        [Array]::Copy($hashBytes, 0, $scrape, 16, 20)
        [void]$client.Send($scrape, $scrape.Length)
        $response = $client.Receive([ref]$remote)
        if ($response.Length -ne 20 -or
            (Read-U32BigEndian $response 0) -ne 2 -or
            (Read-U32BigEndian $response 8) -ne 0 -or
            (Read-U32BigEndian $response 12) -ne 0 -or
            (Read-U32BigEndian $response 16) -ne 0) {
            throw "private swarm state was exposed through unauthenticated UDP scrape"
        }
    }
    finally {
        $client.Dispose()
    }
}

function Invoke-HttpPolicyAnnounce {
    param(
        [int]$Port,
        [string]$InfoHash,
        [string]$PeerId,
        [string]$UserAgent = "ZOpenTracker-Integration"
    )
    $url = (
        "http://[::1]:$Port/announce?" +
        "info_hash=$InfoHash&peer_id=$PeerId&port=6881&" +
        "uploaded=0&downloaded=0&left=1&event=started&numwant=0"
    )
    $output = (& curl.exe --silent --show-error --max-time 3 `
        --noproxy "*" -g -A $UserAgent $url 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "HTTP policy announce transport failed: $output"
    }
    return $output
}

function Invoke-PrivateHttpAnnounce {
    param(
        [int]$Port,
        [string]$InfoHashHex,
        [string]$PeerId,
        [string]$Passkey,
        [uint64]$Uploaded,
        [uint64]$Downloaded,
        [uint64]$Left,
        [string]$Event
    )
    $encodedHash = ""
    for ($i = 0; $i -lt $InfoHashHex.Length; $i += 2) {
        $encodedHash += "%" + $InfoHashHex.Substring($i, 2)
    }
    $url = (
        "http://[::1]:$Port/$Passkey/announce?" +
        "info_hash=$encodedHash&peer_id=$PeerId&port=6881&" +
        "uploaded=$Uploaded&downloaded=$Downloaded&left=$Left&" +
        "event=$Event&key=77&numwant=0"
    )
    $output = (& curl.exe --silent --show-error --max-time 3 `
        --noproxy "*" -g -A "ZOpenTracker-Accounting-Integration" `
        $url 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "private HTTP announce transport failed: $output"
    }
    return $output
}

function Invoke-PrivateHttpScrape {
    param(
        [int]$Port,
        [string]$InfoHashHex,
        [string]$Passkey
    )
    $encodedHash = ""
    for ($i = 0; $i -lt $InfoHashHex.Length; $i += 2) {
        $encodedHash += "%" + $InfoHashHex.Substring($i, 2)
    }
    $url = (
        "http://[::1]:$Port/$Passkey/scrape?" +
        "info_hash=$encodedHash"
    )
    $output = (& curl.exe --silent --show-error --max-time 3 `
        --noproxy "*" -g $url 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "private HTTP scrape transport failed: $output"
    }
    return $output
}

New-Item -ItemType Directory -Path $testRoot | Out-Null
$dataRoot = Join-Path $testRoot "data"
$profileRoot = Join-Path $testRoot "profile"
$serverOut = Join-Path $testRoot "server.stdout.log"
$serverErr = Join-Path $testRoot "server.stderr.log"
$server = $null
$faultHolder = $null

try {
    $initOutput = (& $Executable init --data-dir $dataRoot `
        --admin-name integration-admin --plaintext 2>&1 | Out-String)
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

    $trackerPort = Get-FreeIpv6TcpPort
    $adminPort = Get-FreeIpv6TcpPort
    while ($adminPort -eq $trackerPort) {
        $adminPort = Get-FreeIpv6TcpPort
    }
    $configPath = Join-Path $dataRoot "zopentracker.json"
    $config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
    $config.network.mode = "dual_stack"
    $config.network.bind = "::"
    $config.network.tracker_tcp_port = $trackerPort
    $config.network.tracker_udp_port = $trackerPort
    $config.private.enabled = $true
    $config.private.allow_insecure_plaintext = $true
    $config.private.allow_udp_bep41_announce = $true
    # A visible but bounded commit window lets this harness prove that an
    # accepted intermediate cumulative observation is genuinely lost on
    # forced process termination and recovered after restart.
    $config.accounting.commit_interval_milliseconds = 2000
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
        $log = Get-Content -Raw -LiteralPath $serverErr -ErrorAction SilentlyContinue
        throw "management listener did not become ready: $log"
    }
    $startupLog = Get-Content -Raw -LiteralPath $serverErr
    if ($startupLog -notmatch (
        'private UDP is enabled: BEP 15/41 traffic and UDP passkeys are plaintext'
    )) {
        throw "private UDP opt-in did not emit its durable confidentiality warning"
    }

    $env:APPDATA = $profileRoot
    $loginOutput = ($token | & $Executable auth login `
        --endpoint $endpoint --token-stdin --profile integration 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "profile login failed: $loginOutput"
    }

    $adminCreated = Invoke-TrackerCli @(
        "admin", "add", "--name", "operator", "--expires", "1h",
        "--profile", "integration",
        "--idempotency-key", "integration-admin"
    )
    $adminTokenMatch = [regex]::Match(
        $adminCreated,
        '"token":\{"id":([0-9]+),"value":"([0-9a-f]{64})"'
    )
    if (-not $adminTokenMatch.Success) {
        throw "administrator creation did not return one token: $adminCreated"
    }
    $operatorTokenId = $adminTokenMatch.Groups[1].Value
    $operatorToken = $adminTokenMatch.Groups[2].Value
    $operatorLogin = ($operatorToken | & $Executable auth login `
        --endpoint $endpoint --token-stdin --profile operator 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "new equal-role administrator could not authenticate: $operatorLogin"
    }
    $null = Invoke-TrackerCli @(
        "health", "--profile", "operator"
    )
    $adminTokens = Invoke-TrackerCli @(
        "admin", "token", "list", "--profile", "integration"
    )
    if ($adminTokens -match '"value"' -or $adminTokens -match '"digest"') {
        throw "administrator token list exposed secret material: $adminTokens"
    }
    $null = Invoke-TrackerCli @(
        "admin", "disable", "operator",
        "--profile", "integration",
        "--idempotency-key", "integration-admin-disable"
    )
    $disabledOutput = (& $Executable health --profile operator 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "disabled administrator remained authenticated: $disabledOutput"
    }
    $null = Invoke-TrackerCli @(
        "admin", "enable", "operator",
        "--profile", "integration",
        "--idempotency-key", "integration-admin-enable"
    )
    $null = Invoke-TrackerCli @(
        "health", "--profile", "operator"
    )
    $rotatedAdminToken = Invoke-TrackerCli @(
        "admin", "token", "rotate", $operatorTokenId,
        "--profile", "integration",
        "--idempotency-key", "integration-admin-token-rotate"
    )
    $rotatedAdminTokenMatch = [regex]::Match(
        $rotatedAdminToken,
        '"token":\{"id":[0-9]+,"admin_id":[0-9]+,' +
        '"rotation_parent_id":[0-9]+,"value":"([0-9a-f]{64})"'
    )
    if (-not $rotatedAdminTokenMatch.Success) {
        throw "admin token rotation did not return one secret: $rotatedAdminToken"
    }
    $oldOperatorOutput = (& $Executable health --profile operator 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "rotated admin token remained authenticated: $oldOperatorOutput"
    }
    $rotatedOperatorToken = $rotatedAdminTokenMatch.Groups[1].Value
    $rotatedOperatorLogin = ($rotatedOperatorToken | & $Executable auth login `
        --endpoint $endpoint --token-stdin --profile operator-rotated 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "rotated admin token could not authenticate: $rotatedOperatorLogin"
    }
    $null = Invoke-TrackerCli @(
        "health", "--profile", "operator-rotated"
    )
    $issuedAdminToken = Invoke-TrackerCli @(
        "admin", "token", "issue", "operator",
        "--label", "automation", "--expires", "30m",
        "--profile", "integration",
        "--idempotency-key", "integration-admin-token-issue"
    )
    $issuedAdminTokenMatch = [regex]::Match(
        $issuedAdminToken,
        '"token":\{"id":([0-9]+),"admin_id":[0-9]+,"value":"([0-9a-f]{64})"'
    )
    if (-not $issuedAdminTokenMatch.Success) {
        throw "admin token issue did not return one secret: $issuedAdminToken"
    }
    $issuedAdminTokenId = $issuedAdminTokenMatch.Groups[1].Value
    $issuedAdminTokenValue = $issuedAdminTokenMatch.Groups[2].Value
    $automationLogin = ($issuedAdminTokenValue | & $Executable auth login `
        --endpoint $endpoint --token-stdin --profile automation 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "issued admin token could not authenticate: $automationLogin"
    }
    $null = Invoke-TrackerCli @(
        "health", "--profile", "automation"
    )
    $null = Invoke-TrackerCli @(
        "admin", "token", "revoke", $issuedAdminTokenId,
        "--profile", "integration",
        "--idempotency-key", "integration-admin-token-revoke"
    )
    $revokedAdminOutput = (& $Executable health --profile automation 2>&1 |
        Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        throw "revoked admin token remained authenticated: $revokedAdminOutput"
    }
    $null = Invoke-TrackerCli @(
        "settings", "set", "ratio.minimum", "0.75",
        "--profile", "integration",
        "--idempotency-key", "integration-setting"
    )
    $settings = Invoke-TrackerCli @(
        "settings", "get", "--profile", "integration"
    )
    if ($settings -notmatch '"key":"ratio.minimum"' -or
        $settings -notmatch '"value":"0.75"') {
        throw "dynamic setting was not published: $settings"
    }
    $audit = Invoke-TrackerCli @(
        "audit", "list", "--profile", "integration"
    )
    if ($audit -notmatch '"operation":"setting.set"' -or
        $audit -notmatch '"admin_token_id":[0-9]+' -or
        $audit -match '"value"' -or $audit -match '"digest"') {
        throw "audit output was incomplete or exposed a secret: $audit"
    }
    $tlsStatus = Invoke-TrackerCli @(
        "tls", "status", "--profile", "integration"
    )
    if ($tlsStatus -notmatch '"enabled":false' -or
        $tlsStatus -notmatch '"generation":0') {
        throw "plaintext TLS status was incorrect: $tlsStatus"
    }

    $group = Invoke-TrackerCli @(
        "group", "add", "--name", "members",
        "--profile", "integration",
        "--idempotency-key", "integration-group"
    )
    if ($group -notmatch '"slot":0') {
        throw "group response did not assign stable slot zero: $group"
    }
    $null = Invoke-TrackerCli @(
        "user", "add", "--name", "alice", "--issue-http-passkey",
        "--profile", "integration",
        "--idempotency-key", "integration-user"
    )
    $null = Invoke-TrackerCli @(
        "user", "group", "add", "alice", "members",
        "--profile", "integration",
        "--idempotency-key", "integration-user-group"
    )
    $rotated = Invoke-TrackerCli @(
        "user", "passkey", "rotate", "alice",
        "--channel", "http", "--grace", "10m",
        "--profile", "integration",
        "--idempotency-key", "integration-passkey-rotate"
    )
    $credentialMatch = [regex]::Match(
        $rotated,
        '"credential":\{"id":([0-9]+)'
    )
    if (-not $credentialMatch.Success -or
        $rotated -notmatch '"passkey":"[0-9a-f]{64}"') {
        throw "passkey rotation did not return one new secret: $rotated"
    }
    $credentialId = $credentialMatch.Groups[1].Value
    $credentials = Invoke-TrackerCli @(
        "user", "passkey", "list", "--profile", "integration"
    )
    if ($credentials -match '"passkey"' -or $credentials -match '"digest"') {
        throw "credential list exposed secret material: $credentials"
    }
    $null = Invoke-TrackerCli @(
        "user", "passkey", "revoke", $credentialId,
        "--profile", "integration",
        "--idempotency-key", "integration-passkey-revoke"
    )
    $accountingCredential = Invoke-TrackerCli @(
        "user", "passkey", "issue", "alice", "--channel", "http",
        "--profile", "integration",
        "--idempotency-key", "integration-passkey-accounting"
    )
    $accountingPasskeyMatch = [regex]::Match(
        $accountingCredential,
        '"passkey":"([0-9a-f]{64})"'
    )
    if (-not $accountingPasskeyMatch.Success) {
        throw "accounting fixture did not receive an HTTP passkey"
    }
    $accountingPasskey = $accountingPasskeyMatch.Groups[1].Value
    $credentials = Invoke-TrackerCli @(
        "user", "passkey", "list", "--profile", "integration"
    )
    if ($credentials -notmatch (
        '"id":' + [regex]::Escape($credentialId) +
        '.*"revoked_at":[0-9]+'
    )) {
        throw "credential revocation was not visible in listing: $credentials"
    }
    $udpPasskey = Invoke-TrackerCli @(
        "user", "passkey", "issue", "alice", "--channel", "udp",
        "--profile", "integration",
        "--idempotency-key", "integration-passkey-udp"
    )
    $udpCredentialMatch = [regex]::Match(
        $udpPasskey,
        '"credential":\{"id":([0-9]+)'
    )
    $udpPasskeyMatch = [regex]::Match(
        $udpPasskey,
        '"passkey":"([0-9a-f]{64})"'
    )
    if (-not $udpCredentialMatch.Success -or -not $udpPasskeyMatch.Success) {
        throw "UDP passkey issue did not return one credential: $udpPasskey"
    }
    $udpCredentialId = $udpCredentialMatch.Groups[1].Value
    $udpPasskeyValue = $udpPasskeyMatch.Groups[1].Value
    $null = Invoke-TrackerCli @(
        "user", "passkey", "expire", $udpCredentialId, "--in", "10m",
        "--profile", "integration",
        "--idempotency-key", "integration-passkey-expire"
    )
    $credentials = Invoke-TrackerCli @(
        "user", "passkey", "list", "--profile", "integration"
    )
    if ($credentials -notmatch (
        '"id":' + [regex]::Escape($udpCredentialId) +
        '.*"expires_at":[0-9]+'
    )) {
        throw "credential expiration was not visible in listing: $credentials"
    }
    $hash = "1234567890abcdef1234567890abcdef12345678"
    $created = Invoke-TrackerCli @(
        "torrent", "add",
        "--info-hash", $hash,
        "--size", "4294967296",
        "--access", "private",
        "--profile", "integration",
        "--idempotency-key", "integration-torrent"
    )
    if ($created -notmatch '"access":"private"') {
        throw "private torrent creation failed: $created"
    }
    $null = Invoke-TrackerCli @(
        "torrent", "group", "add", $hash, "members",
        "--profile", "integration",
        "--idempotency-key", "integration-torrent-group"
    )
    $udpPeer = "-ZT0001-UDPPRIVATE01"
    foreach ($family in @(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6,
        [System.Net.Sockets.AddressFamily]::InterNetwork
    )) {
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $false `
            -Family $family
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $false `
            -UrlData "/$accountingPasskey/announce" -Family $family
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $true `
            -UrlData "/$udpPasskeyValue/announce" -Event 3 -Family $family
        Assert-UdpPrivateScrapeAbsent -Port $trackerPort `
            -InfoHash $hash -Family $family
    }
    $udpCredentialOverHttp = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $udpPeer `
        -Passkey $udpPasskeyValue -Uploaded 0 -Downloaded 0 `
        -Left 1 -Event "started"
    if ($udpCredentialOverHttp -notmatch "failure reason") {
        throw "UDP-only tracker credential was accepted over HTTP"
    }
    $httpCredentialOverHttp = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $udpPeer `
        -Passkey $accountingPasskey -Uploaded 0 -Downloaded 0 `
        -Left 1 -Event "stopped"
    if ($httpCredentialOverHttp -match "failure reason") {
        throw "HTTP tracker credential was rejected over its own transport"
    }

    $rotatedUdp = Invoke-TrackerCli @(
        "user", "passkey", "rotate", "alice", "--channel", "udp",
        "--grace", "0s", "--profile", "integration",
        "--idempotency-key", "integration-passkey-udp-rotate"
    )
    $rotatedUdpMatch = [regex]::Match(
        $rotatedUdp,
        '"passkey":"([0-9a-f]{64})"'
    )
    if (-not $rotatedUdpMatch.Success) {
        throw "UDP credential rotation did not return one new secret: $rotatedUdp"
    }
    $rotatedUdpValue = $rotatedUdpMatch.Groups[1].Value
    foreach ($family in @(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6,
        [System.Net.Sockets.AddressFamily]::InterNetwork
    )) {
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $false `
            -UrlData "/$udpPasskeyValue/announce" -Family $family
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $true `
            -UrlData "/$rotatedUdpValue/announce" -Event 3 -Family $family
    }

    $expiringUdp = Invoke-TrackerCli @(
        "user", "passkey", "issue", "alice", "--channel", "udp",
        "--profile", "integration",
        "--idempotency-key", "integration-passkey-udp-expiring"
    )
    $expiringUdpId = [regex]::Match(
        $expiringUdp,
        '"credential":\{"id":([0-9]+)'
    )
    $expiringUdpValue = [regex]::Match(
        $expiringUdp,
        '"passkey":"([0-9a-f]{64})"'
    )
    if (-not $expiringUdpId.Success -or -not $expiringUdpValue.Success) {
        throw "expiring UDP credential was not issued: $expiringUdp"
    }
    $null = Invoke-TrackerCli @(
        "user", "passkey", "expire", $expiringUdpId.Groups[1].Value,
        "--in", "1s", "--profile", "integration",
        "--idempotency-key", "integration-passkey-udp-expire-now"
    )
    Start-Sleep -Milliseconds 1200
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $false `
        -UrlData "/$($expiringUdpValue.Groups[1].Value)/announce"

    $null = Invoke-TrackerCli @(
        "torrent", "multiplier", "set", $hash,
        "--upload", "2.5", "--download", "0",
        "--profile", "integration",
        "--idempotency-key", "integration-torrent-multiplier"
    )
    $null = Invoke-TrackerCli @(
        "torrent", "seed-policy", "set", $hash,
        "--minimum-seed", "72h",
        "--minimum-ratio", "10",
        "--completion-grace", "24h",
        "--deadline", "14d",
        "--allowed-active-violations", "2",
        "--profile", "integration",
        "--idempotency-key", "integration-torrent-seed-policy"
    )
    $accountingPeer = "-ZT0001-ACCOUNTING12"
    $accountingStarted = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $accountingPeer `
        -Passkey $accountingPasskey -Uploaded 100 -Downloaded 200 `
        -Left 10 -Event "started"
    if ($accountingStarted -match "failure reason") {
        throw "private accounting baseline was rejected: $accountingStarted"
    }
    $accountingCompleted = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $accountingPeer `
        -Passkey $accountingPasskey -Uploaded 150 -Downloaded 250 `
        -Left 0 -Event "completed"
    if ($accountingCompleted -match "failure reason") {
        throw "private accounting completion was rejected: $accountingCompleted"
    }
    $accountingReady = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $accountingStatus = Invoke-TrackerCli @(
            "status", "--profile", "integration"
        )
        $committedMatch = [regex]::Match(
            $accountingStatus,
            '"committed":([0-9]+)'
        )
        if ($accountingStatus -match '"state":"healthy"' -and
            $committedMatch.Success -and
            [uint64]$committedMatch.Groups[1].Value -ge 2) {
            $accountingReady = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $accountingReady) {
        throw "private observations were not durably committed: $accountingStatus"
    }
    if ($accountingStatus -notmatch '"wal_bytes":[0-9]+' -or
        $accountingStatus -notmatch '"checkpoints":[1-9][0-9]*' -or
        $accountingStatus -notmatch '"checkpoint_failures":0' -or
        $accountingStatus -notmatch (
            '"last_checkpoint_age_seconds":[0-9]+'
        )) {
        throw "accounting WAL status was incomplete: $accountingStatus"
    }
    $accountingMetrics = Invoke-TrackerCli @(
        "metrics", "--profile", "integration"
    )
    if ($accountingMetrics -notmatch (
            'zopentracker_accounting_wal_bytes [0-9]+'
        ) -or $accountingMetrics -notmatch (
            'zopentracker_accounting_checkpoints_total [1-9][0-9]*'
        ) -or $accountingMetrics -notmatch (
            'zopentracker_accounting_checkpoint_failures_total 0'
        ) -or $accountingMetrics -notmatch (
            'zopentracker_accounting_last_checkpoint_age_seconds [0-9]+'
        )) {
        throw "accounting WAL metrics were incomplete: $accountingMetrics"
    }

    # Hold SQLite's only writer slot from a separately owned helper. The
    # tracker must become degraded after retaining its pending batch, reject
    # a new private peer before mutation/disclosure, and still queue a stopped
    # cleanup transition. The helper is bounded and owned by this script.
    $databasePath = Join-Path $dataRoot "zopentracker.db"
    $faultReady = Join-Path $testRoot "writer-lock.ready"
    $faultOut = Join-Path $testRoot "writer-lock.stdout.log"
    $faultErr = Join-Path $testRoot "writer-lock.stderr.log"
    $faultHolder = Start-Process -FilePath $StorageFaultHelper `
        -ArgumentList @(
            # CLI startup and certificate/database initialization can make
            # each status sample substantially slower on a cold Windows
            # machine. Keep the bounded fault active across the full polling
            # window so recovery cannot race the degraded-state assertion.
            "hold-write-lock", $databasePath, $faultReady, "15000"
        ) `
        -RedirectStandardOutput $faultOut `
        -RedirectStandardError $faultErr `
        -WindowStyle Hidden `
        -PassThru
    $lockAcquired = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if (Test-Path -LiteralPath $faultReady) {
            $lockAcquired = $true
            break
        }
        if ($faultHolder.HasExited) {
            $faultLog = Get-Content -Raw -LiteralPath $faultErr `
                -ErrorAction SilentlyContinue
            throw "writer-lock helper exited before readiness: $faultLog"
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $lockAcquired) {
        throw "writer-lock helper did not acquire SQLite within 3 seconds"
    }
    $stalled = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $accountingPeer `
        -Passkey $accountingPasskey -Uploaded 175 -Downloaded 275 `
        -Left 0 -Event "started"
    if ($stalled -match "failure reason") {
        throw "healthy accounting admission failed before writer stall: $stalled"
    }
    $degraded = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $faultStatus = Invoke-TrackerCli @(
            "status", "--profile", "integration"
        )
        if ($faultStatus -match '"state":"degraded"' -and
            $faultStatus -match '"commit_failures":[1-9][0-9]*') {
            $degraded = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $degraded) {
        throw "SQLite writer lock did not degrade accounting: $faultStatus"
    }
    if ($faultHolder.HasExited) {
        throw "SQLite writer lock expired before fail-closed admission check"
    }
    $rejectedPeer = "-ZT0001-REJECTED0001"
    $rejected = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $rejectedPeer `
        -Passkey $accountingPasskey -Uploaded 0 -Downloaded 0 `
        -Left 1 -Event "started"
    if ($rejected -notmatch "failure reason") {
        throw "degraded accounting disclosed peers to a new announce: $rejected"
    }
    $cleanup = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $accountingPeer `
        -Passkey $accountingPasskey -Uploaded 175 -Downloaded 275 `
        -Left 0 -Event "stopped"
    if ($cleanup -match "failure reason") {
        throw "stopped cleanup was rejected while accounting degraded: $cleanup"
    }
    $duringFault = Invoke-PrivateHttpScrape `
        -Port $trackerPort -InfoHashHex $hash -Passkey $accountingPasskey
    if ($duringFault -notmatch "8:completei0e" -or
        $duringFault -notmatch "10:incompletei0e") {
        throw (
            "rejected peer mutated the swarm or stopped cleanup failed: " +
            $duringFault
        )
    }
    if (-not $faultHolder.WaitForExit(17000)) {
        throw "writer-lock helper exceeded its bounded hold duration"
    }
    $faultHolder.WaitForExit()
    if ($faultHolder.ExitCode -ne 0) {
        $faultLog = Get-Content -Raw -LiteralPath $faultErr `
            -ErrorAction SilentlyContinue
        throw "writer-lock helper failed: $faultLog"
    }
    $faultHolder.Dispose()
    $faultHolder = $null
    $accountingRecovered = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $recoveredStatus = Invoke-TrackerCli @(
            "status", "--profile", "integration"
        )
        $recoveredCommitted = [regex]::Match(
            $recoveredStatus,
            '"committed":([0-9]+)'
        )
        if ($recoveredStatus -match '"state":"healthy"' -and
            $recoveredCommitted.Success -and
            [uint64]$recoveredCommitted.Groups[1].Value -ge 4 -and
            $recoveredStatus -match '"rejected":[1-9][0-9]*' -and
            $recoveredStatus -match '"unpersisted_stops":0') {
            $accountingRecovered = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $accountingRecovered) {
        throw "accounting did not durably recover its retained batch: $recoveredStatus"
    }
    $userAccounting = Invoke-TrackerCli @(
        "accounting", "user", "alice", "--profile", "integration"
    )
    if ($userAccounting -notmatch '"raw_uploaded":50' -or
        $userAccounting -notmatch '"raw_downloaded":50' -or
        $userAccounting -notmatch '"credited_uploaded":125' -or
        $userAccounting -notmatch '"charged_downloaded":0' -or
        $userAccounting -notmatch (
            '"ratio":\{"unlimited":true,"numerator":125,"denominator":0\}'
        )) {
        throw "user accounting query was not exact: $userAccounting"
    }
    $torrentAccounting = Invoke-TrackerCli @(
        "accounting", "torrent", $hash, "--profile", "integration"
    )
    if ($torrentAccounting -notmatch '"credited_uploaded":125' -or
        $torrentAccounting -notmatch '"snatches":1' -or
        $torrentAccounting -notmatch '"active_sessions":0') {
        throw "torrent accounting query was not exact: $torrentAccounting"
    }
    $pairAccounting = Invoke-TrackerCli @(
        "accounting", "user-torrent", "alice", $hash,
        "--profile", "integration"
    )
    if ($pairAccounting -notmatch '"raw_downloaded":50' -or
        $pairAccounting -notmatch '"snatches":1' -or
        $pairAccounting -notmatch '"active_sessions":0') {
        throw "user-torrent accounting query was not exact: $pairAccounting"
    }
    $accountingSessions = Invoke-TrackerCli @(
        "accounting", "sessions", "--profile", "integration"
    )
    if ($accountingSessions -notmatch '"state":"stopped"' -or
        $accountingSessions -notmatch '"last_uploaded":175') {
        throw "accounting session history omitted stopped state: $accountingSessions"
    }
    $accountingSnatches = $null
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $accountingSnatches = Invoke-TrackerCli @(
            "accounting", "snatches", "--profile", "integration"
        )
        if ($accountingSnatches -match '"obligation_state":"satisfied"') {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if ($accountingSnatches -notmatch '"downloaded_in_epoch":50' -or
        $accountingSnatches -notmatch '"obligation_state":"satisfied"' -or
        $accountingSnatches -notmatch '"required_seed_seconds":259200' -or
        $accountingSnatches -notmatch '"required_ratio_bp":100000' -or
        $accountingSnatches -notmatch '"allowed_active_violations":2') {
        throw "accounting snatch history was incomplete: $accountingSnatches"
    }
    $resetObligation = Invoke-TrackerCli @(
        "hit-and-run", "reset", "1",
        "--reason", "integration reset",
        "--profile", "integration",
        "--idempotency-key", "integration-obligation-reset"
    )
    $waiveObligation = Invoke-TrackerCli @(
        "hit-and-run", "waive", "1",
        "--reason", "integration waiver",
        "--profile", "integration",
        "--idempotency-key", "integration-obligation-waive"
    )
    $waiveReplay = Invoke-TrackerCli @(
        "hit-and-run", "waive", "1",
        "--reason", "integration waiver",
        "--profile", "integration",
        "--idempotency-key", "integration-obligation-waive"
    )
    $hitAndRuns = Invoke-TrackerCli @(
        "hit-and-run", "list", "--profile", "integration"
    )
    if ($resetObligation -notmatch '"obligation_state":"open"' -or
        $waiveObligation -notmatch '"obligation_state":"waived"' -or
        $waiveReplay -ne $waiveObligation -or
        $hitAndRuns -notmatch '"obligation_state":"waived"') {
        throw "obligation reset/waive lifecycle was not exact"
    }
    $adjustment = Invoke-TrackerCli @(
        "accounting", "adjust", "alice", "--torrent", $hash,
        "--upload-credit", "15", "--download-charge", "5",
        "--reason", "integration correction",
        "--profile", "integration",
        "--idempotency-key", "integration-accounting-adjustment"
    )
    $adjustmentReplay = Invoke-TrackerCli @(
        "accounting", "adjust", "alice", "--torrent", $hash,
        "--upload-credit", "15", "--download-charge", "5",
        "--reason", "integration correction",
        "--profile", "integration",
        "--idempotency-key", "integration-accounting-adjustment"
    )
    if ($adjustment -notmatch '"upload_credit_delta":15' -or
        $adjustment -notmatch '"download_charge_delta":5' -or
        $adjustmentReplay -ne $adjustment) {
        throw "accounting adjustment was not exact and idempotent"
    }
    $adjustedAccounting = Invoke-TrackerCli @(
        "accounting", "user-torrent", "alice", $hash,
        "--profile", "integration"
    )
    if ($adjustedAccounting -notmatch '"credited_uploaded":140' -or
        $adjustedAccounting -notmatch '"charged_downloaded":5') {
        throw "accounting adjustment was not applied: $adjustedAccounting"
    }
    $bonusGrant = Invoke-TrackerCli @(
        "bonus", "grant", "alice", "2.5",
        "--reason", "integration bonus grant",
        "--profile", "integration",
        "--idempotency-key", "integration-bonus-grant"
    )
    $bonusReplay = Invoke-TrackerCli @(
        "bonus", "grant", "alice", "2.5",
        "--reason", "integration bonus grant",
        "--profile", "integration",
        "--idempotency-key", "integration-bonus-grant"
    )
    $bonusDeduct = Invoke-TrackerCli @(
        "bonus", "deduct", "alice", "0.5",
        "--reason", "integration bonus correction",
        "--profile", "integration",
        "--idempotency-key", "integration-bonus-deduct"
    )
    $bonusRedeem = Invoke-TrackerCli @(
        "bonus", "redeem", "alice", "1",
        "--upload-credit", "256",
        "--reason", "integration bonus redemption",
        "--profile", "integration",
        "--idempotency-key", "integration-bonus-redeem"
    )
    $shownBonus = Invoke-TrackerCli @(
        "bonus", "show", "alice", "--profile", "integration"
    )
    if ($bonusGrant -notmatch '"micropoints_delta":2500000' -or
        $bonusReplay -ne $bonusGrant -or
        $bonusDeduct -notmatch '"micropoints_delta":-500000' -or
        $bonusRedeem -notmatch '"upload_credit_delta":256' -or
        $shownBonus -notmatch '"current_micropoints":1000000' -or
        $shownBonus -notmatch '"spent_micropoints":1000000' -or
        $shownBonus -notmatch '"upload_credit_bytes":256') {
        throw "bonus adjustment/redemption lifecycle was not exact"
    }
    $bonusPolicy = Invoke-TrackerCli @(
        "bonus", "policy", "set",
        "--enabled", "false",
        "--points-per-seed-hour", "0",
        "--maximum-credited-torrents", "1",
        "--minimum-seed", "0s",
        "--balance-cap", "100",
        "--profile", "integration",
        "--idempotency-key", "integration-bonus-policy"
    )
    $shownBonusPolicy = Invoke-TrackerCli @(
        "bonus", "policy", "show", "--profile", "integration"
    )
    if ($bonusPolicy -notmatch '"enabled":false' -or
        $shownBonusPolicy -notmatch '"enabled":false' -or
        $shownBonusPolicy -notmatch '"balance_cap_micropoints":100000000') {
        throw "bonus policy management contract failed: $shownBonusPolicy"
    }
    $reconciliation = Invoke-TrackerCli @(
        "accounting", "reconcile", "--dry-run",
        "--profile", "integration"
    )
    if ($reconciliation -notmatch '"consistent":true' -or
        $reconciliation -notmatch '"adjustment_rows":1' -or
        $reconciliation -notmatch '"bonus_rows":3' -or
        $reconciliation -notmatch '"bonus_source_mismatches":0' -or
        $reconciliation -notmatch '"pending_observations":0' -or
        $reconciliation -notmatch '"user_mismatches":0' -or
        $reconciliation -notmatch '"user_torrent_mismatches":0') {
        throw "accounting aggregates did not reconcile: $reconciliation"
    }

    # Establish a durable baseline for a second logical client, accept one
    # cumulative update, and terminate the tracker inside the configured
    # commit window. The offline helper proves the update was absent from
    # SQLite before restart; the next cumulative announce must recover it.
    $crashPeer = "-ZT0001-CRASHRECOV01"
    $crashBaseline = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $crashPeer `
        -Passkey $accountingPasskey -Uploaded 1000 -Downloaded 2000 `
        -Left 100 -Event "started"
    if ($crashBaseline -match "failure reason") {
        throw "crash-recovery baseline was rejected: $crashBaseline"
    }
    $baselineDurable = $false
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $baselineStatus = Invoke-TrackerCli @(
            "status", "--profile", "integration"
        )
        $baselineCommitted = [regex]::Match(
            $baselineStatus,
            '"committed":([0-9]+)'
        )
        if ($baselineStatus -match '"state":"healthy"' -and
            $baselineCommitted.Success -and
            [uint64]$baselineCommitted.Groups[1].Value -ge 5) {
            $baselineDurable = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $baselineDurable) {
        throw "crash-recovery baseline did not commit: $baselineStatus"
    }
    $lostUpdate = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $crashPeer `
        -Passkey $accountingPasskey -Uploaded 1100 -Downloaded 2200 `
        -Left 100 -Event ""
    if ($lostUpdate -match "failure reason") {
        throw "pre-crash cumulative update was rejected: $lostUpdate"
    }
    Stop-Process -Id $server.Id -Force
    if (-not $server.WaitForExit(10000)) {
        throw "tracker did not terminate for crash-recovery test"
    }
    $server.WaitForExit()
    $server.Dispose()
    $server = $null

    $lostCheck = (& $StorageFaultHelper `
        "assert-latest-session-counters" $databasePath "1000" "2000" `
        2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw (
            "intermediate observation was not demonstrably lost: " +
            $lostCheck
        )
    }
    if (-not (Test-Path -LiteralPath (
        Join-Path $dataRoot "accounting-history.key"
    ))) {
        throw "persistent accounting history key was not created"
    }

    $restartOut = Join-Path $testRoot "restart.stdout.log"
    $restartErr = Join-Path $testRoot "restart.stderr.log"
    $server = Start-Process -FilePath $Executable `
        -ArgumentList @("--config", $configPath) `
        -RedirectStandardOutput $restartOut `
        -RedirectStandardError $restartErr `
        -WindowStyle Hidden `
        -PassThru
    $restarted = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $restartHealth = (& $Executable health --profile integration `
            2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -eq 0) {
            $restarted = $true
            break
        }
        if ($server.HasExited) {
            $restartLog = Get-Content -Raw -LiteralPath $restartErr `
                -ErrorAction SilentlyContinue
            throw "tracker restart failed: $restartLog"
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $restarted) {
        throw "tracker did not become healthy after forced termination"
    }
    $recovery = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $crashPeer `
        -Passkey $accountingPasskey -Uploaded 1200 -Downloaded 2300 `
        -Left 100 -Event ""
    if ($recovery -match "failure reason") {
        throw "post-restart cumulative recovery was rejected: $recovery"
    }
    $recoveryDurable = $false
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $recoveryStatus = Invoke-TrackerCli @(
            "status", "--profile", "integration"
        )
        $recoveryCommitted = [regex]::Match(
            $recoveryStatus,
            '"committed":([0-9]+)'
        )
        if ($recoveryStatus -match '"state":"healthy"' -and
            $recoveryCommitted.Success -and
            [uint64]$recoveryCommitted.Groups[1].Value -ge 1) {
            $recoveryDurable = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $recoveryDurable) {
        throw "post-restart cumulative observation did not commit"
    }
    $recoveredAccounting = Invoke-TrackerCli @(
        "accounting", "user", "alice", "--profile", "integration"
    )
    if ($recoveredAccounting -notmatch '"raw_uploaded":250' -or
        $recoveredAccounting -notmatch '"raw_downloaded":350' -or
        $recoveredAccounting -notmatch '"credited_uploaded":896' -or
        $recoveredAccounting -notmatch '"charged_downloaded":5') {
        throw (
            "cumulative counters did not recover the lost delta: " +
            $recoveredAccounting
        )
    }
    $null = Invoke-TrackerCli @(
        "accounting", "adjust", "alice", "--torrent", $hash,
        "--download-charge", "95",
        "--reason", "ratio enforcement fixture",
        "--profile", "integration",
        "--idempotency-key", "integration-ratio-charge"
    )
    $ratioPolicy = Invoke-TrackerCli @(
        "ratio", "policy", "set", "--user", "alice",
        "--minimum", "10", "--download-grace", "0",
        "--account-age-grace", "0s",
        "--maximum-hit-and-runs", "4294967295",
        "--until-recovered", "--seed-only-recovery", "true",
        "--profile", "integration",
        "--idempotency-key", "integration-ratio-policy"
    )
    $shownRatioPolicy = Invoke-TrackerCli @(
        "ratio", "policy", "show", "--user", "alice",
        "--profile", "integration"
    )
    if ($ratioPolicy -notmatch '"minimum_ratio_bp":100000' -or
        $shownRatioPolicy -notmatch '"scope":"user"' -or
        $shownRatioPolicy -notmatch '"seed_only_recovery":true') {
        throw "user ratio policy did not publish: $shownRatioPolicy"
    }
    $restrictedPeer = "-ZT0001-RESTRICTED01"
    $restricted = $null
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $restricted = Invoke-PrivateHttpAnnounce `
            -Port $trackerPort -InfoHashHex $hash -PeerId $restrictedPeer `
            -Passkey $accountingPasskey -Uploaded 0 -Downloaded 0 `
            -Left 100 -Event "started"
        if ($restricted -match "leeching disabled") {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if ($restricted -notmatch "leeching disabled") {
        throw "ratio policy did not restrict leeching: $restricted"
    }
    $restrictedScrape = Invoke-PrivateHttpScrape `
        -Port $trackerPort -InfoHashHex $hash -Passkey $accountingPasskey
    if ($restrictedScrape -notmatch "failure reason") {
        throw "restricted scrape bypassed enforcement: $restrictedScrape"
    }
    $restrictedStop = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $restrictedPeer `
        -Passkey $accountingPasskey -Uploaded 0 -Downloaded 0 `
        -Left 100 -Event "stopped"
    if ($restrictedStop -match "failure reason") {
        throw "restricted stopped cleanup failed: $restrictedStop"
    }
    $recoveryPeer = "-ZT0001-RECOVERY0001"
    $recoveryBaseline = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $recoveryPeer `
        -Passkey $accountingPasskey -Uploaded 0 -Downloaded 0 `
        -Left 100 -Event "started"
    if ($recoveryBaseline -notmatch "leeching disabled") {
        throw "recovery fixture was not initially restricted"
    }
    $recoverySeed = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $recoveryPeer `
        -Passkey $accountingPasskey -Uploaded 1000 -Downloaded 0 `
        -Left 0 -Event "completed"
    if ($recoverySeed -match "failure reason") {
        throw "restricted user could not seed for recovery: $recoverySeed"
    }
    $recoveredLeech = $null
    for ($attempt = 0; $attempt -lt 80; $attempt++) {
        $recoveredLeech = Invoke-PrivateHttpAnnounce `
            -Port $trackerPort -InfoHashHex $hash -PeerId $recoveryPeer `
            -Passkey $accountingPasskey -Uploaded 1000 -Downloaded 0 `
            -Left 100 -Event ""
        if ($recoveredLeech -notmatch "failure reason") {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if ($recoveredLeech -match "failure reason") {
        throw "seeding did not clear ratio restriction: $recoveredLeech"
    }
    $recoveryStop = Invoke-PrivateHttpAnnounce `
        -Port $trackerPort -InfoHashHex $hash -PeerId $recoveryPeer `
        -Passkey $accountingPasskey -Uploaded 1000 -Downloaded 0 `
        -Left 100 -Event "stopped"
    if ($recoveryStop -match "failure reason") {
        throw "post-recovery stopped cleanup failed: $recoveryStop"
    }
    $enforcementAudit = Invoke-TrackerCli @(
        "audit", "list", "--profile", "integration"
    )
    if ($enforcementAudit -notmatch '"operation":"enforcement.auto.restrict"' -or
        $enforcementAudit -notmatch '"operation":"enforcement.auto.clear"') {
        throw "automatic enforcement transitions were not audited"
    }

    $null = Invoke-TrackerCli @(
        "user", "limits", "set", "alice",
        "--max-sessions", "unlimited",
        "--max-leech-torrents", "unlimited",
        "--max-seed-torrents", "unlimited",
        "--max-sessions-per-torrent", "unlimited",
        "--max-source-prefixes", "unlimited",
        "--requests-per-second", "1", "--request-burst", "2",
        "--minimum-announce-interval", "0s",
        "--profile", "integration",
        "--idempotency-key", "integration-private-udp-rate-limit"
    )
    foreach ($family in @(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6,
        [System.Net.Sockets.AddressFamily]::InterNetwork
    )) {
        Start-Sleep -Milliseconds 2200
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $true `
            -UrlData "/$rotatedUdpValue/announce" -Family $family
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $true `
            -UrlData "/$rotatedUdpValue/announce" -Family $family
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $false `
            -UrlData "/$rotatedUdpValue/announce" -Family $family
    }
    $null = Invoke-TrackerCli @(
        "user", "limits", "clear", "alice",
        "--profile", "integration",
        "--idempotency-key", "integration-private-udp-rate-clear"
    )
    foreach ($family in @(
        [System.Net.Sockets.AddressFamily]::InterNetworkV6,
        [System.Net.Sockets.AddressFamily]::InterNetwork
    )) {
        Invoke-UdpPolicyAnnounce -Port $trackerPort `
            -InfoHash $hash -PeerId $udpPeer -ExpectSuccess $true `
            -UrlData "/$rotatedUdpValue/announce" -Event 3 -Family $family
    }

    $null = Invoke-TrackerCli @(
        "torrent", "access", "set", $hash, "denied",
        "--profile", "integration",
        "--idempotency-key", "integration-torrent-access"
    )
    $listed = Invoke-TrackerCli @(
        "torrent", "list", "--profile", "integration"
    )
    if ($listed -notmatch [regex]::Escape($hash) -or
        $listed -notmatch '"access":"denied"' -or
        $listed -notmatch '"upload_multiplier_bp":25000' -or
        $listed -notmatch '"download_multiplier_bp":0' -or
        $listed -notmatch '"required_seed_seconds":259200' -or
        $listed -notmatch '"minimum_ratio_bp":100000' -or
        $listed -notmatch '"allowed_active_violations":2') {
        throw "torrent list did not contain published policy: $listed"
    }
    $shown = Invoke-TrackerCli @(
        "torrent", "show", $hash, "--profile", "integration"
    )
    if ($shown -notmatch '"configured_access":"private"' -or
        $shown -notmatch '"enabled":false' -or
        $shown -notmatch '"name":"members"') {
        throw "torrent show omitted lifecycle or relationship state: $shown"
    }

    $v2Info = (
        "d9:file treed5:a.txtd0:d6:lengthi5eeee" +
        "12:meta versioni2e4:name1:xe"
    )
    $torrentPath = Join-Path $testRoot "fixture-v2.torrent"
    [System.IO.File]::WriteAllBytes(
        $torrentPath,
        [System.Text.Encoding]::ASCII.GetBytes("d4:info${v2Info}e")
    )
    $sha256 = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::ASCII.GetBytes($v2Info)
    )
    $v2Hash = [Convert]::ToHexString($sha256[0..19]).ToLowerInvariant()
    $fromFile = Invoke-TrackerCli @(
        "torrent", "add", "--torrent-file", $torrentPath,
        "--access", "public", "--profile", "integration",
        "--idempotency-key", "integration-v2-torrent-file"
    )
    if ($fromFile -notmatch [regex]::Escape($v2Hash)) {
        throw "v2 torrent-file hash derivation disagreed with SHA-256: $fromFile"
    }
    $fromFileShown = Invoke-TrackerCli @(
        "torrent", "show", $v2Hash, "--profile", "integration"
    )
    if ($fromFileShown -notmatch '"size_bytes":5' -or
        $fromFileShown -notmatch '"enabled":true') {
        throw "v2 torrent-file size/state derivation failed: $fromFileShown"
    }
    $removedV2 = Invoke-TrackerCli @(
        "torrent", "remove", $v2Hash, "--profile", "integration",
        "--idempotency-key", "integration-v2-torrent-remove"
    )
    if ($removedV2 -notmatch '"enabled":false') {
        throw "soft torrent removal failed: $removedV2"
    }

    $policyHashText = "abcdefghijklmnopqrst"
    $allowedPeer = "-ZT0001-ABCDEFGHIJKL"
    $blockedPeer = "-XX0001-ABCDEFGHIJKL"
    $policyHash = [Convert]::ToHexString(
        [System.Text.Encoding]::ASCII.GetBytes($policyHashText)
    ).ToLowerInvariant()
    $null = Invoke-TrackerCli @(
        "torrent", "add", "--info-hash", $policyHash,
        "--size", "1", "--access", "public",
        "--profile", "integration",
        "--idempotency-key", "integration-policy-torrent"
    )
    $baselineHttp = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $blockedPeer
    if ($baselineHttp -match "failure reason") {
        throw "baseline HTTP policy announce was rejected: $baselineHttp"
    }
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $policyHashText -PeerId $blockedPeer -ExpectSuccess $true

    $peerRule = Invoke-TrackerCli @(
        "client-rule", "add", "--deny", "--peer-prefix", "-XX",
        "--reason", "blocked peer claim",
        "--profile", "integration",
        "--idempotency-key", "integration-client-peer-deny"
    )
    if ($peerRule -notmatch '"client_rule":\{"id":1\}') {
        throw "peer client rule was not created: $peerRule"
    }
    $blockedHttp = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $blockedPeer
    if ($blockedHttp -notmatch "failure reason") {
        throw "peer-prefix rule did not reject HTTP announce: $blockedHttp"
    }
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $policyHashText -PeerId $blockedPeer -ExpectSuccess $false
    $allowedHttp = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
    if ($allowedHttp -match "failure reason") {
        throw "peer-prefix rule rejected unrelated client: $allowedHttp"
    }

    $ipBan = Invoke-TrackerCli @(
        "ban", "add", "--ip", "::1", "--reason", "loopback fixture",
        "--profile", "integration",
        "--idempotency-key", "integration-ip-ban"
    )
    if ($ipBan -notmatch '"ban":\{"id":1\}') {
        throw "IP ban was not created: $ipBan"
    }
    $bans = Invoke-TrackerCli @("ban", "list", "--profile", "integration")
    if ($bans -notmatch '"subject":"0:0:0:0:0:0:0:1"') {
        throw "IPv6 ban was not listed canonically: $bans"
    }
    $ipBlocked = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
    if ($ipBlocked -notmatch "failure reason") {
        throw "IPv6 source ban did not reject HTTP announce: $ipBlocked"
    }
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $policyHashText -PeerId $allowedPeer -ExpectSuccess $false
    $null = Invoke-TrackerCli @(
        "ban", "remove", "1", "--profile", "integration",
        "--idempotency-key", "integration-ip-unban"
    )
    $restoredHttp = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
    if ($restoredHttp -match "failure reason") {
        throw "removing IP ban did not republish access: $restoredHttp"
    }
    $null = Invoke-TrackerCli @(
        "ban", "add", "--ip", "::1", "--reason", "expiry fixture",
        "--expires", "2s", "--profile", "integration",
        "--idempotency-key", "integration-expiring-ip-ban"
    )
    $temporarilyBlocked = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
    if ($temporarilyBlocked -notmatch "failure reason") {
        throw "expiring IPv6 ban was not initially active"
    }
    $expired = $false
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        Start-Sleep -Milliseconds 100
        $afterExpiry = Invoke-HttpPolicyAnnounce `
            -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
        if ($afterExpiry -notmatch "failure reason") {
            $expired = $true
            break
        }
    }
    if (-not $expired) {
        throw "expired IPv6 ban remained in the immutable generation"
    }

    $uaRule = Invoke-TrackerCli @(
        "client-rule", "add", "--deny", "--user-agent", "BlockedAgent",
        "--reason", "blocked HTTP claim",
        "--profile", "integration",
        "--idempotency-key", "integration-client-ua-deny"
    )
    $uaBlocked = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer `
        -UserAgent "BlockedAgent/1.0"
    if ($uaBlocked -notmatch "failure reason") {
        throw "User-Agent rule did not reject HTTP announce: $uaBlocked"
    }
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $policyHashText -PeerId $allowedPeer -ExpectSuccess $true
    $rules = Invoke-TrackerCli @(
        "client-rule", "list", "--profile", "integration"
    )
    if ($rules -notmatch '"peer_id_prefix_hex":"2d5858"' -or
        $rules -notmatch '"user_agent_pattern":"BlockedAgent"') {
        throw "client-rule list omitted active claims: $rules"
    }
    $null = Invoke-TrackerCli @(
        "client-rule", "remove", "1", "--profile", "integration",
        "--idempotency-key", "integration-client-peer-remove"
    )
    $null = Invoke-TrackerCli @(
        "client-rule", "remove", "2", "--profile", "integration",
        "--idempotency-key", "integration-client-ua-remove"
    )
    $fullyRestored = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $blockedPeer `
        -UserAgent "BlockedAgent/1.0"
    if ($fullyRestored -match "failure reason") {
        throw "client-rule removal did not restore announce: $fullyRestored"
    }

    $removedPolicyTorrent = Invoke-TrackerCli @(
        "torrent", "remove", $policyHash, "--profile", "integration",
        "--idempotency-key", "integration-policy-torrent-remove"
    )
    if ($removedPolicyTorrent -notmatch '"enabled":false') {
        throw "published torrent removal failed: $removedPolicyTorrent"
    }
    $removedHttp = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
    if ($removedHttp -notmatch "failure reason") {
        throw "removed torrent remained available to HTTP announces"
    }
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $policyHashText -PeerId $allowedPeer -ExpectSuccess $false
    $null = Invoke-TrackerCli @(
        "torrent", "access", "set", $policyHash, "public",
        "--profile", "integration",
        "--idempotency-key", "integration-policy-torrent-restore"
    )
    $restoredPolicyHttp = Invoke-HttpPolicyAnnounce `
        -Port $trackerPort -InfoHash $policyHashText -PeerId $allowedPeer
    if ($restoredPolicyHttp -match "failure reason") {
        throw "reactivated torrent was not republished: $restoredPolicyHttp"
    }
    Invoke-UdpPolicyAnnounce -Port $trackerPort `
        -InfoHash $policyHashText -PeerId $allowedPeer -ExpectSuccess $true

    $null = Invoke-TrackerCli @(
        "group", "delete", "members", "--yes",
        "--profile", "integration",
        "--idempotency-key", "integration-group-delete"
    )
    $replacement = Invoke-TrackerCli @(
        "group", "add", "--name", "replacement",
        "--profile", "integration",
        "--idempotency-key", "integration-group-replacement"
    )
    if ($replacement -notmatch '"slot":0') {
        throw "deleted group slot was not safely reusable: $replacement"
    }
    Write-Host (
        "Windows management torrent integration passed: " +
        "equal-role admin/token revocation, passkey rotation/expiry/revocation, " +
        "token-attributed audit, dynamic settings, private staging, " +
        "group publication, " +
        "safe group deletion/reuse, exact multipliers, seed policy, denial, " +
        "durable private accounting queries/reconciliation, ratio enforcement, " +
        "obligation reset/waive, bonus policy/adjustment/redemption, and " +
        "live writer-fault and process-crash recovery, " +
        "v2 metainfo derivation, soft removal/reactivation, IPv6 bans, and " +
        "HTTP/UDP client-claim enforcement."
    )
}
catch {
    $trackerLog = if (Test-Path -LiteralPath $serverErr) {
        (Get-Content -LiteralPath $serverErr -Tail 80 `
            -ErrorAction SilentlyContinue | Out-String).Trim()
    }
    else {
        "<tracker stderr unavailable>"
    }
    throw (
        ($_ | Out-String).Trim() +
        "`n--- tracker stderr tail ---`n" +
        $trackerLog
    )
}
finally {
    if ($null -ne $faultHolder) {
        if (-not $faultHolder.HasExited) {
            Stop-Process -Id $faultHolder.Id -Force
        }
        if (-not $faultHolder.WaitForExit(10000)) {
            throw "writer-lock helper did not exit during bounded cleanup"
        }
        # WaitForExit without a timeout drains asynchronous redirected output.
        $faultHolder.WaitForExit()
        $faultHolder.Dispose()
    }
    if ($null -ne $server) {
        if (-not $server.HasExited) {
            Stop-Process -Id $server.Id -Force
        }
        if (-not $server.WaitForExit(10000)) {
            throw "tracker did not exit during bounded cleanup"
        }
        $server.WaitForExit()
        $server.Dispose()
    }
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
