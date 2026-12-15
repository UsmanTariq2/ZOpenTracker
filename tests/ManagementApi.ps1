# Shared helpers for the Windows integration scripts. Management is exercised
# only through the authenticated HTTP API; the test driver performs offline
# fixture work (bootstrap, certificates, database maintenance) only.

function Invoke-Fixture {
    param([string[]]$Arguments)
    $output = (& $Executable @Arguments 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "fixture operation failed ($($Arguments -join ' ')): $output"
    }
    return $output
}

# Sends one management request with curl.exe and returns status and body.
# Status 0 means the transport failed (refused, TLS rejected, timeout).
function Invoke-ApiRaw {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Token,
        [string]$Method = "GET",
        $Body = $null,
        [string]$Key = "",
        [string]$Endpoint = $script:endpoint,
        [string]$CaFile = ""
    )
    $arguments = @(
        "--silent", "--show-error", "--max-time", "15", "--noproxy", "*",
        "-g", "-X", $Method,
        "-H", "Authorization: Bearer $Token",
        "-w", "`n%{http_code}"
    )
    if ($CaFile) { $arguments += @("--cacert", $CaFile) }
    if ($Key) { $arguments += @("-H", "Idempotency-Key: $Key") }
    $bodyFile = $null
    if ($null -ne $Body) {
        $json = if ($Body -is [string]) {
            $Body
        } else {
            $Body | ConvertTo-Json -Compress -Depth 8
        }
        $bodyFile = [System.IO.Path]::GetTempFileName()
        [System.IO.File]::WriteAllText(
            $bodyFile,
            $json,
            [System.Text.UTF8Encoding]::new($false)
        )
        $arguments += @(
            "-H", "Content-Type: application/json",
            "--data-binary", "@$bodyFile"
        )
    }
    try {
        $output = (& curl.exe @arguments "$Endpoint$Path" 2>&1 | Out-String)
        $transport = $LASTEXITCODE
    }
    finally {
        if ($bodyFile) { Remove-Item -LiteralPath $bodyFile -Force }
    }
    $trimmed = $output.TrimEnd()
    $split = $trimmed.LastIndexOf("`n")
    $code = if ($split -ge 0) { $trimmed.Substring($split + 1) } else { $trimmed }
    $status = 0
    if ($transport -ne 0 -or -not [int]::TryParse($code.Trim(), [ref]$status)) {
        $status = 0
    }
    $text = if ($split -ge 0) { $trimmed.Substring(0, $split).Trim() } else { "" }
    return [pscustomobject]@{ Status = $status; Body = $text }
}

# Same as Invoke-ApiRaw but throws unless the response is 2xx; returns body.
function Invoke-Api {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Token,
        [string]$Method = "GET",
        $Body = $null,
        [string]$Key = "",
        [string]$Endpoint = $script:endpoint,
        [string]$CaFile = ""
    )
    $PSBoundParameters["Endpoint"] = $Endpoint
    $result = Invoke-ApiRaw @PSBoundParameters
    if ($result.Status -lt 200 -or $result.Status -ge 300) {
        throw "management $Method $Path failed ($($result.Status)): $($result.Body)"
    }
    return $result.Body
}
