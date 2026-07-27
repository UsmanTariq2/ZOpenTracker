param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [Parameter(Mandatory = $true)]
    [string]$Helper
)

$ErrorActionPreference = "Stop"
$cacheRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot "..\.zig-cache")
)
$testRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $cacheRoot "storage-fault-$PID-$([Guid]::NewGuid().ToString('N'))")
)
if (-not $testRoot.StartsWith(
    $cacheRoot + [System.IO.Path]::DirectorySeparatorChar,
    [System.StringComparison]::OrdinalIgnoreCase
)) {
    throw "unsafe storage-fault test path: $testRoot"
}
New-Item -ItemType Directory -Path $testRoot | Out-Null
$database = Join-Path $testRoot "zopentracker.db"
$backup = Join-Path $testRoot "verified.backup"

try {
    & $Helper interrupt-migration $database
    if ($LASTEXITCODE -ne 91) {
        throw "migration fault helper exited $LASTEXITCODE instead of 91"
    }
    & $Executable database migrate --data-dir $testRoot
    if ($LASTEXITCODE -ne 0) {
        throw "database migration recovery failed"
    }
    & $Executable database check --data-dir $testRoot
    if ($LASTEXITCODE -ne 0) {
        throw "database check after migration recovery failed"
    }

    & $Helper interrupt-write $database
    if ($LASTEXITCODE -ne 92) {
        throw "write fault helper exited $LASTEXITCODE instead of 92"
    }
    & $Helper assert-no-crash-user $database
    if ($LASTEXITCODE -ne 0) {
        throw "uncommitted write survived process exit"
    }

    & $Executable backup create --data-dir $testRoot --out $backup
    if ($LASTEXITCODE -ne 0) {
        throw "post-recovery backup creation failed"
    }
    & $Executable backup verify $backup
    if ($LASTEXITCODE -ne 0) {
        throw "post-recovery backup verification failed"
    }
    Write-Host "Windows storage fault test passed: migration/write rollback and backup recovery."
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
