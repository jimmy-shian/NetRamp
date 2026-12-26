param(
    [uint64]$BitsPerSecond = 1800000,
    [string[]]$Apps = @("language_server.exe", "agy.exe", "claude.exe", "codex.exe", "Antigravity.exe"),
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Run PowerShell as Administrator"
}

if (-not $Remove -and $BitsPerSecond -eq 0) {
    throw "BitsPerSecond must be greater than 0"
}

foreach ($app in $Apps) {
    $safeName = ([IO.Path]::GetFileNameWithoutExtension($app) -replace '[^A-Za-z0-9_-]', '_')
    $policyName = "NetRampFallback_" + $safeName
    Remove-NetQosPolicy -Name $policyName -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
    if ($Remove) {
        Write-Output "ActiveStore QoS removed: $policyName"
    } else {
        New-NetQosPolicy -Name $policyName -AppPathNameMatchCondition $app -ThrottleRateActionBitsPerSecond $BitsPerSecond -NetworkProfile All -PolicyStore ActiveStore | Out-Null
        Write-Output "ActiveStore QoS set: $policyName -> $app ($BitsPerSecond bps)"
    }
}
