param(
    [uint64]$BitsPerSecond = 1800000,
    [string[]]$Apps = @("language_server.exe", "agy.exe", "claude.exe", "codex.exe", "Antigravity.exe")
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Run PowerShell as Administrator"
}

foreach ($app in $Apps) {
    $policyName = "NetRampFallback_" + ($app -replace '\.exe$', '')
    Remove-NetQosPolicy -Name $policyName -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
    New-NetQosPolicy -Name $policyName -AppPathNameMatchCondition $app -ThrottleRateActionBitsPerSecond $BitsPerSecond -NetworkProfile All -PolicyStore ActiveStore | Out-Null
    Write-Output "ActiveStore QoS set: $policyName -> $app ($BitsPerSecond bps)"
}
