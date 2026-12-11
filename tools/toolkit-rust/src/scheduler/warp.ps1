
$mode = $env:WARP_TASK_MODE
$clock = $env:WARP_TASK_TIME
$intervalDays = [int]$env:WARP_TASK_INTERVAL
$definition.RegistrationInfo.Description = 'Update WARP WireGuard provider using VPN-Network-Toolkit.exe'
$definition.Settings.ExecutionTimeLimit = 'PT15M'
$triggerType = if ($mode -eq 'monthly') { 4 } else { 2 }
$trigger = $definition.Triggers.Create($triggerType)
$trigger.StartBoundary = (Get-Date -Format 'yyyy-MM-dd') + 'T' + $clock + ':00'
if ($mode -eq 'monthly') {
    $mask = 0
    foreach ($day in @(5,10,15,20,25,30)) { $mask = $mask -bor (1 -shl ($day - 1)) }
    $trigger.DaysOfMonth = $mask
    $trigger.MonthsOfYear = 4095
} elseif ($mode -eq 'interval') {
    if ($intervalDays -lt 1 -or $intervalDays -gt 365) { throw 'Invalid interval: 1 to 365 days' }
    $trigger.DaysInterval = $intervalDays
} else {
    $trigger.DaysInterval = 1
}
$trigger.Enabled = $true
