
$hours = [int]$env:MRS_TASK_HOURS
$definition.RegistrationInfo.Description = 'Compile private local MRS using VPN Network Toolkit'
$definition.Settings.ExecutionTimeLimit = 'PT45M'
# A single time trigger with indefinite repetition preserves arbitrary N-hour
# intervals across midnight instead of restarting a daily repetition window.
$trigger = $definition.Triggers.Create(1)
$now = Get-Date
if ($hours -eq 24) {
    $start = $now.Date.AddHours(3).AddMinutes(20)
    if ($start -le $now) { $start = $start.AddDays(1) }
} else {
    $start = $now.Date.AddHours($now.Hour).AddMinutes(32)
    if ($start -le $now) { $start = $start.AddHours(1) }
}
$trigger.StartBoundary = $start.ToString('yyyy-MM-ddTHH:mm:ss')
$trigger.Repetition.Interval = [System.Xml.XmlConvert]::ToString([TimeSpan]::FromHours($hours))
# Omit Repetition.Duration: repeat indefinitely.
$trigger.Enabled = $true
