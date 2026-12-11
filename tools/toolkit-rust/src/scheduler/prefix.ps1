
$ErrorActionPreference = 'Stop'
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$folder = $service.GetFolder('\')
$name = $env:TOOLKIT_TASK_NAME
$source = $env:TOOLKIT_TASK_SOURCE
$exe = $env:TOOLKIT_TASK_EXE
$directory = Split-Path -Parent $exe
$parent = Split-Path -Parent $directory
[void][IO.Directory]::CreateDirectory($parent)
$lock = [IO.File]::Open((Join-Path $parent 'scheduler.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
$tasks = @{}
$enabled = @{}
$committed = $false
$changed = $false
$backup = $null
$stage = $null
try {
    if ($env:TOOLKIT_TASK_OPERATION -eq 'status') {
        $result = @()
        foreach ($taskName in @('Clash Local MRS Refresh', 'Clash WARP Refresh')) {
            try { $task = $folder.GetTask($taskName) }
            catch {
                if ($_.Exception.HResult -ne -2147024894 -and $_.Exception.Message -notmatch '0x80070002') { throw }
                $result += [pscustomobject]@{name=$taskName; installed=$false; enabled=$false; state=0; last_result=$null}
                continue
            }
            $result += [pscustomobject]@{name=$taskName; installed=$true; enabled=[bool]$task.Enabled; state=[int]$task.State; last_result=[long]$task.LastTaskResult}
        }
        ConvertTo-Json -InputObject $result -Compress
        return
    }
    # Inspect both registered tasks under the same lock, even if one is
    # disabled or still points to a legacy portable executable.
    foreach ($taskName in @('Clash Local MRS Refresh', 'Clash WARP Refresh')) {
        try { $task = $folder.GetTask($taskName) }
        catch {
            if ($_.Exception.HResult -ne -2147024894 -and
                $_.Exception.Message -notmatch '0x80070002') { throw }
            continue
        }
        if ($task.GetInstances(0).Count -gt 0 -or $task.State -in 2,4) {
            throw "Toolkit task is running or queued: $taskName"
        }
        $tasks[$taskName] = $task
        $enabled[$taskName] = $task.Enabled
        if ($task.Enabled) { $task.Enabled = $false }
        if ($task.GetInstances(0).Count -gt 0 -or $task.State -in 2,4) {
            throw "Toolkit task started during update: $taskName"
        }
    }
    if ($env:TOOLKIT_TASK_OPERATION -eq 'remove') {
        $otherExists = @($tasks.Keys | Where-Object { $_ -ne $name }).Count -gt 0
        if (!$otherExists -and [IO.File]::Exists($exe)) {
            $backup = Join-Path $directory ([Guid]::NewGuid().ToString() + '.remove')
            [IO.File]::Move($exe, $backup)
            $changed = $true
        }
        if ($tasks.ContainsKey($name)) { $folder.DeleteTask($name, 0) }
        $committed = $true
        if ($backup) { [IO.File]::Delete($backup); $backup = $null }
        if (!$otherExists -and [IO.Directory]::Exists($directory) -and
                [IO.Directory]::GetFileSystemEntries($directory).Length -eq 0) {
            [IO.Directory]::Delete($directory)
        }
        Write-Output 'Removed'
        return
    }
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Toolkit executable missing' }
    [void][IO.Directory]::CreateDirectory($directory)
    $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $same = (Test-Path -LiteralPath $exe -PathType Leaf) -and
            ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -eq $sourceHash)
    if (!$same) {
        $stage = Join-Path $directory ([Guid]::NewGuid().ToString() + '.new')
        [IO.File]::Copy($source, $stage, $false)
        if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $sourceHash) {
            throw 'Copied Toolkit SHA256 mismatch'
        }
        if ([IO.File]::Exists($exe)) {
            $backup = Join-Path $directory ([Guid]::NewGuid().ToString() + '.bak')
            [IO.File]::Replace($stage, $exe, $backup)
        } else {
            [IO.File]::Move($stage, $exe)
        }
        $changed = $true
        $stage = $null
    }
