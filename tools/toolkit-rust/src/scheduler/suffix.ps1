
    $action = $definition.Actions.Create(0)
    $action.Path = $exe
    $action.Arguments = $env:TOOLKIT_TASK_ARGUMENTS
    $action.WorkingDirectory = Split-Path -Parent $exe

    $null = $folder.RegisterTaskDefinition($name, $definition, 6, $null, $null, 3, $null)
    $committed = $true
    if ($backup) { [IO.File]::Delete($backup); $backup = $null }
    Write-Output 'Installed'
} catch {
    if (!$committed -and $changed) {
        if ($backup -and [IO.File]::Exists($backup)) {
            if ([IO.File]::Exists($exe)) {
                [IO.File]::Replace($backup, $exe, $null)
            } else {
                [IO.File]::Move($backup, $exe)
            }
            $backup = $null
        } elseif ([IO.File]::Exists($exe)) {
            [IO.File]::Delete($exe)
        }
    }
    throw
} finally {
    try {
        # Restore surviving tasks on success, all original tasks on failure.
        # Do not re-enable the task that was successfully replaced or removed.
        foreach ($taskName in $enabled.Keys) {
            if (!$committed -or $taskName -ne $name) {
                $tasks[$taskName].Enabled = $enabled[$taskName]
            }
        }
    } finally {
        try {
            if ($stage -and [IO.File]::Exists($stage)) { [IO.File]::Delete($stage) }
        } finally {
            $lock.Dispose()
        }
    }
}
