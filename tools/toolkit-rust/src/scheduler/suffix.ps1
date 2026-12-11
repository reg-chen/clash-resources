
    $action = $definition.Actions.Create(0)
    $action.Path = $exe
    $action.Arguments = $env:TOOLKIT_TASK_ARGUMENTS
    $action.WorkingDirectory = Split-Path -Parent $exe

    $null = $folder.RegisterTaskDefinition($name, $definition, 6, $null, $null, 3, $null)
    # Registration is committed; do not roll back the binary underneath a new
    # registered action. Read back the actual registered path and arguments.
    $committed = $true
    $registered = $folder.GetTask($name)
    $registeredActions = $registered.Definition.Actions
    if ($registeredActions.Count -ne 1 -or
        $registeredActions.Item(1).Path -ine $exe -or
        $registeredActions.Item(1).Arguments -cne $env:TOOLKIT_TASK_ARGUMENTS) {
        throw 'Task registered but its Action does not match the requested executable/arguments'
    }
    $installedHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if ($installedHash -ne $sourceHash) { throw 'Task registered but installed Toolkit SHA256 mismatch' }
    if ($backup) { [IO.File]::Delete($backup); $backup = $null }
    ConvertTo-Json -Compress -InputObject ([pscustomobject]@{
        path=$exe; sha256=$installedHash; updated=(!$same)
    })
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
