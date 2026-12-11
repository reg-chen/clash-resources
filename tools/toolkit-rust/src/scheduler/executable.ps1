    # Use .NET directly: Windows PowerShell's utility module is not always
    # discoverable from a headless process launched by a different PowerShell.
    function Get-ToolkitSha256([string]$path) {
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try {
            $stream = [IO.File]::OpenRead($path)
            try {
                return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','')
            } finally {
                $stream.Dispose()
            }
        } finally {
            $algorithm.Dispose()
        }
    }
    if (![IO.File]::Exists($source)) { throw 'Toolkit executable missing' }
    [void][IO.Directory]::CreateDirectory($directory)
    $sourceHash = (Get-ToolkitSha256 $source)
    $same = [IO.File]::Exists($exe) -and
            ((Get-ToolkitSha256 $exe) -eq $sourceHash)
    if (!$same) {
        $stage = [IO.Path]::Combine($directory, ([Guid]::NewGuid().ToString() + '.new'))
        [IO.File]::Copy($source, $stage, $false)
        if ((Get-ToolkitSha256 $stage) -ne $sourceHash) {
            throw 'Copied Toolkit SHA256 mismatch'
        }
        if ([IO.File]::Exists($exe)) {
            $backup = [IO.Path]::Combine($directory, ([Guid]::NewGuid().ToString() + '.bak'))
            [IO.File]::Replace($stage, $exe, $backup)
        } else {
            [IO.File]::Move($stage, $exe)
        }
        $changed = $true
        $stage = $null
    }
    $installedHash = (Get-ToolkitSha256 $exe)
    if ($installedHash -ne $sourceHash) { throw 'Installed Toolkit SHA256 mismatch' }

