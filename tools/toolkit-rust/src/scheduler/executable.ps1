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
    $installedHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if ($installedHash -ne $sourceHash) { throw 'Installed Toolkit SHA256 mismatch' }

