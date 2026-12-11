$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
$kind=$env:TOOLKIT_PICK_KIND
$initial=$env:TOOLKIT_PICK_INITIAL
$dialog=$null
try {
    if ($kind -eq 'directory') {
        $dialog=New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description='選擇輸出目錄'
        if ([IO.Directory]::Exists($initial)) { $dialog.SelectedPath=$initial }
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $dialog.SelectedPath }
    } else {
        if ($kind -eq 'json-save') {
            $dialog=New-Object System.Windows.Forms.SaveFileDialog
            $dialog.OverwritePrompt=$true
            $dialog.AddExtension=$true
            $dialog.DefaultExt='json'
        } else {
            $dialog=New-Object System.Windows.Forms.OpenFileDialog
            $dialog.CheckFileExists=$true
        }
        switch ($kind) {
            'zip' { $dialog.Filter='ZIP (*.zip)|*.zip' }
            'exe' { $dialog.Filter='EXE (*.exe)|*.exe' }
            default { $dialog.Filter='JSON (*.json)|*.json' }
        }
        if ([IO.Directory]::Exists($initial)) { $dialog.InitialDirectory=$initial }
        elseif ($initial -and [IO.Path]::IsPathRooted($initial)) {
            $parent=[IO.Path]::GetDirectoryName($initial)
            if ([IO.Directory]::Exists($parent)) { $dialog.InitialDirectory=$parent }
            $dialog.FileName=[IO.Path]::GetFileName($initial)
        }
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $dialog.FileName }
    }
} finally { if ($dialog) { $dialog.Dispose() } }
