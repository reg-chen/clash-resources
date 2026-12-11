$ErrorActionPreference = 'Stop'
$target = $env:TOOLKIT_SAFE_PATH.Trim()
$mode = $env:TOOLKIT_SAFE_OP
if (!$target -or $target.Contains(';') -or ![IO.Path]::IsPathRooted($target)) { throw 'Invalid SAFE_PATHS directory' }
function Identity([string]$value) {
    $value = $value.Trim().Trim('"').Replace('/','\')
    try { return [IO.Path]::GetFullPath($value).TrimEnd('\') } catch { return $value.TrimEnd('\') }
}
$key = $null
try {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', ($mode -eq 'append'))
    if (!$key) { throw 'Environment registry key not found' }
    $current = ''
    $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    if ($key.GetValueNames() -contains 'SAFE_PATHS') {
        $kind = $key.GetValueKind('SAFE_PATHS')
        if ($kind -notin @([Microsoft.Win32.RegistryValueKind]::String,[Microsoft.Win32.RegistryValueKind]::ExpandString)) { throw 'SAFE_PATHS is not a string' }
        $current = [string]$key.GetValue('SAFE_PATHS','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    $identity = Identity $target
    foreach ($entry in $current.Split(';')) {
        if ($entry.Trim() -and (Identity $entry) -ieq $identity) { 'PRESENT'; return }
    }
    if ($mode -eq 'read') { 'MISSING'; return }
    if ($mode -ne 'append') { throw 'Invalid operation' }
    $prefix = $current.TrimEnd(';')
    $updated = if ($prefix) { $prefix + ';' + $target } else { $target }
    $key.SetValue('SAFE_PATHS',$updated,$kind)
    # Notify Explorer only, never broadcast to every desktop window.
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ToolkitEnvironmentNotify {
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string cls,string title);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hwnd,uint msg,UIntPtr wParam,string lParam,uint flags,uint timeout,out UIntPtr result);
}
'@
        $shell = [ToolkitEnvironmentNotify]::FindWindow('Shell_TrayWnd',$null)
        if ($shell -ne [IntPtr]::Zero) {
            $r = [UIntPtr]::Zero
            [void][ToolkitEnvironmentNotify]::SendMessageTimeout($shell,0x1a,[UIntPtr]::Zero,'Environment',2,1000,[ref]$r)
        }
    } catch {}
    'ADDED'
} catch [System.UnauthorizedAccessException] { 'DENIED' }
  catch [System.Security.SecurityException] { 'DENIED' }
finally { if ($key) { $key.Dispose() } }
