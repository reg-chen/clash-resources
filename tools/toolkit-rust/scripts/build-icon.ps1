# Generate the Windows resource from the vendored original SVG.
# Uses ImageMagick already present on the hosted Windows runner; no downloads.
$ErrorActionPreference='Stop'
$icons=Join-Path $PSScriptRoot '../icons'
$source=Join-Path $icons 'shield-globe.svg'
$target=Join-Path $icons 'icon.ico'
if (!(Get-Command magick -ErrorAction SilentlyContinue)) {
    throw 'ImageMagick is required to regenerate the application icon.'
}
# Render at high resolution before generating the smaller sizes.
& magick -background none -density 512 $source -resize 256x256 -alpha on -type TrueColorAlpha -define 'icon:auto-resize=256,128,64,48,32,24,16' $target
if ($LASTEXITCODE -ne 0) { throw 'Application icon generation failed' }
$bytes=[IO.File]::ReadAllBytes($target)
if ($bytes.Length -lt 118 -or [BitConverter]::ToUInt16($bytes,0) -ne 0 -or
    [BitConverter]::ToUInt16($bytes,2) -ne 1 -or [BitConverter]::ToUInt16($bytes,4) -ne 7) {
    throw 'Invalid ICO header'
}
$sizes=@()
for ($i=0;$i -lt 7;$i++) {
    $p=6+16*$i
    $w=if ($bytes[$p] -eq 0) {256} else {[int]$bytes[$p]}
    $h=if ($bytes[$p+1] -eq 0) {256} else {[int]$bytes[$p+1]}
    $size=[BitConverter]::ToUInt32($bytes,$p+8)
    $offset=[BitConverter]::ToUInt32($bytes,$p+12)
    if ($w -ne $h -or [BitConverter]::ToUInt16($bytes,$p+6) -ne 32 -or
        $size -eq 0 -or $offset -lt 118 -or ([long]$offset+$size) -gt $bytes.Length) {
        throw 'Invalid ICO frame'
    }
    $sizes+=$w
}
if (($sizes | Sort-Object) -join ',' -ne '16,24,32,48,64,128,256') { throw 'Unexpected ICO dimensions' }
Write-Host "Application icon: $($sizes -join ', ') px (32-bit)"
