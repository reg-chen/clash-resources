# Run from the Cargo package root after resolving its lockfile.
# Resolve the selected target's build graph, not every package in Cargo.lock.
param(
    [string]$OutputDirectory = 'target/audit',
    [string]$Target = 'x86_64-pc-windows-msvc',
    [switch]$Headless
)
$ErrorActionPreference='Stop'
$featureArgs = @()
if (!$Headless) { $featureArgs = @('--features','gui') }
$raw = cargo metadata --format-version 1 --locked @featureArgs --filter-platform $Target
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$m = ($raw -join [Environment]::NewLine) | ConvertFrom-Json -Depth 100
$packages=@{}; $nodes=@{}
foreach ($p in $m.packages) { $packages[$p.id]=$p }
foreach ($n in $m.resolve.nodes) { $nodes[$n.id]=$n }
$seen=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$queue=[System.Collections.Generic.Queue[string]]::new()
$queue.Enqueue($m.resolve.root)
while ($queue.Count -gt 0) {
    $id=$queue.Dequeue()
    if (!$seen.Add($id)) { continue }
    foreach ($d in $nodes[$id].deps) {
        if (@($d.dep_kinds | Where-Object {$null -eq $_.kind -or $_.kind -eq 'build'}).Count -gt 0) {
            $queue.Enqueue($d.pkg)
        }
    }
}
$rows=@($seen | ForEach-Object {$packages[$_]} | Where-Object {$_.id -ne $m.resolve.root} | Sort-Object name,version)
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$notice=[System.Text.StringBuilder]::new()
[void]$notice.AppendLine('VPN Network Toolkit — 第三方授權聲明 / Third-party notices')
[void]$notice.AppendLine("$Target build dependency closure (normal + build; includes build-only code and proc macros, not a claim of binary linkage).")
if ($Headless) {
    [void]$notice.AppendLine('Linux Action CLI uses dynamically linked operating-system TLS and C runtime libraries; these are supplied separately by the runner.')
} else {
    [void]$notice.AppendLine('WebView2 and Windows components are provided by the operating system or Microsoft separately.')
}
[void]$notice.AppendLine('https://github.com/reg-chen/clash-resources/blob/main/docs/THIRD_PARTY_NOTICES.md')
[void]$notice.AppendLine('')
[void]$notice.AppendLine(('='*70))
if (!$Headless) {
[void]$notice.AppendLine('Microsoft Fluent UI System Icons — Shield Globe 24 Filled (MIT; gradient adaptation)')
[void]$notice.AppendLine('Source: https://github.com/microsoft/fluentui-system-icons/blob/e4d15eae757a9b04c9b22186c0b1806f7a7134cc/assets/Shield%20Globe/SVG/ic_fluent_shield_globe_24_filled.svg')
[void]$notice.AppendLine('Original filled path recolored with a blue/green gradient; rasterized into seven ICO sizes.')
[void]$notice.AppendLine([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../icons/LICENSE')))
}
$reviewed = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '../licenses/reviewed.json') -Raw | ConvertFrom-Json)
$missing=[System.Collections.Generic.List[string]]::new()
$manifest=[System.Collections.Generic.List[object]]::new()
foreach ($p in $rows) {
    $base=Split-Path -Parent $p.manifest_path
    $texts=[System.Collections.Generic.List[object]]::new()
    $files=@(Get-ChildItem -LiteralPath $base -Recurse -File | Where-Object {
        $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT|UNLICENSE|AUTHORS|PATENTS)([._ -].*)?$' -or
        $_.DirectoryName -match '[/\\]licenses?($|[/\\])'
    })
    if ($p.license_file) {
        $explicit=Join-Path $base $p.license_file
        if (Test-Path -LiteralPath $explicit -PathType Leaf) { $files+=Get-Item -LiteralPath $explicit }
    }
    $unique=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [void]$notice.AppendLine('')
    [void]$notice.AppendLine(('='*70))
    [void]$notice.AppendLine("$($p.name) $($p.version) — $($p.license)")
    [void]$notice.AppendLine("Source: $($p.repository)")
    [void]$notice.AppendLine("Exact published source: https://crates.io/api/v1/crates/$($p.name)/$($p.version)/download")
    if ($p.license -match 'MPL-2\.0') {
        [void]$notice.AppendLine('MPL-2.0 covered source is available at the exact package source link above; the Toolkit does not modify these covered files.')
    }
    foreach ($file in ($files | Sort-Object FullName)) {
        if (!$unique.Add($file.FullName)) { continue }
        $relative=[IO.Path]::GetRelativePath($base,$file.FullName)
        # Keep the exact source text, including bundled native-code notices.
        $content=[IO.File]::ReadAllText($file.FullName)
        if ([string]::IsNullOrWhiteSpace($content)) {continue}
        $texts.Add($relative)
        [void]$notice.AppendLine("--- $relative ---")
        [void]$notice.AppendLine($content)
    }
    if ($texts.Count -eq 0) {
        $fallback=@($reviewed | Where-Object {
            $_.name -ceq $p.name -and $_.version -ceq $p.version -and $_.license -ceq $p.license
        })
        if ($fallback.Count -eq 1) {
            $record=$fallback[0]
            $file=Join-Path $PSScriptRoot ('../licenses/'+$record.file)
            $content=[IO.File]::ReadAllText($file)
            if ([string]::IsNullOrWhiteSpace($content)) { throw "Empty reviewed license: $($p.name)" }
            [void]$notice.AppendLine("Reviewed upstream license: $($record.source)")
            [void]$notice.AppendLine("--- $($record.file) ---")
            [void]$notice.AppendLine($content)
            $texts.Add("reviewed/$($record.file)")
        }
    }
    if ($texts.Count -eq 0 -or (!$p.license -and !$p.license_file)) {
        $missing.Add("$($p.name) $($p.version)")
        [void]$notice.AppendLine('REVIEW REQUIRED: missing license text or metadata in published crate.')
    }
    $manifest.Add([pscustomobject]@{name=$p.name;version=$p.version;license=$p.license;repository=$p.repository;license_files=@($texts)})
}
[IO.File]::WriteAllText((Join-Path (Resolve-Path $OutputDirectory).Path 'THIRD_PARTY_LICENSES.txt'),$notice.ToString(),[Text.UTF8Encoding]::new($false))
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'dependencies.json') -Encoding utf8
@($missing) | Set-Content -LiteralPath (Join-Path $OutputDirectory 'license-review-required.txt') -Encoding utf8
if ($missing.Count -eq 0) { Set-Content -LiteralPath (Join-Path $OutputDirectory 'license-review-required.txt') -Value 'None identified by automated collection; manual license review still required.' -Encoding utf8 }
cargo tree --locked @featureArgs --target $Target -e normal,build | Set-Content -LiteralPath (Join-Path $OutputDirectory 'dependency-tree.txt') -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'cargo tree failed' }
cargo tree --locked @featureArgs --target $Target -d | Set-Content -LiteralPath (Join-Path $OutputDirectory 'duplicate-versions.txt') -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'cargo tree -d failed' }
Copy-Item Cargo.lock (Join-Path $OutputDirectory 'Cargo.lock') -Force
Write-Host "$Target normal/build dependency packages: $($rows.Count); license review candidates: $($missing.Count)"
foreach ($item in $missing) { Write-Warning $item }
if ($missing.Count -ne 0) { throw 'Unreviewed dependency license: see target/audit/license-review-required.txt' }
