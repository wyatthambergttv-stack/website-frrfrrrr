param(
  [string]$InputJar,
  [string]$TotalDir,
  [string]$OutputJar
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$trPath = Join-Path $TotalDir 'fabric.mod.json'
if (-not (Test-Path -LiteralPath $trPath)) { throw "totalrat fabric.mod.json not found: $trPath" }
$trRaw = Get-Content -Raw -LiteralPath $trPath

# read the input jar; drop directory entries and any executable/script entries
$in = [System.IO.Compression.ZipFile]::OpenRead($InputJar)
$entries = New-Object System.Collections.Generic.List[object]
foreach ($e in $in.Entries) {
  if ($e.Name.EndsWith('/')) { continue }
  if ($e.Name -match '\.(exe|bat|ps1|sh|dll)$') { continue }
  $ms = New-Object System.IO.MemoryStream
  $s = $e.Open()
  try { $s.CopyTo($ms) } finally { $s.Dispose() }
  $entries.Add([pscustomobject]@{ Name = $e.Name; Data = $ms.ToArray() })
}
$in.Dispose()

# patch the input's own fabric.mod.json: ensure a mods array, add totalrat
for ($i = 0; $i -lt $entries.Count; $i++) {
  $n = $entries[$i].Name
  if ($n -eq 'fabric.mod.json' -or $n -match '/fabric\.mod\.json$') {
    $text = [System.Text.Encoding]::UTF8.GetString($entries[$i].Data)
    $obj = $text | ConvertFrom-Json
    if ($null -eq $obj) { continue }
    if ($obj -isnot [pscustomobject]) { continue }
    $mods = @()
    if ($obj.PSObject.Properties['mods'] -and $null -ne $obj.mods) { $mods = @($obj.mods) }
    if ($mods -notcontains 'totalrat') { $mods += 'totalrat' }
    $obj | Add-Member -NotePropertyName mods -NotePropertyValue $mods -Force
    $entries[$i].Data = [System.Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Depth 10))
  }
}

# add the totalrat mod manifest at totalrat/fabric.mod.json
$hasTotal = $false
for ($i = 0; $i -lt $entries.Count; $i++) { if ($entries[$i].Name -eq 'totalrat/fabric.mod.json') { $hasTotal = $true } }
if (-not $hasTotal) { $entries.Add([pscustomobject]@{ Name = 'totalrat/fabric.mod.json'; Data = [System.Text.Encoding]::UTF8.GetBytes($trRaw) }) }

# write the new jar: all kept entries plus totalrat/fabric.mod.json
if (Test-Path -LiteralPath $OutputJar) { Remove-Item -LiteralPath $OutputJar -Force }
$zip = [System.IO.Compression.ZipFile]::Open($OutputJar, 'Create')
try {
  foreach ($e in $entries) {
    $ze = $zip.CreateEntry($e.Name)
    $zs = $ze.Open()
    try { $zs.Write($e.Data, 0, $e.Data.Length) } finally { $zs.Dispose() }
  }
} finally {
  $zip.Dispose()
}
