# Draw (or pin) the build seed and regenerate the derived names.
#
#   driver\seed.ps1                 -> new random 32-bit seed
#   driver\seed.ps1 -Seed a1b2c3d4  -> pin that seed
#
# Outputs:
#   driver\build.seed       the seed (8 lowercase hex chars, no newline)
#   driver\gen\names.h      names for rrmem.c
#   driver\gen\exename.txt  output exe name for RobRunEsp.csproj
#   esp\Names.cs            the same names for the client
#   docs\seeds.log          one timestamped line per seed drawn

param(
    [string]$Seed,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
. (Join-Path $here 'names.ps1')

$seedFile = Join-Path $here 'build.seed'
$logFile  = Join-Path $root 'docs\seeds.log'
$genDir   = Join-Path $here 'gen'

if ($Seed) {
    $Seed = $Seed.Trim().ToLowerInvariant()
    if ($Seed -notmatch '^[0-9a-f]{8}$') { throw "seed must be 8 lowercase hex chars, got '$Seed'" }
}
else {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 4
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $Seed = -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

Set-Content -LiteralPath $seedFile -Value $Seed -NoNewline -Encoding ASCII

$n = Get-RrNames -Seed $Seed
New-Item -ItemType Directory -Force -Path $genDir | Out-Null
Write-RrNamesHeader -Names $n -Path (Join-Path $genDir 'names.h')
Write-RrNamesCs     -Names $n -Path (Join-Path $root 'esp\Names.cs')
Set-Content -LiteralPath (Join-Path $genDir 'exename.txt') -Value $n.ExeName -NoNewline -Encoding ASCII
Set-Content -LiteralPath (Join-Path $genDir 'exename.props') `
    -Value ("<Project><PropertyGroup><AssemblyName>$($n.ExeName)</AssemblyName></PropertyGroup></Project>") `
    -Encoding ASCII

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $logFile) | Out-Null
$line = '{0}  seed={1}  sys={2}  exe={3}  service={4}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Seed, $n.SysName, $n.ExeName, $n.Service
Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8

if (-not $Quiet) { Write-Host "[seed] $Seed  section=$($n.Section)  exe=$($n.ExeName).exe" }
