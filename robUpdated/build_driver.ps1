$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$src  = Join-Path $here 'rrmem.c'
$out  = Join-Path $here 'build'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$sys  = Join-Path $out 'rrmem.sys'
$obj  = Join-Path $out 'rrmem.obj'

function Find-Compiler {
    $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $p = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($p) {
            $d = Get-ChildItem "$p\VC\Tools\MSVC" -Directory -ErrorAction SilentlyContinue |
                 Sort-Object Name -Descending | Select-Object -First 1
            if ($d) {
                $cl = Join-Path $d.FullName 'bin\Hostx64\x64\cl.exe'
                if (Test-Path $cl) { return $cl }
            }
        }
    }
    $c = Get-Command clang-cl.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    if (Test-Path 'C:\Program Files\LLVM\bin\clang-cl.exe') { return 'C:\Program Files\LLVM\bin\clang-cl.exe' }
    return $null
}

function Find-Kit {
    $root = 'C:\Program Files (x86)\Windows Kits\10'
    $v = Get-ChildItem "$root\Lib" -Directory -ErrorAction SilentlyContinue |
         Where-Object { Test-Path "$($_.FullName)\km\x64\ntoskrnl.lib" } |
         Sort-Object Name -Descending | Select-Object -First 1
    if (-not $v) { return $null }
    $sdk = Get-ChildItem "$root\Include" -Directory -ErrorAction SilentlyContinue |
           Where-Object { Test-Path "$($_.FullName)\ucrt\stdio.h" } |
           Sort-Object Name -Descending | Select-Object -First 1
    if (-not $sdk) { return $null }
    [pscustomobject]@{
        Inc = "$root\Include\$($v.Name)"
        Lib = "$root\Lib\$($v.Name)"
        Ucrt = "$root\Include\$($sdk.Name)\ucrt"
        Shared = "$root\Include\$($sdk.Name)\shared"
    }
}

function Get-NugetKit {
    $root = 'C:\Program Files (x86)\Windows Kits\10'
    $base = Join-Path $env:TEMP 'rrwdk'
    $kit  = Join-Path $base 'kit'
    $ver  = '10.0.26100.6584'

    if (-not (Get-ChildItem "$kit\Lib" -Directory -ErrorAction SilentlyContinue |
              Where-Object { Test-Path "$($_.FullName)\km\x64\ntoskrnl.lib" })) {
        New-Item -ItemType Directory -Force -Path $base | Out-Null
        $nupkg = Join-Path $base "wdk.nupkg"
        if (-not (Test-Path $nupkg)) {
            Write-Host '[build] downloading WDK package (once, ~50 MB)...'
            $url = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/$ver/microsoft.windows.wdk.x64.$ver.nupkg"
            Invoke-WebRequest -Uri $url -OutFile $nupkg -UseBasicParsing
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [System.IO.Compression.ZipFile]::OpenRead($nupkg)
        try {
            foreach ($e in $z.Entries) {
                if ($e.FullName.StartsWith('c/')) {
                    $d = Join-Path $kit ($e.FullName.Substring(2).Replace('/', '\'))
                    if ($e.Name -eq '') { New-Item -ItemType Directory -Force -Path $d | Out-Null }
                    else {
                        New-Item -ItemType Directory -Force -Path (Split-Path $d) | Out-Null
                        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $d, $true)
                    }
                }
            }
        } finally { $z.Dispose() }
    }

    $v = Get-ChildItem "$kit\Lib" -Directory -ErrorAction SilentlyContinue |
         Where-Object { Test-Path "$($_.FullName)\km\x64\ntoskrnl.lib" } |
         Sort-Object Name -Descending | Select-Object -First 1
    if (-not $v) { throw 'WDK package extracted but km libs are missing' }

    $sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
    $sdk = Get-ChildItem "$sdkRoot\Include" -Directory -ErrorAction SilentlyContinue |
           Where-Object { Test-Path "$($_.FullName)\ucrt\stdio.h" } |
           Sort-Object Name -Descending | Select-Object -First 1
    if (-not $sdk) {
        throw 'Windows SDK headers missing. Install "Windows 11 SDK" from the Visual Studio Build Tools installer, then run this again.'
    }

    [pscustomobject]@{
        Inc = "$kit\Include\$($v.Name)"
        Lib = "$kit\Lib\$($v.Name)"
        Ucrt = "$sdkRoot\Include\$($sdk.Name)\ucrt"
        Shared = "$sdkRoot\Include\$($sdk.Name)\shared"
    }
}

$cl = Find-Compiler
if (-not $cl) {
    Write-Host ''
    Write-Host 'No C compiler found.'
    Write-Host 'Install the free Visual Studio Build Tools, then run build_driver.bat again:'
    Write-Host ''
    Write-Host '  winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.Windows11SDK.22621 --includeRecommended"'
    Write-Host ''
    throw 'compiler missing'
}

$kit = Find-Kit
if (-not $kit) {
    Write-Host '[build] no local WDK, using the download path'
    $kit = Get-NugetKit
}

$defs = @('/D_WIN64','/D_AMD64_','/DAMD64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000C','/DDBG=0','/D_WIN32=1','/D_M_X64=100','/DRR_DEBUG')
$incs = @("/I$($kit.Inc)\km","/I$($kit.Inc)\km\crt","/I$($kit.Inc)\shared","/I$($kit.Shared)","/I$($kit.Ucrt)")

Write-Host "[build] compiler: $cl"
& $cl /nologo /c /GS- /Oi /O2 /W3 /Zl /Gy /D_CRT_SECURE_NO_WARNINGS @defs @incs "/Fo$obj" "/Tp$src"
if ($LASTEXITCODE -ne 0) { throw "compile failed ($LASTEXITCODE)" }

$link = Join-Path (Split-Path $cl) 'link.exe'
& $link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:X64 /NODEFAULTLIB `
        /OPT:REF /OPT:ICF /MERGE:_PAGE=PAGE /MERGE:_TEXT=.text /SECTION:.text,ER `
        /ALIGN:0x1000 /FILEALIGN:0x200 /INCREMENTAL:NO "/OUT:$sys" $obj "$($kit.Lib)\km\x64\ntoskrnl.lib"
if ($LASTEXITCODE -ne 0) { throw "link failed ($LASTEXITCODE)" }

$b   = [IO.File]::ReadAllBytes($sys)
$pe  = [BitConverter]::ToInt32($b, 0x3C)
$sig = [Text.Encoding]::ASCII.GetString($b, $pe, 4)
$mach = [BitConverter]::ToUInt16($b, $pe + 4)
$sub = [BitConverter]::ToUInt16($b, $pe + 0x5C)
if ($sig -ne "PE`0`0" -or $mach -ne 0x8664 -or $sub -ne 1) { throw 'built image failed the PE check' }

Write-Host ''
Write-Host "[build] OK -> $sys ($((Get-Item $sys).Length) bytes)"
Write-Host 'Now run load_driver.bat.'