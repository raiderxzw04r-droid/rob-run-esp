# Build rrmem.sys (the read-only kernel memory driver mapped by KDU via tools\kdu-map.ps1).
#
# Uses whichever toolchain is present: MSVC (cl.exe from Build Tools / VS) or
# LLVM (clang-cl). The WDK supplies km headers and ntoskrnl.lib.

param(
    [string]$Name = 'rrmem',  # source file (without .c) and output image (without .sys)
    [string]$Seed             # pin the name seed; omitted = draw a fresh one every build
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$src  = Join-Path $here "$Name.c"
$out  = Join-Path $here 'build'
New-Item -ItemType Directory -Force -Path $out | Out-Null

# Every build draws a new seed (unless pinned) and regenerates names.h / Names.cs.
if ($Seed) { & (Join-Path $here 'seed.ps1') -Seed $Seed }
else       { & (Join-Path $here 'seed.ps1') }

function Find-Kit {
    $root = 'C:\Program Files (x86)\Windows Kits\10'
    $vers = Get-ChildItem "$root\Lib" -Directory -ErrorAction SilentlyContinue |
            Where-Object { Test-Path "$($_.FullName)\km\x64\ntoskrnl.lib" } |
            Sort-Object Name -Descending
    if (-not $vers) { throw "WDK km libs not found under $root\Lib (install Windows WDK)" }
    $v = $vers[0].Name
    [pscustomobject]@{
        Inc = "$root\Include\$v"
        Lib = "$root\Lib\$v"
    }
}

function Find-Msvc {
    $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $path = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($path) {
            $cl = Get-ChildItem "$path\VC\Tools\MSVC" -Directory -ErrorAction SilentlyContinue |
                  Sort-Object Name -Descending | Select-Object -First 1
            if ($cl) {
                $bin = Get-ChildItem "$($cl.FullName)\bin\Hostx64\x64\cl.exe" -ErrorAction SilentlyContinue
                if ($bin) { return $bin.FullName }
            }
        }
    }
    return $null
}

function Find-Clang {
    $c = Get-Command clang-cl.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    $p = 'C:\Program Files\LLVM\bin\clang-cl.exe'
    if (Test-Path $p) { return $p }
    return $null
}

$kit = Find-Kit
$obj = Join-Path $out "$Name.obj"
$sys = Join-Path $out "$Name.sys"

$defines = @(
    '/D_WIN64', '/D_AMD64_', '/DAMD64', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A00000C',
    '/DDBG=0', '/D_WIN32=1', '/D_M_X64=100'
)

$cl = Find-Msvc
if ($cl) {
    Write-Host "[build] MSVC: $cl"
    $msvc = Split-Path (Split-Path (Split-Path (Split-Path $cl)))
    $vcinc = Get-ChildItem (Join-Path (Split-Path (Split-Path (Split-Path $cl))) 'include') -ErrorAction SilentlyContinue
    $inc = @(
        "/I$here\gen",
        "/I$($kit.Inc)\km",
        "/I$($kit.Inc)\km\crt",
        "/I$($kit.Inc)\shared",
        "/I$($kit.Inc)\ucrt"
    )
    $clArgs = @('/nologo', '/c', '/kernel', '/GS-', '/Oi', '/O2', '/W3', '/Zl', '/Gy', '/Brepro', '/D_CRT_SECURE_NO_WARNINGS') + $defines + $inc + @("/Fo$obj", "/Tp$src")
    & $cl @clArgs
    if ($LASTEXITCODE -ne 0) { throw "cl failed ($LASTEXITCODE)" }

    $link = Join-Path (Split-Path $cl) 'link.exe'
    $linkArgs = @('/nologo', '/DRIVER', '/SUBSYSTEM:NATIVE', '/ENTRY:DriverEntry', '/MACHINE:X64',
                  '/NODEFAULTLIB', '/OPT:REF', '/OPT:ICF', '/MERGE:_PAGE=PAGE', '/MERGE:_TEXT=.text',
                  '/SECTION:.text,ER', '/ALIGN:0x1000', '/FILEALIGN:0x200', '/INCREMENTAL:NO',
                  '/Brepro', '/PDBALTPATH:%_PDB%', '/PDBALIGN:0x200', '/IGNORE:4033,4034',
                  "/OUT:$sys", $obj, "$($kit.Lib)\km\x64\ntoskrnl.lib") 
    & $link @linkArgs
    if ($LASTEXITCODE -ne 0) { throw "link failed ($LASTEXITCODE)" }
}
else {
    $cc = Find-Clang
    if (-not $cc) { throw "No compiler found: install MSVC Build Tools or LLVM (clang-cl)" }
    Write-Host "[build] clang-cl: $cc"

    $lld = Join-Path (Split-Path $cc) 'lld-link.exe'
    $inc = @(
        "/I$here\gen",
        "/I$($kit.Inc)\km",
        "/I$($kit.Inc)\km\crt",
        "/I$($kit.Inc)\shared",
        "/I$($kit.Inc)\ucrt"
    )
    $ccArgs = @('/nologo', '/c', '/GS-', '/Oi', '/O2', '/Zl', '/Gy', '/Brepro') + $defines + $inc + @("/Fo$obj", $src)
    & $cc @ccArgs
    if ($LASTEXITCODE -ne 0) { throw "clang-cl failed ($LASTEXITCODE)" }

    $lldArgs = @('/nologo', '/driver', '/subsystem:native', '/entry:DriverEntry', '/machine:x64',
                 '/nodefaultlib', '/opt:ref', '/opt:icf', '/Brepro', '/pdbaltpath:%_PDB%',
                 "/out:$sys", $obj, "$($kit.Lib)\km\x64\ntoskrnl.lib")
    & $lld @lldArgs
    if ($LASTEXITCODE -ne 0) { throw "lld-link failed ($LASTEXITCODE)" }
}

Write-Host "[build] OK -> $sys ($((Get-Item $sys).Length) bytes)"
Get-Item $sys | Select-Object FullName, Length, LastWriteTime | Format-List
