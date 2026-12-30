$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$sys  = Join-Path $here 'build\rrmem.sys'
$pfx  = Join-Path $here 'test.pfx'
$cer  = Join-Path $here 'test.cer'
$pw   = 'rr'

if (-not (Test-Path $sys)) { throw 'build\rrmem.sys missing - run build_driver.bat' }

if (-not (Test-Path $pfx)) {
    Write-Host '[sign] creating test certificate'
    $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=RRMEM Test' `
         -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy Exportable
    $c | Export-PfxCertificate -FilePath $pfx -Password (ConvertTo-SecureString $pw -AsPlainText -Force) | Out-Null
    Export-Certificate -Cert $c -FilePath $cer | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
}

$st = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Directory -ErrorAction SilentlyContinue |
      Where-Object { Test-Path "$($_.FullName)\x64\signtool.exe" } |
      Sort-Object Name -Descending | Select-Object -First 1
if (-not $st) { throw 'signtool.exe not found in the Windows SDK' }

& (Join-Path $st.FullName 'x64\signtool.exe') sign /f $pfx /p $pw /fd sha256 $sys
if ($LASTEXITCODE -ne 0) { throw 'signtool failed' }

Write-Host '[sign] OK'