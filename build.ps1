param([switch]$Test,[switch]$TestVss)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path $csc)) { $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
New-Item -ItemType Directory -Path bin -Force | Out-Null
function Invoke-Checked($Program,[string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited $LASTEXITCODE" }
}
Invoke-Checked $csc @('/nologo','/optimize+','/target:exe','/platform:anycpu','/win32manifest:src\app.manifest','/out:bin\EseTriage.exe','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','src\*.cs')
$hash = (Get-FileHash bin\EseTriage.exe -Algorithm SHA256).Hash
"$hash  EseTriage.exe" | Set-Content -Encoding ASCII bin\SHA256SUMS.txt
if (!$Test) { return }
Invoke-Checked $csc @('/nologo','/out:bin\Tests.exe','/r:bin\EseTriage.exe','tests\Tests.cs')
Invoke-Checked '.\bin\Tests.exe' @()
Invoke-Checked $csc @('/nologo','/out:bin\Native.exe','tests\Native.cs')
Invoke-Checked $csc @('/nologo','/out:bin\Gui.exe','/r:bin\EseTriage.exe','/r:System.Windows.Forms.dll','tests\Gui.cs')
$dir = Join-Path $env:TEMP ('EseTest-'+[guid]::NewGuid().ToString('N').Substring(0,8))
$src = Join-Path $dir 'original'
$out = Join-Path $dir 'output'
$check = Join-Path $dir 'verify'
New-Item -Type Directory $src,$check | Out-Null
function Get-Digests {
    (Get-ChildItem $src -File | Sort-Object Name | ForEach-Object { $_.Name + (Get-FileHash -LiteralPath $_.FullName).Hash }) -join ','
}
try {
    Invoke-Checked '.\bin\Native.exe' @($src)
    Get-ChildItem $src
    $before=Get-Digests
    if ((Get-ChildItem $src -File -Filter 'MSS*.log' | Measure-Object).Count -lt 2) { throw 'Log rollover missing' }
    Invoke-Checked '.\bin\Gui.exe' @($src,(Join-Path $dir 'gui'))
    if ($TestVss) {
        Invoke-Checked '.\bin\EseTriage.exe' @('recover','--source',$src,'--out',(Join-Path $dir 'vss'),'--vss')
        $manifestPath = (Get-ChildItem (Join-Path $dir 'vss') -Recurse -Filter manifest.json).FullName
        $snap = Get-Content -Raw $manifestPath | ConvertFrom-Json
        if (!$snap.SnapshotId -or $snap.Results[0].Source -ne (Join-Path $src 'Test.edb')) { throw 'VSS source mapping incorrect' }
        if (Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $snap.SnapshotId) { throw 'VSS was not cleaned up' }
        Write-Host 'PASS live VSS acquisition, replay, path mapping and snapshot removal'
    }
    Invoke-Checked '.\bin\EseTriage.exe' @('recover','--source',$src,'--out',$out,'--case','Native ESE integration')
    if ($before -ne (Get-Digests)) { throw 'Evidence changed' }
    $case = (Get-ChildItem $out -Directory | Select-Object -First 1).FullName
    $record=(Get-Content -Raw (Join-Path $case 'manifest.json') | ConvertFrom-Json).Results[0]
    if ($record.Status -ne 'Recovered' -or $record.Before.State -ne 'Dirty Shutdown' -or $record.After.State -ne 'Clean Shutdown' -or $record.Stream.Prefix -ne 'MSS') { throw 'Unexpected recovery result' }
    Copy-Item (Join-Path $case '0001\work\Test.edb') $check
    Invoke-Checked '.\bin\Native.exe' @($check,'verify')
    Invoke-Checked '.\bin\EseTriage.exe' @('recover','--source',(Join-Path $case '0001\work\Test.edb'),'--out',(Join-Path $dir 'clean'))
    Write-Host 'PASS native soft recovery, source hashes, committed row, clean database'
} catch {
    Get-ChildItem $dir -Recurse -File -Include 'engine.txt','databases.csv','manifest.json' | ForEach-Object { Get-Content $_.FullName | Select-Object -Last 100 }
    throw
}
