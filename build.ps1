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
$previousFlags=$env:RUSTFLAGS
try {
    $env:RUSTFLAGS='-C target-feature=+crt-static'
    Invoke-Checked 'cargo' @('build','--release','--locked','--manifest-path','parser\Cargo.toml','--target','x86_64-pc-windows-msvc')
} finally { $env:RUSTFLAGS=$previousFlags }
Invoke-Checked $csc @('/nologo','/optimize+','/resource:parser\target\x86_64-pc-windows-msvc\release\esetriage-reader.exe,EseTriage.Reader','/resource:THIRD_PARTY_NOTICES.txt,EseTriage.Notices','/target:exe','/platform:anycpu','/win32manifest:src\app.manifest','/out:bin\EseTriage.exe','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','src\*.cs')
$hash = (Get-FileHash bin\EseTriage.exe -Algorithm SHA256).Hash
"$hash  EseTriage.exe" | Set-Content -Encoding ASCII bin\SHA256SUMS.txt
if (!$Test) { return }
Invoke-Checked 'cargo' @('test','--locked','--manifest-path','parser/Cargo.toml')
Invoke-Checked 'cargo' @('test','--locked','--manifest-path','parser/Cargo.toml','-p','sootmark-ese','--lib')
Invoke-Checked 'python' @('tests/analysis.py')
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
    & .\tests\Security.ps1 -Root $dir
    Invoke-Checked '.\bin\Native.exe' @($src)
    Get-ChildItem $src
    $before=Get-Digests
    if ((Get-ChildItem $src -File -Filter 'MSS*.log' | Measure-Object).Count -lt 2) { throw 'Log rollover missing' }
    Invoke-Checked '.\bin\Gui.exe' @($src,(Join-Path $dir 'gui'),'recover')
    Invoke-Checked '.\bin\Gui.exe' @($src,(Join-Path $dir 'gui-analysis'),'analyze')
    $raw = Join-Path $dir 'no-replay'
    & .\bin\EseTriage.exe parse --source $src --out $raw
    if ($LASTEXITCODE -ne 2) { throw 'Expected dirty input to require review' }
    $rawReport = Get-Content -Raw (Get-ChildItem $raw -Recurse -Filter manifest.json).FullName | ConvertFrom-Json
    $rawCopy = $rawReport.Results[0]
    if ($rawCopy.Status -ne 'Read-only copy' -or $rawCopy.After.State -ne 'Dirty Shutdown' -or
        $rawCopy.Files.Count -ne 1 -or $rawCopy.Files[0].SHA256 -ne $rawCopy.Files[0].WorkAfter -or
        $rawReport.Analyses[0].Status -eq 'Parsed' -or (Get-ChildItem $raw -Recurse -Filter engine.txt)) {
        throw 'Dirty no-replay verification failed'
    }
    Write-Host 'PASS dirty ESE parsing preserves the database and requires review without invoking esentutl'
    if ($TestVss) {
        & .\tests\Image.ps1 -Root $dir
        Invoke-Checked '.\bin\EseTriage.exe' @('recover','--source',$src,'--out',(Join-Path $dir 'vss'),'--vss')
        $manifestPath = (Get-ChildItem (Join-Path $dir 'vss') -Recurse -Filter manifest.json).FullName
        $snap = Get-Content -Raw $manifestPath | ConvertFrom-Json
        # Windows expands 8.3 names in the temporary path. Compare with the direct GUI inventory.
        $guiPath = (Get-ChildItem (Join-Path $dir 'gui') -Recurse -Filter manifest.json | Where-Object { (Get-Content -Raw $_.FullName | ConvertFrom-Json).Mode -eq 'scan' }).FullName
        $gui = Get-Content -Raw $guiPath | ConvertFrom-Json
        $expected = $gui.Results[0].Source
        $actual = $snap.Results[0].Source
        if (!$snap.SnapshotId -or !$expected -or $actual -ne $expected -or !(Test-Path -LiteralPath $actual)) {
            throw "VSS path verification failed. Expected $expected and got $actual, snapshot $($snap.SnapshotId)"
        }
        if ((Get-FileHash -LiteralPath $actual).Hash -ne $snap.Results[0].Files[0].SHA256) { throw 'VSS source hash mismatch' }
        if (Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $snap.SnapshotId) { throw 'VSS was not cleaned up' }
        Write-Host 'PASS live VSS acquisition, replay, path mapping and snapshot removal'
    }
    Invoke-Checked '.\bin\EseTriage.exe' @('analyze','--source',$src,'--out',$out,'--case','Native ESE integration')
    if ($before -ne (Get-Digests)) { throw 'Evidence changed' }
    $case = (Get-ChildItem $out -Directory | Select-Object -First 1).FullName
    $record=(Get-Content -Raw (Join-Path $case 'manifest.json') | ConvertFrom-Json).Results[0]
    if ($record.Status -ne 'Recovered' -or $record.Before.State -ne 'Dirty Shutdown' -or $record.After.State -ne 'Clean Shutdown' -or $record.Stream.Prefix -ne 'MSS') { throw 'Unexpected recovery result' }
    $schema = Import-Csv (Join-Path $case '0001\parsed\Schema.csv')
    $marker = ($schema | Where-Object Table -eq 'CommittedMarker').Dataset
    if (!$marker -or (Import-Csv (Join-Path $case "0001\parsed\$marker.csv") | Measure-Object).Count -ne 1400) { throw 'Missing parser rows after replay' }
    Write-Host 'PASS 1400 parsed rows after ESE recovery'
    Copy-Item (Join-Path $case '0001\work\Test.edb') $check
    Invoke-Checked '.\bin\Native.exe' @($check,'verify')
    Invoke-Checked '.\bin\EseTriage.exe' @('recover','--source',(Join-Path $case '0001\work\Test.edb'),'--out',(Join-Path $dir 'clean'))
    Write-Host 'PASS native soft recovery, source hashes, committed row, clean database'
} catch {
    Get-ChildItem $dir -Recurse -File -Include 'engine.txt','databases.csv','manifest.json' | ForEach-Object { Get-Content $_.FullName | Select-Object -Last 100 }
    throw
}
