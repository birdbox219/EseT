# Disposable synthetic SOFTWARE hive, created on the CI runner only.
param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference='Stop'
$image=Join-Path $Root 'mock-image'
$reports=Join-Path $Root 'mock-reports'
$cfg=Join-Path $image 'Windows\System32\config'
$profileDir=Join-Path $image 'Users\Lab\AppData\Roaming\Mozilla\Firefox\Profiles\a.default'
New-Item -Type Directory $cfg,$profileDir | Out-Null
$hive=Join-Path $cfg 'SOFTWARE'
$testKey='EseTriageSynthetic-'+[Guid]::NewGuid().ToString('N')
$branch='Microsoft\Windows NT\CurrentVersion'
$sid='S-1-5-21-1111-2222-3333-1001'
$base=[Microsoft.Win32.Registry]::CurrentUser
try {
    $key=$base.CreateSubKey("$testKey\$branch")
    $key.SetValue('ProductName','Windows 10 Pro')
    $key.SetValue('InstallationType','Client')
    $key.SetValue('CurrentBuildNumber','22631')
    $key.SetValue('DisplayVersion','23H2')
    $key.SetValue('UBR',1234)
    $key.Close()
    $user=$base.CreateSubKey("$testKey\$branch\ProfileList\$sid")
    $user.SetValue('ProfileImagePath','%SystemDrive%\Users\Lab',[Microsoft.Win32.RegistryValueKind]::ExpandString)
    $user.Close()
    & reg.exe save "HKCU\$testKey" $hive
    if ($LASTEXITCODE) { throw 'Synthetic hive save failed' }
} finally {
    $base.DeleteSubKeyTree($testKey,$false)
}
$before=(Get-FileHash $hive).Hash
$places=Join-Path $profileDir 'places.sqlite'
[IO.File]::WriteAllBytes($places,[Text.Encoding]::ASCII.GetBytes("SQLite format 3`0"))
[IO.File]::WriteAllText("$places-wal","fixture")
& .\bin\EseTriage.exe scan --source $image --out $reports --known
if ($LASTEXITCODE) { throw 'Offline image check failed' }
$data=Get-Content -Raw (Get-ChildItem $reports -Recurse -Filter manifest.json).FullName | ConvertFrom-Json
if ($data.Image.Windows -notmatch 'Windows 11 Pro' -or $data.Image.Build -ne '22631.1234' -or
    $data.Findings[0].Sid -ne $sid -or $data.Findings[0].Profile -ne 'Lab' -or
    $data.Findings[0].Sidecars.Count -ne 1 -or $data.Results.Count -ne 0) {
    $data | ConvertTo-Json -Depth 5
    throw 'Image metadata or SID mismatch'
}
if ($before -ne (Get-FileHash $hive).Hash) { throw 'Hive content changed' }
Write-Host 'PASS offline Windows version, SID, profile and SQLite sidecar detection'
