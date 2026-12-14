# Import a test template into a fresh private database. Never apply it to Windows.
param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference='Stop'
$dir=Join-Path $Root 'policy'
New-Item -ItemType Directory -Path $dir | Out-Null
$template=Join-Path $dir 'test.inf'
$db=Join-Path $dir 'secedit.sdb'
@'
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[System Access]
MinimumPasswordLength = 13
PasswordComplexity = 1
MaximumPasswordAge = 90
[Event Audit]
AuditLogonEvents = 3
[Privilege Rights]
SeBackupPrivilege = *S-1-5-32-544
'@ | Set-Content -Path $template -Encoding Unicode
& "$env:windir\System32\secedit.exe" /import /db $db /cfg $template /log (Join-Path $dir 'import.log') /quiet
if ($LASTEXITCODE -ne 0 -or !(Test-Path $db)) { throw 'Test template import failed' }
$before=(Get-FileHash $db).Hash
$dest=Join-Path $Root 'security-output'
& .\bin\EseTriage.exe parse --source $db --out $dest
if ($LASTEXITCODE -notin 0,2 -or $before -ne (Get-FileHash $db).Hash) { throw 'Test database acquisition failed' }
$schema=(Get-ChildItem $dest -Recurse -Filter Schema.csv).FullName
if (!$schema) {
    Get-ChildItem $dest -Recurse -Filter analysis.txt | Get-Content
    throw 'Missing security schema'
}
Import-Csv $schema | Group-Object Dataset | ForEach-Object {
    $table=$_.Group[0].Table
    if ($table -like 'SmTbl*') {
        Write-Host $table
        Get-Content (Join-Path (Split-Path $schema) ($_.Name+'.csv')) | Select-Object -First 10 | ForEach-Object { Write-Host ($_.Substring(0,[Math]::Min($_.Length,320))) }
    }
}
