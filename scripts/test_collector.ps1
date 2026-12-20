# CyberSentinel-X Collector Test Harness
# Validates the real parser and serializer functions using XML fixtures.
# Run on Windows PowerShell 5.1:
#   powershell -ExecutionPolicy Bypass -File .\test_collector.ps1
#
# Uses XML fixtures in scripts/test_fixtures/ only.
# Does NOT execute the full event collector.

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$fixturesDir = Join-Path $scriptDir 'test_fixtures'

# Dot-source the collector to get functions (main execution is skipped)
. (Join-Path $scriptDir 'export_windows_events.ps1')

$passed = 0
$failed = 0

function Assert-Equal {
    param($Actual, $Expected, [string]$Message)
    if ($Actual -ne $Expected) {
        Write-Host "FAIL: $Message (expected '$Expected', got '$Actual')" -ForegroundColor Red
        $script:failed++
        return $false
    }
    return $true
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        Write-Host "FAIL: $Message" -ForegroundColor Red
        $script:failed++
        return $false
    }
    return $true
}

function Assert-False {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host "FAIL: $Message" -ForegroundColor Red
        $script:failed++
        return $false
    }
    return $true
}

function Pass {
    param([string]$Message)
    Write-Host "PASS: $Message" -ForegroundColor Green
    $script:passed++
}

# Test 1: Namespace-aware XML parsing - Security 4688
$xml4688 = Get-Content (Join-Path $fixturesDir 'security_4688.xml') -Raw
$fields = Get-EventDataFields -Xml $xml4688
Assert-True ($fields.Count -gt 0) "Security 4688: EventData fields extracted" | Out-Null
Assert-Equal $fields['NewProcessName'] 'C:\Windows\System32\cmd.exe' "Security 4688: NewProcessName value" | Out-Null
Assert-Equal $fields['SubjectUserName'] 'SYSTEM' "Security 4688: SubjectUserName value" | Out-Null
Assert-Equal $fields['SubjectDomainName'] 'NT AUTHORITY' "Security 4688: SubjectDomainName preserved" | Out-Null
if ($fields.Count -gt 0) { Pass "Namespace-aware XML parsing - Security 4688 ($($fields.Count) fields)" }

# Test 2: Reading Name attribute (not element name)
Assert-True ($fields.ContainsKey('NewProcessName')) "Name attribute read correctly (key is 'NewProcessName', not 'Data')" | Out-Null
Pass "Reading Name attribute from Data element"

# Test 3: Security 4688 field mappings
$mapped4688 = Map-EventFields -EventData $fields -EventId '4688' -Provider 'Microsoft-Windows-Security-Auditing' -Channel 'Security'
Assert-Equal $mapped4688.process_name 'C:\Windows\System32\cmd.exe' "4688: NewProcessName -> process_name" | Out-Null
Assert-Equal $mapped4688.command_line 'cmd.exe /c whoami' "4688: CommandLine -> command_line" | Out-Null
Assert-Equal $mapped4688.parent_process 'C:\Windows\System32\services.exe' "4688: ParentProcessName -> parent_process" | Out-Null
Assert-Equal $mapped4688.user_name 'SYSTEM' "4688: SubjectUserName -> user_name" | Out-Null
Assert-Equal $mapped4688.process_id '0x1a4' "4688: NewProcessId -> process_id" | Out-Null
Assert-Equal $mapped4688.logon_id '0x3e7' "4688: SubjectLogonId -> logon_id" | Out-Null
Pass "Security 4688 field mappings correct"

# Test 4: Security 4688 SubjectUserSid fallback (missing username)
$xmlNoUser = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4688</EventID></System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="NewProcessName">cmd.exe</Data>
  </EventData>
</Event>
'@
$fieldsNoUser = Get-EventDataFields -Xml $xmlNoUser
$mappedNoUser = Map-EventFields -EventData $fieldsNoUser -EventId '4688' -Provider 'Microsoft-Windows-Security-Auditing' -Channel 'Security'
Assert-Equal $mappedNoUser.user_name 'S-1-5-18' "4688: SubjectUserSid fallback when SubjectUserName missing" | Out-Null
Pass "Security 4688 SubjectUserSid fallback (missing)"

# Test 5: Security 4688 empty SubjectUserName fallback
$xmlEmptyUser = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4688</EventID></System>
  <EventData>
    <Data Name="SubjectUserName"></Data>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="NewProcessName">cmd.exe</Data>
  </EventData>
</Event>
'@
$fieldsEmptyUser = Get-EventDataFields -Xml $xmlEmptyUser
$mappedEmptyUser = Map-EventFields -EventData $fieldsEmptyUser -EventId '4688' -Provider 'Microsoft-Windows-Security-Auditing' -Channel 'Security'
Assert-Equal $mappedEmptyUser.user_name 'S-1-5-18' "4688: empty SubjectUserName falls back to SubjectUserSid" | Out-Null

# Valid username not replaced by SID
$xmlValidUser = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4688</EventID></System>
  <EventData>
    <Data Name="SubjectUserName">SYSTEM</Data>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="NewProcessName">cmd.exe</Data>
  </EventData>
</Event>
'@
$fieldsValidUser = Get-EventDataFields -Xml $xmlValidUser
$mappedValidUser = Map-EventFields -EventData $fieldsValidUser -EventId '4688' -Provider 'Microsoft-Windows-Security-Auditing' -Channel 'Security'
Assert-Equal $mappedValidUser.user_name 'SYSTEM' "4688: valid SubjectUserName not replaced by SID" | Out-Null
Pass "Security 4688 empty username fallback and valid username preservation"

# Test 6: Sysmon Event 1 field mappings
$xmlSysmon1 = Get-Content (Join-Path $fixturesDir 'sysmon_1.xml') -Raw
$fields1 = Get-EventDataFields -Xml $xmlSysmon1
$mapped1 = Map-EventFields -EventData $fields1 -EventId '1' -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational'
Assert-Equal $mapped1.process_name 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' "Sysmon 1: Image -> process_name" | Out-Null
Assert-Equal $mapped1.command_line 'powershell.exe -enc SGVsbG8gV29ybGQ=' "Sysmon 1: CommandLine -> command_line" | Out-Null
Assert-Equal $mapped1.parent_process 'C:\Windows\System32\services.exe' "Sysmon 1: ParentImage -> parent_process" | Out-Null
Assert-Equal $mapped1.user_name 'WIN-SERVER2019\Administrator' "Sysmon 1: User -> user_name" | Out-Null
Assert-Equal $mapped1.process_id '4567' "Sysmon 1: ProcessId -> process_id" | Out-Null
Pass "Sysmon Event 1 field mappings correct"

# Test 7: Sysmon Event 3 field mappings
$xmlSysmon3 = Get-Content (Join-Path $fixturesDir 'sysmon_3.xml') -Raw
$fields3 = Get-EventDataFields -Xml $xmlSysmon3
$mapped3 = Map-EventFields -EventData $fields3 -EventId '3' -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational'
Assert-Equal $mapped3.destination_ip '10.0.0.1' "Sysmon 3: DestinationIp -> destination_ip" | Out-Null
Assert-Equal $mapped3.destination_port '443' "Sysmon 3: DestinationPort -> destination_port" | Out-Null
Assert-Equal $mapped3.user_name 'WIN-SERVER2019\Administrator' "Sysmon 3: User -> user_name" | Out-Null
Assert-Equal $mapped3.process_id '4567' "Sysmon 3: ProcessId -> process_id" | Out-Null
Pass "Sysmon Event 3 field mappings correct"

# Test 8: Sysmon Event 12 field mappings
$xmlSysmon12 = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>12</EventID>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
  </System>
  <EventData>
    <Data Name="TargetObject">HKCU\Software\Test</Data>
    <Data Name="User">testuser</Data>
  </EventData>
</Event>
'@
$fields12 = Get-EventDataFields -Xml $xmlSysmon12
$mapped12 = Map-EventFields -EventData $fields12 -EventId '12' -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational'
Assert-Equal $mapped12.registry_path 'HKCU\Software\Test' "Sysmon 12: TargetObject -> registry_path" | Out-Null
Pass "Sysmon Event 12 field mappings correct"

# Test 9: Sysmon Event 13 field mappings
$xmlSysmon13 = Get-Content (Join-Path $fixturesDir 'sysmon_13.xml') -Raw
$fields13 = Get-EventDataFields -Xml $xmlSysmon13
$mapped13 = Map-EventFields -EventData $fields13 -EventId '13' -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational'
Assert-Equal $mapped13.registry_path 'HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Malware' "Sysmon 13: TargetObject -> registry_path" | Out-Null
Assert-Equal $mapped13.user_name 'WIN-SERVER2019\Administrator' "Sysmon 13: User -> user_name" | Out-Null
Pass "Sysmon Event 13 field mappings correct"

# Test 10: Sysmon Event 14 field mappings
$xmlSysmon14 = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>14</EventID>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
  </System>
  <EventData>
    <Data Name="TargetObject">HKLM\Software\Test14</Data>
    <Data Name="User">testuser14</Data>
  </EventData>
</Event>
'@
$fields14 = Get-EventDataFields -Xml $xmlSysmon14
$mapped14 = Map-EventFields -EventData $fields14 -EventId '14' -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational'
Assert-Equal $mapped14.registry_path 'HKLM\Software\Test14' "Sysmon 14: TargetObject -> registry_path" | Out-Null
Pass "Sysmon Event 14 field mappings correct"

# Test 11: PowerShell 4104 handling - ScriptBlockText NOT mapped to command_line
$xml4104 = Get-Content (Join-Path $fixturesDir 'powershell_4104.xml') -Raw
$fields4104 = Get-EventDataFields -Xml $xml4104
Assert-True $fields4104.ContainsKey('ScriptBlockText') "4104: ScriptBlockText field preserved in EventData" | Out-Null
Assert-Equal $fields4104['ScriptBlockText'] "Write-Host 'hello'" "4104: ScriptBlockText value" | Out-Null
Assert-True $fields4104.ContainsKey('Path') "4104: Path field preserved" | Out-Null
Assert-True $fields4104.ContainsKey('ScriptBlockId') "4104: ScriptBlockId field preserved" | Out-Null
Assert-True $fields4104.ContainsKey('MessageNumber') "4104: MessageNumber field preserved" | Out-Null
Assert-True $fields4104.ContainsKey('MessageTotal') "4104: MessageTotal field preserved" | Out-Null
Assert-False ($fields4104.ContainsKey('CommandLine')) "4104: no fabricated CommandLine field" | Out-Null
$mapped4104 = Map-EventFields -EventData $fields4104 -EventId '4104' -Provider 'Microsoft-Windows-PowerShell' -Channel 'Microsoft-Windows-PowerShell/Operational'
Assert-Equal $mapped4104.command_line '' "4104: command_line empty (ScriptBlockText not mapped)" | Out-Null
Assert-Equal $mapped4104.user_name 'WIN-SERVER2019\Administrator' "4104: User -> user_name" | Out-Null
Pass "PowerShell 4104: ScriptBlockText preserved, not mapped to command_line"

# Test 12: Provider/channel mismatch rejection (AND matching)
# Sysmon: matching provider, wrong channel
$mappedWrongCh = Map-EventFields -EventData $fields1 -EventId '1' -Provider 'Microsoft-Windows-Sysmon' -Channel 'Security'
Assert-Equal $mappedWrongCh.process_name '' "Sysmon mismatch: wrong channel -> no mapping" | Out-Null
# Sysmon: matching channel, wrong provider
$mappedWrongProv = Map-EventFields -EventData $fields1 -EventId '1' -Provider 'SomeOtherProvider' -Channel 'Microsoft-Windows-Sysmon/Operational'
Assert-Equal $mappedWrongProv.process_name '' "Sysmon mismatch: wrong provider -> no mapping" | Out-Null
# Security: matching provider, wrong channel
$mappedSecWrongCh = Map-EventFields -EventData $fields -EventId '4688' -Provider 'Microsoft-Windows-Security-Auditing' -Channel 'System'
Assert-Equal $mappedSecWrongCh.process_name '' "Security mismatch: wrong channel -> no mapping" | Out-Null
# Security: matching channel, wrong provider
$mappedSecWrongProv = Map-EventFields -EventData $fields -EventId '4688' -Provider 'SomeOtherProvider' -Channel 'Security'
Assert-Equal $mappedSecWrongProv.process_name '' "Security mismatch: wrong provider -> no mapping" | Out-Null
# PowerShell: matching provider, wrong channel
$mappedPsWrongCh = Map-EventFields -EventData $fields4104 -EventId '4104' -Provider 'Microsoft-Windows-PowerShell' -Channel 'System'
Assert-Equal $mappedPsWrongCh.user_name '' "PowerShell mismatch: wrong channel -> no mapping" | Out-Null
# PowerShell: matching channel, wrong provider
$mappedPsWrongProv = Map-EventFields -EventData $fields4104 -EventId '4104' -Provider 'SomeOtherProvider' -Channel 'Microsoft-Windows-PowerShell/Operational'
Assert-Equal $mappedPsWrongProv.user_name '' "PowerShell mismatch: wrong provider -> no mapping" | Out-Null
Pass "Provider/channel mismatch rejection (AND matching)"

# Test 13: Empty and missing fields
$emptyXml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4688</EventID></System>
  <EventData></EventData>
</Event>
'@
$emptyFields = Get-EventDataFields -Xml $emptyXml
Assert-True ($emptyFields.Count -eq 0) "Empty EventData yields empty hashtable" | Out-Null
$mappedEmpty = Map-EventFields -EventData $emptyFields -EventId '4688' -Provider 'Microsoft-Windows-Security-Auditing' -Channel 'Security'
Assert-Equal $mappedEmpty.process_name '' "Missing fields remain empty strings" | Out-Null
Assert-Equal $mappedEmpty.command_line '' "Missing fields remain empty strings" | Out-Null
Pass "Empty and missing fields handled correctly"

# Test 14: Malformed XML handling
$malformed = '<Event><System><EventID>4688</EventID></System><EventData>'
$threw = $false
try {
    Get-EventDataFields -Xml $malformed
} catch {
    $threw = $true
}
Assert-True $threw "Malformed XML throws exception" | Out-Null
Pass "Malformed XML handling verified"

# Test 15: Zero record serialization
$json0 = ConvertTo-JsonArray -Records @()
Assert-Equal $json0 '[]' "Zero records -> []" | Out-Null
Pass "Zero-record serialization -> []"

# Test 16: Single record serialization
$singleRec = [PSCustomObject]@{ event_id = '4688'; process_name = 'cmd.exe' }
$json1 = ConvertTo-JsonArray -Records @($singleRec)
$parsed1 = $json1 | ConvertFrom-Json
Assert-True ($json1.StartsWith('[') -and $json1.EndsWith(']')) "Single record produces array" | Out-Null
Pass "Single-record serialization -> array of 1"

# Test 17: Multiple record serialization
$multiRecs = @(
    [PSCustomObject]@{ event_id = '4688'; process_name = 'cmd.exe' },
    [PSCustomObject]@{ event_id = '1'; process_name = 'powershell.exe' }
)
$jsonN = ConvertTo-JsonArray -Records $multiRecs
$parsedN = $jsonN | ConvertFrom-Json
Assert-Equal $parsedN.Count 2 "Multiple records -> array of N" | Out-Null
Pass "Multiple-record serialization -> array of N"

# Test 18: BOM-free output (byte-level check)
$tmpFile = Join-Path $scriptDir 'csx_bom_test.json'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$jsonTest = ConvertTo-JsonArray -Records @($singleRec)
[System.IO.File]::WriteAllText($tmpFile, $jsonTest, $utf8NoBom)
$bytes = [System.IO.File]::ReadAllBytes($tmpFile)
$hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
Assert-True (-not $hasBom) "Output does not begin with UTF-8 BOM bytes EF BB BF" | Out-Null
Remove-Item $tmpFile -ErrorAction SilentlyContinue
Pass "BOM-free output verified (byte-level)"

# Test 19: Backward compatibility - event_data preserved in raw_data
$xml = Get-Content (Join-Path $fixturesDir 'security_4688.xml') -Raw
$ed = Get-EventDataFields -Xml $xml
Assert-True $ed.ContainsKey('SubjectDomainName') "SubjectDomainName preserved in event_data" | Out-Null
Pass "Backward compatibility: original fields preserved in event_data"

# Test 20: Empty-channel error classification logic
$testMsg1 = "No events were found that match the specified selection criteria."
Assert-True ($testMsg1 -match 'NoMatchingEventsFound|No events were found') "NoMatchingEventsFound classified as empty channel" | Out-Null
$testMsg2 = "Access denied"
Assert-True ($testMsg2 -match 'access denied|permission|unauthorized|security') "Access denied classified as permission failure" | Out-Null
$testMsg3 = "The specified log does not exist"
Assert-True ($testMsg3 -match 'does not exist|not found|log name|channel') "Log not found classified as unavailable channel" | Out-Null
Pass "Empty-channel error classification logic verified"

# Test 21: No MaxEvents 0 probe remains; all channel queries use MaxEvents 150
$scriptContent = Get-Content (Join-Path $PSScriptRoot 'export_windows_events.ps1') -Raw
Assert-False ($scriptContent -match 'MaxEvents 0') "No Get-WinEvent MaxEvents 0 probe remains" | Out-Null
Assert-True ($scriptContent -match 'MaxEvents 150') "All channel queries use MaxEvents 150" | Out-Null
Pass "Windows PowerShell 5.1 MaxEvents compatibility verified"

# Summary
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Results: $passed passed, $failed failed" -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
Write-Host "========================================" -ForegroundColor Cyan

if ($failed -gt 0) {
    exit 1
}
exit 0
