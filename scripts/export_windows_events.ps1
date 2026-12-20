# CyberSentinel-X Windows Event Collector
# Exports a normalized dataset from common Windows logs.
# Run from PowerShell: .\export_windows_events.ps1
#
# Functions are defined at module level so they can be dot-sourced for testing:
#   . .\export_windows_events.ps1
#   $fields = Get-EventDataFields -Xml $xml

param(
    [string]$OutputPath = ''
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Function: Get-EventDataFields
# ---------------------------------------------------------------------------
function Get-EventDataFields {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Xml
    )

    $doc = New-Object System.Xml.XmlDocument
    try {
        $doc.LoadXml($Xml)
    } catch {
        throw "Malformed XML: $($_.Exception.Message)"
    }

    $eventData = @{}

    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    if ($doc.DocumentElement.NamespaceURI) {
        $ns.AddNamespace('ns', $doc.DocumentElement.NamespaceURI)
        $dataNodes = $doc.SelectNodes('//ns:Data', $ns)
    } else {
        $dataNodes = $doc.SelectNodes('//Data')
    }

    if ($dataNodes) {
        foreach ($node in $dataNodes) {
            $nameAttr = $node.Attributes['Name']
            if ($nameAttr -and $nameAttr.Value) {
                $eventData[$nameAttr.Value] = $node.InnerText
            }
        }
    }

    return $eventData
}

# ---------------------------------------------------------------------------
# Function: Map-EventFields
# ---------------------------------------------------------------------------
function Map-EventFields {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$EventData,

        [Parameter(Mandatory = $true)]
        [string]$EventId,

        [string]$Provider = '',

        [string]$Channel = ''
    )

    $result = @{
        process_name     = ''
        command_line     = ''
        parent_process   = ''
        registry_path    = ''
        destination_ip   = ''
        destination_port = ''
        user_name        = ''
        process_id       = ''
        logon_id         = ''
    }

    $isSysmon     = ($Provider -eq 'Microsoft-Windows-Sysmon' -and $Channel -eq 'Microsoft-Windows-Sysmon/Operational')
    $isSecurity   = ($Provider -eq 'Microsoft-Windows-Security-Auditing' -and $Channel -eq 'Security')
    $isPowerShell = ($Provider -eq 'Microsoft-Windows-PowerShell' -and $Channel -eq 'Microsoft-Windows-PowerShell/Operational')

    switch ($EventId) {
        '4688' {
            if ($isSecurity) {
                if ($EventData.ContainsKey('NewProcessName'))    { $result.process_name   = $EventData['NewProcessName'] }
                if ($EventData.ContainsKey('CommandLine'))        { $result.command_line   = $EventData['CommandLine'] }
                if ($EventData.ContainsKey('ParentProcessName'))  { $result.parent_process = $EventData['ParentProcessName'] }
                if ($EventData.ContainsKey('SubjectUserName') -and -not [string]::IsNullOrEmpty($EventData['SubjectUserName'])) { $result.user_name = $EventData['SubjectUserName'] }
                elseif ($EventData.ContainsKey('SubjectUserSid')) { $result.user_name = $EventData['SubjectUserSid'] }
                if ($EventData.ContainsKey('NewProcessId'))       { $result.process_id     = $EventData['NewProcessId'] }
                if ($EventData.ContainsKey('SubjectLogonId'))     { $result.logon_id       = $EventData['SubjectLogonId'] }
            }
        }
        '1' {
            if ($isSysmon) {
                if ($EventData.ContainsKey('Image'))          { $result.process_name   = $EventData['Image'] }
                if ($EventData.ContainsKey('CommandLine'))    { $result.command_line   = $EventData['CommandLine'] }
                if ($EventData.ContainsKey('ParentImage'))    { $result.parent_process = $EventData['ParentImage'] }
                if ($EventData.ContainsKey('User'))           { $result.user_name      = $EventData['User'] }
                if ($EventData.ContainsKey('ProcessId'))      { $result.process_id     = $EventData['ProcessId'] }
            }
        }
        '3' {
            if ($isSysmon) {
                if ($EventData.ContainsKey('Image'))           { $result.process_name    = $EventData['Image'] }
                if ($EventData.ContainsKey('DestinationIp'))   { $result.destination_ip  = $EventData['DestinationIp'] }
                if ($EventData.ContainsKey('DestinationPort')) { $result.destination_port = $EventData['DestinationPort'] }
                if ($EventData.ContainsKey('User'))            { $result.user_name       = $EventData['User'] }
                if ($EventData.ContainsKey('ProcessId'))       { $result.process_id      = $EventData['ProcessId'] }
            }
        }
        { $_ -in '12', '13', '14' } {
            if ($isSysmon) {
                if ($EventData.ContainsKey('TargetObject'))   { $result.registry_path = $EventData['TargetObject'] }
                if ($EventData.ContainsKey('RegistryPath'))    { $result.registry_path = $EventData['RegistryPath'] }
                if ($EventData.ContainsKey('User'))            { $result.user_name      = $EventData['User'] }
            }
        }
        '4104' {
            if ($isPowerShell) {
                if ($EventData.ContainsKey('User'))         { $result.user_name    = $EventData['User'] }
                # ScriptBlockText intentionally NOT mapped to command_line
                # command_line left empty for standard 4104 events
            }
        }
    }

    return $result
}

# ---------------------------------------------------------------------------
# Function: ConvertTo-JsonArray
# ---------------------------------------------------------------------------
function ConvertTo-JsonArray {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [array]$Records = @()
    )

    if ($null -eq $Records -or $Records.Count -eq 0) {
        return '[]'
    }

    return (ConvertTo-Json -InputObject @($Records) -Depth 10)
}

# ---------------------------------------------------------------------------
# Function: Build-EventRecord
# ---------------------------------------------------------------------------
function Build-EventRecord {
    param(
        [Parameter(Mandatory = $true)]
        [object]$WinEvent,

        [Parameter(Mandatory = $true)]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [hashtable]$EventData,

        [Parameter(Mandatory = $true)]
        [hashtable]$MappedFields
    )

    $record = [PSCustomObject]@{
        event_id        = [string]$WinEvent.Id
        timestamp       = $WinEvent.TimeCreated.ToUniversalTime().ToString('o')
        source          = [string]$WinEvent.ProviderName
        event_type      = [string]$WinEvent.LevelDisplayName
        computer        = [string]$WinEvent.MachineName
        user_name       = [string]$MappedFields.user_name
        process_name    = [string]$MappedFields.process_name
        command_line    = [string]$MappedFields.command_line
        parent_process  = [string]$MappedFields.parent_process
        registry_path   = [string]$MappedFields.registry_path
        destination_ip  = [string]$MappedFields.destination_ip
        destination_port = [string]$MappedFields.destination_port
        process_id      = [string]$MappedFields.process_id
        logon_id        = [string]$MappedFields.logon_id
        severity        = [string]$WinEvent.LevelDisplayName
        provider        = [string]$WinEvent.ProviderName
        channel         = [string]$Channel
        event_id_raw    = [string]$WinEvent.Id
        record_id       = [string]$WinEvent.RecordId
        raw_data        = @{
            message     = [string]$WinEvent.Message
            record_id   = [string]$WinEvent.RecordId
            event_data  = $EventData
        }
    }

    return $record
}

# ===========================================================================
# MAIN EXECUTION (skipped when dot-sourced for testing)
# ===========================================================================
if ($MyInvocation.InvocationName -ne '.') {

    $root = Split-Path -Parent $PSScriptRoot
    $out  = if ($OutputPath) { $OutputPath } else { Join-Path $root 'backend\data\windows_events.json' }
    $outParent = Split-Path -Parent $out
    if (-not (Test-Path -LiteralPath $outParent)) { New-Item -ItemType Directory -Path $outParent -Force | Out-Null }

    $channels = @(
        'Security',
        'System',
        'Windows PowerShell',
        'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Sysmon/Operational'
    )

    $records             = @()
    $channelCounts       = @{}
    $unavailableChannels = @{}
    $permissionFailures  = @()
    $parseFailures       = @()
    $emptyChannels       = @()
    $failedChannels      = 0

    foreach ($channel in $channels) {
        try {
            $events = @(Get-WinEvent -LogName $channel -MaxEvents 150 -ErrorAction Stop)
        } catch {
            $msg = $_.Exception.Message
            if ($msg -match 'NoMatchingEventsFound|No events were found') {
                $emptyChannels += $channel
            } elseif ($msg -match 'access denied|permission|unauthorized|security') {
                $permissionFailures += "$channel : $msg"
            } elseif ($msg -match 'does not exist|not found|log name|channel') {
                $unavailableChannels[$channel] = $msg
            } else {
                $unavailableChannels[$channel] = $msg
            }
            $channelCounts[$channel] = 0
            $failedChannels++
            continue
        }

        if ($events.Count -eq 0) {
            $emptyChannels += $channel
            $channelCounts[$channel] = 0
            continue
        }

        $successCount = 0
        foreach ($evt in $events) {
            try {
                $xml       = $evt.ToXml()
                $eventData = Get-EventDataFields -Xml $xml
                $mapped    = Map-EventFields -EventData $eventData -EventId ([string]$evt.Id) -Provider ([string]$evt.ProviderName) -Channel $channel
                $record    = Build-EventRecord -WinEvent $evt -Channel $channel -EventData $eventData -MappedFields $mapped
                $records  += $record
                $successCount++
            } catch {
                $parseFailures += "$channel/$($evt.Id): $($_.Exception.Message)"
            }
        }
        $channelCounts[$channel] = $successCount
    }

    if ($failedChannels -eq $channels.Count) {
        Write-Host "COLLECTION FAILURE: All channels failed unexpectedly. No records collected."
        Write-Host ""
        Write-Host "Permission/availability warnings:"
        foreach ($pf in $permissionFailures) {
            Write-Host "  - $pf"
        }
        Write-Host ""
        Write-Host "Unavailable channels:"
        foreach ($uc in $unavailableChannels.Keys) {
            Write-Host "  $uc : $($unavailableChannels[$uc])"
        }
        exit 1
    }

    $jsonOutput = ConvertTo-JsonArray -Records $records
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($out, $jsonOutput, $utf8NoBom)

    $totalRecords = $records.Count
    Write-Host "Exported $totalRecords records to $out"
    Write-Host ""
    Write-Host "Channel counts:"
    foreach ($ch in $channels) {
        $cnt = if ($channelCounts.ContainsKey($ch)) { $channelCounts[$ch] } else { 0 }
        Write-Host "  $ch : $cnt events"
    }
    Write-Host ""
    if ($emptyChannels.Count -gt 0) {
        Write-Host "Channels with no matching events:"
        foreach ($ec in $emptyChannels) {
            Write-Host "  - $ec"
        }
        Write-Host ""
    }
    if ($unavailableChannels.Count -gt 0) {
        Write-Host "Unavailable channels:"
        foreach ($uc in $unavailableChannels.Keys) {
            Write-Host "  $uc : $($unavailableChannels[$uc])"
        }
        Write-Host ""
    }
    if ($permissionFailures.Count -gt 0) {
        Write-Host "Permission/availability warnings:"
        foreach ($pf in $permissionFailures) {
            Write-Host "  - $pf"
        }
        Write-Host ""
    }
    if ($parseFailures.Count -gt 0) {
        Write-Host "Event parsing failures:"
        foreach ($pf in $parseFailures) {
            Write-Host "  - $pf"
        }
        Write-Host ""
    }
    Write-Host "NOTE: Export is bounded to 150 events per channel and does not represent entire event history."
}
