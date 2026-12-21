param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-zA-Z0-9_-]{1,40}$')]
    [string]$Label,
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDirectory) {
    throw 'Output directory already exists. Choose a new directory.'
}
$channel = 'Microsoft-Windows-Sysmon/Operational'
$eventId = 1
try {
    $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
    if (-not $log.IsEnabled) { throw 'Sysmon channel is disabled' }
}
catch {
    $channel = 'Security'
    $eventId = 4688
    $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
    if (-not $log.IsEnabled) { throw 'Security channel is disabled' }
}

$runId = [Guid]::NewGuid().ToString('N')
$start = (Get-Date).ToUniversalTime().AddSeconds(-1)
$positive = "TOTENKAHN_STAGE2_${Label}_${runId}_POSITIVE"
$negative = "TOTENKAHN_STAGE2_${Label}_${runId}_NEGATIVE"
& $env:ComSpec /d /c "echo $positive"
if ($LASTEXITCODE -ne 0) { throw 'Positive marker command failed' }
& $env:ComSpec /d /c "echo $negative"
if ($LASTEXITCODE -ne 0) { throw 'Negative marker command failed' }
Start-Sleep -Seconds 5
$end = (Get-Date).ToUniversalTime()
$startText = $start.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
$endText = $end.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
$query = "*[System[(EventID=$eventId) and TimeCreated[@SystemTime >= '$startText' and @SystemTime <= '$endText']]]"
try {
    $events = @(Get-WinEvent -LogName $channel -FilterXPath $query -ErrorAction Stop)
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    throw "No $channel event $eventId in the marker interval. Check process creation auditing and CommandLine collection before retrying."
}
if ($events.Count -eq 0) { throw 'No process events were collected. Do not claim successful live acceptance.' }
$computers = @($events | Select-Object -ExpandProperty MachineName -Unique)
if ($computers.Count -ne 1 -or [string]::IsNullOrWhiteSpace($computers[0])) {
    throw 'Unexpected host identity in the local export; retain and inspect diagnostics.'
}
$utf8 = New-Object Text.UTF8Encoding($false)
$folder = New-Item -ItemType Directory -Path "$OutputDirectory.partial-$runId" -ErrorAction Stop
Write-Host "Pending evidence (retained on failure): $($folder.FullName)"
$xmlPath = Join-Path $folder.FullName ($Label + '.xml')
$writer = New-Object IO.StreamWriter($xmlPath, $false, $utf8)
$positiveSeen = $false
$negativeSeen = $false
try {
    $writer.WriteLine('<Events>')
    foreach ($event in $events) {
        $xml = $event.ToXml()
        $writer.WriteLine($xml)
        $positiveSeen = $positiveSeen -or $xml.Contains($positive)
        $negativeSeen = $negativeSeen -or $xml.Contains($negative)
    }
    $writer.WriteLine('</Events>')
}
finally {
    $writer.Dispose()
}
$machineId = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
$hostDeclaration = @{
    id = $Label
    selectors = @(@{
        attachment = $Label
        fields = @{ host = [string]$computers[0] }
        evidence = "Local event Computer field; operator label $Label; MachineGuid $machineId. Review cloned or renamed hosts."
    })
}
$collection = @{
    attachment = $Label
    source = "$machineId/$channel"
    query = $query
    start = $startText
    end = $endText
    expected_hosts = @($Label)
    export_complete = $true
    reported_total = $events.Count
    record_limit = $null
    errors = @()
}
$result = @{
    schema_version = 1
    status = $(if ($positiveSeen -and $negativeSeen) { 'collected' } else { 'needs_verification' })
    label = $Label
    host = $hostDeclaration
    collection = $collection
    marker_positive = $positive
    marker_negative = $negative
    marker_positive_observed = $positiveSeen
    marker_negative_observed = $negativeSeen
    file = [IO.Path]::GetFileName($xmlPath)
    sha256 = (Get-FileHash -LiteralPath $xmlPath -Algorithm SHA256).Hash.ToLowerInvariant()
    clock = 'Not measured. No zero offset or synchronization claim is made.'
    scope = 'Local process telemetry export, not an EDR alert or a remote execution test'
}
[IO.File]::WriteAllText((Join-Path $folder.FullName 'collection.json'), ($result | ConvertTo-Json -Depth 12), $utf8)
if ($positiveSeen -and $negativeSeen) {
    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    [IO.Directory]::Move($folder.FullName, $destination)
    Write-Host "Evidence and collection.json: $destination"
} else {
    Write-Warning "Missing marker in $channel event $eventId. Check CommandLine availability. Partial evidence retained."
}
Write-Host "Positive marker observed: $positiveSeen; negative marker observed: $negativeSeen"
Write-Host 'No audit, antivirus, execution-policy or clock configuration was changed.'
if (-not $positiveSeen -or -not $negativeSeen) { exit 3 }
exit 0
