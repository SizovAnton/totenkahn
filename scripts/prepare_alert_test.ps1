[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$HostId,
    [Parameter(Mandatory = $true)][string]$RuleId,
    [string]$Space = 'default',
    [ValidateRange(60, 3600)][int]$WaitSeconds = 300,
    [Parameter(Mandatory = $true)][string]$OutputDir
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDir) { throw 'Output directory already exists. Choose a new run directory.' }
if ([string]::IsNullOrWhiteSpace($HostId) -or [string]::IsNullOrWhiteSpace($RuleId)) { throw 'Exact Elastic host.id and rule_id are required.' }
$null = New-Item -ItemType Directory -Path $OutputDir
$encoding = New-Object System.Text.UTF8Encoding($false)
function Save-Json([string]$Name, $Value) {
    $text = ConvertTo-Json -InputObject $Value -Depth 20
    [System.IO.File]::WriteAllText((Join-Path $OutputDir $Name), $text, $encoding)
}
$runId = [guid]::NewGuid().ToString()
$marker = 'TOTENKAHN_ALERT_' + $runId.Replace('-', '')
$started = [DateTimeOffset]::UtcNow
& "$env:SystemRoot\System32\cmd.exe" /d /c "echo $marker" | Out-File -LiteralPath (Join-Path $OutputDir 'action.stdout.txt') -Encoding utf8
$actionExit = $LASTEXITCODE
$finished = [DateTimeOffset]::UtcNow
$deadline = $finished.AddSeconds($WaitSeconds)
Save-Json 'run.json' ([ordered]@{
    schema_version = 1; run_id = $runId; marker = $marker; host_id = $HostId
    rule_id = $RuleId; space = $Space; action_start = $started.ToString('o')
    action_end = $finished.ToString('o'); observation_deadline = $deadline.ToString('o')
    collected_at = $finished.ToString('o'); action_succeeded = ($actionExit -eq 0)
    scope_reviewed = $false; rule_execution_reviewed = $false
})
Save-Json 'events-query.json' @{
    size = 1000; track_total_hits = $true; _source = $false; fields = @('*')
    query = @{ bool = @{ filter = @(
        @{ term = @{ 'host.id' = $HostId } },
        @{ term = @{ 'event.dataset' = 'endpoint.events.process' } },
        @{ match_phrase = @{ 'process.command_line' = $marker } },
        @{ range = @{ '@timestamp' = @{ gte = $started.ToString('o'); lte = $finished.ToString('o') } } }
    ) } }
}
Save-Json 'alerts-query.json' @{
    size = 1000; track_total_hits = $true; _source = $false; fields = @('*')
    query = @{ bool = @{ filter = @(
        @{ term = @{ 'kibana.alert.rule.rule_id' = $RuleId } },
        @{ term = @{ 'host.id' = $HostId } },
        @{ range = @{ '@timestamp' = @{ gte = $started.ToString('o'); lte = $deadline.ToString('o') } } }
    ) } }
}
Write-Host "Marker: $marker"
Write-Host "Observation deadline (UTC): $($deadline.ToString('o'))"
Write-Host 'Read the live acceptance guide before setting review declarations. No rule or protection settings were changed.'
if ($actionExit -ne 0) { throw "Controlled echo action failed: $actionExit" }
