# Real two-host evidence acceptance

This test is deferred until the engineer is ready to use the new Windows candidate. It needs two distinct Windows machines with existing process telemetry. It does not need Elastic or Splunk access and does not test an EDR alert. The packaged collector executes two harmless `cmd.exe /c echo` markers and exports local process events. It does not install Sysmon or modify audit, antivirus, clock or execution-policy settings.

Use the reviewed collection kit on each host, extracted into `C:\TotenkahnStage2Kit`. The kit contains the collector, not Totenkahn executables. The optional analysis steps require the new complete candidate. The collector chooses an already enabled Sysmon Operational channel (event 1), otherwise Security (event 4688). Reading Security normally requires elevation. If process auditing or command-line collection is absent, retain the diagnostics; do not treat absent markers as successful collection. No automatic policy preparation is part of this test.

## 1. Collect on machine A

Open an elevated Windows PowerShell in the candidate directory. If allowed by your lab policy, set the current-process script policy, then run:

```powershell
Set-Location 'C:\TotenkahnStage2Kit'
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
.\scripts\collect_multihost_evidence.ps1 -Label host-a -OutputDirectory 'C:\TotenkahnEvidence\stage2-host-a'
```

Expected: both markers observed, exit 0, `host-a.xml` and `collection.json`. Exit 3 means at least one marker is unconfirmed; preserve the files and report that result. An error before metadata creation is a collection failure, not an empty successful export. Do not retry into the same output directory.

```powershell
Get-Content -LiteralPath 'C:\TotenkahnEvidence\stage2-host-a\collection.json' -Raw
Compress-Archive -LiteralPath 'C:\TotenkahnEvidence\stage2-host-a' -DestinationPath 'C:\TotenkahnEvidence\stage2-host-a.zip'
```

## 2. Collect on machine B

Use the same candidate and a different operator label on the second physical or virtual machine:

```powershell
Set-Location 'C:\TotenkahnStage2Kit'
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
.\scripts\collect_multihost_evidence.ps1 -Label host-b -OutputDirectory 'C:\TotenkahnEvidence\stage2-host-b'
Get-Content -LiteralPath 'C:\TotenkahnEvidence\stage2-host-b\collection.json' -Raw
Compress-Archive -LiteralPath 'C:\TotenkahnEvidence\stage2-host-b' -DestinationPath 'C:\TotenkahnEvidence\stage2-host-b.zip'
```

It is not a two-host test if both labels were collected on the same machine. The metadata includes the observed Computer field and local MachineGuid for operator review. It contains no API key or password, but event commands and host identities may be sensitive; use approved lab data and transfer channels.

**For the first review, send exactly:** `stage2-host-a.zip`, `stage2-host-b.zip`, the collector exit/result from each machine, and each Windows version. If a collector fails, send its error text and whichever output files exist. Do not substitute synthetic fixtures or hand-edit XML to obtain passing counts.

## 3. Optional: import and assess on the analysis server

These steps are for the new build only. Transfer the two ZIPs to `C:\TotenkahnEvidence`. Extract into a new review directory:

```powershell
$ErrorActionPreference = 'Stop'
Expand-Archive -LiteralPath 'C:\TotenkahnEvidence\stage2-host-a.zip' -DestinationPath 'C:\TotenkahnEvidence\stage2-review'
Expand-Archive -LiteralPath 'C:\TotenkahnEvidence\stage2-host-b.zip' -DestinationPath 'C:\TotenkahnEvidence\stage2-review'
Set-Location 'C:\TotenkahnServer\candidate-v011'
$a = Get-Content -LiteralPath 'C:\TotenkahnEvidence\stage2-review\stage2-host-a\collection.json' -Raw | ConvertFrom-Json
$b = Get-Content -LiteralPath 'C:\TotenkahnEvidence\stage2-review\stage2-host-b\collection.json' -Raw | ConvertFrom-Json
if ($a.label -ne 'host-a' -or $b.label -ne 'host-b') { throw 'Unexpected host labels' }
if ((Get-FileHash -LiteralPath 'C:\TotenkahnEvidence\stage2-review\stage2-host-a\host-a.xml' -Algorithm SHA256).Hash -ine $a.sha256) { throw 'Host A checksum mismatch' }
if ((Get-FileHash -LiteralPath 'C:\TotenkahnEvidence\stage2-review\stage2-host-b\host-b.xml' -Algorithm SHA256).Hash -ine $b.sha256) { throw 'Host B checksum mismatch' }
$contract = @{
    schema_version = 1
    author = 'Engineer'
    required_fields = @('host', 'timestamp', 'command_line')
    hosts = @($a.host, $b.host)
    collections = @($a.collection, $b.collection)
}
$utf8 = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText('C:\TotenkahnEvidence\stage2-review\collection.json', ($contract | ConvertTo-Json -Depth 20), $utf8)
```

Review the inventory and declarations before continuing. In particular, both labels must refer to the intended distinct machines. Do not add a zero clock offset: the collector does not measure it.

```powershell
.\totenkahn.exe dump import 'C:\TotenkahnEvidence\stage2-review\stage2-host-a\host-a.xml' --name stage2-host-a
if ($LASTEXITCODE -ne 0) { throw 'Inspect host A import before continuing' }
.\totenkahn.exe dump import 'C:\TotenkahnEvidence\stage2-review\stage2-host-b\host-b.xml' --name stage2-host-b
if ($LASTEXITCODE -ne 0) { throw 'Inspect host B import before continuing' }
.\totenkahn.exe case create --name stage2-real --title 'Real two-host evidence acceptance'
if ($LASTEXITCODE -ne 0) { throw 'Case creation failed' }
.\totenkahn.exe case add stage2-real --dataset stage2-host-a --label host-a
if ($LASTEXITCODE -ne 0) { throw 'Host A attachment failed' }
.\totenkahn.exe case add stage2-real --dataset stage2-host-b --label host-b
if ($LASTEXITCODE -ne 0) { throw 'Host B attachment failed' }
.\totenkahn.exe case verify stage2-real
if ($LASTEXITCODE -ne 0) { throw 'Case integrity failed' }
.\totenkahn.exe case assess stage2-real --contract 'C:\TotenkahnEvidence\stage2-review\collection.json' --output-dir 'C:\TotenkahnEvidence\stage2-review\assessment'
if ($LASTEXITCODE -notin @(0,3)) { throw 'Assessment failed; retain diagnostics' }
Invoke-Item 'C:\TotenkahnEvidence\stage2-review\assessment\report.html'
```

Expected: both hosts resolved, source references present, original records retained, no automatic PID merge. Unknown clock bounds must remain explicit and normally produce `needs_verification` (exit 3). If Security did not record command lines, required-field issues must also be shown. These are honest limitations, not reasons to fabricate measurements. Equal source IDs or unexpected duplicate candidates require review.

## 4. Preserve the final review package

```powershell
.\totenkahn.exe case export stage2-real --output 'C:\TotenkahnEvidence\stage2-review\case.zip'
if ($LASTEXITCODE -ne 0) { throw 'Case export failed' }
Compress-Archive -LiteralPath 'C:\TotenkahnEvidence\stage2-review' -DestinationPath 'C:\TotenkahnEvidence\stage2-review.zip'
```

Send `stage2-review.zip` if you performed the optional import/assessment. It contains source exports, declarations, assessment reports and the case snapshot. The six synthetic controls from `self-test multihost` separately verify duplicate/missing/ambiguous negative cases; the real packet confirms normalization and identity on actual hosts. Actual clock synchronization and full capture completeness cannot be certified from these files alone.
