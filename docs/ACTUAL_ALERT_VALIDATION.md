# Actual Elastic alert validation

Stage 5 adds a bounded evidence check: **reviewed action → unique marker process event → exact source reference → actual Elastic Security query-rule alert**. A process event alone does not establish an alert. An alert does not establish endpoint prevention, compromise or general detection effectiveness.

## Commands

```powershell
.\totenkahn.exe alert verify --contract C:\TotenkahnServer\alert-stage5\run.json --events C:\TotenkahnServer\alert-stage5\events.json --alerts C:\TotenkahnServer\alert-stage5\alerts.json --output-dir C:\TotenkahnServer\alert-stage5\review
.\totenkahn.exe self-test alerts --output-dir C:\TotenkahnServer\alert-contract-controls
```

The first command reads three saved JSON files without executing endpoint actions or contacting Elastic. The second runs twelve synthetic positive/negative controls. They do not certify live readiness. Use `--json` for automation; normal output is readable. JSON and HTML reports preserve separate status, outcome, explanations, checks and source references. Original bytes are copied into a new report directory and hashed. Existing reports are never overwritten.

## Supported contract

`elastic-query-alert-v1` targets Elastic 8.x custom-query rules and `endpoint.events.process` events. Threshold, EQL sequences, new-terms, machine-learning, indicator-match, suppressed/aggregated alerts and other vendors need separate acceptance; do not infer their support from a matching timestamp.

Inputs are original Elasticsearch search responses with `hits.hits`, exact `hits.total`, timeout and shard metadata. Discover selections alone are insufficient to establish selection completeness. Documents can use `fields` (preferred) or `_source`; only singleton scalar arrays are unwrapped. Source references include `_index` and `_id`. Flattened multi-valued ancestor arrays are never zipped: ordering cannot establish object relationships. An explicit grouped ancestor object or a single unambiguous index/ID pair is required.

An event must have the exact `host.id`, a standalone unique command-line marker, the expected dataset and a timestamp within the declared action window. Exactly one qualifying source event is required. An alert must have the reviewed `kibana.alert.rule.rule_id`, type `query`, kind `signal`, same host, expected space, original event time and an ancestor reference to that exact source document. The alert timestamp must be inside the declared observation window. Every comparison is retained in the report, including rejected candidates.

| Outcome | Meaning / exit code |
|---|---|
| `alert_confirmed` | A qualifying source-linked alert exists; exit 0. Partial coverage is still reported as `passed_with_warnings` |
| `alert_not_found_in_selection` | No qualifying alert after the declared deadline in a complete reviewed selection; exit 2. Not a claim that Elastic never alerted |
| `insufficient_data` | Missing/ambiguous telemetry, permission error, unfinished wait, missing execution review or incomplete response; exit 3 |
| `not_evaluated` | Invalid input/contract, I/O failure or interruption; exit 2 or 130 |

Action success, query scope/permissions, clock alignment and rule execution review are operator declarations, not authenticated facts. Review the query bodies and rule execution history before setting the review flags. A copied API response cannot independently prove which request, credentials or backend produced it. Hashes establish local snapshot integrity only.

Limits: 32 MiB per input, 10,000 hits per response, maximum 24-hour observation window. Cross-cluster and partial asynchronous search cannot establish a negative result. Pagination is not synthesized; narrow to one run and preserve exact totals. Duplicate source identities remain visible. Missing indices, timeout, shard failures and truncation must not become a negative detection verdict.

## Live acceptance on Elastic 8.17.4

Run this only after rebuilding the development branch. Keep the existing accepted release. No new GitHub secret or antivirus exclusion is needed for this procedure. The commands below run on the Windows host already enrolled in Elastic Defend; the queries run in **Kibana → Dev Tools → Console**, not PowerShell.

### 1. Identify the host and prepare one dedicated rule

In Discover, open a recent process event from the test host. Copy its exact `host.id` and confirm `event.dataset` is `endpoint.events.process`. Confirm the host UTC clock is correct; this stage does not correct time drift.

In Security → Rules, create a **Custom query** rule named `Totenkahn stage 5 marker`. Use index pattern `logs-endpoint.events.process-*`, KQL, and this query:

```text
host.id: "YOUR_EXACT_HOST_ID" and process.command_line: *TOTENKAHN_ALERT_*
```

Replace `YOUR_EXACT_HOST_ID` before saving. Choose a one-minute schedule, one-minute additional look-back and low severity. Do not configure alert suppression or building-block behavior. Enable the rule. Export the rule from the Rules page and record its `rule_id` (not its name or saved-object UUID). Keep that export with the run evidence. Wait for a successful execution before generating the action. If the rule cannot run, preserve its execution error rather than declaring a detection failure.

### 2. Generate a harmless unique action and query files

Copy `scripts/prepare_alert_test.ps1` from the source package to `C:\TotenkahnServer\prepare_alert_test.ps1`. In PowerShell, set the two reviewed values once, then run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
$hostId = Read-Host 'Exact host.id from the process event'
$ruleId = Read-Host 'Exact rule_id from the exported dedicated rule'
& C:\TotenkahnServer\prepare_alert_test.ps1 -HostId $hostId -RuleId $ruleId -OutputDir C:\TotenkahnServer\alert-stage5
```

The script executes only `cmd.exe /d /c echo` with a fresh UUID marker, records its outcome and produces `run.json`, `events-query.json`, `alerts-query.json` and action output. It does not create rules, alter auditing, change protection or install dependencies. Choose another output directory for another run. Its default observation deadline is five minutes after the action.

### 3. Retrieve actual events and alerts

After the displayed deadline, use the generated JSON bodies in Kibana Console:

```text
POST logs-endpoint.events.process-*/_search
<contents of events-query.json>

POST .alerts-security.alerts-default/_search
<contents of alerts-query.json>
```

The angle-bracket lines describe where to paste JSON; they are not executable syntax. For another Kibana space, use its alias and pass `-Space` to the preparation script. Copy each complete response, including `hits`, `timed_out` and `_shards`, to `events.json` and `alerts.json` in `C:\TotenkahnServer\alert-stage5`. Do not copy only selected documents, strip metadata or overwrite a failed capture. Keep query files alongside responses.

Expected: one marker process event and at least one source-linked alert. If there are multiple process candidates, inspect them; do not silently select the first. If access is denied, preserve the error response. If no alert exists, inspect the rule execution history for the complete observation interval (schedule, failures, gaps and ingestion delay). Save its export or screenshots. Missing permissions or rule execution failures require investigation, not a negative result.

### 4. Review the capture declarations

After saving both responses, update only the capture timestamp initially:

```powershell
$runPath = 'C:\TotenkahnServer\alert-stage5\run.json'
$run = Get-Content -LiteralPath $runPath -Raw | ConvertFrom-Json
$run.collected_at = [DateTimeOffset]::UtcNow.ToString('o')
$run | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $runPath -Encoding UTF8
```

Only after confirming that both queries cover the exact run, access is adequate and the rule successfully executed over its observation window, record that review:

```powershell
$run.scope_reviewed = $true
$run.rule_execution_reviewed = $true
$run | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $runPath -Encoding UTF8
```

Leave a flag false if its condition is not established. Do not turn flags on just to obtain PASS.

### 5. Verify, inspect and return evidence

From the rebuilt release directory, run the `alert verify` command above, then:

```powershell
Invoke-Item C:\TotenkahnServer\alert-stage5\review\report.html
Compress-Archive -LiteralPath C:\TotenkahnServer\alert-stage5 -DestinationPath C:\TotenkahnServer\alert-stage5-results.zip
```

Send that archive with the saved rule export/execution evidence, plus the synthetic `self-test alerts` report. Do not include API keys, passwords or authorization headers. An `alert_confirmed` result with exact source links closes the positive live check for this dedicated rule. To exercise a live negative control, repeat in a new directory with the dedicated rule disabled **before** the harmless action, preserve that declaration, and keep `rule_execution_reviewed=false`; the expected outcome is incomplete verification, not a valid detection failure. The synthetic controls cover a complete negative selection and deliberately unrelated alerts without changing real evidence.

Disable or delete only the dedicated test rule when acceptance is finished. Existing alerts and endpoint evidence need not be deleted.

## Official references

- [Elastic 8.17 alert schema](https://www.elastic.co/guide/en/security/8.17/alert-schema.html): `fields`, source ancestry and stable rule identity.
- [Elastic 8.17 alert index aliases](https://www.elastic.co/guide/en/security/8.17/query-alert-indices.html): query the space alias, not hidden index mappings.

Local controls, Windows executable acceptance and actual Elastic-rule acceptance are separate evidence. Stage 5 implementation does not close pending live acceptance or certify Splunk.
