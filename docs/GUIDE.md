# Totenkahn user guide

[Overview](../README.md) · [Installation](INSTALLATION.md) · [Configuration](CONFIGURATION.md) · [User guide](GUIDE.md)

- [Command conventions and result meanings](#command-conventions-and-result-meanings)
- [1. Automated tests](#1-automated-tests)
- [2. Manual tests](#2-manual-tests)
  - [Background collection and terminal controls](#background-collection-and-terminal-controls)
- [3. Saved-session replay](#3-saved-session-replay)
- [4. Importing external evidence](#4-importing-external-evidence)
- [5. Browsing and searching events](#5-browsing-and-searching-events)
- [6. Saved evidence selections](#6-saved-evidence-selections)
- [7. Sigma analysis of imported data](#7-sigma-analysis-of-imported-data)
- [8. Evidence cases](#8-evidence-cases)
- [9. Combined timeline](#9-combined-timeline)
- [10. Threat Hunting](#10-threat-hunting)
- [11. Reviewed findings](#11-reviewed-findings)
- [12. Rule regression](#12-rule-regression)
- [13. Export findings as a regression bundle](#13-export-findings-as-a-regression-bundle)
- [14. Detection CI](#14-detection-ci)
- [15. Normalization profiles](#15-normalization-profiles)
- [16. Data quality and sufficiency](#16-data-quality-and-sufficiency)
- [17. Provenance and integrity](#17-provenance-and-integrity)
- [18. Explaining Sigma decisions](#18-explaining-sigma-decisions)
- [19. Process correlation and test context](#19-process-correlation-and-test-context)
- [20. Reports and presentation](#20-reports-and-presentation)
- [21. Dataset recovery](#21-dataset-recovery)
- [22. Dependency management](#22-dependency-management)
- [23. Telemetry readiness](#23-telemetry-readiness)
- [24. Controlled removal](#24-controlled-removal)
- [25. Diagnostics and self-tests](#25-diagnostics-and-self-tests)
  - [Error reports and troubleshooting](#error-reports-and-troubleshooting)
- [26. Saved report locations](#26-saved-report-locations)
- [27. CI/CD: versioned rule gates](#27-cicd-versioned-rule-gates)
- [28. Controlled delivery, activation and rollback](#28-controlled-delivery-activation-and-rollback)
- [29. Release history and development checks](#29-release-history-and-development-checks)
- [30. Multi-host evidence assessment](#30-multi-host-evidence-assessment)
  - [Remote executors and campaigns](#remote-executors-and-campaigns)
  - [Campaign control and troubleshooting](#campaign-control-and-troubleshooting)
- [31. Rule compatibility and semantic acceptance](#31-rule-compatibility-and-semantic-acceptance)
- [32. Event scenarios and correlation](#32-event-scenarios-and-correlation)
- [Actual Elastic alert validation](#actual-elastic-alert-validation)

## Command conventions and result meanings

Replace `<PLACEHOLDERS>` with actual values. Brackets in syntax descriptions denote optional arguments; do not type the brackets. Relative paths resolve from the terminal's current directory. Rule, context, contract and expectation files must exist before commands use them. New report directories must not already exist.

| Result | Meaning |
|---|---|
| `match` / `no_match` | Local rule or hypothesis decision for evaluated evidence |
| `insufficient_data` / `insufficient_scope` | Evidence cannot support a complete decision; not a confirmed no-match |
| `passed` / `failed` | An operation, check or explicit expectation passed or failed |
| `needs_verification` | Review is required; inspect reasons and evidence |
| `error` / `interrupted` | Processing did not finish normally; retain diagnostics |

Use the saved report as well as the process exit code. Most structured commands return 0 for successful completion, 2 for an error or failed check, 3 for review-needed results and 130 for interruption; blocked actions can return 1. Some specialized gates have their own documented rejection behavior. A successful export is not a successful detection test.

## 1. Automated tests

**Purpose:** execute one selected Atomic test, collect Windows telemetry and evaluate a Sigma rule.

**Syntax:** `auto --rule RULE --technique ID NUMBER [OPTIONS]`

```powershell
.\totenkahn.exe auto --rule 'C:\Rules\whoami.yaml' --technique T1033 8 --plan
.\totenkahn.exe auto --rule 'C:\Rules\whoami.yaml' --technique T1033 8 --input 'whoami_args=/all'
```

**Check:** prerequisite, execution, collection and detection results separately. The test number is the second value of `--technique`; use this form instead of a separate `--test-number`. Inputs override the selected definition's defaults; they are not required merely because another example used them.

| Option | Effect |
|---|---|
| `--plan` | Inspect readiness and the proposed action without executing changes |
| `--input NAME=VALUE` | Override a definition input; repeat for multiple inputs |
| `--timeout SECONDS` | Bound the Atomic execution time |
| `--prepare-prereqs` | Explicitly request the selected test's prerequisite installation |
| `--cleanup` | Request the definition's cleanup command; not a verified rollback |
| `-y`, `--yes` | Approve scenario confirmations for dependencies, telemetry and Atomic execution |
| `--approve-dependencies`, `--approve-telemetry`, `--approve-atomic` | Approve the corresponding phase separately |
| `--offline` | Require locally available verified resources |
| `--sysmon-archive PATH`, `--accept-sysmon-eula` | Supply the reviewed Sysmon package and explicitly accept its EULA |
| `--asset-file PATH`, `--asset-technique ID` | Include explicitly reviewed resources required by the selected definition |
| `-v`, `-vv`, `--show-correlation` | Expand preparation details and event correlation output |

`--yes` does not implicitly request prerequisite installation, cleanup or EULA acceptance. Prerequisite checks themselves can execute definition code. A clean process exit is not proof of detection, and cleanup can leave resources requiring manual review.

## 2. Manual tests

**Purpose:** collect telemetry while the engineer performs the action, without running Atomic.

**Syntax:** `manual --rule RULE [OPTIONS]`

```powershell
.\totenkahn.exe manual --rule 'C:\Rules\whoami.yaml' --plan
.\totenkahn.exe manual --rule 'C:\Rules\whoami.yaml' --test-context 'C:\Tests\whoami-context.json'
```

Wait for the collector-ready message, perform the reviewed action and finish collection as instructed. `--approve-telemetry` or `--yes` approves the relevant preparation. `--offline`, a reviewed Sysmon archive, EULA acceptance and `-v`/`-vv` work where applicable.

**Check:** requested and ready channels, collection interval, completion status and the evidence supporting the decision. Performing an action before readiness can put it outside the collected interval.

### Background collection and terminal controls

**Purpose** Keep collecting after the terminal closes and control the session from another terminal.

```powershell
.\totenkahn.exe manual --rule 'C:\Rules\whoami.yaml' --background --duration 3d
.\totenkahn.exe session list
.\totenkahn.exe session status <UUID>
.\totenkahn.exe session attach <UUID>
```

Wait for the running state. In the attached view, press `p` to pause, `r` to resume, `d` to detach or Enter to stop. Uppercase letters work too. Detaching leaves the session running. Duration counts active observation time.

From a new terminal, use the same account and data directory. Replace `<UUID>` with the ID from the list. Run each command when needed.

```powershell
.\totenkahn.exe session pause <UUID>
.\totenkahn.exe session resume <UUID>
.\totenkahn.exe session stop <UUID>
.\totenkahn.exe session report <UUID> --output 'C:\Reports\manual.json'
```

**Check** Confirm completion and inspect coverage, gaps and confirmed events. A match in a partial interval leaves the rest of the session unverified.

To monitor without taking over interactive controls, use `session watch`. To disconnect an attached terminal from another shell, use `session detach`. Both leave collection running.

```powershell
.\totenkahn.exe session watch <UUID>
.\totenkahn.exe session detach <UUID>
```

If the worker stops unexpectedly, inspect `session status` first. Use `session recover <UUID>` to start another interval or `session stop <UUID>` to close the interrupted observation. Recovery cannot reconstruct the missing interval.

## 3. Saved-session replay

**Purpose:** evaluate saved session evidence again, including with another rule version, without repeating the action.

**Syntax:** `test replay --rule RULE --session SESSION_DIRECTORY [OPTIONS]`

```powershell
.\totenkahn.exe test replay --rule 'C:\Rules\whoami.yaml' --session 'C:\Evidence\whoami-session' --show-correlation
.\totenkahn.exe test replay --rule 'C:\Rules\whoami-v2.yaml' --session 'C:\Evidence\whoami-session' --test-case 'C:\Tests\whoami-positive.json'
```

**Check:** the same session is used, required fields and channels are present, and expectations are explicit. `-v` and `-vv` expand diagnostics. Replay does not collect new events or prove that a deployed SIEM rule behaves identically.

## 4. Importing external evidence

**Purpose:** preserve the source, normalize fields with a recorded profile and build a searchable dataset.

**Syntax:** `dump import SOURCE [--profile PROFILE] [--name NAME | --output-dir NEW_DIRECTORY]`

```powershell
.\totenkahn.exe dump preview 'C:\Evidence\events.jsonl' --profile generic-v2 --limit 3
.\totenkahn.exe dump import 'C:\Evidence\events.jsonl' --profile generic-v2 --name workstation-events
.\totenkahn.exe dump import 'C:\Evidence\Security.evtx' --name security-events --timeout 900
.\totenkahn.exe dump import 'C:\Evidence\discover.json' --profile elastic-discover-v2 --name elastic-events
```

| Input | Profile or option |
|---|---|
| JSON / JSONL | `generic-v1`, `generic-v2` or a custom profile JSON |
| Windows Event XML / EVTX | Windows normalization; EVTX requires Windows event-log facilities |
| Splunk Security 4688 / Sysmon 1 | Use `splunk-windows-security-v1` for Security or `splunk-sysmon-v1` for Sysmon. [Check field mapping](CONFIGURATION.md#field-mapping) before import. |
| Splunk export | `splunk-v1`; raw Windows XML and raw JSON variants use `splunk-raw-windows-v1` and `splunk-raw-json-v1` |
| Discover documents with `fields` | `elastic-discover-v1` or `elastic-discover-v2`; singleton arrays are unwrapped with trace, ambiguous arrays remain unresolved |
| CSV / TSV | `--encoding`, `--delimiter`, `--null-value` explicitly control text and null interpretation |
| Supported text input in gzip | `--max-expanded-mib` bounds expansion; not a general archive extractor |
| Directory | Import supported files using the selected profile; separate datasets are preferable for different schemas |

```powershell
.\totenkahn.exe dump import 'C:\Evidence\events.csv' --profile generic-v1 --name csv-events --encoding utf-8-sig --delimiter ';' --null-value 'NULL'
.\totenkahn.exe dump import 'C:\Evidence\events.jsonl.gz' --profile generic-v1 --name compressed-events --max-expanded-mib 512
```

**Check:** read, accepted and rejected counts; source hashes; profile; warnings; and import completion. Preview does not create evidence or establish integrity. A valid exported file can still be truncated by the source system. The Discover profile expects document records with `fields`, not an arbitrary unprocessed API envelope.

For large sources, review [resource limits](CONFIGURATION.md#resource-limits) before import. The default engine is `auto`. Use `dump summary` for coverage and `dump verify` for integrity.

## 5. Browsing and searching events

**Purpose:** locate evidence without changing the source.

```powershell
.\totenkahn.exe dump list
.\totenkahn.exe dump summary workstation-events
.\totenkahn.exe dump search workstation-events --host 'HOST01' --text 'whoami.exe' --limit 50 --json
.\totenkahn.exe dump search workstation-events --start '2026-11-26T14:00:00Z' --end '2026-11-26T15:00:00Z'
.\totenkahn.exe dump show workstation-events --row 17
.\totenkahn.exe dump issues workstation-events --limit 50 --json
.\totenkahn.exe dump verify workstation-events
```

**Syntax details:** `dump search DATASET` accepts `--host`, `--event-type`, `--text`, time bounds, `--limit` and `--after`. Continue with the returned cursor, not an assumed page number. `dump show` takes a row ID in that dataset. `dump issues` is also paginated.

**Check:** the full record, source locator and mapping trace. A dataset name only works after it was imported into the configured data root; otherwise provide its actual directory.

## 6. Saved evidence selections

**Purpose:** pin the reviewed subset used by later analysis and case attachments.

**Syntax:** `dump select DATASET [FILTERS] [--name NAME | --output-dir NEW_DIRECTORY]`

```powershell
.\totenkahn.exe dump select workstation-events --host 'HOST01' --text 'whoami.exe' --name whoami-window
.\totenkahn.exe dump select workstation-events --row 17 --row 24 --name reviewed-events
.\totenkahn.exe dump select workstation-events --field '/user=CORP\analyst' --name analyst-events
.\totenkahn.exe dump select workstation-events --filters 'C:\Filters\whoami.json' --name typed-selection
.\totenkahn.exe dump selections --json
```

Filters include channel, provider, source, text, time bounds and explicit row IDs. Typed filter files distinguish strings, numbers, booleans and null. Field paths are JSON pointers; scalar command-line field filters are not a replacement for typed predicates.

**Check:** selection membership, source hashes and scope. A selected subset is not evidence that the full dataset or original collection is complete.

## 7. Sigma analysis of imported data

**Purpose:** evaluate a supported Sigma rule against normalized evidence with an explicit field/source mapping.

**Syntax:** `dump analyze DATASET (--rule RULE | --rules-dir DIRECTORY) [OPTIONS]`

```powershell
.\totenkahn.exe dump analyze workstation-events --rule 'C:\Rules\whoami.yaml' --mapping 'C:\Mappings\process-events.json' --preflight
.\totenkahn.exe dump analyze workstation-events --selection whoami-window --rule 'C:\Rules\whoami.yaml' --mapping 'C:\Mappings\process-events.json' --output-dir 'C:\Reports\whoami-analysis-01'
```

`--preflight` assesses compatibility and data readiness without calculating matches. Use `--row`, `--host` and other supported filters for a scoped run, or `--rules-dir` for a rule set. Use `--json` for automation.

**Check:** rule compatibility, source mapping, missing fields and each event decision. An operation can finish successfully with zero matches. Missing or unsupported values can make a result provisional rather than a confirmed no-match. Full Sigma specification and backend equivalence are not claimed; see the [v1 contract](V1_CONTRACT.md).

## 8. Evidence cases

**Purpose:** combine verified dataset snapshots and selections, with analyst annotations and history.

```powershell
.\totenkahn.exe case create --name investigation --title 'Process investigation' --description 'Reviewed host evidence'
.\totenkahn.exe case add investigation --dataset workstation-events --selection whoami-window --label workstation
.\totenkahn.exe case add investigation --dataset server-events --label server
.\totenkahn.exe case list
.\totenkahn.exe case show investigation --json
.\totenkahn.exe case note investigation --author Engineer --text 'Origin reviewed; investigate this process' --attachment workstation --row 17 --tag review
.\totenkahn.exe case verify investigation
```

`case create` also accepts `--output-dir`. Notes can apply to a case, attachment or selected row. Labels must be unique; a note is an analyst statement, not an observed event.

```powershell
.\totenkahn.exe case status investigation --set closed --author Engineer --reason 'Review completed'
.\totenkahn.exe case status investigation --set open --author Engineer --reason 'Additional evidence received'
.\totenkahn.exe case export investigation --output 'C:\Exports\investigation.zip'
```

**Check:** case history and integrity. Exported snapshots can be relocated and verified using `case verify PATH`. Verification proves local snapshot consistency, not authenticated chain of custody or complete collection.

For several hosts, use [multi-host evidence assessment](#30-multi-host-evidence-assessment) before drawing cross-host conclusions.

## 9. Combined timeline

**Purpose:** show selected case events in chronological order with source references and notes.

**Syntax:** `case timeline CASE [--host HOST] [--user USER] [--process-id PID] [--start TIME] [--end TIME] [--output-dir DIRECTORY]`

```powershell
.\totenkahn.exe case timeline investigation --output-dir 'C:\Reports\timeline-01'
.\totenkahn.exe case timeline investigation --host 'HOST01' --process-id '7536' --start '2026-11-26T14:00:00Z' --end '2026-11-26T15:00:00Z' --output-dir 'C:\Reports\timeline-02'
```

**Check:** included/excluded counts, unknown timestamps and the source of each record. UTC conversion does not establish synchronized clocks. Timeline ordering is not causality. Assessment clock bounds do not silently rewrite timeline timestamps or alter other commands' filtering semantics.

## 10. Threat Hunting

**Purpose:** save an explicit hypothesis, evaluate it on case evidence and inspect scope and entities.

```powershell
.\totenkahn.exe hunt define investigation --name whoami-review --author Engineer --hypothesis 'Find whoami process commands' --field /command_line --op contains --value 'whoami' --ignore-case
.\totenkahn.exe hunt define investigation --name missing-command --author Engineer --hypothesis 'Find missing command lines' --field /command_line --op exists --value-json false
.\totenkahn.exe hunt define investigation --name composite --author Engineer --spec 'C:\Hunts\composite.json'
.\totenkahn.exe hunt list investigation
.\totenkahn.exe hunt show investigation --name whoami-review --json
.\totenkahn.exe hunt run investigation --name whoami-review --output-dir 'C:\Reports\hunt-01'
```

Use `--value-json` for typed values and `--values any|all` for array handling. A JSON specification can express compound predicates. `all` combines predicates within one record; it is not an event sequence across hosts. A run can be narrowed by host, user and time bounds.

```powershell
.\totenkahn.exe hunt scope 'C:\Reports\hunt-01' --by host
.\totenkahn.exe hunt scope 'C:\Reports\hunt-01' --by host --value 'HOST01' --limit 50 --json
.\totenkahn.exe hunt scope 'C:\Reports\hunt-01' --by user --value-json null
```

Scope dimensions include host, user, process and command line. Follow returned pagination cursors.

**Check:** hypothesis result separately from scope completeness. A match can be observed while other records remain insufficient. Entity grouping is not an authoritative asset directory or a causal link.

## 11. Reviewed findings

**Purpose:** record an engineer's reviewed expectation and its exact evidence references.

```powershell
.\totenkahn.exe finding add investigation --name whoami-positive --title 'Controlled whoami execution' --author Engineer --reason 'Command and origin reviewed' --expect match --attachment workstation --row 17
.\totenkahn.exe finding add investigation --name whoami-negative --title 'Benign control' --author Engineer --reason 'Expected not to match the reviewed rule' --expect no-match --attachment workstation --row 24
.\totenkahn.exe finding list investigation
.\totenkahn.exe finding show investigation --name whoami-positive --json
```

Alternatively, use `--hunt-report REPORT_DIRECTORY --result RESULT_ID`, repeating `--result` for reviewed results. A finding records an expectation; exporting it does not automatically validate that expectation.

**Check:** author, reason, pinned source references and the meaning of the positive/negative controls.

## 12. Rule regression

**Purpose:** compare baseline and candidate behavior on the same saved test suite.

**Syntax:** `--regression-suite SUITE --baseline-rule BASELINE --candidate-rule CANDIDATE --output-dir NEW_DIRECTORY`

```powershell
.\totenkahn.exe --regression-suite 'C:\Tests\whoami-suite.json' --baseline-rule 'C:\Rules\whoami-v1.yaml' --candidate-rule 'C:\Rules\whoami-v2.yaml' --output-dir 'C:\Reports\regression-01'
```

**Check:** regressed, improved, unmet and insufficient cases, including event-level explanations. Keep the suite and baseline fixed when investigating a candidate change. Use a new result directory for each run.

## 13. Export findings as a regression bundle

**Purpose:** turn reviewed evidence and expectations into a portable, pinned test suite.

```powershell
.\totenkahn.exe finding export investigation --name whoami-positive --name whoami-negative --baseline 'C:\Rules\whoami-v1.yaml' --candidate 'C:\Rules\whoami-v2.yaml' --mapping 'C:\Mappings\process-events.json' --output-dir 'C:\Bundles\whoami-01'
.\totenkahn.exe finding verify-bundle 'C:\Bundles\whoami-01'
.\totenkahn.exe ci --config 'C:\Bundles\whoami-01\pipeline.json' --output-dir 'C:\Reports\bundle-ci-01'
```

**Check:** bundle integrity first, then the rule expectations. `verify-bundle` verifies pinned bytes and references, not rule correctness. Review both positive and negative examples before publishing expectations.

## 14. Detection CI

**Purpose:** run configured regression jobs and apply explicit gates.

**Syntax:** `ci --config PIPELINE_JSON --output-dir NEW_DIRECTORY`

```powershell
.\totenkahn.exe ci --config '.\examples\ci\pipeline.json' --output-dir 'C:\Reports\ci-01'
if ($LASTEXITCODE -ne 0) { throw 'Detection gate did not pass; inspect report.json' }
```

Use the packaged pipeline examples for the exact schema. Gates can constrain regressed, unmet and insufficient results and require a minimum number of cases. Multiple jobs must reference reviewed rules and evidence.

**Check:** every job and gate, the saved JSON/HTML/JUnit outputs and the process exit code. An intentionally regressed candidate should be rejected; that rejection is a successful negative control when checked by the surrounding test workflow.

## 15. Normalization profiles

**Purpose:** make source-field interpretation explicit and reproducible.

```powershell
.\totenkahn.exe dump profiles
.\totenkahn.exe dump preview 'C:\Evidence\discover.json' --profile elastic-discover-v2 --limit 3
.\totenkahn.exe dump import 'C:\Evidence\custom.jsonl' --profile 'C:\Profiles\custom-process.json' --name custom-processes
```

Custom profiles declare `schema_version`, `id`, `time_format` and `mappings`. Mapping paths are arrays of exact object keys, not observed values. Custom time formats are `iso8601` or `unix_seconds`. See the packaged nested-profile example.

`generic-v2` and `elastic-discover-v2` add host ID/domain, user ID/domain and process entity ID. Existing v1 profiles retain their mappings. Old evidence remains readable; reimport with v2 into a new dataset when additional identity fields are needed. Generic profiles do not invent missing fields.

**Check:** original value, conversion, resulting state and mapping path. Security actor and target identities are distinct. Conflicting extracted and raw fields must not be silently treated as agreement.

## 16. Data quality and sufficiency

**Purpose:** separate file processing quality from suitability for a particular rule.

```powershell
.\totenkahn.exe dump summary workstation-events --json
.\totenkahn.exe dump issues workstation-events --limit 50 --json
.\totenkahn.exe dump show workstation-events --row 17 --json
.\totenkahn.exe dump analyze workstation-events --rule 'C:\Rules\whoami.yaml' --mapping 'C:\Mappings\process-events.json' --preflight
```

**Check:** missing, null, empty, multivalue, conflicting and unsupported fields separately. An absent command line is not the same as a present command line failing `contains`. A valid file and a successful hash check do not prove that the source exported every relevant event.

## 17. Provenance and integrity

**Purpose:** follow a result back to its retained input and detect changes to stored evidence.

```powershell
.\totenkahn.exe dump verify workstation-events
.\totenkahn.exe case verify investigation
.\totenkahn.exe finding verify-bundle 'C:\Bundles\whoami-01'
.\totenkahn.exe dump show workstation-events --row 17 --json
```

**Check:** source SHA-256, source position, normalized fields, profile and the pinned selection. Local hashes provide integrity checks, not publisher authentication, acquisition authenticity or proof of completeness. Duplicate occurrences remain retained.

## 18. Explaining Sigma decisions

**Purpose:** inspect the field-to-condition evidence chain.

```powershell
.\totenkahn.exe dump analyze workstation-events --row 17 --rule 'C:\Rules\whoami.yaml' --mapping 'C:\Mappings\process-events.json' --output-dir 'C:\Reports\row17-explanation'
```

**Check:** field presence and actual value → operator and expected value → selection/block result → final condition → event decision. A provisional engine calculation must remain visibly provisional. Regression reports explain changed decisions on the same evidence.

## 19. Process correlation and test context

**Purpose:** inspect how session events relate to the controlled action and process context.

```powershell
.\totenkahn.exe test replay --rule 'C:\Rules\whoami.yaml' --session 'C:\Evidence\whoami-session' --show-correlation
```

**Check:** host, timestamps, process identifiers, parent relationships and context assumptions. Existing session correlation is not a general multi-host scenario engine. Equal PIDs, shared usernames or nearby timestamps alone do not prove identity or causation. The planned cross-event correlation contract belongs to v1 stage 4.

## 20. Reports and presentation

**Purpose:** review readable reports while retaining machine-readable evidence.

```powershell
.\totenkahn.exe hunt run investigation --name whoami-review --output-dir 'C:\Reports\hunt-review-02' --json
Invoke-Item 'C:\Reports\hunt-review-02\report.html'
```

**Check:** summary, per-record evidence pages, limitations and the full saved JSON. Terminal summaries may omit long lists; omission from a compact view is not absence from the saved report. No-color consoles must remain readable. JSON output must not contain banners or ANSI styling.

## 21. Dataset recovery

**Purpose:** rebuild an index from complete, verified retained originals after interruption or index damage.

```powershell
.\totenkahn.exe dump recover 'C:\Evidence\interrupted-dataset' --output-dir 'C:\Evidence\recovered-dataset' --json
.\totenkahn.exe dump verify 'C:\Evidence\recovered-dataset'
```

Use `--timeout` for Windows EVTX export where needed.

**Check:** new dataset integrity, original hashes and coverage limitations. Recovery restarts indexing; it does not resume a partial row offset. It cannot reconstruct missing or partially copied originals, or directory entries that were never visited. The original dataset is not overwritten.

## 22. Dependency management

**Purpose:** inspect and prepare compatible base modules and selected-test resources.

```powershell
.\totenkahn.exe dependencies status --json
.\totenkahn.exe dependencies plan
.\totenkahn.exe dependencies prepare --offline --cache 'C:\Packages\TotenkahnCache'
.\totenkahn.exe dependencies plan-test --technique T1033 8 --input 'whoami_args=/all'
.\totenkahn.exe dependencies prepare-test --technique T1033 8 --input 'whoami_args=/all'
```

Use `--atomic-dir` to point discovery at a nonstandard existing installation. `--yes`, `--offline` and `--cache` apply where shown by the subcommand help. A resource plan may need a selected definition from the network or cache, but does not execute the Atomic action.

**Check:** pinned package identities, hashes, discovery decisions and per-component failure reasons. Base readiness does not include every test's prerequisites. Never treat a download or import failure as a successful install.

## 23. Telemetry readiness

**Purpose:** inspect the channels and settings needed by a selected rule and explicitly prepare eligible changes.

```powershell
.\totenkahn.exe telemetry plan --rule 'C:\Rules\whoami.yaml'
.\totenkahn.exe telemetry check --rule 'C:\Rules\whoami.yaml' --json
.\totenkahn.exe telemetry prepare --rule 'C:\Rules\whoami.yaml' --dry-run
.\totenkahn.exe telemetry prepare --rule 'C:\Rules\whoami.yaml'
.\totenkahn.exe telemetry restore --dry-run
```

Use a reviewed Sysmon archive and separate EULA acceptance if required. `telemetry restore` restores eligible owned changes according to its journal; external changes are not blindly overwritten.

**Check:** effective state after preparation, permissions, policy restrictions and any preserved differences. Readiness is not a detection result.

## 24. Controlled removal

**Purpose:** remove owned unchanged dependencies while retaining evidence and explaining residuals.

```powershell
.\totenkahn.exe telemetry restore --dry-run
.\totenkahn.exe telemetry restore
.\totenkahn.exe dependencies remove --dry-run
.\totenkahn.exe dependencies remove
```

**Check:** plans before approving, ownership records and files preserved because they changed or were external. These commands do not guarantee rollback of arbitrary test actions. Do not delete evidence as part of application cleanup.

## 25. Diagnostics and self-tests

**Purpose:** check the environment and exercise reproducible synthetic workflows.

```powershell
.\totenkahn.exe doctor --mode replay --json
.\totenkahn.exe self-test offline --output-dir 'C:\Reports\offline-01'
.\totenkahn.exe self-test offline --stage 3 --stage 4 --output-dir 'C:\Reports\case-hunt-01'
.\totenkahn.exe self-test multihost --output-dir 'C:\Reports\multihost-01'
.\totenkahn.exe self-test operations --events 1000 --max-peak-mib 256 --output-dir 'C:\Reports\operations-01'
.\totenkahn.exe self-test capacity --sizes 1000 --time-budget 300 --max-output-mib 512 --output-dir 'C:\Reports\capacity-01'
```

Doctor modes are `auto`, `manual`, `replay` and `regression`. Offline stages cover import/provenance, Sigma/explanation, case/timeline, Hunting/scope and findings/regression. The multi-host self-test independently checks declared identity, missing declarations, ambiguous hosts, missing hosts, unknown clocks and repeated exports.

The operational self-test accepts 1,000–1,000,000 events and measures traced Python allocations. The capacity self-test additionally supervises worker RSS, elapsed time, cumulative output bytes and free disk reserve. Budget exhaustion retains incomplete artifacts and never produces capacity PASS. Ordinary imports can use `--max-records` and `--max-source-mib`; recovery writes a new dataset from verified retained originals. See [operational capacity and recovery](OPERATIONAL_CAPACITY.md) for precise limits, measured results and Windows acceptance commands. Start with 1,000 events; detailed reports can occupy substantial disk space.

**Check:** each test's explicit scope and expected negative controls. A `needs_verification` assessment can be the correct result of a synthetic negative control. None of these synthetic self-tests certifies a real EDR alert or all Windows environments.

### Error reports and troubleshooting

Totenkahn writes diagnostics for each operation. Start with the failed command and its output path. An argument error or a failure to create the output directory can leave only a terminal message. Record the command with secrets removed, the UTC time, version, release ID if available, and the exit code before running another command.

**Locate saved reports.** Run `reports --json` under the account that ran the operation. The command returns `reports_directory` and `exists`. On Windows, `reports --open` opens an existing folder in Explorer. Dump analysis, case and hunt commands can use subfolders of this directory. An explicit `--output-dir` takes precedence. Manual workers and delivery tests have separate locations.

```powershell
.\totenkahn.exe reports --json
.\totenkahn.exe reports --open
```

| Operation | Where to look | What to check first |
|---|---|---|
| Background manual collection | Under the data directory, `observations/<session-id>/worker.log` captures the worker's output. Generate a separate summary with `session report`. | Compare the last worker message with `phase`, `coverage`, `gaps`, `issues` and confirmed intervals. Check `session status` before starting another collector. |
| Dependency preparation | Save the command's `--json` output. Progress and retry messages go to stderr. | Inspect `verification.modules`, `failures` and `download_failures`. The latter retains failed attempts even when the last attempt succeeds. |
| Offline, operations and capacity self-tests | Look for `report.json` in the selected `--output-dir`. Capacity workers also write `stdout.txt` and `stderr.txt` in their work directories. | Find the first incomplete check, its reason and the applicable budget. An interrupted write can leave an earlier report marked `running`. Preserve any temporary file separately. |
| Delivery test | Open the printed report path under `<store>/tests/<run-id>/receipt.json`. | Read `reason`, then the corresponding step's output, such as `offline.stderr.txt`, `offline.stdout.txt` and `offline/report.json` when present. |
| Windows source build | In the reported `build/windows-*` directory, start with `build-report.json`, then `source-checks/report.json`, `source-checks/regression.txt`, `quality/report.json` or `acceptance/report.json`. | Check the first failing stage. Review `limitations` in `delivery/delivery-review.json` if packaging completed. |

**Capture a diagnostic without repeating a live test.** Run this from the application directory in PowerShell. It creates a unique local folder for a replay environment check. Keep stdout and stderr separate so progress messages stay outside the JSON document.

```powershell
$case = Join-Path $env:LOCALAPPDATA ("Totenkahn-review-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $case -ErrorAction Stop | Out-Null
[DateTime]::UtcNow.ToString('o') | Set-Content "$case\utc.txt"
.\totenkahn.exe doctor --mode replay --json 1> "$case\doctor.json" 2> "$case\doctor.stderr.txt"
$code = $LASTEXITCODE
$code | Set-Content "$case\exit.txt"
Get-ChildItem -LiteralPath $case
```

If JSON is empty or incomplete, preserve both streams and inspect stderr first. This check describes the current environment. It cannot reconstruct an earlier failure.

**Find a background session.** Use the same account and environment as the original command. The data directory is `TOTENKAHN_HOME` when set, otherwise `%LOCALAPPDATA%\totenkahn` on Windows or `~/.local/share/totenkahn` when LOCALAPPDATA is absent. A lab wrapper can override this location. Use the directory printed at startup if it differs.

```powershell
$data = if ($env:TOTENKAHN_HOME) { $env:TOTENKAHN_HOME } else { Join-Path $env:LOCALAPPDATA 'totenkahn' }
.\totenkahn.exe session list
$id = [guid](Read-Host 'Session UUID from the list')
.\totenkahn.exe session status $id
Get-Content -LiteralPath "$data\observations\$id\worker.log" -Tail 60 -Encoding UTF8
.\totenkahn.exe session report $id --output "$case\manual.json"
```

Use the review folder created above. A worker that never started may have no log. If the session is still running, use the [session controls](#background-collection-and-terminal-controls) to reconnect or stop it deliberately.

**Decide what to do next**

- For standard result codes, 0 includes success with warnings, 1 indicates a blocked operation, 2 indicates a failure or error, 3 calls for verification or action, and 130 indicates interruption. Check the command's status and reason. A rule decision alone cannot establish successful execution.
- A pause can produce expected coverage gaps. Compare their times with the planned pauses. Investigate unexpected gaps before accepting the result.
- For a timeout, check the last attempt and overall module status before retrying. For missing offline packages, verify the approved cache. For a certificate or hash mismatch, stop and check the source, trust chain and pinned version. Keep verification enabled.
- For Windows errors 5 or 32, check permissions, open file handles and other writers. Preserve the original output and retry a self-test in a fresh directory. An access error alone cannot identify the cause.
- For a budget limit, retain the incomplete dataset and follow [recovery instructions](OPERATIONAL_CAPACITY.md). Verify the recovered dataset before using it.

**Share a reviewed copy.** Keep original evidence and manifests unchanged. Send the smallest relevant excerpt, expected and actual behavior, UTC time, version, exit code and reproducibility steps. Remove tokens, passwords, private keys, sensitive command lines, account names and internal paths from the copy. Review nested JSON and logs as well. Avoid sending the entire data directory, raw event dumps or credentials. Lab review archives are created by separate test scripts and still require inspection.

## 26. Saved report locations

```powershell
.\totenkahn.exe reports --json
.\totenkahn.exe reports --open
```

These commands locate or open the configured report directory. Results written through `--output-dir` remain in that explicit location. Keep original evidence with its referenced reports when transferring an investigation.

## 27. CI/CD: versioned rule gates

**Purpose:** evaluate candidate data/rules against a reviewed baseline engine and pinned expectations.

**Syntax:** `ci revisions --repo REPOSITORY --baseline FULL_COMMIT_SHA --candidate FULL_COMMIT_SHA --output-dir NEW_DIRECTORY`

```powershell
.\totenkahn.exe ci revisions --repo 'C:\TotenkahnBuild\source' --baseline <FULL_BASELINE_SHA> --candidate <FULL_CANDIDATE_SHA> --output-dir 'C:\Reports\rule-revisions-01'
```

Replace both placeholders with reviewed full commit IDs. A GitHub pull-request workflow should use the reviewed baseline engine rather than executing arbitrary candidate code as part of the rule gate. A normal candidate must pass; a deliberately regressed candidate must fail with the expected changed case.

**Check:** baseline/candidate revisions, case counts, regressions, unmet expectations and archived reports. Source CI, a saved-evidence gate and live acceptance are separate checks. The lab Elastic workflow tests controlled activity and fresh telemetry; that does not by itself prove a production EDR alert. See [controlled delivery](CONTROLLED_DELIVERY.md).

## 28. Controlled delivery, activation and rollback

**Purpose:** stage a verified executable package, test it on the target and explicitly select the active release.

```powershell
.\totenkahn-setup.exe delivery inspect --release-dir 'C:\TotenkahnServer\candidate' --expected-sha256 <REVIEWED_MANIFEST_SHA256>
.\totenkahn-setup.exe delivery stage --root 'C:\TotenkahnServer\delivery-store' --release-dir 'C:\TotenkahnServer\candidate' --expected-sha256 <REVIEWED_MANIFEST_SHA256>
.\totenkahn-setup.exe delivery test --root 'C:\TotenkahnServer\delivery-store' --release <RELEASE_ID> --timeout 600
```

Use the manifest hash from the reviewed build, not a ZIP hash and not the literal placeholder. Staging does not activate the release. Test receipts cover executable startup and five-stage offline acceptance, not live readiness.

```powershell
.\totenkahn-setup.exe delivery activate --root 'C:\TotenkahnServer\delivery-store' --release <RELEASE_ID> --reviewer Engineer --reason 'Reviewed target acceptance and limitations' --yes
.\totenkahn-setup.exe delivery status --root 'C:\TotenkahnServer\delivery-store'
.\totenkahn-setup.exe delivery run --root 'C:\TotenkahnServer\delivery-store' -- dump profiles
.\totenkahn-setup.exe delivery rollback --root 'C:\TotenkahnServer\delivery-store' --reviewer Engineer --reason 'Return to the previous accepted release' --yes
```

**Check:** active and previous IDs, receipt integrity and approval history. Rollback switches to a previously accepted executable; it does not reverse data migrations, evidence changes or host configuration. The build workflow creates a candidate, not an automatic server deployment. Review missing optional module-cache warnings against the capability you intend to use.

## 29. Release history and development checks

See the [1.1.0 candidate notes](RELEASE_NOTES_v1.1.0.md) for upgrade checks and the [changelog](../CHANGELOG.md) for version history.

The [v0.1.0 release notes](RELEASE_NOTES_v0.1.0.md) record the original MVP boundary. A release tag, published package and server activation are separate operations. Development on `develop/v1.0` must not silently replace accepted v0.1.0 artifacts.

For source development, create the documented environment with application and quality dependencies, then run:

```powershell
python -B scripts/check_setup_stage.py --source-only --output-dir source-checks
python -B scripts/check_quality.py --output-dir quality-checks
python -B main.py self-test offline --output-dir offline-checks
python -B main.py self-test multihost --output-dir multihost-checks
python -B main.py self-test rules --output-dir rule-checks
python -B main.py self-test scenarios --output-dir scenario-checks
```

Use new output directories. Windows PowerShell source tests need an allowed process execution policy. The frozen Windows candidate must still be tested separately.

## 30. Multi-host evidence assessment

**Purpose:** assess identities, field mappings, duplicate candidates, timestamps and collection declarations before interpreting evidence from several hosts.

**Syntax:** `case assess CASE [--contract COLLECTION_JSON] [--output-dir NEW_DIRECTORY] [--json]`

```powershell
.\totenkahn.exe case assess investigation --output-dir 'C:\Reports\evidence-inventory-01'
.\totenkahn.exe case assess investigation --contract 'C:\Evidence\collection.json' --output-dir 'C:\Reports\multi-host-01'
Invoke-Item 'C:\Reports\multi-host-01\report.html'
```

Without a contract, coverage and resolved host identity remain unknown. A contract records the operator, expected hosts, exact attachment-scoped host selectors, source namespace, export query, time range, source-reported total, limit, export completion and errors. Clock offsets and uncertainty are optional declarations; missing measurements remain unknown, not zero.

**Check:** per-collection coverage issues; resolved, unresolved and ambiguous host identities; mappings and missing fields; duplicate candidates and conflicting native IDs; clock bounds and out-of-window records. Open the numbered HTML evidence pages for the source → mapping → identity → clock → review chain.

No records are deleted or merged. Exact names are not shortened, IP addresses are not guessed as aliases, and a PID is never a process identity by itself. A source-scoped process entity ID can be recorded when available. Host declarations are not an authoritative asset registry. Existing timeline and Hunting semantics are unchanged; assessment is a separate, pinned report.

`passed` means the supplied records are consistent with the reviewed declarations and required checks. It is not proof that a collector saw every relevant event. Unmeasured clocks, omitted hosts, incomplete exports or duplicates produce `needs_verification` with reasons, rather than a false complete result.

See the [contract schema and worked example](MULTIHOST_EVIDENCE.md) and [real two-host collection instructions](MULTIHOST_LIVE_ACCEPTANCE.md). Two real Sysmon exports have been reviewed through the source implementation: four events accepted, with unmeasured clocks explicitly retained as a limitation.

### Remote executors and campaigns

**Purpose** Coordinate checks of approved datasets across machines. Review [machine access and local profiles](CONFIGURATION.md#machine-access) before using a controller.

Save this example as `plan.json`. Replace node and profile names with entries from inventory. Both local profiles must include a reviewed rule. The first two steps can run in parallel. The last step verifies the approved dataset on alpha only after both expectations pass.

```json
{
  "steps": [
    {
      "id": "positive",
      "node": "alpha",
      "profile": "local",
      "operation": "analyze",
      "expect": "match",
      "ttl": "30m"
    },
    {
      "id": "negative",
      "node": "beta",
      "profile": "local",
      "operation": "analyze",
      "expect": "no_match",
      "ttl": "1h"
    },
    {
      "id": "join",
      "node": "alpha",
      "profile": "local",
      "operation": "verify",
      "after": ["positive", "negative"]
    }
  ]
}
```

Use 1 to 256 distinct step IDs. Each dependency must identify an existing step and the graph must be acyclic. Only `analyze` accepts `expect`. Both expectations require complete coverage.

```powershell
.\totenkahn.exe fleet inventory --warn-before 1d
.\totenkahn.exe campaign validate plan.json
.\totenkahn.exe campaign start plan.json
.\totenkahn.exe campaign watch <UUID>
.\totenkahn.exe campaign verify <UUID>
.\totenkahn.exe campaign report <UUID> --output report.json
```

Inspect the inventory and validation results before starting. Use the campaign ID returned by start. Check the node, profile, dependencies, processing state and expected decision for each step. Validation relies on recent inventory and creates no tasks. For cancellation use `campaign cancel <UUID>`. Review the final states of in-flight and dependent steps. A rerun creates a separate campaign.

### Campaign control and troubleshooting

Run these commands individually as needed. A timeout on `wait` ends the wait and leaves the campaign running.

```powershell
.\totenkahn.exe campaign list
.\totenkahn.exe campaign status <UUID>
.\totenkahn.exe campaign wait <UUID> --timeout 30m
.\totenkahn.exe campaign pause <UUID>
.\totenkahn.exe campaign resume <UUID>
.\totenkahn.exe campaign cancel <UUID>
.\totenkahn.exe campaign rerun <UUID>
```

| Validation message | What to check |
|---|---|
| No recent executor inventory | Confirm the controller is listening and the executor is polling. Wait for a fresh inventory before validating again. |
| Operation unavailable in last reported profile | Compare the node, profile name and advertised operations. Analysis requires a pinned rule. |
| Certificate dates unknown | Inspect the registered certificate and the clocks on both machines. |
| Controller denied exchange | Ask the controller administrator to check revocation, identity and pairing before retrying. |

## 31. Rule compatibility and semantic acceptance

**Purpose:** check the supported single-event Sigma contract before running a rule and distinguish a confirmed negative result from insufficient evidence.

**Syntax:** `rule audit --rules-dir DIR [--baseline PRIOR.json] [--strict] [--json]`, `rule inspect RULE.yaml [--strict] [--json]`, `rule support [--json]`, `self-test rules [--output-dir NEW_DIRECTORY]`

```powershell
.\totenkahn.exe rule support
.\totenkahn.exe rule inspect .\rules\candidate.yaml
.\totenkahn.exe dump analyze investigation --rule .\rules\candidate.yaml --output-dir 'C:\Reports\rule-review-01'
.\totenkahn.exe self-test rules --output-dir 'C:\Reports\rule-contract-01'
Invoke-Item 'C:\Reports\rule-contract-01\report.html'
```

Use `--strict` to require the [schema and metadata checks](RULE_VALIDATION_CONTRACT.md#schema-and-metadata) in addition to compatibility. Warnings are advisory.

**Check:** inspection PASS confirms compatibility only. The analysis report separately records MATCH, NO MATCH, INSUFFICIENT DATA or NOT APPLICABLE. Missing or unsupported referenced values remain unknown, including under NOT; use `exists` for an intentional presence/absence test. Duplicate YAML keys and unsupported constructs produce explicit errors. Zero matches alone is not a failed expectation; use reviewed regression/CI cases to test expected behavior.

Open evidence details for source → mapping → field → operator → selection → condition → decision. New reports retain the versioned rule contract, per-element witnesses and explicit uncertainty. The portable self-test expects all 24 semantic controls to pass; it executes no Atomic test and requires no SIEM access.

See the [complete compatibility matrix, decision policy and acceptance instructions](RULE_VALIDATION_CONTRACT.md). This is a documented local Sigma subset; backend equivalence, cross-event correlation and actual EDR alerts are separate capabilities.

## 32. Event scenarios and correlation

**Purpose:** test a sequence of evidence occurrences with explicit identity, counts, order and a time window.

**Syntax:** `scenario inspect SCENARIO.json [--json]`, `scenario run CASE --spec SCENARIO.json [--contract COLLECTION.json] [--output-dir NEW_DIRECTORY]`

```powershell
.\totenkahn.exe scenario inspect .\examples\scenarios\process-file-network.json
.\totenkahn.exe scenario run investigation --spec .\examples\scenarios\process-file-network.json --contract 'C:\Evidence\collection.json' --output-dir 'C:\Reports\scenario-01'
Invoke-Item 'C:\Reports\scenario-01\report.html'
.\totenkahn.exe self-test scenarios --output-dir 'C:\Reports\scenario-controls-01'
```

**Check:** supported sequences and source references, join keys, step counts, rejected order/window examples, unknown values and coverage limitations. `matched` confirms a pattern in supplied evidence, not causality or an alert. `not_matched_in_selection` does not prove an action never happened. Missing identities, ambiguous duplicates and unmeasured cross-host clocks remain uncertain. Processing may require verification even when a witness exists.

The example requires Sysmon event IDs 1, 11 and 3 with a stable process identifier; a process-only export cannot establish all steps. An ordered or unordered scenario can join by declared host, source-scoped process identity or reviewed explicit scalar keys. A PID never substitutes for process identity, and one occurrence cannot fill multiple steps. Definitions use typed Hunting predicates, not arbitrary scripts or Sigma Correlation syntax.

See the [scenario schema, temporal rules, limits and acceptance](SCENARIO_CORRELATION.md). Windows and richer live scenario acceptance remain separate from the local synthetic controls.


## Actual Elastic alert validation

Verify a reviewed action against its unique host process event and an actual Elastic Security custom-query alert. Matching timestamps alone are insufficient: the alert must reference the exact source document and expected rule.

```powershell
.\totenkahn.exe alert verify --contract run.json --events events.json --alerts alerts.json --output-dir alert-review
.\totenkahn.exe self-test alerts --output-dir alert-controls
```

The verification command preserves original API responses, hashes, per-field checks and a readable HTML evidence chain. It distinguishes confirmed alerts, absence in a complete reviewed selection, and incomplete verification. Permissions, observation delay and truncated responses must not become false negatives. The self-test contains twelve synthetic controls; it does not execute real actions.

See [actual alert validation and live acceptance](ACTUAL_ALERT_VALIDATION.md) for the contract, exact preparation steps, Elastic rule setup, response capture and limitations.
