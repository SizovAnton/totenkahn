# Totenkahn v1 contract and acceptance ledger

For the 1.1.0 candidate, see the [current rule contract](RULE_VALIDATION_CONTRACT.md) and [upgrade notes](RELEASE_NOTES_v1.1.0.md). The following ledger records the earlier v1.0 development stages.

This contract defines the seven-stage v1 scope. It distinguishes implemented behavior, local checks and target acceptance. Development takes place on `develop/v1.0`. The [1.0.0 candidate](RELEASE_NOTES_v1.0.0.md) awaits final Windows acceptance. Preserve the accepted v0.1.0 artifacts separately.

## Product boundary

The v1 target is reproducible local evidence analysis, explained rule validation, bounded cross-host scenario analysis and one demonstrated real SIEM/EDR detection chain. Remote executors, distributed Atomic orchestration, arbitrary APT automation and universal SIEM compatibility are outside this seven-stage scope.

| Stage | Deliverable | Current acceptance boundary |
|---|---|---|
| 1 | Contract and verified baseline | Contract documented; console/diagnostic fixes and local regression implemented. New frozen Windows baseline acceptance pending |
| 2 | Reliable evidence from several hosts | Case assessment, versioned identity mappings, collection declarations, duplicate/time checks and local acceptance implemented. Two real Sysmon exports reviewed (four events); clock bounds unmeasured and frozen Windows acceptance pending |
| 3 | Complete rule-validation contract | Versioned local subset, strict rule inspection, conservative unknown handling, evidence chains and 14 portable semantic controls implemented. Frozen Windows acceptance pending |
| 4 | Cross-event correlation and scenario checks | Versioned local scenario engine with explicit joins, counts, order/window checks, duplicate uncertainty and eight portable controls implemented. Frozen Windows and richer live scenario acceptance pending |
| 5 | Real detection validation | Saved Elastic query-rule alert validation implemented with exact source links, explicit observation coverage and twelve portable controls. A real Elastic source-event/alert pair was confirmed on Windows; collection-scope and rule-health declarations remain unreviewed |
| 6 | Scale and operational reliability | Capacity supervisor, import budgets, recovery and competing-writer controls implemented; Linux 1,000/10,000-event measurements passed. New frozen Windows capacity acceptance pending |
| 7 | Integrated v1 release acceptance | Installation, upgrade, old artifacts, replay, documentation and target acceptance remain planned |

## Supported baseline scenarios

- Import saved event evidence and preserve source bytes, hashes, positions and normalization traces.
- Analyze supported individual-event Sigma predicates and explain fields, selections and final conditions.
- Add immutable snapshots or selections to a case, annotate, export, verify and build a timeline.
- Run saved per-record hunting predicates and record reviewed findings.
- Evaluate reviewed positive and negative examples through regression/CI gates.
- Stage, test, explicitly activate and roll back verified executable packages.
- Run a selected local Windows Atomic or manual action where telemetry and prerequisites are ready and approved.
- Assess multiple attachments against an operator-supplied collection contract. This is separate from causal correlation and does not change original events.

## Sources and platforms

| Source / platform | Contract |
|---|---|
| JSON, JSONL, CSV, TSV, supported gzip text | Explicit schema/profile and reader settings. Preserve originals; distinguish parse failures and unsupported values |
| Windows Event XML | Channel/provider-aware normalization. Keep actor, target and system identities distinct |
| Windows EVTX | Windows event-log facilities required. A Linux source test cannot certify EVTX runtime behavior |
| Elastic Discover `fields` documents | v1 mapping retained; v2 adds identity fields. Ambiguous arrays remain unknown. API envelopes need extraction to supported documents |
| Splunk export / raw profiles | Supported documented export schemas; real Splunk acceptance is still pending |
| Windows x64 executable | Full bundle required. Windows Server 2022 acceptance of the new development package is pending |
| Linux source tooling | Inert/offline development checks; not a claim of native Windows collection |

The initial multi-host acceptance target is **two Windows hosts, one case, two local process-event exports**, plus an overlapping-export negative control. This is an acceptance fixture size, not a maximum supported deployment or a performance SLA.

## Rule and decision boundaries

Existing per-event operators include Sigma-pattern equality, contains/starts-with/ends-with where supported by the parser, explicit presence/null checks, case-sensitive handling, numeric comparisons, CIDR and `all` list handling. Boolean conditions and selection references are evaluated by the existing parser. The parser is the source of truth for accepted combinations; unsupported modifiers must not become successful matches.

Full Sigma support, arbitrary regular expressions, field references, encoding modifiers and full Sigma correlation are not promised. See [the stage-3 compatibility matrix](RULE_VALIDATION_CONTRACT.md) for accepted syntax, limits and decision semantics. Local rule results are not assertions about a SIEM backend or an EDR alert.

Unknown data must not silently become no-match. Distinguish processing success, rule decisions, explicit expectations, collection coverage, execution results and real detection outcomes.

## Identity, duplicates, time and coverage

- Original evidence is immutable. New analysis writes separate reports and snapshots.
- Host identities in stage 2 are explicit operator declarations scoped to an attachment and exact field values. No shortening FQDNs, implicit IP aliases or case folding.
- Source host IDs and process entity IDs retain their mapping trace. Conflicting host IDs, ambiguous selectors and missing fields require review.
- PIDs can be reused; they never establish process identity alone. Process keys include source namespace and declared host.
- Every occurrence is retained. Repeated source occurrences, identical raw content and repeated scoped native IDs are separate diagnostics; none automatically deletes data or proves one activity.
- Source namespace must distinguish independent installations. Windows native IDs can reset when logs are cleared; conflicts require investigation.
- UTC conversion is not clock synchronization. Optional offset and uncertainty declarations produce assessment bounds only. They do not rewrite originals or timeline ordering.
- Source totals, limits, queries, errors, expected hosts and time windows are declarations to reconcile with supplied evidence. Even consistent declarations do not prove complete collection.

## Capacity and failure contract

The current reader has a 16 MiB per-record character guard; compressed text has a configurable expanded-size guard (default 1024 MiB). These are input guards, not certified production throughput limits. Assessment details are paged at 100 records; duplicate summary samples are capped at 20 groups and 20 references per sampled group, while counts and JSONL retain full scope.

The synthetic operations test accepts 1,000–1,000,000 events and measures traced Python allocations, not RSS. The stage-6 capacity supervisor adds sampled worker RSS, time, output and free-disk budgets. See [operational capacity](OPERATIONAL_CAPACITY.md) for measured results and precise limits. No universal processing-rate, dataset-size or disk-use SLA is claimed. Start operational acceptance with 1,000 events and preserve machine-specific measurements.

Malformed contracts and changed source evidence must fail. Missing collection metadata, unknown time, unresolved identity, incomplete exports or duplicate candidates require review. Interruptions retain partial diagnostics marked incomplete. Existing report directories must not be overwritten. Case operations use the existing lock; this is not multi-user authorization or a distributed transaction system.

## Baseline acceptance checklist

Local checks: full source regression, Linux/Windows static analysis, PowerShell syntax, five-stage offline acceptance, multi-host acceptance and a small operational run. Record their artifacts and exact source hashes. No external actions or Atomic executions are needed for these local checks.

Deferred target checks: build the modified commit; verify the complete candidate; perform the [console acceptance](WINDOWS_CONSOLE_ACCEPTANCE.md), five-stage offline and multi-host self-tests on Windows; exercise [real two-host collection](MULTIHOST_LIVE_ACCEPTANCE.md). Preserve build reports and receipts. Do not mark stages 1 or 2 fully accepted based solely on local synthetic tests.

Stage 7 must also recheck controlled delivery, prior accepted evidence and rollback behavior against the final integrated package. Existing v0.1.0 receipts provide historical evidence, not acceptance of these new source changes.
