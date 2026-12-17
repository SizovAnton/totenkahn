# Event scenarios and correlation

Stage 4 introduces `totenkahn-scenario-v1`: a bounded, local scenario engine over verified case attachments. It evaluates selected occurrences, explicit identity joins, step counts, ordering and time windows. It does not execute actions, query a SIEM, infer causality or implement Sigma Correlation.

## Commands

```powershell
.\totenkahn.exe scenario inspect .\examples\scenarios\process-file-network.json
.\totenkahn.exe scenario run investigation --spec .\examples\scenarios\process-file-network.json --contract 'C:\Evidence\collection.json' --output-dir 'C:\Reports\scenario-01'
Invoke-Item 'C:\Reports\scenario-01\report.html'
```

Use a new report directory separate from the case. Inspection validates only the definition. `--contract` uses the reviewed stage-2 collection/host/clock schema. Without it, host identities remain unresolved; the engine does not guess aliases. Existing attachments and selections define the evidence scope. Original evidence and case notes are not modified. No package installation, telemetry configuration, network access or Atomic execution is performed.

## Definition

The example describes Sysmon event IDs 1, 11 and 3. It requires the selected export to include these event types and a stable process identifier; importing only process-start events cannot establish all three steps.

```json
{
  "schema_version": 1,
  "name": "process-file-network",
  "description": "Process start, file creation and network event for the same source-scoped process",
  "join": {"kind": "process"},
  "order": "ordered",
  "max_span_seconds": 60,
  "steps": [
    {"id": "start", "min_count": 1, "where": {"field": "/event_id", "op": "equals", "value": "1"}},
    {"id": "file", "min_count": 1, "where": {"field": "/event_id", "op": "equals", "value": "11"}},
    {"id": "network", "min_count": 1, "where": {"field": "/event_id", "op": "equals", "value": "3"}}
  ]
}
```

Only the documented keys are accepted. A definition has 1–8 steps with unique IDs. `min_count` is an integer 1–20 and means at least that many **distinct supplied occurrences** for that step, not distinct actions or processes. A single record cannot satisfy two steps in the same witness. Repeated counts inside a step do not imply internal order. Optional `attachments` is a nonempty array of exact case attachment labels; it explicitly restricts that step. Unknown labels are errors.

Each `where` uses the existing typed Hunting predicate language: JSON-pointer `field`, `op`, `value`, optional `case_sensitive` or explicit array `values` (any/all), with logical all/any/not. Operators include equals, contains, starts_with, ends_with, in, exists, gt/gte/lt/lte and cidr. This is not a Sigma field expression: text values are literal and do not gain Sigma wildcards. Pointer and normalization traces remain available. Any unknown subcheck makes the scenario step uncertain, even if another Boolean branch is decisive. Source conversion/conflict issues cannot be silently ignored.

## Identity joins

| Kind | Key and boundary |
|---|---|
| host | Exact host ID resolved by the reviewed collection contract; no shortening, DNS lookup or IP alias guess |
| process | Source namespace + declared host ID + stable process_entity_id or process_guid. PID alone never substitutes. Different source namespaces stay separate |
| explicit | Exact typed scalar values at 1–4 JSON pointers, a shared operator namespace and a written evidence rationale. No normalization or fuzzy matching |

An explicit join can connect events from different hosts, for example a reviewed session/transaction ID:

```json
{
  "kind": "explicit",
  "fields": ["/user_id", "/user_domain"],
  "namespace": "reviewed-directory",
  "evidence": "Operator confirmed these fields refer to the same directory identity in both exports"
}
```

Such a join shows equality under a declaration, not proof that one event caused another. Nulls, empty strings, arrays, booleans, missing fields and conflicting mappings are not identity keys. An integer and the same decimal string are different explicit keys. PID field names are rejected as explicit join keys; wrapping a PID in an arbitrary custom field does not make it stable. Operators remain responsible for the meaning of declared keys. Conflicting host declarations prevent confirmed witnesses.

## Time and order

`ordered` requires every chosen occurrence of one step to precede every chosen occurrence of the next step strictly. Equal timestamps do not prove order. `unordered` requires all steps/counts within the window but does not impose step order. The inclusive maximum span is greater than zero and at most 86,400 seconds, measured across the entire witness, not separately between adjacent steps.

For one declared host, the engine uses recorded UTC wall-clock values. This supports an observed ordering only: it does not certify monotonic clocks, clock rollback handling, collector completeness or causality.

For several hosts, each event needs declared clock offset and uncertainty from the collection contract. Bounds are observed UTC minus offset, plus/minus uncertainty. A strict order is confirmed only when the earlier interval ends before the later interval begins. Overlapping intervals remain unknown unless they conclusively contradict order. A window is confirmed only when the maximum possible span fits; if even the minimum possible span is too large it is rejected; intermediate cases remain unknown. No unmeasured clock is assigned a zero offset.

## Duplicates and missing evidence

All originals remain retained. Repeated source hash/ordinal, repeated scoped native ID and identical raw-content candidates are flagged by the fresh case assessment. Records in these candidate groups cannot establish independent scenario occurrences; they remain uncertain rather than being silently deduplicated. This is conservative and may require review even when one export is known to be redundant.

A missing step with otherwise evaluable supplied records means no witness in that selection. It never proves the underlying activity did not occur. A missing field or identity that could affect a step instead produces uncertainty. Unknown candidates are conservatively retained even if a more precise analysis might exclude them.

## Results

| Outcome | Meaning |
|---|---|
| matched | At least one retained witness satisfies predicates, distinct occurrences, join, counts and time constraints |
| not_matched_in_selection | Exhaustive bounded search found no witness among evaluable supplied occurrences; no claim about activity outside the exports |
| insufficient_data | Uncertain candidate/clock/identity, empty input or a search/input limit prevents a conclusive answer |
| not_evaluated | Error or interruption; do not treat retained partial checks as acceptance |

Processing `status` is separate. A confirmed witness can coexist with `needs_verification` because other candidates are uncertain, coverage declarations are incomplete or enumeration was capped. PASS is not a compromise verdict or SIEM alert. A no-match-in-selection is a successful analysis, not a failed engineer expectation. Scenario CLI returns 0 for passed, 3 for needs_verification, 2 for error and 130 for interruption. `self-test scenarios` separately asserts expected fixture outcomes and returns failure when they disagree.

## Evidence reports

The report preserves the exact scenario JSON and digest, a fresh stage-2 assessment and case snapshot, predicate checks, source hashes and locators, join rationale, step thresholds, temporal links/bounds and the final outcome. Each witness lists the source references used for every step. `checks.jsonl` and paged HTML contain per-event predicate trees, join keys and uncertainty reasons. Rejected/uncertain sequence examples show why order/window checks failed. The original verified case remains the source of original evidence bytes.

The case is verified before assessment and again after correlation; a changed manifest or integrity failure invalidates the run. Existing output directories cannot be overwritten. Errors and interruptions retain an explicit incomplete report. These local integrity checks do not provide authenticated chain of custody or access control.

## Bounds and acceptance

The correlation phase accepts at most 10,000 assessed records, visits at most 100,000 search nodes and stores at most 100 supported witnesses. Predicate details are paged at 100 checks. Rejected sequence examples are capped at 100. All limits are explicit in JSON; a capped result is incomplete, and witness counts are lower bounds rather than exact totals. The record cap applies after the existing assessment completes; it is not an ingestion-memory SLA. Large-scale tuning remains stage 6.

```powershell
.\totenkahn.exe self-test scenarios --output-dir 'C:\TotenkahnTests\scenarios-01'
Invoke-Item 'C:\TotenkahnTests\scenarios-01\report.html'
```

Eight synthetic controls cover a supported ordered sequence, wrong order, exceeded window, absent step, PID-only identity, unknown cross-host clocks, bounded cross-host clocks and duplicate occurrences. Unit regression additionally covers unordered semantics, thresholds, boundaries, non-reuse, conflicting IDs, declared coverage, limits, integrity and JSON CLI. CI and the frozen Windows builder preserve `scenarios-smoke` reports.

Real multi-step live acceptance needs exports containing the required event types, stable identities and reviewed clocks for cross-host claims. The previously supplied process-only exports can test two marker events per host, but cannot establish a process/file/network chain or an actual EDR alert. Windows execution and a richer live scenario remain deferred.
