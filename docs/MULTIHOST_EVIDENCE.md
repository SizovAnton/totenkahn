# Multi-host evidence assessment

`case assess` reads verified case snapshots and produces a separate assessment. It makes no host configuration changes, does not execute Atomic, does not modify the case manifest and never deletes duplicate occurrences. `case timeline` and Hunting continue to use their existing observed fields; this command does not silently change their behavior.

## Run

```powershell
.\totenkahn.exe case assess investigation --contract 'C:\Evidence\collection.json' --output-dir 'C:\Reports\multi-host-01'
```

Without `--contract`, the inventory is still useful, but host resolution and collection coverage remain unverified. Exit 3 means the assessment needs review, not that no evidence was found. Exit 0 means the supplied evidence met the assessment checks against its declarations; it is not proof of complete source collection.

## Contract example

The labels must exactly match the intended case labels. A declared collection that has not been attached is reported as missing evidence, not silently omitted. Host selector fields are combined with AND; multiple selectors for the same host are alternatives. Matching selectors for different hosts are ambiguous, never resolved by choosing the first. Fields can be `host`, `host_id` and `host_domain`. Values are exact strings; a hostname selector is an explicit operator assertion, not an authoritative inventory lookup.

```json
{
  "schema_version": 1,
  "author": "Engineer",
  "required_fields": ["host", "timestamp", "command_line"],
  "hosts": [
    {
      "id": "host-a",
      "selectors": [
        {
          "attachment": "processes-a",
          "fields": {"host_id": "reviewed-source-id-a"},
          "evidence": "Compared source host.id with the reviewed inventory for host A"
        }
      ]
    },
    {
      "id": "host-b",
      "selectors": [
        {
          "attachment": "processes-b",
          "fields": {"host_id": "reviewed-source-id-b"},
          "evidence": "Compared source host.id with the reviewed inventory for host B"
        }
      ]
    }
  ],
  "collections": [
    {
      "attachment": "processes-a",
      "source": "elastic-lab-installation-01",
      "query": "Exact reviewed export query for host A",
      "start": "2026-12-07T10:00:00Z",
      "end": "2026-12-07T10:05:00Z",
      "expected_hosts": ["host-a"],
      "export_complete": null,
      "reported_total": null,
      "record_limit": 1000,
      "errors": []
    },
    {
      "attachment": "processes-b",
      "source": "elastic-lab-installation-01",
      "query": "Exact reviewed export query for host B",
      "start": "2026-12-07T10:00:00Z",
      "end": "2026-12-07T10:05:00Z",
      "expected_hosts": ["host-b"],
      "export_complete": null,
      "reported_total": null,
      "record_limit": 1000,
      "errors": []
    }
  ]
}
```

Replace example values with evidence from the actual export. Do not set `export_complete` to true merely to obtain PASS. `reported_total` is the source-reported total for that query, reconciled against imported records before case selection. Selection filters, rejected records, reached limits and omitted hosts remain explicit coverage issues. Keep independent source installations in different `source` namespaces. Time bounds refer to observed event timestamps used in the export query.

## Clock declarations

Omitting `clock` keeps the clock unverified. If a reviewed measurement supports a bounded offset for the export interval, a host can additionally contain:

```json
"clock": {
  "offset_seconds": 2.0,
  "uncertainty_seconds": 0.5,
  "evidence": "Reference to the retained measurement, reference clock and applicable interval"
}
```

This is a JSON property fragment, not a standalone document. Offset is **observed host time minus reference UTC**. The assessment subtracts that offset and expands by the uncertainty. Values must be finite, uncertainty nonnegative and magnitudes no greater than one day. A timezone or a time-service status alone is not a measured zero offset. Original timestamps and other reports are unchanged.

## Read the report

- `report.html`: collection scope, declared/observed hosts, missing hosts, mapping profiles, duplicate candidates, reasons and limitations.
- `records-*.html`: pages of 100 records, explaining source position → mapping → host declaration → time bounds → review issues. Expand details for original normalized values and mapping traces.
- `records.jsonl`: complete per-record references and assessment details.
- `report.json`: machine-readable results with hashes of retained input snapshots and JSONL.
- `case-snapshot.json`, `contract.json`: exact case metadata and parsed contract used for this assessment. The case retains originals; the report does not pretend to be a standalone evidence export.
- `assessment.sqlite`: derived occurrence index used for duplicate counts. It can be discarded after preserving the reports and input case; it is not an authoritative source.

Duplicate diagnostics distinguish a repeated original-file position, identical raw text and repeated source/host/stream/native IDs. A native ID with different content is a review issue, not automatic proof of tampering; log resets or enrichment can be relevant. Different serialized representations may not be recognized as duplicates. Samples are capped; totals include the full assessment.

A process identity is source- and host-scoped and requires a mapped process entity ID or GUID. Missing stable process IDs remain unresolved; the assessment does not join on PID alone. User name, domain and ID are shown separately without merging identities by username.

## Acceptance

```powershell
.\totenkahn.exe self-test multihost --output-dir 'C:\Reports\multihost-selftest-01'
```

The six synthetic controls check consistent declarations, absent declarations, ambiguous identity, a missing host, an unknown clock and a repeated export. Expected review-needed results count as successful negative controls. Follow the [live acceptance instructions](MULTIHOST_LIVE_ACCEPTANCE.md) for real data. Successful synthetic controls are not real-host certification.
