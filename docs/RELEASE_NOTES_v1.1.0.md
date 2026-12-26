# Totenkahn 1.1.0 — Sigma core compatibility

Release candidate for isolated acceptance. The application version identifies the target release. Confirm the exact package using its manifest and delivery review before installation. Windows acceptance and publication are pending.

## What changes

- The local engine accepts grouped conditions with `1 of` and `all of`, selection patterns, condition lists and alternative maps. The [contract](RULE_VALIDATION_CONTRACT.md) documents how missing data affects evaluation.
- `rule audit --rules-dir rules --json` inspects a tree without collecting events. Save JSON and pass it with `--baseline` on a later run to identify changes for the same file contents.
- `rule inspect` and `rule audit` report schema and metadata findings separately. Add `--strict` to gate on the fixed detection-rule schema profile and, for directories, ID and name uniqueness. A condition list can run locally but fail this schema.
- The development corpus was SigmaHQ/sigma revision 5fe667d, rules/windows. Local inspection accepted 2,245 of 2,427 files, up from 1,001. No formerly compatible file was rejected. This measures syntax acceptance only. Unsupported examples include regular expressions, windash and unbound keywords.

## Upgrade and verification

Keep the previous binary, configuration and saved evidence. Extract to a fresh directory, check the manifest against the reviewed delivery, and run offline acceptance before activation. New decisions use totenkahn-rule-v1.1. Preserve earlier reports with their original contract IDs. Repeat any locally maintained rule gates on the same saved evidence. Previously unsupported rules may now be evaluated.

The [operator guide](GUIDE.md) describes replay and diagnostics. Review incomplete telemetry separately. No live alert, EDR delivery or full Sigma backend equivalence is inferred.
