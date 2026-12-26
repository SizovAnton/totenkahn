# Single-event rule validation contract

Development contract `totenkahn-rule-v1.1` extends the single-event subset from v1.0.0 (`totenkahn-rule-v1`). Existing reports keep their original IDs. Use the [Sigma rules specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) for the upstream format. The local contract below defines supported behavior.

## Inspect before execution

```powershell
.\totenkahn.exe rule support
.\totenkahn.exe rule inspect .\rules\candidate.yaml
.\totenkahn.exe rule inspect .\rules\candidate.yaml --json
```

Inspection reads the rule, records its SHA-256, validates every detection block (including unused blocks), and lists referenced and unused blocks. It does not import events, install components or execute commands. PASS means compatible syntax and values; it does not mean a detection succeeded or that sufficient telemetry exists. JSON inspection failures distinguish `invalid_rule` and `unsupported_rule`, with a reason and location. Filesystem failures remain separate errors.

## Repository audit

Run from the development source tree. Use a new destination for each redirected report.

```sh
python main.py rule audit --rules-dir rules/windows --json > before.json
python main.py rule audit --rules-dir rules/windows --baseline before.json --json > after.json
```

The audit visits regular YAML files recursively (.yml and .yaml, case insensitive), skips symlinked directories and reports file links as errors. Each file has a relative path, status, hash when readable within the size limit, and first rejection reason if available. The percentage uses all candidate files. A referenced field counts once per compatible rule, including fields in alternative branches. These frequencies do not measure telemetry coverage or field necessity. The compatibility percentage excludes schema and metadata decisions.

Exit 0 requires a nonempty directory with every rule compatible. Exit 2 indicates a rejected rule or an operation error. Check the report before treating an exit code as a finding. The baseline compares the same relative path and SHA-256. Added, removed, changed and unverified files stay separate from gained or lost support.

## Schema and metadata

Both inspect and audit check parsed rules offline using the fixed profile
`sigma-detection-rule-schema-v2.0.0+uuid`. It implements the constraints of the
[SigmaHQ detection-rule schema](https://github.com/SigmaHQ/sigma-specification/blob/main/json-schema/sigma-detection-rule-schema.json)
titled V2.0.0 (2024-08-08) with UUID format checks. Upstream changes require a
profile review. YAML date objects in date and modified are normalized to ISO dates.
Unreadable files and YAML rejected before parsing get not_evaluated.

```sh
python main.py rule inspect candidate.yml --strict --json
python main.py rule audit --rules-dir rules/windows --strict --json
```

By default only local compatibility gates success. Strict mode also requires schema
success and, for audits, unique IDs (case-insensitive) and names (exact).
Warnings about missing IDs, self-references, blank strings and date consistency
are advisory. Each file reports counts and up to 50 errors and 50 warnings.
The audit counts affected paths using those displayed errors. Compare baseline
results for engine support only. No schema differences are inferred from old reports.

A list of conditions runs locally under the Sigma 2.1 text specification but
violates the string constraint in this schema profile. Conversely, a structurally
valid rule using an unsupported modifier fails local inspection. Neither check
establishes that a rule will detect a particular event.

## Compatibility matrix

| Construct | Behavior |
|---|---|
| Logsource | Nonempty dictionary with product, service or category; optional definition is descriptive. All values are nonempty strings. Other keys rejected |
| Selection | Nonempty map or list of nonempty maps. AND within a map, OR across maps. Validate unused selections but evaluate only referenced selections |
| Condition | Exact named references, lowercase `not`, `and`, `or`, parentheses. Precedence: group, NOT, AND, OR. A list of conditions uses OR. Undefined references rejected |
| Groups | `1 of` uses OR and `all of` uses AND. `them` excludes names starting with an underscore. Explicit case-sensitive selection patterns support * at any position. An empty expansion is invalid | |
| Plain text | Full-string Sigma-pattern equality; `*` means any sequence, `?` one character; backslash escapes wildcard/backslash. Case-insensitive by default |
| contains / startswith / endswith | Pattern match within / at start / at end of the actual value; newline supported; end means actual end, not the position before a trailing newline |
| cased | Case-sensitive text, alone or with one text comparison modifier |
| Expected list | OR by default. Final `all` requires every expected value; an empty expected list is invalid |
| Actual list | Any element may satisfy each expected value; different elements may witness different values under `all`. Preserve per-element checks |
| exists | Boolean expectation only; present null and empty arrays are present. Only this operator explicitly tests absence |
| Bare null | Compare the entire present field to null. Empty string/list is not null. Missing field remains unknown |
| gt / gte / lt / lte | Finite decimal strings, integers or floats. No boolean, null, units, hex, whitespace or nonfinite values |
| cidr | Strict IPv4/IPv6 network with prefix; actual must be an unscoped address. Different IP versions do not match |
| Modifier composition | At most one comparison, optional cased for text, optional final all for expected lists. Other combinations rejected |
| Rule YAML | One document, string mapping keys, no duplicate keys or merge keys. Preserve exact original rule text and hash |

Unsupported: unbound keyword selections, Boolean comparisons outside exists, aggregation pipes, timeframe, correlation, regular expressions, field references, encoding and all other unlisted modifiers. These produce errors, not an empty match set. Descriptive top-level metadata does not change matching. `action` and `correlation` are explicitly rejected.

Conditions share limits of 4,096 characters, 256 tokens and 1,024 expanded group references per rule. Nesting is limited to 32 parentheses. These are parser guards, not certified production throughput limits. Arbitrary regular expressions are not executed.

## Decisions and uncertainty

| Result | Meaning |
|---|---|
| MATCH | Applicable source and supported complete referenced values; condition true |
| NO MATCH | Applicable source and supported complete referenced values; condition false |
| INSUFFICIENT DATA | Unknown source, source/mapping conflict, or a missing/unsupported referenced value |
| NOT APPLICABLE | A known source attribute differs from the rule's required source |
| invalid_rule | Malformed YAML, duplicate keys, invalid schema/value, missing reference or condition limit |
| unsupported_rule | A construct outside the declared local subset |
| Processing error | IO, integrity, interruption or other execution problem; not a detection result |

The uncertainty policy is intentionally conservative: **any uncertain referenced field prevents a confirmed event decision**, even in `true OR unknown` or `false AND unknown`. NOT cannot turn unknown into a match. This is a declared evidence-validation policy, not an assertion that all Sigma backends use this policy.

An actual array containing a supported match and an unsupported value remains insufficient. An empty actual array is a known array with no matching elements. A present null can satisfy an explicit bare-null comparison, but cannot be silently converted to an empty string. Text matching accepts strings and integers (decimal string conversion); it does not stringify containers or booleans. Null inside an expected list is rejected.

Dump analysis, saved-session/live matching and regression use the shared matcher. The dump adapter also checks import provenance and source conflicts. An explicit `exists` check cannot repair a known normalization/conversion conflict. Extra dump safeguards may therefore retain insufficient-data status even where an isolated field predicate is evaluable.

Existing JSON consumers keep `Selection` (true/false/null), `Checks`, `Block Results` and `Condition Explanation`. New engine results include `Rule Contract`, `Decision` and `Evidence Chain`. Missing-field checks now have `Matched: null` and `Unknown: true`; consumers must not coerce these to false. Legacy grouped `Skipped` counts remain for compatibility; `Decision Summary` distinguishes the new decisions. For a list of maps, each check carries a one-based `Alternative` index and a prefixed key so duplicate field names survive. Historic reports are not rewritten.

## Evidence and explanation

The recorded chain is:

```text
Source / hash / position -> mapping -> actual field and presence
  -> operator and expected value -> element checks -> block
  -> Boolean condition -> decision and reason
```

Dump records include source SHA-256, ordinal, locator and mapping traces. Live/replay results identify the event, computer, channel/provider and run reference where available; they do not invent an original-file hash that was never captured. Full checks and condition trees remain in JSON; compact explanations can truncate large trees and explicitly refer to recorded details.

Example: CommandLine is present as `cmd.exe --benign`. `contains --review` is false. Selection is false. Condition `selection` is false. Decision is NO MATCH. If CommandLine is absent, its check, block and dependent condition are unknown; decision is INSUFFICIENT DATA, including for `not selection`.

## Expectations and CI

Processing status is separate from event decisions and engineer expectations. Zero matches alone does not fail `dump analyze`. Regression/CI must use reviewed positive and negative expectations, preserve evidence and compare the candidate to a baseline.

Missing/unknown selected evidence cannot satisfy a negative expectation and cannot be classified as an improvement. An invalid or unsupported candidate must fail evaluation. Existing missing-result and incomplete-collection guards remain active. This stage does not change previously reviewed expectations automatically.

## Acceptance

```powershell
.\totenkahn.exe self-test rules --output-dir 'C:\TotenkahnTests\rules-01'
Invoke-Item 'C:\TotenkahnTests\rules-01\report.html'
```

Use a new directory. Twenty-four portable controls cover grouped conditions, alternative maps, condition lists, positive/negative, missing under NOT, null/empty, explicit absence, multivalue all, mixed-type uncertainty, case sensitivity, numbers, invalid numbers, CIDR, unsupported regex and duplicate YAML. PASS requires all controls; JSON includes inputs/evaluations and hashes. No Atomic action or external service is involved. CI and the Windows candidate builder run this check and preserve its reports.

The source unit suite additionally covers condition precedence/limits, source mismatch vs unknown, unused block rejection, YAML merge/multiple documents, CLI JSON, per-element witnesses and negative expectations under uncertainty. Existing findings/regression suites continue to test deliberate candidate regressions. Real supplied Sysmon exports can validate the mapping/explanation path but cannot establish full source coverage, cross-host causality or a real EDR alert. Frozen Windows acceptance remains separate and pending until the engineer runs the new build.
