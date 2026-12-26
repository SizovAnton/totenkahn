# Totenkahn changelog

## 1.1.0 — Unreleased

- Support grouped conditions, condition lists and lists of field maps with per-alternative evidence.
- Add repository audits, file-hash comparisons, separate metadata findings and optional strict gates.
- Expand portable rule acceptance from 14 to 24 checks. See [release notes](docs/RELEASE_NOTES_v1.1.0.md).

## 1.0.0 — 2026-12-21

The [release notes](docs/RELEASE_NOTES_v1.0.0.md) describe the candidate and the Windows acceptance results. Changes below are relative to v0.1.0.

### Added

- [Error reporting and troubleshooting](docs/GUIDE.md#error-reports-and-troubleshooting) covers diagnostic files, exit codes, recovery and redaction.
- Background manual observations with timed collection, pause, resume, detach, recovery and reporting of coverage gaps.
- Multi-host evidence assessment, rule compatibility checks, event sequence analysis and verification of Elastic alerts against their source events.
- Executor profiles, machine access policies, certificate rotation and revocation, and campaigns with dependencies, expectations and cancellation.
- Resource budgets, native column processing, import recovery and operational self-tests.
- Separate guides for [installation](docs/INSTALLATION.md), [configuration](docs/CONFIGURATION.md) and [daily operation](docs/GUIDE.md).

### Changed

- Base dependency preparation records failed download attempts and retries temporary network failures. The Windows package includes license texts for Atomic Red Team, Invoke-AtomicRedTeam, powershell-yaml and YamlDotNet.
- Use `manual` and `auto` directly. Saved-session replay continues to use `test replay`.
- Dump operations default to automatic engine selection. Python remains responsible for Sigma decisions.
- The Windows build checks version-specific release notes and includes the changelog and attribution notice.
- Totenkahn moves from MIT to [Apache License 2.0](LICENSE). Third-party licenses remain separate.

### Fixed

- Improved handling of transient Windows file locks during observation, report replacement and capacity testing.
- Clarified terminal feedback when detaching from an active session and improved Windows console compatibility.
- Corrected field interpretation for Splunk Windows Security process events.

## 0.1.1 — Development only

Internal builds on `develop/v1.0` used this identifier during development. Their changes are summarized under 1.0.0. There is no separate release tag for this identifier.

## 0.1.0 — 2026-11-28

The initial tagged release covered local evidence analysis, threat hunting, reviewed findings and detection regression. See the [original release notes](docs/RELEASE_NOTES_v0.1.0.md) and [historical MIT license](docs/HISTORICAL_LICENSE.md).
