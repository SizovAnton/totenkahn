# Totenkahn

Totenkahn helps detection engineers test Windows telemetry, investigate saved evidence and check whether rule changes introduce regressions.

- Collect events during manual or automated tests and replay saved sessions.
- Import Windows, Elastic and Splunk evidence, inspect field mappings and correlate activity across hosts.
- Evaluate Sigma rules, investigate hypotheses and turn reviewed findings into regression tests.
- Coordinate approved evidence checks across executors and compare expected decisions with results.
- Verify Elastic alerts against their source events and produce reports for CI and release review.

[Installation and first launch](docs/INSTALLATION.md) · [Profiles, configuration and protection](docs/CONFIGURATION.md) · [User guide and command examples](docs/GUIDE.md) · [Error reports and troubleshooting](docs/GUIDE.md#error-reports-and-troubleshooting)

## Security, restrictions and risks

Start with offline evidence. Use an isolated, authorized lab for live tests. Automated actions can change host state or interrupt services. Review the plan, prerequisites and recovery procedure before approving changes. Cleanup cannot guarantee rollback.

Audit settings can affect the entire host. Command lines and exported reports can contain credentials and personal information. Restrict access to evidence, review exports and keep private keys out of report archives.

Standalone operation requires no fleet certificates. Protect the local account and data directory. For networked checks, separate operator and executor identities, restrict approved datasets and keep controller administration separate from routine work. Check [effective access](docs/CONFIGURATION.md#machine-access) before enabling network services.

## Known limitations

- A local match alone cannot establish that an EDR or SIEM raised an alert. [Elastic validation](docs/ACTUAL_ALERT_VALIDATION.md) requires independent evidence.
- The [supported Sigma subset](docs/RULE_VALIDATION_CONTRACT.md) has explicit limits. Missing telemetry, unsupported fields and gaps can leave a decision unresolved.
- Offline self-tests do not establish live telemetry readiness or the availability of test-specific dependencies. Check the intended host separately.
- Large imports can exhaust disk or memory. Review [capacity and recovery](docs/OPERATIONAL_CAPACITY.md) and verify incomplete runs before relying on them.

The 1.0.0 candidate passed the Windows lab checks. Publication is pending. See the [release notes](docs/RELEASE_NOTES_v1.0.0.md), [changelog](CHANGELOG.md) and [v1 contract](docs/V1_CONTRACT.md).

Copyright 2026 SizovAnton. Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
