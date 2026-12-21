# Totenkahn — Open-Source Detection Validation Platform

[![Release](https://img.shields.io/github/v/release/SizovAnton/totenkahn?label=Release&color=blue)](https://github.com/SizovAnton/totenkahn/releases/latest)
[![CI](https://github.com/SizovAnton/totenkahn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SizovAnton/totenkahn/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6)](docs/INSTALLATION.md)
[![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Downloads](https://img.shields.io/github/downloads/SizovAnton/totenkahn/total?label=Downloads)](https://github.com/SizovAnton/totenkahn/releases)

**Test detection rules. Validate telemetry. Investigate evidence. Prevent detection regressions.**

Totenkahn is an open-source detection validation platform designed for detection engineers, SOC analysts, threat hunters and security researchers.

It helps security teams evaluate Sigma rules, validate Windows security telemetry, investigate collected evidence, verify SIEM alerts and automate detection regression testing.

Totenkahn supports both standalone local workflows and coordinated evidence validation across multiple hosts. It provides traceable results that help explain why a detection matched, failed to match or lacked sufficient evidence.

**[Download Latest Release](https://github.com/SizovAnton/totenkahn/releases/latest)** ·
**[Quick Start](#quick-start)** ·
**[Installation](docs/INSTALLATION.md)** ·
**[Configuration](docs/CONFIGURATION.md)** ·
**[Documentation](docs/GUIDE.md)** ·
**[Troubleshooting](docs/GUIDE.md#error-reports-and-troubleshooting)** ·
**[Changelog](CHANGELOG.md)**

---

## Key Features

- **Detection Validation** — Evaluate detection rules against collected telemetry and saved evidence.
- **Sigma Rule Testing** — Inspect rule compatibility, evaluate supported Sigma conditions and explain individual decisions.
- **Windows Telemetry** — Collect and analyze Windows Security and Sysmon events.
- **Manual Testing** — Run interactive and background observations with pause, resume, detach and recovery capabilities.
- **Automated Testing** — Integrate with Atomic Red Team for controlled security validation in authorized environments.
- **Evidence Analysis** — Import, normalize, search, filter and analyze security event datasets.
- **Threat Hunting** — Investigate hypotheses, review findings and preserve supporting evidence.
- **Multi-Host Analysis** — Correlate evidence across hosts while accounting for identity, time and coverage limitations.
- **Scenario Validation** — Evaluate event sequences, relationships, ordering and time constraints.
- **SIEM Integration** — Analyze exported Elastic and Splunk evidence and validate supported Elastic Security alerts against their source events.
- **Detection Regression Testing** — Compare rule revisions and identify lost detections.
- **Detection-as-Code** — Integrate detection validation into CI/CD workflows.
- **Distributed Validation** — Coordinate approved evidence checks across executors using access policies and authenticated communication.
- **Evidence Integrity** — Verify dataset integrity, preserve source references and maintain traceable analysis results.
- **Performance Management** — Use native processing, configurable resource budgets and checkpoint recovery for large datasets.
- **Reporting** — Generate structured JSON, HTML and supported JUnit reports for investigation and automated validation.

## Security, restrictions and risks

Start with offline evidence. Use an isolated, authorized lab for live tests. Automated actions can change host state or interrupt services. Review the plan, prerequisites and recovery procedure before approving changes. Cleanup cannot guarantee rollback.

Audit settings can affect the entire host. Command lines and exported reports can contain credentials and personal information. Restrict access to evidence, review exports and keep private keys out of report archives.

Standalone operation requires no fleet certificates. Protect the local account and data directory. For networked checks, separate operator and executor identities, restrict approved datasets and keep controller administration separate from routine work. Check [effective access](docs/CONFIGURATION.md#machine-access) before enabling network services.

## Known limitations

- A local match alone cannot establish that an EDR or SIEM raised an alert. [Elastic validation](docs/ACTUAL_ALERT_VALIDATION.md) requires independent evidence.
- The [supported Sigma subset](docs/RULE_VALIDATION_CONTRACT.md) has explicit limits. Missing telemetry, unsupported fields and gaps can leave a decision unresolved.
- Offline self-tests do not establish live telemetry readiness or the availability of test-specific dependencies. Check the intended host separately.
- Large imports can exhaust disk or memory. Review [capacity and recovery](docs/OPERATIONAL_CAPACITY.md) and verify incomplete runs before relying on them.

Copyright 2026 SizovAnton. Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
