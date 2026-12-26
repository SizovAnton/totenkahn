# Totenkahn — Open-Source Detection Validation Platform

[![Release](https://img.shields.io/github/v/release/SizovAnton/totenkahn?label=Release&color=blue)](https://github.com/SizovAnton/totenkahn/releases/latest)
[![CI](https://github.com/SizovAnton/totenkahn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SizovAnton/totenkahn/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6)](docs/INSTALLATION.md)
[![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Downloads](https://img.shields.io/github/downloads/SizovAnton/totenkahn/total?label=Downloads)](https://github.com/SizovAnton/totenkahn/releases)
[![Website](https://img.shields.io/badge/Website-Totenkahn-00bfa5?logo=githubpages&logoColor=white)](https://sizovanton.github.io/totenkahn/)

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
**[Changelog](CHANGELOG.md)** ·
**[Official Website](https://sizovanton.github.io/totenkahn/)** ·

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

## Use Cases

### Detection Engineering

Validate detection logic before introducing rule changes into production environments.

- Evaluate supported Sigma rules against saved security events.
- Identify missing fields and incompatible data mappings.
- Inspect individual rule conditions and matching decisions.
- Compare detection behavior across multiple rule revisions.
- Identify previously detected events that no longer match.

### Security Operations Center (SOC)

Investigate security events and evaluate the quality of available detection evidence.

- Review collected endpoint telemetry.
- Investigate missing or unexpected detection results.
- Analyze security events exported from Elastic and Splunk.
- Correlate related activity across multiple hosts.
- Preserve investigation findings and supporting evidence.

### SIEM and EDR Validation

Assess whether endpoint activity is visible in security monitoring systems.

- Compare local Windows events with exported SIEM records.
- Validate the availability of required telemetry fields.
- Review event ingestion and normalization results.
- Verify supported Elastic Security alerts against their original source events.
- Distinguish missing telemetry from missing detection evidence.

### Sigma Rule Development

Develop and maintain detection rules using reproducible evidence-based tests.

- Inspect supported Sigma syntax and modifiers.
- Test positive and negative event samples.
- Evaluate rules against historical datasets.
- Review detailed explanations of detection decisions.
- Preserve reusable regression test cases.

### Threat Hunting

Investigate security hypotheses using structured event analysis.

- Search and filter imported security datasets.
- Build reusable hunting hypotheses.
- Investigate process relationships and event sequences.
- Review findings across multiple evidence sources.
- Convert reviewed findings into reusable detection tests.

### Detection-as-Code and CI/CD

Automate detection quality checks throughout the rule development lifecycle.

- Validate rule changes in automated pipelines.
- Compare baseline and candidate rules.
- Detect unexpected changes in detection behavior.
- Apply configurable regression acceptance criteria.
- Generate machine-readable validation reports.
- Integrate detection checks with GitHub Actions.

### Windows Security Telemetry Validation

Assess the availability and quality of Windows security logging.

- Inspect Windows Security and Sysmon process creation events.
- Verify the presence of command-line and process information.
- Identify missing telemetry and incomplete observations.
- Compare collected evidence across Windows hosts.
- Review telemetry readiness before authorized live testing.

### Purple Team and Security Validation Labs

Support controlled collaboration between security testing and detection engineering teams.

- Observe authorized test activity in isolated environments.
- Evaluate whether the expected telemetry was generated.
- Compare observed events with detection rule expectations.
- Review evidence collected during validation exercises.
- Document detection coverage limitations and unresolved results.

### Multi-Host Investigation

Analyze evidence collected from multiple endpoints and environments.

- Combine independent evidence sources into investigation cases.
- Review host identity and source consistency.
- Evaluate event ordering and clock uncertainty.
- Identify duplicate and conflicting records.
- Coordinate approved validation tasks across distributed executors.

### Cybersecurity Research and Education

Provide a reproducible environment for studying detection engineering and security analytics.

- Explore how detection rules evaluate security events.
- Study the relationship between telemetry and detection logic.
- Experiment with synthetic datasets and saved observations.
- Compare rule behavior across different data sources.
- Demonstrate detection validation and regression testing workflows.

## Quick Start

Explore Totenkahn using the built-in offline validation suite with synthetic security events.

No Python installation, Atomic Red Team installation, SIEM connection or external test environment is required for this example.

### 1. Download

Download the Windows x64 ZIP archive and `SHA256SUMS` from the [latest release](https://github.com/SizovAnton/totenkahn/releases/latest).

Verify the archive checksum before running the application.

```powershell
Get-FileHash .\Totenkahn-1.0.0-Windows-x64.zip -Algorithm SHA256
```

Compare the result with the checksum published in the release notes.

### 2. Extract

Extract the complete archive into a new directory.

```powershell
Expand-Archive -LiteralPath .\Totenkahn-1.0.0-Windows-x64.zip -DestinationPath .\Totenkahn
Set-Location .\Totenkahn
```

Keep all bundled files and directories together.

### 3. Explore the CLI

```powershell
.\totenkahn.exe --help
```

List available data import profiles.

```powershell
.\totenkahn.exe dump profiles
```

### 4. Run your first validation

```powershell
.\totenkahn.exe self-test offline --output-dir .\first-check
```

The offline validation suite runs five stages of synthetic checks without executing Atomic tests or collecting live endpoint telemetry.

Use a new output directory for each run.

### 5. View the results

Open the generated HTML report.

```powershell
Invoke-Item .\first-check\index.html
```

Or inspect the structured JSON report.

```powershell
Get-Content .\first-check\report.json -Raw | ConvertFrom-Json
```

A successful run confirms that the tested offline workflows are functioning correctly.

Live telemetry collection, automated security testing and external SIEM validation require separate preparation and acceptance.

### Next Steps

- [Installation and dependency preparation](docs/INSTALLATION.md)
- [Profiles, configuration and access policies](docs/CONFIGURATION.md)
- [Complete command reference](docs/GUIDE.md)
- [Sigma rule validation](docs/RULE_VALIDATION_CONTRACT.md)
- [Multi-host evidence analysis](docs/MULTIHOST_EVIDENCE.md)
- [Event scenarios and correlation](docs/SCENARIO_CORRELATION.md)
- [Elastic Security alert validation](docs/ACTUAL_ALERT_VALIDATION.md)
- [Troubleshooting and error reports](docs/GUIDE.md#error-reports-and-troubleshooting)

## Development preview — Sigma rule audit

Run `python main.py rule audit --rules-dir rules/windows --json` from the development checkout. This reports local rule compatibility and schema findings separately. Add `--strict` to require schema compliance and unique IDs and names. The [contract](docs/RULE_VALIDATION_CONTRACT.md#repository-audit) explains comparison reports, grouped conditions and lists of maps. The published v1.0.0 binary predates this command.

## How It Works

Totenkahn connects security telemetry, detection logic and supporting evidence into a reproducible validation workflow.

```mermaid
flowchart TD
    A[Windows Telemetry] --> D[Evidence Collection and Import]
    B[Saved Sessions] --> D
    C[Elastic and Splunk Exports] --> D

    D --> E[Normalization and Integrity Checks]

    E --> F[Sigma Rule Evaluation]
    E --> G[Threat Hunting]
    E --> H[Event Correlation]

    F --> I[Detection Results]
    G --> I
    H --> I

    I --> J[Reports and Investigation Findings]
    I --> K[Detection Regression Testing]

    L[Elastic Alert Evidence] --> M[Alert Verification]
    E --> M
    M --> J

    K --> N[CI/CD Validation]

    style D fill:#164e63,color:#ffffff
    style E fill:#155e75,color:#ffffff
    style I fill:#0f766e,color:#ffffff
    style J fill:#166534,color:#ffffff
    style N fill:#166534,color:#ffffff
```

Detection decisions, telemetry availability and external alert confirmation are evaluated separately.

Every result should be interpreted within the scope of the supplied evidence and the capabilities of the selected validation workflow.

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
