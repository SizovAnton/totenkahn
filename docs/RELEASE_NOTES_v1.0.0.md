# Totenkahn 1.0.0

**Release candidate.** The Windows lab candidate passed acceptance with the limitations below. Publication is pending. The executable banner and release manifest use version `1.0.0`. Use the release ID and reviewed package hash to distinguish builds of the same version.

[Overview](../README.md) · [Installation](INSTALLATION.md) · [Configuration](CONFIGURATION.md) · [User guide](GUIDE.md) · [Changelog](../CHANGELOG.md)

## What changes for operators

- Start local collection with `manual` or `auto`. For [background sessions](GUIDE.md#background-collection-and-terminal-controls), detaching leaves collection active. Use the same data directory when reconnecting. Check coverage after a pause or interruption.
- Inspect an exported sample before importing it. Choose the [field mapping](CONFIGURATION.md#field-mapping) that matches the actual source. Keep earlier datasets when reimporting with a newer profile.
- Use [resource limits](CONFIGURATION.md#resource-limits) for large imports. Omitting `--engine` selects `auto`. Verify coverage and rejected counts even if integrity checks pass.
- A standalone installation needs no fleet credentials. For distributed evidence checks, inspect [machine access](CONFIGURATION.md#machine-access), executor profiles and recent inventory before [validating a campaign](GUIDE.md#remote-executors-and-campaigns).
- Evaluate single-event rules and [event sequences](SCENARIO_CORRELATION.md) separately. Confirm [Elastic alerts](ACTUAL_ALERT_VALIDATION.md) with the matching rule, host, time window and source event.

## Upgrade and verification

1. Preserve the previous package, manifests, receipts and evidence. Finish active observations and record their report locations.
2. Follow the [installation guide](INSTALLATION.md) to verify and extract the complete candidate into a new directory. Check `release-manifest.json` for version `1.0.0` and compare the archive hash with the reviewed build.
3. Use a separate data directory for candidate checks. Verify effective access, required profiles and dependency status. On managed hosts the data directory must match machine policy.
4. Run offline acceptance and [Windows console checks](WINDOWS_CONSOLE_ACCEPTANCE.md). Check manual attach, detach, pause and recovery on the target host. Record any limitations and the tested release ID.
5. Review [controlled delivery and rollback](CONTROLLED_DELIVERY.md) before activation. Retain the previous release. Rolling back the executable does not restore evidence, host audit settings or changes made by live tests.

## Windows validation

On 2026-12-21, the lab tested candidate `9ab9ceb84ae5e90a3e5f411ee8e642fcf417b190913d0f8760f10be57e9719dc` from a local source snapshot. All 38 quick checks and 890 regression tests passed. The Windows build reported missing cached PowerShell modules during offline acceptance. On the member server, online preparation succeeded after two timeouts and the verified cache supported offline preparation. The local help test matched its rule.

The server passed the offline suite and manual session timing checks. Two deliberate pauses produced two recorded gaps. The uninterrupted control had complete coverage. All three import modes produced the same index hash for 100,000 synthetic rows. Recovery reused 1,000 checkpoint rows. The sample contained 99,998 possible duplicates.

These results apply to the tested package. Documentation changes affect the release manifest. Verify the final package against its own source commit, release ID and checksums before publishing. See [error reports and troubleshooting](GUIDE.md#error-reports-and-troubleshooting).

## Acceptance boundaries

Offline tests use synthetic evidence. They cannot establish live collection, external alert delivery or readiness for every Atomic test. A missing offline dependency can block automated tests while saved-evidence workflows remain available. Review incomplete results and unresolved mappings before making detection claims.

## License

Totenkahn 1.0.0 uses the [Apache License, Version 2.0](../LICENSE). See [NOTICE](../NOTICE) and the [historical MIT license](HISTORICAL_LICENSE.md). The Windows package also includes `THIRD_PARTY_NOTICES.txt` and a `licenses` directory. These cover Atomic Red Team, Invoke-AtomicRedTeam, powershell-yaml and YamlDotNet. The source tree includes the T1033 fixture under the Atomic Red Team MIT license.
