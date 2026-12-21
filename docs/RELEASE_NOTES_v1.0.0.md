# Totenkahn 1.0.0

**Release candidate.** Final Windows acceptance and release review are pending. The executable banner and release manifest use version `1.0.0`. Use the release ID and reviewed package hash to distinguish builds of the same version.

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

## Acceptance boundaries

Offline tests use synthetic evidence. They cannot establish live collection, external alert delivery or readiness for every Atomic test. A missing offline dependency can block automated tests while saved-evidence workflows remain available. Review incomplete results and unresolved mappings before making detection claims.

## License

Totenkahn 1.0.0 uses the [Apache License, Version 2.0](../LICENSE). See [NOTICE](../NOTICE) and the [historical MIT license](HISTORICAL_LICENSE.md). The Windows package also includes `THIRD_PARTY_NOTICES.txt` and a `licenses` directory. The Red Canary test fixture retains its own MIT license in the source tree.
