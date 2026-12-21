# Installation and first launch

[Overview](../README.md) · [Installation](INSTALLATION.md) · [Configuration](CONFIGURATION.md) · [User guide](GUIDE.md)

## Obtain the complete Windows package

Use the executable ZIP from a reviewed release or a successful **TOTENKAHN Windows candidate** build. Python and application libraries are bundled; installing Python or editing code is not required on the target machine.

- The downloaded GitHub artifact may wrap an inner `totenkahn-windows-candidate.zip`.
- `ci-windows-*.zip` and diagnostic archives contain reports, not the application.
- GitHub's **Source code (zip)** is source, not a Windows executable distribution.
- Compare the package hash with the reviewed build's ZIP SHA-256. A checksum checks bytes; it does not authenticate the publisher.

```powershell
Get-FileHash -LiteralPath 'C:\Downloads\totenkahn-windows-candidate.zip' -Algorithm SHA256
Expand-Archive -LiteralPath 'C:\Downloads\totenkahn-windows-candidate.zip' -DestinationPath 'C:\Totenkahn'
Set-Location 'C:\Totenkahn'
Test-Path -LiteralPath '.\totenkahn.exe'
Test-Path -LiteralPath '.\totenkahn-setup.exe'
```

Both path checks must return `True`. Use a new directory for each candidate. Do not copy just the executable or overlay a new package onto an older release. Commands below assume PowerShell is in the complete release directory. Copy only the contents of code blocks, not their Markdown fences.

## Prepare base dependencies for automated tests

Offline dump analysis does not require Atomic. Atomic workflows need compatible `powershell_yaml` and `invoke_atomic_red_team` base modules. Preparation discovers existing components, verifies compatibility, presents a plan and asks for approval. Suitable external components are reused without overwriting them.

Where permitted, Windows PowerShell module execution can be enabled for the current process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
.\totenkahn.exe dependencies prepare
```

This policy applies to the current PowerShell session and does not override organizational Group Policy. Review any policy refusal rather than treating it as successful preparation.

For an already approved operation, use `-y` or `--yes`. For an offline host, supply a verified cache:

```powershell
.\totenkahn.exe dependencies prepare --yes
.\totenkahn.exe dependencies prepare --offline --cache 'C:\Packages\TotenkahnCache'
```

Online preparation retries temporary DNS failures, interrupted connections and network timeouts up to twice, after 2 and 5 seconds. The JSON report lists failed attempts in `download_failures` even after a successful retry. TLS verification errors, size mismatches and SHA-256 mismatches stop that download immediately. Offline mode uses only the cache.

Only base modules are prepared here. Definitions, resources and prerequisites are selected for the requested Atomic test; the entire payload collection is not installed on first launch. A missing cache entry or blocked component must remain visible as an unavailable capability. See [dependency management](GUIDE.md#22-dependency-management).

## Check the first launch

```powershell
.\totenkahn.exe --help
.\totenkahn.exe dump profiles
.\totenkahn.exe doctor --mode replay
.\totenkahn.exe dependencies status
.\totenkahn.exe self-test offline --output-dir 'C:\TotenkahnReports\first-run-01'
```

Check the version against the downloaded manifest. All five offline stages should pass. `doctor --mode replay` checks replay prerequisites, not live readiness. Help and profile listing do not install dependencies. Self-tests use synthetic data and do not execute Atomic.

On Windows consoles without VT support, the application uses plain text. `NO_COLOR` disables styling. Structured commands support `--json`; redirected structured results are JSON without the banner. Help and legacy text reports remain text. See [console acceptance](WINDOWS_CONSOLE_ACCEPTANCE.md).

## Data locations and removal

The default data directory is `%LOCALAPPDATA%\totenkahn` on Windows and `~/.local/share/totenkahn` on other platforms. `TOTENKAHN_HOME` overrides it. Explicit `--output-dir` paths take precedence for those results. Keep executable packages, evidence and delivery stores separate.

```powershell
.\totenkahn.exe dependencies remove --dry-run
.\totenkahn.exe dependencies remove --yes
```

Removal preserves external and modified files; inspect the residuals. It does not undo Atomic actions, restore audit settings or remove the portable application directory. Restore eligible owned telemetry changes separately, preserve evidence and then remove the portable directory when no longer needed. Installations managed by `totenkahn-setup` must use their matching uninstall workflow; do not mix ownership records with portable or delivery stores.
