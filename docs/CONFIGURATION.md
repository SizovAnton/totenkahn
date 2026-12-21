# Profiles, configuration and protection

[Overview](../README.md) · [Installation](INSTALLATION.md) · [User guide](GUIDE.md)

## Choose the right setting

| Goal | Setting | Scope |
|---|---|---|
| Map source fields | `--profile` on dump import | One dataset |
| Budget disk, CPU and memory | `--resource-profile` and explicit limits | One job |
| Select approved local evidence | Fleet profile name | One executor |
| Authorize users and nodes | Machine access policy | One machine |

## Files and data locations

The application reads `config/default.config` and an optional `config/config.json` override. Both contain JSON objects. Nested objects merge recursively. Arrays such as `sources` replace the entire existing list. The Windows build generates an empty override. Avoid editing a verified release in place because its manifest covers packaged files.

For a separate working directory, set the following in PowerShell before starting the application. Use the same directory in each terminal that manages a session.

```powershell
$env:TOTENKAHN_HOME = 'C:\TotenkahnData'
.\totenkahn.exe access show --json
.\totenkahn.exe dependencies status
```

The application maintains dependency generations in `settings.json` under the data directory. Manage them through [dependency commands](GUIDE.md#22-dependency-management). For network modes the directory must match the machine policy.

## Field mapping

```powershell
.\totenkahn.exe dump profiles
.\totenkahn.exe dump preview 'C:\Evidence\security.csv' --profile splunk-windows-security-v1 --limit 3
```

For Splunk Windows Security 4688 check `Process_Command_Line`. For Sysmon process creation check `CommandLine` with `splunk-sysmon-v1`. For Elastic Discover inspect the exported `fields` structure. Verify timestamps, host identity and missing values before importing. See [normalization profiles](GUIDE.md#15-normalization-profiles).

## Resource limits

```powershell
.\totenkahn.exe dump import 'C:\Evidence\events.jsonl' --name sample --resource-profile production --threads 2 --max-rss-mib 512 --min-free-mib 1024
```

Omitting `--engine` selects `auto`. The native engine can accelerate supported column operations. Sigma decisions still use Python. Scheduling uses `--strategy auto` by default. Measure representative data before choosing explicit limits.

The default resource profile is `production`. In `lab`, time and RSS have no default quota. Emergency safeguards still apply. Use `--max-output-mib` for output size and `--shared-rss-mib` for registered dump processes sharing a data directory. Sampled limits can be exceeded between checks. Review [recovery](GUIDE.md#21-dataset-recovery) if processing stops early.

## Machine access

Without a machine policy, Totenkahn defaults to standalone mode with application administrator rights. OS permissions still apply. Local work needs no fleet keys or certificates. On shared systems, restrict access to files independently of CLI permissions.

```powershell
.\totenkahn.exe access show --json
.\totenkahn.exe access example --json
.\totenkahn.exe access validate 'C:\Policies\access.json' --json
```

Use the example as a starting point for the current identity. Validation reads a candidate without installing it. A machine administrator provisions the reviewed JSON as the 64-bit `AccessPolicy` string value under `HKLM\SOFTWARE\Totenkahn` on Windows. On Linux use `/etc/totenkahn/access.json`. Both file and containing directory must belong to root and disallow writes by group and others. Verify effective access separately for each account.

- `standalone` uses a null `home`. The network modes `controller`, `executor` and `combined` require an absolute `home`.
- `users` maps Windows `sid:` or Linux `uid:` identities to administrator or operator entries. Limit operator permissions and target groups. Use `read_only` for review accounts.
- `groups` maps group names to nodes. `executors` binds nodes to dedicated OS accounts outside `users`. A bound executor can poll for its own work. Revocation requires controller administration.
- Keep private keys on their respective machines. Check certificate expiry and fingerprints before use. A revoked node can still have an unexpired certificate.

### Example policy for reviewing local reports

Validate the policy on the target operating system. Windows accepts SID keys and Linux accepts UID keys. Replace the example Windows SID with the identity shown by `access show --json`. This example grants read-only access to the listed operations for a dedicated reviewer. It does not include an administrator. Keep a separate administrator entry if needed. Validate the candidate before provisioning it.

```json
{
  "version": 1,
  "mode": "standalone",
  "home": null,
  "groups": {},
  "executors": {},
  "users": {
    "sid:S-1-5-21-100-200-300-1001": {
      "role": "operator",
      "read_only": true,
      "permissions": ["reports", "dump"],
      "groups": []
    }
  }
}
```

Use `uid:1001` as an example Linux identity. The read-only operator can inspect session status and existing datasets. Writing an exported report also requires write access and the `export` permission. A machine policy replaces the standalone fallback. Check all intended accounts before deploying it.

## Executor profiles and telemetry

An administrator approves a local dataset and optionally a reviewed rule and mapping with `fleet approve`. The resulting `executors/<node>/profiles/<profile>/policy.json` records paths and hashes. A dataset alone permits verification. Analysis also requires a rule. Check `fleet inventory --warn-before 1d` for recent contact and available operations before [starting a campaign](GUIDE.md#remote-executors-and-campaigns).

For `fleet submit`, `--ttl` controls how long a task can be accepted. The default is 30 minutes. Use `1h` for an hour. Set manual observation duration separately.

Review [telemetry readiness](GUIDE.md#23-telemetry-readiness) before approving host-wide changes. A resource profile does not grant access or modify host protection settings.
