# Stage 6: operational capacity and recovery

## Scope

Measure a reproducible synthetic workflow on the machine that will run it. The capacity supervisor runs import, individual-event Sigma analysis, case timeline, hunting and recovery in a separate worker. Each sample also checks interrupted imports, record-budget recovery, independent concurrent imports and rejection of a competing case writer. No Atomic test, remote query or protection change is performed.

This is capacity acceptance for these workloads, not a universal performance guarantee, live readiness certificate or benchmark of every supported input format. The final v1 integrated acceptance remains stage 7.

## Run on Windows

Use the complete newly built executable directory. From that directory, run the following in PowerShell, one command at a time. Every output directory must be new.

```powershell
.\totenkahn.exe self-test capacity --sizes 1000 --time-budget 300 --max-rss-mib 1024 --max-output-mib 512 --min-free-mib 256 --output-dir 'C:\TotenkahnServer\capacity-1000'
if ($LASTEXITCODE -ne 0) { throw 'Capacity acceptance incomplete. Preserve report and logs.' }
```

After reviewing the small run, measure the larger sample with sufficient free disk space:

```powershell
.\totenkahn.exe self-test capacity --sizes 1000 10000 --time-budget 600 --max-rss-mib 1024 --max-output-mib 2048 --min-free-mib 512 --output-dir 'C:\TotenkahnServer\capacity-10000'
if ($LASTEXITCODE -ne 0) { throw 'Capacity acceptance incomplete. Preserve report and logs.' }
Invoke-Item -LiteralPath 'C:\TotenkahnServer\capacity-10000\report.html'
```

Preserve `manifest.json`, `report.json`, `report.html` and each sample's `supervisor.json`, `stdout.txt`, `stderr.txt` and `operations/report.json`. The remaining sample files contain synthetic evidence and detailed reports. Results require no EDR or SIEM installation.

The equivalent source invocation starts with `python -B main.py`. CI and the Windows candidate builder run a 1,000-event capacity sample. Local Linux checks cannot certify the Windows RSS adapter or frozen executable; run these commands on the target server before accepting stage 6 there.

## Budgets and measurements

| Option / metric | Meaning |
|---|---|
| `--sizes` | One to five unique increasing counts, each 1,000–1,000,000; default 1,000 and 10,000 |
| `--time-budget` | Maximum elapsed seconds per worker; default 900 |
| `--max-rss-mib` | Sampled worker resident memory stop threshold; default 1024 MiB |
| `--max-output-mib` | Cumulative logical bytes under the entire capacity output, including previous samples; default 2048 MiB |
| `--min-free-mib` | Minimum free disk reserve before and during samples; default 256 MiB |
| `peak_traced_mib` | Peak Python allocations traced inside each operation, distinct from RSS |
| `events_per_second` | Requested event count divided by that operation's measured time |
| `output_growth_bytes` | Logical output growth during that operation, not total storage needed by the complete workflow |

The supervisor samples approximately every 250 ms, plus measurement overhead, and prints progress about every ten seconds. These are stop conditions, not OS-enforced quotas: short peaks and output growth between samples can exceed the threshold. Only the worker process is measured, not its process tree or system-wide memory. Logical file size excludes filesystem allocation, external temporary files and executable extraction. Final diagnostic writes need additional free space. Windows uses [GetProcessMemoryInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo); Linux reads resident pages from `/proc`.

A budget breach stops and reaps the worker, retains partial files and returns `needs_verification` (exit 3). Missing RSS measurements cannot produce capacity PASS. Worker errors return an error; cancellation is `interrupted`. Do not treat partial worker reports as complete evidence. There is no automatic deletion or resume.

## Bound an ordinary import

These guards are available independently of the synthetic capacity test:

```powershell
.\totenkahn.exe dump import 'C:\Evidence\events.jsonl' --profile generic-v1 --max-records 10000 --max-source-mib 128 --output-dir 'C:\Evidence\import-bounded'
```

The record limit counts read records across all files, including rejected records. Exactly the limit can complete if there is no further record. The source-byte limit checks cumulative original file sizes before copying each source; it is not an output quota or a replacement for expanded gzip limits. Both options are optional positive integers. A breach records `resource_limit`, incomplete coverage and `needs_verification`; previously copied originals are retained. The next record may have been decoded to detect the boundary. A source growing during copying is still governed by the existing source-change checks, not a hard disk quota.

Recover retained evidence into a new directory:

```powershell
.\totenkahn.exe dump recover 'C:\Evidence\import-bounded' --output-dir 'C:\Evidence\import-recovered'
```

Recovery verifies retained originals and rebuilds the index; it does not resume a row offset or recover sources that were never copied. Review coverage warnings even when recovered originals are intact. The original dataset is not modified. Keep partial artifacts after cancellation; inspect their manifest before recovery. Never remove a lock merely because an operation appears slow.

## Concurrent work

Independent operations must use separate new output directories. Case mutations use an exclusive local lock. A competing writer is rejected before modification; the owner removes its lock only if its ownership token still matches. This is advisory local coordination, not distributed locking, hostile-process protection or multi-user authorization. After a crash, confirm the owner process is no longer active and preserve the case before reviewing a stale lock manually.

## Development measurement, 2026-12-09

Linux source run, Python 3.14; synthetic generic JSONL with alternating positive/negative markers. All 26 semantic/reliability checks passed per sample. This includes additional copied snapshots and recovery datasets; output is not just the input or one report.

| Events | Whole worker seconds | Peak sampled RSS | Cumulative output at sample end |
|---:|---:|---:|---:|
| 1,000 | 10.809 | 53.2 MiB | 93.1 MiB |
| 10,000 | 98.515 | 54.9 MiB | 982.4 MiB |

The 10,000-event sample measured import 6.595 s, Sigma 40.436 s, timeline 15.676 s, hunting 24.672 s and recovery 6.939 s. Detailed HTML evidence dominates disk growth; do not extrapolate these figures to a different source, rule, host or higher event count. Larger sizes are accepted by the interface but have not been qualified by this run. Start small and review storage before increasing them.
