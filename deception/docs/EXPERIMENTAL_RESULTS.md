# Controlled experimental results

Measured: 2026-11-29T13:59:11.873543+00:00 to 2026-11-29T13:59:55.410677+00:00

12 labeled scenarios authored separately from development fixtures; 2 repetitions per mode;
24 SSH sessions per mode / 48 total. Labels describe observed behavior, not malicious intent.
Baseline is the same pinned Cowrie/relay/normalization with WARDEN scoring/lures/adaptation off.
It is a capability comparison, not a comparison against another detection algorithm.

| Metric | Baseline | Enhanced |
| --- | ---: | ---: |
| Expected / captured core events | 122 / 122 | 122 / 122 |
| Micro precision / recall / F1 (including unknown) | 0.25 / 0.2143 / 0.2308 | 0.9286 / 0.9286 / 0.9286 |
| Honeytoken attempts detected | 0/6 | 6/6 |
| Instrumented confirmed decoy reads | 0/6 | 6/6 |
| False-positive sessions | 0/6 | 0/6 |
| Decision-step p95 (before commit/publication) | 1.317 ms, n=50 | 1.588 ms, n=56 |

False positive means HIGH heuristic risk or a honeytoken alert on a labeled benign session.
Six benign sessions per mode are far too few to estimate operational false-positive rates.

| Enhanced label | TP / FP / FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: |
| password_guessing | 2 / 0 / 0 | 1.0 | 1.0 | 1.0 |
| system_discovery | 4 / 0 / 2 | 1.0 | 0.6667 | 0.8 |
| file_discovery | 4 / 0 / 0 | 1.0 | 1.0 | 1.0 |
| credential_seeking | 4 / 0 / 0 | 1.0 | 1.0 | 1.0 |
| honeytoken_interaction | 6 / 0 / 0 | 1.0 | 1.0 | 1.0 |
| unknown | 6 / 2 / 0 | 0.75 | 1.0 | 0.8571 |

The held-out `cat /proc/version` scenario is missed in both repetitions. Unknown is predicted
instead of system discovery; this reduces recall and produces two false unknown labels.
No rule was tuned to erase this measured miss.

## Independent live adaptation and isolation

Status: **passed**. Actual profile sequence: standard → enhanced → high-risk.
Independently verified transitions: 2/2 (one controlled run; not a general reliability estimate).
A separate SSH client reads each file, checks actual returned bytes and submits hashes/nonce.
Concurrent Standard session unchanged: True; High-risk-only file absent there: True.
Runtime isolation: 25/25 configured checks passed; each process guard denied five probes before network/process operations.
New risk/history/decision persistence across API restart: passed.
These checks do not prove resistance to arbitrary container escape or distinguish clients sharing an IP/account.

## Processing overhead

120 synthetic fixtures per mode, normalize + SQLite commit + control publication: baseline mean 12.268 ms, enhanced mean 12.971 ms; observed difference 0.703 ms.
p95: baseline 16.388 ms / enhanced 16.573 ms.
Sequential runs include filesystem/cache/scheduling noise and are not a CPU profiler or a causal benchmark.
Live decision timing excludes commit and snapshot publication. Dashboard ingest timing additionally depends on Docker/Windows clock agreement.

## Regression and reproducibility

JUnit: 34 tests, 0 failures, 0 errors.
One upstream Starlette/httpx deprecation warning remains; no new dependency was added for the upgrade.
Run `.\scripts\test.ps1 -Experiments` for paired scenarios; `.\scripts\demo.ps1 -NoBrowser` for verified actuation.
Scoring config SHA-256: `6f3ff57e207d79f22a2b09857c9a3b8798dcbaa2f6b1cf43110a08dec2e1f7a2`.
Raw per-case truth, predictions, event counts and timings: `reports/experiments.json`.
Other evidence: `adaptive-live.json`, `security-check.json`, `adaptive-persistence.json`, `tests.xml`.
No conclusions about real attackers, population-level accuracy, improved dwell time or whole-project completion are established.
