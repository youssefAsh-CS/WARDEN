# Live seminar demonstration (about 7 minutes)

1. In PowerShell in this project folder, run `.\scripts\start.ps1`.
   It starts installed Docker Desktop if needed, prepares/migrates SQLite, waits for both
   hardened containers and starts FastAPI. No Windows restart or privileged change is performed.
2. Open **http://127.0.0.1:8010/**. Choose `data/api.key` in the local key-file control.
   Do not project the key or credential file. Point out actual Docker health and real event counts;
   historic and controlled test traffic are retained, and synthetic HTTP replays are excluded.
3. Run `.\scripts\demo.ps1 -NoBrowser`. This uses the existing account in `data/runtime/userdb.txt`.
   It resets only future recommendation scopes, retains all evidence/history, holds one Standard
   session open, generates real discovery commands, and reconnects to observe Enhanced then High-risk.
4. The client independently reads and hashes **every actual lure file** over SSH. Show
   `reports/adaptive-live.json`: verified profiles, two successful adaptations, immutable held-session
   marker and absence of the High-risk-only file from Standard. No Cowrie restart occurs during this test.
5. On the dashboard, select a new high-risk session. Explain each score contribution/history point,
   multiple behavior labels, justified ATT&CK IDs, and the distinction between an attempted read and
   an instrumented confirmed virtual read. An input event alone never proves successful access.
6. Show decisions: `recommended` is not applied; `applied_pending_verification` is a Cowrie self-check;
   `applied` includes independent SSH hash verification. Old `simulated` records remain explicitly historical.
7. Optional manual SSH: `ssh -p 2224 <your-synthetic-username>@127.0.0.1`.
   Use the current synthetic credential privately. Try `arch`, `uptime`, `ls /opt/warden`,
   `cat /opt/warden/backup_credentials.txt`, then `exit`. Reconnect to see the recommended profile.
   These are Cowrie-emulated commands, never host shell commands.
8. Show [measured results](EXPERIMENTAL_RESULTS.md), [architecture](architecture.md),
   [processing flow](event-flow.md) and [technical defense](TECHNICAL_DEFENSE.md).
   State 12 separate scenarios, two repetitions/mode, 48 live sessions, the recorded miss and small-sample limits.
9. Show the regression suite with `.\scripts\test.ps1`. The full experiment is repeatable using
   `.\scripts\test.ps1 -Experiments`; it intentionally generates and retains additional real lab traffic.
10. Finish with `.\scripts\stop.ps1`. Evidence remains on disk for the next start.

The original `scripts/demo.py` remains an explicitly synthetic API regression/demo, not proof of
live adaptation. Use `demo.ps1` / `live_demo.py` for the genuine SSH demonstration.

No LLM triage, containment, identity-aware SSO/MFA bypass, real-world detection efficacy,
engagement uplift or whole-project 40% completion is claimed. Source+account scoping cannot
separate different people sharing the same NAT/account. Scores are explainable heuristics.
