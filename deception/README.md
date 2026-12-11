# Adaptive deception module

Adaptive honeypots and honeytokens that change services, banners, and credentials based on attacker behavior.

The integrated implementation provides real Cowrie telemetry, ECS normalization/redaction/deduplication,
SQLite sessions and risk history, rule-based behavior/ATT&CK labels, virtual-file honeytokens,
verified future-session adaptation, and the WARDEN dashboard. Risk is heuristic, not probability.

## Relationship to the existing team infrastructure

The repository-root `compose.yaml`, `infra/` lab and teammate modules are unchanged.
This module runs an independent Compose project, **warden-deception**, using the same pinned
Cowrie 3.1.8 image as `infra/`. It has separate networks, state and credentials.
Do not combine its Compose file with the repository-root Compose file: both define a Cowrie service.
The ECS JSONL export is the integration boundary until the team defines schemas in `contracts/`.
No SIEM, triage or containment side effects are enabled.

## Reproducible Windows setup

Run from this directory in normal PowerShell with Python 3.11+ and Docker Desktop/Compose installed:

```powershell
# From repository root:
Set-Location deception
.\scripts\setup.ps1
.\scripts\test.ps1
.\scripts\start.ps1
.\scripts\demo.ps1 -NoBrowser
# When finished:
.\scripts\stop.ps1
```

Dashboard: **http://127.0.0.1:8010/**. Choose the generated `data/api.key` to authenticate.
SSH: **127.0.0.1:2224**. The synthetic username is `labuser`; its random local password is
in `data/runtime/userdb.txt`. Do not print/project it or reuse real credentials.
`setup.ps1` and `start.ps1` generate missing API/privacy keys and the synthetic account without
printing values or replacing existing local credentials. Runtime data is restricted to your
Windows account and SYSTEM and ignored by Git. Cowrie creates its SSH host keys locally.

Public `.env.example` pins the image digest and defaults. Generated `.env` may override
`WARDEN_API_PORT`, `WARDEN_SSH_PORT`, and the dedicated `COMPOSE_PROJECT_NAME`.
Ports 8010/2224 avoid the original standalone lab's 8000/2222. Exposed addresses are always localhost.
All scripts/clients and the same-origin API policy use the module's configured ports.

```powershell
.\scripts\test.ps1 -Live           # original capture test, verified adaptation, isolation
.\scripts\test.ps1 -Experiments    # controlled baseline/enhanced comparison; adds local test traffic
```

## What is committed / generated

Committed: backend/frontend, tests, safe Cowrie/risk/lure configuration, scripts, pinned dependencies,
public environment template, evaluation fixtures and technical documentation.
Not committed: userdb/login passwords, API/privacy keys, SSH private keys, `.env`, databases,
raw logs, generated reports, backups, caches, virtual environments or installers.
Static fictional honeytoken contents and explicitly synthetic unit-test constants are public fixtures,
not operational credentials. No machine-local report or dataset is copied from the original project.

## Safety and limits

Cowrie stays internal-only with no default route; only the fixed-target relay publishes local SSH.
Non-root/read-only/dropped-capability restrictions and outbound/native-execution guards are preserved.
Forwarding, tunneling, SFTP and Telnet remain disabled. Active sessions keep private environments;
profiles are pending until independent SSH file hashes are verified. No external AI or containment.
Source+account scope cannot separate people sharing a NAT/account; rules have incomplete coverage.
Legacy HTTP simulation endpoints remain explicitly simulated and cannot actuate the live lab.

[Technical explanation](docs/TECHNICAL_DEFENSE.md) · [Adaptive honeytokens](docs/ADAPTIVE_HONEYTOKENS.md) · [Live unvisited-path decoys](docs/LIVE_DECOYS.md) · [Live demo](docs/SEMINAR_DEMO.md) ·
[Architecture](docs/architecture.md) · [Processing flow](docs/event-flow.md) ·
[Historical controlled results](docs/EXPERIMENTAL_RESULTS.md) · [Offline procedure](docs/PORTABILITY.md).
The historical results describe the source prototype; new checkout verification is recorded locally in
ignored `reports/`. Python packages use official PyPI; Docker uses the pinned official Cowrie image.
