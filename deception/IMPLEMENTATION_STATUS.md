# Integration status

2026-11-30. Based on team main e6bd79b8773bf3fc78542e42f4c0194429278e65.
Local branch: feature/adaptive-deception. No push or merge performed.

- Complete source prototype integrated under deception/; root infra and teammate modules unchanged.
- Runtime secrets are generated under ignored data/; no original credentials/state/keys/reports copied.
- Dedicated warden-deception Compose project; localhost API 8010 / SSH 2224, configurable in .env.
- Clean Windows Python 3.13 environment: pinned installation + pip check passed.
- Regression suite: 36 passed; one upstream Starlette/httpx deprecation warning.
- Live capture: 15/15 expected core events, 26/26 emitted records stored; mapping 15/15.
- Real adaptation: Standard -> Enhanced -> High-risk; 2/2 independently verified; held session unchanged.
- Isolation: 25/25 checks passed; no external targets, privileged containers or public services.
- Full shutdown/restart and dashboard authentication smoke check passed; generated credentials/data retained.
- Runtime verification outputs remain local and ignored under reports/.
- Known heuristic/identity/version limitations remain documented in README and technical defense.

Run setup.ps1, start.ps1 and test.ps1 from deception/scripts as documented in README.
- Final index review: 59 files, all under deception/; no operational secrets, private keys or runtime artifacts staged; git diff --check passed.
- Original project verification: all 57 source/configuration/document files match the initial SHA-256 snapshot.
- Upstream main rechecked unchanged. Integration lab stopped after verification; state retained locally.
- Live capture source-to-ingest p95: 232.415 ms (local scenario only; excludes SQLite commit).
