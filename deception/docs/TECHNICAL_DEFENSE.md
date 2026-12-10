# Technical defense: WARDEN's engineering contribution

Cowrie supplies SSH authentication, command emulation, a virtual filesystem and raw events.
WARDEN adds an explainable, persistent decision loop, per-session decoy instrumentation,
safe future-session actuation, independent application verification, a live authenticated
dashboard and repeatable measurements. It does not claim a new honeypot implementation,
machine learning, reliable attacker attribution or validated attack probabilities.

## Modules and invariants

| Module | Responsibility and why it exists |
| --- | --- |
| `normalize.py` / `behavior.py` | Validate raw events; classify bounded command tokens without executing them; retain fixed labels/reasons rather than raw arguments. |
| `risk.py`, `config/risk_rules.json` | Configurable points/caps, band boundaries and explainable score contributions. |
| `storage.py` | Migrate existing SQLite tables without deleting evidence; commit events, score evidence, history, alerts and decisions atomically. |
| `collector.py` | Original bounded tailer and persistent replay checkpoints; publish the current control snapshot after ingestion. |
| `controller.py` | Select Standard, Enhanced or High-risk; recommendations do not claim actuation. |
| `data/runtime/control.json` | Versioned, expiring source/account-scoped recommendations; atomic replacement under a SQLite write lock prevents concurrent stale publications. |
| `config/adaptive_hook.py` | Adapter for inspected pinned Cowrie 3.1.8 APIs: copy-on-write virtual files, session-local hostnames, session-attributed read telemetry. |
| `operational.py` / FastAPI | Cache observed Docker health; authenticated telemetry/control; same-origin dashboard and bounded API errors. |
| `static/` | Dependency-free frontend; two-second polling, real risk SVG chart, session drill-down, alerts and decision states. |
| `scripts/lab_client.py` | Local SSH client using the current synthetic credentials, with no password logging; independent file-hash verification. |
| `scripts/evaluate.py` | Separate labeled scenarios, baseline/enhanced runs, event counts, multi-label metrics and timing. |

Deduplication is the first gate inside the write transaction. Duplicate event IDs return before
session counters, evidence, scoring or alerts change. Exact canonical raw JSON is HMAC hashed;
different password attempts remain distinct even though their passwords are discarded.

## Risk algorithm

For an unseen `(session, rule, evidence)` item, if the rule's distinct-evidence count is below its cap:

`new_score = min(100, old_score + configured_points)`

Repeated evidence or a reached cap contributes zero. Distinct failed authentications use their
unique event IDs, capped at five; three failures in the **same connection** justify password guessing.
System/file rules use fixed command names, so changing arguments or repeating `uname` cannot
inflate that rule indefinitely. Unknown/harmless commands have no points. Bands are LOW 0–24,
MEDIUM 25–49 and HIGH 50–100. Scores do not decay within a session and are not probabilities.

| Rule | Points | Maximum distinct contributions |
| --- | ---: | ---: |
| Authentication failure | 10 | 5 |
| System discovery | 8 | 3 |
| File discovery | 6 | 3 |
| Credential seeking | 20 | 2 |
| Registered honeytoken attempt | 15 | 2 |
| Confirmed virtual honeytoken read | 20 (medium) / 25 (high) | 2 (subsumes prior attempt for same token) |
| Observed issued honeytoken credential reuse | 40 | 2 |

Rules are validated at startup; edit the JSON then restart the API to load changes.
Existing history is retained, never silently recalculated. A production deployment should
store versioned rules per event and define decay/calibration policies.

```
on_cowrie_event(raw):
    validate; derive bounded allowlisted behavior evidence + transient credential HMACs; redact
    begin SQLite transaction
    if event ID already exists: count duplicate; return
    insert redacted event (without transient fields or raw nonce); update its own session counters
    if enhanced mode:
        register unexpired issued credential HMACs on valid profile snapshots
        match incoming login/command HMACs against unexpired issued credentials
        classify authentication pattern + command/file/replay observations
        add only unseen, capped rule contributions (upgrading attempt->read without double-counting); clamp score to 100
    record score delta, explanation and measured decision-step time
    select high-risk if score >= 50 OR confirmed high-severity honeytoken read OR credential reuse observed
    otherwise enhanced if score >= 25 OR credential seeking observed
    otherwise standard
    if fresh live evidence justifies a higher actor/source recommendation:
        record recommended decision with trigger event, reason and timestamp
    record attempted-access, confirmed-read, and credential-reused alerts separately
    record any Cowrie profile application snapshot as pending/failed (preserving already-applied snapshots)
    commit event, session, history, alerts and decision together
    publish atomic read-only control snapshot (actors, decoy_usernames, sources) under the cross-process DB lock

on_next_shell_created(connection):
    if this SSH connection already initialized session state, reuse its profile/nonce/files across channels
    otherwise read one immutable control snapshot and pick highest unexpired match across actors, decoy_usernames, sources
    use Cowrie's copy-on-write filesystem before adding nonce-watermarked fictional files
    set only this virtual server's hostname; freeze marker/nonce/profile
    self-check actual virtual bytes; emit attributed application snapshot once per connection
    instrument reads on this filesystem instance only (resolving relative paths via active cwd)
    never modify a running session or restart Cowrie

on_independent_operator_SSH_verification(session, nonce, hashes):
    require API authentication
    match the recorded application snapshot's nonce digest and all expected watermarked (or legacy static) file hashes
    reject baseline, failed or mismatched snapshots
    mark that snapshot/decision applied with verification method and timestamp
```

## Classification and ATT&CK

| Label | Evidence | Mapping |
| --- | --- | --- |
| Password guessing | >=3 failed authentications in one SSH session | T1110.001 |
| System discovery | e.g. `arch`, `uname`, `uptime`, `hostname` | T1082 |
| System discovery, identity subtype | `id`, `whoami`, `users` | T1033 |
| File discovery | `ls`, `find`, `tree`, `pwd`, `stat`, etc. | T1083 |
| Credential seeking | File/search command targets credential-related names | T1552.001 |
| Honeytoken interaction | Registered decoy reference, verified virtual-file read, or credential reuse | `T1078` when an issued synthetic credential is reused; no fabricated technique for file reads alone |
| Unknown | No supported rule evidence | No mapping |

These labels describe observed behavior, not malicious intent or proof of compromise.
The parser handles a bounded number of simple shell segments; aliases, obfuscation, indirect
shell execution, substitutions and some path/symlink cases are outside its coverage.
The held-out `cat /proc/version` miss is reported rather than relabeled to improve results.
Technique names/IDs are based on [MITRE ATT&CK](https://attack.mitre.org/).

## Actual honeytokens

Six registered virtual decoy files exist under `/opt/warden`: four base files
(`backup_credentials.txt`, `database_config.ini`, `internal_network.txt`, `admin_notes.txt`)
plus profile-escalated lures (`recovery_plan.txt` in `enhanced`/`high-risk` and
`service_accounts.txt` in `high-risk`). Credential-bearing decoys are watermarked per session
from the connection's random `nonce` using inert fictional formats and documentation-only
RFC 5737 addresses. Only HMAC fingerprints of issued credentials and a one-way `nonce_digest`
are persisted in SQLite/telemetry; raw passwords, usernames, and nonces never persist.

An input reference creates **attempted_access** even if a file is absent or the command fails.
The per-instance `file_contents` wrapper creates **read_confirmed** only after Cowrie returns
the registered file's bytes to an emulated command. Matching an incoming login or command
against a previously issued watermarked credential creates **credential_reused** linked to the
originating session. Alerts include session, time, token, interaction, severity, updated risk
and a fixed explanation. Self-check reads occur before instrumentation, so deploying a profile
does not manufacture honeytoken alerts.

## Safe adaptation and truthful states

Standard has four base files. Enhanced adds a recovery lure and backup hostname. High-risk
adds a second fictional service-account lure and vault hostname. `/opt/warden/profile.json`
contains a per-session marker, nonce and manifest hash for independent verification.

- `recommended`: requested for future source/account sessions, not applied to the triggering one.
- `applied_pending_verification`: Cowrie reports a real snapshot and passes its own byte checks.
- `applied`: a separate SSH client read every actual file and an authenticated verifier matched hashes.
- `failed`: adapter read/application/self-check failed; never reported as successful.
- `simulated`: legacy synthetic API input; excluded from the live control map and dashboard totals.
- `baseline`: experiment mode (`OFF` on dashboard slider); ordinary Cowrie filesystem without WARDEN lures or scoring.
- `static`: intermediate mode (`STATIC` on dashboard slider); deploys the four base `/opt/warden` lures with scoring, read alerts, and replay alerts enabled, while disabling adaptive `enhanced`/`high-risk` profile escalation.
- `enhanced`: default mode (`ADAPTIVE` on dashboard slider); full adaptive lures, scoring, replay detection, and future-session profile upgrades.

Independent SSH verification is an operator test, not cryptographic remote attestation.
Anyone holding the local API key is trusted to submit a verification receipt. An API-only
hash match is not, by itself, proof a network read happened; the provided test client actually
performs those reads, and the measured live demonstration records them.

Scopes expire after one hour and can be reset by the authenticated experiment control.
Sessions retain independent risk/evidence and private filesystem snapshots. Different clients
behind the same NAT using the same account cannot be reliably distinguished and may share
the **future recommendation**; existing sessions remain unchanged. This identity limitation
must be stated in the seminar, not presented as reliable per-attacker personalization.

## Timing, status and remaining work

The dashboard's ingest estimate is Cowrie timestamp → host normalization timestamp, before
SQLite commit and dependent on clock agreement. Decision time is measured by the host's
monotonic clock through the scoring/selection step, before commit and control publication.
The processing benchmark separately includes normalization, SQLite commit and publication.
Operational status comes from cached Docker observations, not a decorative live indicator.
Completed session duration is the observed event span; active duration uses elapsed time.
Old unclosed sessions become stale after the configured timeout plus a grace period.

Future work: broader blinded datasets/clients, calibrated rules/decay, stable identity-aware
bypass, richer path/command coverage, retention quotas, stronger isolation attestation,
production RBAC/audit signing, SIEM deployment and controlled engagement/dwell studies.
No AI triage, containment, SSO/MFA bypass or total-project completion percentage is claimed.
