# Adaptive Honeytoken Logic Upgrades

This document summarizes the adaptive honeytoken improvements implemented on branch `feat/adaptive-honeytoken-logic` under `deception/`.

## Overview

WARDEN's deception loop was upgraded from static, score-only decoy files into a closed-loop adaptive honeytoken system while preserving Cowrie isolation, zero-plaintext credential redaction, and deterministic, explainable scoring.

---

## 1. Complete Honeytoken Registration & Cowrie 3.1.8 Instrumentation

- **All 6 decoys are now tracked:** `recovery_plan` (`/opt/warden/recovery_plan.txt`, `medium`) and `service_accounts` (`/opt/warden/service_accounts.txt`, `high`) are registered as first-class tokens in `config/deception_profiles.json` alongside the four base tokens (`backup_credentials`, `database_config`, `internal_network`, `admin_notes`).
- **Profile deployment unchanged:** `standard` deploys 4 files, `enhanced` deploys 5 files, and `high-risk` deploys 6 files. All 6 appear in `/honeytokens/catalog` and trigger both `attempted_access` and `read_confirmed` alerts.
- **Relative-path & multi-channel Cowrie 3.1.8 handling (`config/adaptive_hook.py`):**
  - `observed_read` resolves relative paths against the active Cowrie command stack working directory (`cmdstack[-1].cwd` / `self.cwd`).
  - Because Cowrie 3.1.8 shares `transport.events` across SSH channels on one connection while creating a fresh `HoneyPotFilesystem` per channel, session state (`mode`, `profile`, `decision_id`, `nonce`, `files`) is cached on `transport.events`. Additional channels on the same connection reuse the exact same nonce and decoy bytes, avoid emitting duplicate snapshots, and preserve verification state.

## 2. Severity-Weighted Scoring, Subsumption & Critical Fast-Tracking

- **No attempt+read double-counting (`warden/risk.py`, `config/risk_rules.json`):**
  - `honeytoken_read` is weighted by token severity: **20 points** (`medium`) and **25 points** (`high`), validated at startup to be `>= honeytoken_attempt.points` (15) regardless of JSON key order.
  - When a confirmed read follows an earlier attempt on the same token, WARDEN adds only the upgrade delta (`+5` for `medium`, `+10` for `high`) instead of stacking full points, and frees the attempt cap slot so scoring is order-independent.
- **Immediate `high-risk` fast-track (`warden/controller.py`, `warden/storage.py`):**
  - A confirmed read of any **high-severity** decoy (`backup_credentials`, `database_config`, `service_accounts`) or any observed **credential reuse** immediately fast-tracks the session to `high-risk` (skipping `enhanced`), even if the read score cap was already reached, and persists across subsequent harmless commands.
  - Low/medium probes (failed logins, recon, medium-severity notes, or unconfirmed attempts) continue to step cleanly into `enhanced`.

## 3. Expanded File-Read & Input-Redirection Detection

- **Broader command coverage (`warden/behavior.py`):** Expanded `READERS` to include `awk`, `cut`, `nl`, `tac`, `base64`, `xxd`, `od`, `cp`, `scp`, `tar`, `wc`, and `diff`, plus input redirection (`<`, `0<`) and fd-prefixed commands (`2>/tmp/err cat ...`).
- **False-positive controls:** Destination operands on `cp`, `scp`, and `tar` create/append/update modes (`-c`, `-r`, `-u`, including `-f` before `-c`), heredocs (`<<`, `<<-`), here-strings (`<<<`), output redirection (`>`), quoted operators, and malformed redirect chains are excluded from read attempts and `credential_seeking`.

## 4. Per-Session Watermarked Credentials & Replay Detection

- **Deterministic per-session synthetic watermarks (`config/adaptive_hook.py`, `warden/behavior.py`, `scripts/lab_client.py`):**
  - Using the session's random 128-bit `nonce` (without mounting `privacy.key` or SQLite into Cowrie), WARDEN renders unique inert credentials for each session:
    - `backup_credentials`: `demo_backup_<6hex>` / `FICTIONAL-BK-<12HEX>`
    - `database_config`: `fictional_db_<6hex>` / `FICTIONAL-DB-<12HEX>`
    - `service_accounts`: `fictional_svc_<6hex>` / `FICTIONAL-SVC-<12HEX>`
  - Independent SSH verification (`storage.py:verify_profile` and `scripts/lab_client.py`) validates watermarked file hashes while remaining backward-compatible with pre-upgrade static snapshots.
- **Zero-plaintext replay detection (`warden/normalize.py`, `warden/storage.py`, `warden/static/app.js`):**
  - Raw `nonce` values are never persisted in `events.document` or exposed by `/events`, `/export`, `/dashboard/data`, or `/sessions/{sid}`; only a one-way `nonce_digest` is stored.
  - Issued decoy credentials are stored in SQLite `issued_honeytokens` strictly as HMAC-SHA256 fingerprints (`user_hmac`, `pass_hmac`) plus `decoy_user_key`, with a 24-hour TTL anchored to the event timestamp and cleared for live data on `reset=True`.
  - Incoming SSH logins (`cowrie.login.failed`, `cowrie.login.success`) and shell commands (`cowrie.command.input`, `cowrie.command.failed`, including attached `-u`/`-l`/`-p` flags) are matched via transient HMACs (stripped before saving `events.document`).
  - Matches emit a **`CREDENTIAL REUSED`** (`credential_reused`) alert linking back to `origin_session_id`, add **+40 risk points** (`honeytoken_reuse`, cap 2, ATT&CK `T1078`), and fast-track to `high-risk`. Live and synthetic token registries remain strictly isolated.

## 5. Cross-Username Tracking (`control.json`)

- `publish_control()` publishes three bounded, hashed scopes in `data/runtime/control.json` (preserving `version: 1` and `actors` compatibility):
  1. `actors` (`sha256(src_ip + '\0' + username)`, 1-hour TTL)
  2. `decoy_usernames` (`sha256('decoy-user\0' + decoy_username)`, up to 2,000 recent unexpired live entries → `high-risk` even across IP changes)
  3. `sources` (`sha256('src\0' + src_ip)`, 15-minute fallback TTL so pivoting to another username from the same IP keeps the escalated trap)
- `adaptive_hook.py` selects the highest-ranked unexpired match across all three scopes (breaking ties `actors > decoy_usernames > sources`), and overlapping connections preserve pending decision verification state.

## 6. Live Unvisited-Path Drops, Mode Slider & SSH Relay Timeouts

- **Mid-session live unvisited-path decoy drops (`config/adaptive_hook.py`, `docs/LIVE_DECOYS.md`):**
  - Integrated from `feature/live-unvisited-decoys`: active sessions in `enhanced` mode with `live_adaptation` enabled quietly plant `nightly_db_env` (`enhanced`) and `service_tokens` (`high-risk`) into the first unvisited candidate directory (or `/tmp/` fallback if all candidates were inspected), without mutating visited directories or `/opt/warden`.
  - Dropped live decoys are also watermarked per session (`fictional_archive_<6hex>` / `FICTIONAL-ARC-<12HEX>` and `FICTIONAL-TOK-<12HEX>`) and registered in `issued_honeytokens`, so reusing their credentials triggers `CREDENTIAL REUSED` (`T1078`).
- **3-stop deception mode slider + live-drop toggle (`warden/api.py`, `warden/storage.py`, `warden/static/`):**
  - The dashboard status bar includes a 3-position slider (`OFF` / `STATIC` / `ADAPTIVE`, defaulting to `ADAPTIVE`) plus `RESET PROFILES`, while panel 05 provides the dedicated `Live decoy drops` (`On` / `Off`) switch (automatically disabled in `baseline` and `static` modes).
    - `baseline` (`OFF`): plain Cowrie with no decoys, scoring, or alerts.
    - `static` (`STATIC`): deploys the 4 base `/opt/warden` decoys with risk scoring, read alerts, and replay alerts active, while disabling both adaptive profile upgrades and live mid-session drops.
    - `enhanced` (`ADAPTIVE`, default): full adaptive decoys, scoring, alerts, profile upgrades, and toggleable live drops.
- **Realistic SSH idle timeout (`config/ssh_relay.py`):**
  - Replaced the fixed 90-second total connection cutoff with a **10-minute idle timeout (`600s`)** that resets whenever data flows in either direction (matching `cowrie.cfg`), bounded by a **60-minute maximum session cap (`3600s`)** to prevent slot exhaustion.

## Verification

- **Automated test suite:** `151 passed` (`pytest -q` in `deception/`), covering all 8 registered honeytokens (6 `/opt/warden` + 2 live unvisited-path decoys), multi-channel Cowrie doubles, symlink reads, subsumption & fast-track progression, parser edge cases, watermarked verification, zero-plaintext API/SQLite assertions, replay detection for both `/opt/warden` and live decoys, cross-username fallback, `static` mode, live-drop controls, and SSH relay idle/cap timeouts.
- **Audits:** Completed fresh pre-reviews after Upgrades 1 and 2 plus post-approval security/Cowrie-safety and reliability audits; all verified findings were fixed and regression-tested prior to commit.
