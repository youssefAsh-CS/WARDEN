# Adaptive Honeytokens & Scoring Guide

This guide explains how WARDEN's adaptive honeytoken system works under `deception/` — covering virtual decoys, per-session credential watermarking, replay detection, risk scoring, and operator controls.

## Overview

WARDEN turns Cowrie into a closed-loop adaptive deception layer while keeping strict safety and privacy boundaries:
- **Zero host impact:** All decoys exist only in Cowrie's in-memory virtual filesystem (`A_REALFILE = None`); attacker input is never executed on the host.
- **Zero plaintext credential storage:** Raw attacker passwords, usernames, command arguments, and session nonces are never stored in `events.document` or returned by the API.
- **8 registered honeytokens:** 6 persona decoys under `/opt/warden/` (`standard` = 4, `enhanced` = 5, `high-risk` = 6) plus 2 mid-session live unvisited-path decoys (`nightly_db_env`, `service_tokens`).

---

## 1. Registered Honeytokens & Multi-Channel Tracking

| Decoy ID | Deployed when | Severity | Watermarked credentials |
| --- | --- | --- | --- |
| `backup_credentials` | `standard`, `enhanced`, `high-risk` | High | `demo_backup_<6hex>` / `FICTIONAL-BK-<12HEX>` |
| `database_config` | `standard`, `enhanced`, `high-risk` | High | `fictional_db_<6hex>` / `FICTIONAL-DB-<12HEX>` |
| `internal_network` | `standard`, `enhanced`, `high-risk` | Medium | — (RFC 5737 documentation network note) |
| `admin_notes` | `standard`, `enhanced`, `high-risk` | Medium | — (maintenance note) |
| `recovery_plan` | `enhanced`, `high-risk` | Medium | — (recovery lure) |
| `service_accounts` | `high-risk` | High | `fictional_svc_<6hex>` / `FICTIONAL-SVC-<12HEX>` |
| `nightly_db_env` | Mid-session live drop (`enhanced`) | High | `fictional_archive_<6hex>` / `FICTIONAL-ARC-<12HEX>` |
| `service_tokens` | Mid-session live drop (`high-risk`) | High | `FICTIONAL-TOK-<12HEX>` |

- **Accurate read detection (`config/adaptive_hook.py`):**
  - Resolves relative paths against the active Cowrie working directory (`cmdstack[-1].cwd` / `self.cwd`).
  - Tracks decoys by virtual filesystem node identity (`session.nodes`), so reading a decoy through a virtual symlink still emits `read_confirmed`, while attacker-overwritten files do not false-positive.
  - Shares session state (`nonce`, profile, visited folders, dropped live decoys) across all SSH channels of one connection (`transport.events`), so opening a second SSH channel sees the exact same files and credentials without resetting verification.
- **Broader command detection (`warden/behavior.py`):**
  - Recognizes `cat`, `head`, `tail`, `less`, `more`, `grep`, `sed`, `strings`, `awk`, `cut`, `nl`, `tac`, `base64`, `xxd`, `od`, `cp`, `scp`, `tar`, `wc`, `diff`, `<` / `0<` input redirection, and fd-prefixed commands (`2>/tmp/err cat ...`).
  - Excludes write targets (`cp`/`scp` destinations, `tar -c/-r/-u` archive outputs), heredocs (`<<`, `<<-`), here-strings (`<<<`), output redirection (`>`), and quoted strings.

---

## 2. How Risk Is Calculated

Each unseen signal adds bounded points (clamped at `100`). Repeated identical evidence or capped rules add `+0`, and every score change records a plain explanation in `risk_history`.

| Signal | Points | Cap | ATT&CK | Notes |
| --- | ---: | ---: | --- | --- |
| Failed SSH login | +10 | 5 | `T1110.001` (at 3+) | Distinct failures counted by event ID |
| System discovery (`uname`, `id`, `whoami`, `uptime`…) | +8 | 3 | `T1082` / `T1033` | Counted once per unique command |
| File discovery (`ls`, `find`, `tree`, `pwd`…) | +6 | 3 | `T1083` | Counted once per unique command |
| Credential seeking (`shadow`, `.ssh`, `password`…) | +20 | 2 | `T1552.001` | Targets sensitive filenames or terms |
| Decoy read attempt (`attempted_access`) | +15 | 2 | — | Command references a registered decoy |
| Confirmed decoy read (`read_confirmed`) | 20 (med) / 25 (high) | 2 | — | **Upgrades** prior attempt (+5 / +10) instead of double-counting, and frees the attempt cap slot |
| Reused decoy credential (`credential_reused`) | +40 | 2 | `T1078` | Matches a unique session-issued credential |

**Profile selection (`warden/controller.py`):**
- **`standard` (LOW, 0–24):** Default starting environment.
- **`enhanced` (MEDIUM, 25–49):** Reached at score ≥ 25 or any `credential_seeking` evidence.
- **`high-risk` (HIGH, 50–100):** Reached at score ≥ 50, **or fast-tracked immediately** on any confirmed **high-severity** decoy read or **credential reuse** (skipping `enhanced` so serious threats are never delayed).

---

## 3. Watermarked Credentials & Zero-Plaintext Replay Detection

- Each SSH connection generates a random 128-bit `nonce` inside Cowrie (which has no access to `privacy.key` or SQLite) and deterministically renders unique synthetic credentials for that session.
- `warden/normalize.py` hashes incoming `nonce` values into a one-way `nonce_digest` (never persisting raw `nonce` in `events.document` or API responses) and derives transient HMAC-SHA256 fingerprints of issued credentials.
- `warden/storage.py` stores only those HMAC fingerprints in `issued_honeytokens` (24-hour TTL anchored to event time, live vs. synthetic strictly isolated, cleared for live tokens on `reset=True`).
- When any later SSH login (`cowrie.login.failed`, `cowrie.login.success`) or shell command (`mysql -u... -p...`, `ssh -l...`) matches an active fingerprint, WARDEN emits a **`CREDENTIAL REUSED`** alert linking back to `origin_session_id`, adds `+40` (`T1078`), and fast-tracks to `high-risk`.
- Independent SSH verification (`verify_profile` + `scripts/lab_client.py`) validates watermarked file hashes while remaining compatible with pre-upgrade static snapshots.

---

## 4. Cross-Username Tracking & Live Drops

- `data/runtime/control.json` publishes bounded, hashed lookup maps (max 256 entries per map, well under Cowrie's 512 KB read cap):
  1. `actors` (`sha256(src_ip + '\0' + username)`, 1-hour TTL)
  2. `decoy_usernames` (`sha256('decoy-user\0' + decoy_username)`, 24-hour TTL → `high-risk` even across IP changes)
  3. `sources` (`sha256('src\0' + src_ip)`, 15-minute fallback TTL so switching usernames from the same IP stays escalated)
  4. `sessions` (active live session keys for mid-session unvisited-path decoy drops, cleared from SQLite when a session closes)
- On reconnect, Cowrie picks the highest-ranked unexpired match across `actors > decoy_usernames > sources`.
- For mid-session unvisited-directory decoy drops, see [Live Unvisited-Path Decoy Drops](LIVE_DECOYS.md).

---

## 5. Dashboard Controls & SSH Relay Timeouts

- **3-stop mode slider** in the top status bar (default: **`ADAPTIVE`**):
  - **`OFF` (`baseline`):** Plain Cowrie — no decoys, no scoring, no alerts, no upgrades.
  - **`STATIC`:** Keeps the 4 base `/opt/warden` decoys, scoring, read alerts, and replay alerts **ON**, while disabling adaptive profile upgrades and live mid-session drops.
  - **`ADAPTIVE` (`enhanced`):** Full adaptive decoys, scoring, alerts, profile upgrades, and toggleable live drops.
- **`RESET PROFILES` button:** Clears saved actor/source escalations and live issued decoy usernames so the next SSH login starts fresh.
- **`Live decoy drops` switch** (panel 05): Independently toggles mid-session unvisited-path drops while in `ADAPTIVE` mode (auto-disabled in `OFF` and `STATIC`).
- **SSH relay timeouts (`config/ssh_relay.py`):** **10-minute idle timeout (`600s`)** that resets whenever bytes flow in either direction, plus a **60-minute max session cap (`3600s`)** against slot exhaustion.

---

## Verification

- **Automated tests:** `151 passed` (`.\scripts\test.ps1` in `deception/`), covering all 8 honeytokens, multi-channel Cowrie doubles, symlink reads, subsumption & fast-track progression, parser edge cases, watermarked verification, zero-plaintext API/SQLite assertions, replay detection for both `/opt/warden` and live decoys, cross-username fallback, `static` mode, live-drop controls, and SSH relay idle/cap timeouts.
- **Reviews & audits:** Passed fresh implementation pre-reviews, security/Cowrie-safety audit, reliability audit, and combined-branch review, with every verified finding fixed and regression-tested.
