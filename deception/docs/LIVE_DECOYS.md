# Live Unvisited-Path Decoy Drops

## What this feature does

Normally, WARDEN only changes a honeypot environment when an attacker disconnects and logs in a second time.  
With **live unvisited-path decoy drops**, Cowrie also adapts **during the same active SSH session**:

- As WARDEN detects risky commands and raises the session's risk level (`standard` → `enhanced` → `high-risk`), Cowrie quietly plants extra fake bait files inside that attacker's virtual filesystem.
- Cowrie tracks every folder the attacker has already inspected (`ls`, `cd`, `find`, `ls -R`, tab completion, etc.) and **never mutates a folder they already looked inside**, so files do not suddenly appear in places they just checked.
- If the attacker later finds and reads one of those bait files, WARDEN immediately logs a **confirmed honeytoken read alert** and shows both the drop and the read on the dashboard.
- Every SSH session stays completely isolated — bait dropped for one session never appears in another session.

---

## Where bait files are placed (hybrid fallback)

Each live decoy has **4 realistic candidate folders** plus a **`/tmp/` background-job fallback** in [`config/deception_profiles.json`](../config/deception_profiles.json):

| Risk tier | Decoy ID | Candidate paths (tried in order, unvisited only) | `/tmp/` fallback (only if all 4 were already visited) |
| --- | --- | --- | --- |
| `enhanced` | `nightly_db_env` | 1. `/var/backups/nightly_db.env`<br>2. `/srv/backups/nightly_db.env`<br>3. `/var/lib/ops/nightly_db.env`<br>4. `/etc/ops/nightly_db.env` | `/tmp/cron-db-backup.env` |
| `high-risk` | `service_tokens` | 1. `/srv/deploy/service_tokens.txt`<br>2. `/var/spool/ops/service_tokens.txt`<br>3. `/var/backups/service_tokens.txt`<br>4. `/usr/local/etc/ops/service_tokens.txt` | `/tmp/cron-service-sync.env` |

How Cowrie picks a location:
1. It walks the 4 candidate paths in order and drops **one copy** into the **first folder the attacker has not inspected yet** (creating missing parent folders only if the parent above them is also unvisited).
2. Only if **every** candidate folder was already inspected (for example, if the attacker ran `find /` first), Cowrie drops a background-job style file into `/tmp/` — since `/tmp/` is the one place on a real Linux server where new files naturally show up mid-session from cron jobs.
3. Cowrie never overwrites an existing file, never follows a symlink parent, and never touches `/opt/warden/` or the hostname mid-session.

---

## Turning it On or Off

- **Default:** **ON** whenever WARDEN is in `enhanced` (`ADAPTIVE`) mode, and automatically **OFF** in `baseline` (`OFF`) and `static` (`STATIC`) modes.
- **From the Dashboard:** Open **http://127.0.0.1:8010/**, ensure the top mode slider is on **ADAPTIVE**, then go to **05 Adaptive Control → Environment & decisions** and click the **Live decoy drops** switch (`On` / `Off`).
- **From the API:** Send an authenticated `POST /engine/mode` request (omitting `mode` keeps the current mode untouched):
  ```powershell
  $key = (Get-Content .\data\api.key).Trim()
  Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8010/engine/mode `
    -Headers @{ 'X-Warden-Key' = $key } `
    -ContentType 'application/json' `
    -Body '{"live_adaptation": false}'
  ```

---

## Example Run (Step by Step)

### 1. Start the lab
Make sure **Docker Desktop** is running, then from PowerShell in `deception/`:
```powershell
.\scripts\setup.ps1   # first time only
.\scripts\start.ps1
```
Open **http://127.0.0.1:8010/** and authenticate using `deception/data/api.key`.  
Check that the status bar shows **`MODE / ENHANCED`** and the live drops toggle is **`On`**.

### 2. Connect to Cowrie over SSH
In another terminal, log in using the synthetic password stored in `deception/data/runtime/userdb.txt`:
```powershell
ssh -p 2224 labuser@127.0.0.1
```

### 3. Walk through a live escalation in one session

```bash
# Step A: Trigger credential-seeking behavior (raises risk from standard -> enhanced)
cat /etc/shadow
# Wait ~1 second for WARDEN to ingest the log and update control.json

# Step B: Explore /var/backups (unvisited so far -> Cowrie drops nightly_db.env right before ls runs)
ls /var/backups
# Output includes: nightly_db.env

# Step C: Read the bait file (triggers READ CONFIRMED alert + fast-tracks to high-risk!)
cat /var/backups/nightly_db.env
# Output (credentials are uniquely watermarked per session):
#   # WARDEN FICTIONAL LAB ONLY
#   DB_HOST=192.0.2.85
#   DB_USER=fictional_archive_<6hex>
#   DB_PASSWORD=FICTIONAL-ARC-<12HEX>
# Wait ~1 second for WARDEN to escalate the session to high-risk

# Step D: Because /var/backups was already visited, the high-risk bait lands in unvisited /srv/deploy
ls /srv/deploy
# Output includes: service_tokens.txt

cat /srv/deploy/service_tokens.txt
# Output:
#   WARDEN FICTIONAL LAB ONLY
#   Service host: 198.51.100.42
#   Service token: FICTIONAL-TOK-<12HEX>

exit
```

*(Bonus: if you try logging in or running a command like `mysql -u... -p...` using the watermarked credentials from `nightly_db.env` or `service_tokens.txt`, WARDEN fires a **`CREDENTIAL REUSED`** (`T1078`) alert linked back to this session without storing raw passwords!)*

### 4. What you see on the Dashboard (`http://127.0.0.1:8010/`)
- **Session register:** Click your active/completed session — risk score climbs from `0` → `20` (`enhanced`) → `45` (fast-tracked to `high-risk` on confirmed high-severity read) → `70` (`high-risk`), while `ENVIRONMENT` still shows the initial `standard` persona snapshot (proving `/opt/warden` and hostname stayed consistent).
- **Session evidence → Live decoy drops:** Lists both mid-session drops with timestamps and exact chosen paths:
  - `/var/backups/nightly_db.env` (`enhanced`)
  - `/srv/deploy/service_tokens.txt` (`high-risk`)
- **Honeytoken interactions:** Shows `READ CONFIRMED` alerts for both `nightly_db_env` and `service_tokens`.
- **Event stream:** Shows `warden.session.adapted` and `warden.honeytoken.read` events in order.

### 5. Bonus example: what if the attacker checks `/var/backups` or runs `find /` first?
- **Attacker runs `ls /var/backups` before escalating:** `/var/backups` stays empty forever for that session. When they later escalate to `enhanced`, Cowrie skips `/var/backups` and drops `nightly_db.env` into the next unvisited spot: `/srv/backups/nightly_db.env`.
- **Attacker runs `find /` before escalating:** Every regular candidate folder is now marked visited. When they escalate, Cowrie falls back to `/tmp/cron-db-backup.env` (and `/tmp/cron-service-sync.env` at `high-risk`). Reading those `/tmp/` files still triggers confirmed honeytoken alerts.

---

## Customizing decoys

To add more candidate folders or edit decoy contents, edit the `live_decoys` block in [`config/deception_profiles.json`](../config/deception_profiles.json) and restart the lab (`.\scripts\stop.ps1` then `.\scripts\start.ps1`).  
Rules enforced at startup:
- Regular candidate paths can be any normalized Unix path except `/` or `/opt/warden/...`.
- `fallback_path` (optional) must sit directly under `/tmp/` (for example `/tmp/cron-db-backup.env`).
- All decoy content should stay fictional / RFC-5737 documentation-only.

---

## Safety & known limits

- **No host impact:** Decoys live purely inside Cowrie's in-memory virtual filesystem (`A_REALFILE = None`); nothing is written to the Windows/Linux host and no attacker input is ever executed.
- **Async timing (~0.3–0.6s):** Because WARDEN polls `cowrie.json` every `250ms` and refreshes Cowrie's control cache every `250ms` off the event loop, a fast single-line bot burst (`cat /etc/shadow; ls /var/backups; exit` sent all at once) may finish before the live drop activates. Interactive multi-step sessions catch the drops reliably, and next-connection adaptation still covers reconnects.
- **Run automated verification:** From `deception/`, run `.\scripts\test.ps1` (151 total tests, including 36 live-decoy unit and replay tests in `tests/test_live_decoys.py`).
