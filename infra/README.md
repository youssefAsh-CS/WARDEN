# WARDEN SSH honeypot lab

Run these commands in PowerShell from `C:\Users\seesa\WARDEN` with Docker Desktop running Linux containers.

## Start

```powershell
docker compose up -d cowrie
docker compose build test-client
docker compose ps
```

Docker Desktop's Containers view groups the decoy under `warden`.
Cowrie 3.1.8 is pinned by image digest in `compose.yaml`.

## Connect and test

```powershell
docker compose run --rm test-client
```

The synthetic lab account is `labuser` with password `warden-lab-only`.
Password entry does not display characters. These credentials are intentionally public test data; never use a real password in this honeypot.

At the simulated shell prompt run:

```sh
whoami
pwd
uname -a
echo WARDEN-MVP-001
exit
```

## Inspect and export evidence

```powershell
docker compose logs --tail 50 cowrie
New-Item -ItemType Directory -Force data/evidence | Out-Null
docker compose cp cowrie:/cowrie/cowrie-git/var/log/cowrie/. ./data/evidence/
docker compose cp cowrie:/cowrie/cowrie-git/var/lib/cowrie/tty ./data/evidence/tty
Get-Content data/evidence/cowrie.json
```

Match the session ID across connection, successful login, command input, and session closure events. Find the exact `WARDEN-MVP-001` marker. Terminal recordings are under `tty` in the evidence directory. Evidence under `data/` is ignored by Git.

## Stop and restart

```powershell
docker compose stop
# Start again:
docker compose up -d cowrie
```

`docker compose down` removes containers and the network but retains the evidence volume. Do not add `--volumes` unless you intend to delete its evidence and SSH host keys.

## Layout

Only Cowrie and the temporary test client join the internal `honeypot-lab` network. No host ports are published: connect through the test client, not Windows localhost. Telnet is disabled; Docker may still display the image's declared port 2223. The `cowrie-state` volume persists logs, recordings, and SSH keys. Configuration is mounted read-only from `infra/cowrie`.

Building/pulling images needs Internet access before the runtime test. Runtime containers use the internal network. This is a local Docker lab, not a deployment for public exposure.
