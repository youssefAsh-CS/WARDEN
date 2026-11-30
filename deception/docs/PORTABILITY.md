# Another Windows laptop / offline operation

The completed project runs without Codex. Use normal PowerShell in its copied project folder.
All code paths derive from the project root or Windows environment variables; no username is fixed.

## Connected setup

1. Reuse/install official Python 3.11+ x64, Git if wanted, and Docker Desktop with Compose/WSL2.
   Official sources: [Python](https://www.python.org/downloads/windows/),
   [Docker](https://docs.docker.com/desktop/setup/install/windows-install/),
   [WSL](https://learn.microsoft.com/en-us/windows/wsl/install), [Git](https://git-scm.com/downloads/win).
   WSL feature changes/elevation/restarts require the machine owner's approval. Ubuntu is not
   needed for Docker Desktop's own WSL backend.
2. Copy source/configuration/scripts/tests/evaluation/docs and dependency files. Do not transfer runtime credentials; setup generates a new synthetic account locally. Exclude `.venv`, `data`,
   `backups`, installers and temporary outputs; these can contain machine-specific ACLs or keys.
   A fresh `data` directory gets new API/privacy keys, a generated synthetic login and a new SQLite database.
3. Start Docker Desktop, then run:

```powershell
.\scripts\setup.ps1
.\scripts\test.ps1
.\scripts\start.ps1
.\scripts\demo.ps1
# Finish:
.\scripts\stop.ps1
```

Setup installs the pinned lock file from official PyPI into a project-only venv and checks package
consistency. Missing Docker/Compose is reported. Startup checks Docker Engine >=28, resolves an
official Cowrie image digest on first pull, validates Compose, waits for health and verifies the
actual localhost mapping. The existing `.env` pins later runs to the same image.
Do not change execution policy or security protections to run these scripts; use your normal
approved PowerShell policy. Startup intentionally refuses the restricted Codex sandbox account.

## Offline preparation (connected Windows machine)

Use the **same Python minor version and Windows/CPU architecture** as the target laptop;
native wheels prepared for Python 3.11 x64 may not work on Python 3.13 or ARM.
Docker Desktop, its WSL prerequisites and Python must already be installed on the offline target.

```powershell
New-Item -ItemType Directory -Force offline\wheels | Out-Null
.\.venv\Scripts\python.exe -m pip download --index-url https://pypi.org/simple --only-binary=:all: -r requirements.lock.txt -d offline\wheels
. .\scripts\common.ps1
$docker = Find-Docker
$ref = ((Get-Content .env | Where-Object { $_ -like 'COWRIE_IMAGE=*' }) -split '=',2)[1]
& $docker image inspect $ref --format '{{.Id}}' | Set-Content offline\image-id.txt
& $docker image save --output offline\cowrie.tar $ref
```

Transfer the source plus `offline` directory through a trusted local medium. Keep the upstream
digest in your audit records. On the target, after Docker is running:

```powershell
. .\scripts\common.ps1
$docker = Find-Docker
& $docker image load --input offline\cowrie.tar
$imageId = (Get-Content offline\image-id.txt -Raw).Trim()
& $docker image inspect $imageId --format '{{.Id}}'  # must match image-id.txt
"COWRIE_IMAGE=$imageId" | Set-Content -Encoding ascii .env
.\scripts\setup.ps1 -Offline -Wheelhouse offline\wheels
.\scripts\start.ps1 -Offline
```

Using the immutable local image ID avoids assuming a Docker archive restores repository digests.
`-Offline` prevents pull attempts. The dashboard uses local CSS/JS/system fonts, no CDN/AI endpoints.
Preparing the wheel/image bundle is optional and was not required to run this existing PC.
