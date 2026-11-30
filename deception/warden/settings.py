import os
import secrets
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def secret_file(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("x", encoding="ascii") as f:
            f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    value = path.read_text(encoding="ascii").strip()
    if len(value) < 32:
        raise ValueError("Invalid local secret file")
    return value


@dataclass
class Settings:
    data: Path
    logs: Path
    poll_seconds: float = 0.25

    @classmethod
    def local(cls):
        data = Path(os.environ.get("WARDEN_DATA", ROOT / "data"))
        return cls(data, data / "cowrie" / "log" / "cowrie")

    @property
    def db(self):
        return self.data / "warden.sqlite3"

    @property
    def api_key(self):
        return secret_file(self.data / "api.key")

    @property
    def privacy_key(self):
        return secret_file(self.data / "privacy.key").encode("ascii")


def local_port(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None:
        config = ROOT / '.env'
        if config.is_file():
            for line in config.read_text(encoding='utf-8-sig').splitlines():
                entry = line.strip().split('=', 1)
                if len(entry) == 2 and entry[0] == name:
                    value = entry[1].strip()
                    break
    port = int(value) if value is not None else default
    if not 1024 <= port <= 65535:
        raise ValueError('Use a non-privileged local port between 1024 and 65535')
    return port


def api_port() -> int:
    return local_port('WARDEN_API_PORT', 8010)


def ssh_port() -> int:
    return local_port('WARDEN_SSH_PORT', 2224)


def api_url() -> str:
    return f'http://127.0.0.1:{api_port()}'
