"""Generate local-only synthetic login/API/privacy credentials; never print their values."""
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from warden.settings import secret_file


def initialize(root=ROOT):
    root = Path(root)
    data = root / 'data'
    runtime = data / 'runtime'
    runtime.mkdir(parents=True, exist_ok=True)
    (root / 'reports').mkdir(exist_ok=True)
    secret_file(data / 'api.key')
    secret_file(data / 'privacy.key')
    userdb = runtime / 'userdb.txt'
    try:
        with userdb.open('x', encoding='utf-8') as stream:
            stream.write('# Locally generated synthetic account; never use real credentials.\n')
            stream.write('labuser:x:Warden-Lab-' + secrets.token_urlsafe(24) + '\n')
    except FileExistsError:
        pass
    try:
        with (root / '.env').open('x', encoding='utf-8') as stream:
            stream.write((root / '.env.example').read_text(encoding='utf-8'))
    except FileExistsError:
        pass
    return data


if __name__ == '__main__':
    initialize()
    print('Local runtime ready: data/api.key, data/privacy.key, data/runtime/userdb.txt (values not displayed).')
