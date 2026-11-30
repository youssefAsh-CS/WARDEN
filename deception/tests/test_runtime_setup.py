import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/init_runtime.py'
spec = importlib.util.spec_from_file_location('runtime_init', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_generated_credentials_are_local_unique_and_idempotent(tmp_path):
    roots = [tmp_path / 'one', tmp_path / 'two']
    for root in roots:
        root.mkdir()
        (root / '.env.example').write_text('WARDEN_API_PORT=8010\nWARDEN_SSH_PORT=2224\n')
        module.initialize(root)
    userdb = Path('data/runtime/userdb.txt')
    assert (roots[0] / userdb).read_bytes() != (roots[1] / userdb).read_bytes()
    assert (roots[0] / 'data/api.key').read_bytes() != (roots[1] / 'data/api.key').read_bytes()
    before = {p: (roots[0]/p).read_bytes() for p in [userdb, Path('data/api.key'), Path('data/privacy.key'), Path('.env')]}
    module.initialize(roots[0])
    assert all((roots[0]/p).read_bytes() == value for p,value in before.items())
    assert not (roots[0]/'config/userdb.txt').exists()


def test_api_origin_follows_configured_port(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from warden.api import create_app
    from warden.settings import Settings
    monkeypatch.setenv('WARDEN_API_PORT','8017')
    settings = Settings(tmp_path/'data',tmp_path/'logs')
    with TestClient(create_app(settings)) as client:
        headers = {'X-Warden-Key':settings.api_key,'Origin':'http://127.0.0.1:8017'}
        assert client.get('/profiles',headers=headers).status_code == 200
        headers['Origin']='http://127.0.0.1:8000'
        assert client.get('/profiles',headers=headers).status_code == 403
