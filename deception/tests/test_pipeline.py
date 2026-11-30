import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from warden.api import create_app
from warden.collector import Collector
from warden.normalize import MAX_LINE, normalize, parse_line
from warden.settings import Settings
from warden.storage import Store

KEY = b'test-privacy-key-not-a-real-secret'


def raw(code='cowrie.session.connect', **changes):
    return dict(eventid=code, timestamp='2026-11-26T10:00:00Z', session='demo',
                src_ip='192.0.2.10', src_port=51234, **changes)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / 'lab.sqlite3')


def test_ecs_mapping_and_utc():
    event = normalize(raw('cowrie.login.failed', username='labuser', password='SECRET'), KEY)
    assert event['@timestamp'] == '2026-11-26T10:00:00.000000Z'
    assert event['event']['category'] == ['authentication']
    assert event['event']['type'] == ['denied']
    assert event['event']['outcome'] == 'failure'
    assert event['source'] == {'ip': '192.0.2.10', 'port': 51234}
    assert event['user']['name'] == '[REDACTED]'


def test_redaction_allowlist_covers_free_text_and_nested_secrets(store):
    event = normalize(raw('cowrie.command.input', username='sensitive-user', password='supersecret',
                          input='curl https://user:secret@example.invalid/?api_key=TOKEN',
                          message='Bearer SECRET', extra={'secret': 'nested-secret'}), KEY)
    store.ingest(event)
    serialized = json.dumps(store.events())
    for text in ['supersecret', 'sensitive-user', 'example.invalid', 'TOKEN', 'Bearer', 'nested-secret']:
        assert text not in serialized
    assert event['process']['name'] == 'curl'
    assert event['warden']['command_class'] == 'download'


@pytest.mark.parametrize('change', [dict(timestamp='bad'), dict(timestamp='2026-11-26T10:00:00'),
                                   dict(src_ip='bad'), dict(src_port=99999), dict(src_port='22'),
                                   dict(eventid=''), dict(input='x' * 32769)])
def test_validation(change):
    item = raw()
    item.update(change)
    with pytest.raises(ValueError):
        normalize(item, KEY)


@pytest.mark.parametrize('line', [b'[]\n', b'{bad}\n', b'\xff\n', b'x' * (MAX_LINE + 1)])
def test_bad_lines(line):
    with pytest.raises((ValueError, UnicodeError)):
        parse_line(line, KEY)


def test_dedup_survives_restart_and_preserves_distinct_attempts(store):
    a = raw('cowrie.login.failed', password='synthetic-1')
    b = dict(a, password='synthetic-2')
    assert store.ingest(normalize(a, KEY))
    assert not Store(store.path).ingest(normalize(dict(reversed(list(a.items()))), KEY))
    assert store.ingest(normalize(b, KEY))
    assert store.sessions()[0]['login_failures'] == 2
    assert store.metrics()['duplicates'] == 1


def test_concurrent_duplicates_are_atomic(store):
    event = normalize(raw(), KEY)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: store.ingest(event), range(16)))
    assert sum(results) == 1
    assert store.sessions()[0]['event_count'] == 1


def test_session_out_of_order_dwell_and_controller(store):
    close = raw('cowrie.session.closed')
    close['timestamp'] = '2026-11-26T10:00:12Z'
    store.ingest(normalize(close, KEY))
    store.ingest(normalize(raw(), KEY))
    for i in range(3):
        item = raw('cowrie.login.failed', password=f'synthetic-{i}')
        item['timestamp'] = f'2026-11-26T10:00:0{i+1}Z'
        store.ingest(normalize(item, KEY))
    session = store.sessions()[0]
    assert session['closed'] == 1
    assert session['dwell_seconds'] == 12
    assert session['profile'] == 'enhanced'
    assert store.decisions() == []  # Old replayed evidence cannot change today's environment.


def test_live_and_synthetic_are_separate(store):
    store.ingest(normalize(raw(), KEY))
    store.ingest(normalize(raw(), KEY, synthetic=True))
    assert len(store.sessions()) == 2
    assert len(store.events(synthetic=False)) == 1
    assert len(store.events(synthetic=True)) == 1


def test_one_discovery_command_is_low_risk(store):
    store.ingest(normalize(raw('cowrie.command.input', input='uname -a'), KEY, True))
    assert store.sessions()[0]['profile'] == 'standard'
    assert store.sessions()[0]['risk_score'] == 8


def test_irrelevant_input_does_not_drive_profile(store):
    store.ingest(normalize(raw(input='uname -a'), KEY, True))
    assert store.sessions()[0]['profile'] == 'standard'


def test_collector_partial_restart_rotate_truncate_and_reject(tmp_path, store):
    logs = tmp_path / 'logs'
    logs.mkdir()
    log = logs / 'cowrie.json'
    line = json.dumps(raw()).encode() + b'\n'
    log.write_bytes(line[:-2])
    c = Collector(store, logs, KEY)
    assert c.poll() == 0
    with log.open('ab') as f:
        f.write(line[-2:] + b'{bad secret}\n')
    assert c.poll() == 2
    assert Collector(Store(store.path), logs, KEY).poll() == 0
    log.rename(logs / 'cowrie.json.2026-11-25')
    log.write_bytes(json.dumps(raw('cowrie.command.input', input='id')).encode() + b'\n')
    c.poll()
    assert len(store.events()) == 2
    assert store.metrics()['rejected'] >= 1
    # Refill to a larger size: anchor detects copy-truncate even when size exceeds old offset.
    log.write_bytes(json.dumps(raw('cowrie.login.success', username='labuser', password='x' * 300)).encode() + b'\n')
    c.poll()
    assert len(store.events()) == 3


def test_collector_oversize_and_bad_record_do_not_block_good(tmp_path, store):
    (tmp_path / 'cowrie.json').write_bytes(b'x' * (MAX_LINE * 2) + b'\n[]\n' + json.dumps(raw()).encode() + b'\n')
    c = Collector(store, tmp_path, KEY)
    assert c.poll() == 3
    assert store.metrics()['rejected'] == 2
    assert store.metrics()['accepted'] == 1


def test_api_auth_bounds_export_and_honeytoken(tmp_path):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    app = create_app(settings)
    with TestClient(app) as client:
        headers = {'X-Warden-Key': settings.api_key}
        assert client.get('/health').status_code == 200
        assert client.get('/events').status_code == 401
        assert client.get('/events', headers={**headers, 'Origin': 'https://evil.invalid'}).status_code == 403
        assert client.get('/health', headers={'Host': 'evil.invalid'}).status_code == 403
        assert client.get('/events?limit=10001', headers=headers).status_code == 422
        assert client.post('/lab/events', headers=headers, content=b'x' * (MAX_LINE + 1)).status_code == 413
        bad = client.post('/lab/events', headers=headers, json={'password': 'do-not-echo'})
        assert bad.status_code == 422 and 'do-not-echo' not in bad.text
        assert client.post('/lab/events', headers=headers, json=raw()).json()['accepted']
        assert not client.post('/lab/events', headers=headers, json=raw()).json()['accepted']
        token = client.post('/honeytokens', headers=headers).json()['token']
        assert client.post('/honeytokens/access', headers=headers, json={'token': token}).json()['alert']
        assert client.post('/honeytokens/access', headers=headers, json={'token': 'warden-demo-' + '0'*32}).status_code == 404
        invalid_token = client.post('/honeytokens/access', headers=headers, json={'token': 'SENSITIVE_INVALID_INPUT'})
        assert invalid_token.status_code == 422
        assert 'SENSITIVE_INVALID_INPUT' not in invalid_token.text
        forged = raw()
        forged['eventid'] = 'warden.honeytoken.access'
        assert client.post('/lab/events', headers=headers, json=forged).status_code == 422
        page = client.get('/export?limit=1', headers=headers)
        assert json.loads(page.text)['ecs']['version'] == '8.17.0'
        rest = client.get('/export', params={'after': page.headers['x-next-cursor']}, headers=headers)
        assert len(rest.text.splitlines()) == 1
        assert client.get('/decisions', headers=headers).json() == []
        assert any(s['risk_score']==15 for s in client.get('/sessions',headers=headers).json())


def test_lab_guard_blocks_native_execution_and_outbound():
    # Test in a child Python so an irreversible audit hook cannot affect pytest.
    import subprocess
    import sys
    program = '''
import runpy, socket, sys, subprocess
guard = runpy.run_path('config/lab_runner.py')['lab_guard']
sys.addaudithook(guard)
for action in [lambda: socket.socket().connect(('127.0.0.1', 9)),
               lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 9)),
               lambda: subprocess.run([sys.executable, '-c', 'print(1)'])]:
    try: action()
    except PermissionError: pass
    else: raise AssertionError('Guard failed')
print('3 blocked')
'''
    result = subprocess.run([sys.executable, '-c', program], capture_output=True, text=True, check=True)
    assert '3 blocked' in result.stdout
