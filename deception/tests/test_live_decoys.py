import hashlib
import json
import posixpath
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from types import ModuleType, SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from config import adaptive_hook
from warden.api import create_app
from warden.behavior import (CONFIG, LIVE_DECOYS, file_hashes, live_decoy_contents,
                             live_decoy_paths, manifest_hash, token_credential)
from warden.collector import Collector
from warden.normalize import normalize
from warden.settings import Settings
from warden.storage import Store

KEY = b'live-decoy-test-privacy-key'
ENHANCED = 'nightly_db_env'
HIGH_RISK = 'service_tokens'
NIGHTLY = LIVE_DECOYS[ENHANCED]['path']
NIGHTLY_ALT = LIVE_DECOYS[ENHANCED]['paths'][1]
NIGHTLY_FALLBACK = LIVE_DECOYS[ENHANCED]['fallback_path']
SERVICE = LIVE_DECOYS[HIGH_RISK]['path']
SERVICE_ALT = LIVE_DECOYS[HIGH_RISK]['paths'][1]
SERVICE_FALLBACK = LIVE_DECOYS[HIGH_RISK]['fallback_path']
BACKUPS = posixpath.dirname(NIGHTLY)
CONTENTS, REALFILE = 0, 1


def raw(session_id, action='cowrie.command.input', **fields):
    return {'eventid': action, 'timestamp': datetime.now(timezone.utc).isoformat(),
            'session': session_id, 'src_ip': '192.0.2.10', 'username': 'fictional-user', **fields}


def session_key(session):
    return hashlib.sha256(session.encode()).hexdigest()


def test_store_setting_persists_across_restart_and_baseline(tmp_path):
    path = tmp_path / 'db.sqlite3'
    store = Store(path)
    assert store.engine_state() == {'mode': 'enhanced', 'live_adaptation': True}
    store.set_mode('enhanced', live_adaptation=False)
    assert Store(path).live_adaptation() is False
    store.set_mode('baseline', live_adaptation=True)
    assert store.live_adaptation() is False
    assert json.loads(store.control.read_text())['live_adaptation'] is False
    store.set_mode('enhanced')
    assert store.live_adaptation() is True
    store.control.write_bytes(b'\xff')
    store.publish_control()
    assert json.loads(store.control.read_text())['live_adaptation'] is True


def test_toggle_api_is_authenticated_and_preserves_old_payload(tmp_path):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    client = TestClient(create_app(settings))
    headers = {'X-Warden-Key': settings.api_key}

    def check(expected):
        for endpoint in ('/health', '/dashboard/data', '/profiles'):
            assert client.get(endpoint, headers=headers).json()['live_adaptation'] is expected

    def update(mode, **fields):
        result = client.post('/engine/mode', headers=headers, json={'mode': mode, **fields})
        assert result.status_code == 200
        return result.json()['live_adaptation']

    assert client.post('/engine/mode', json={'mode': 'enhanced', 'live_adaptation': False}).status_code == 401
    check(True)
    assert update('enhanced', live_adaptation=False) is False
    assert update('enhanced', reset_recommendations=True) is False
    check(False)
    assert update('enhanced', live_adaptation=True) is True
    assert update('baseline') is False
    check(False)
    assert update('enhanced', live_adaptation=None) is True
    check(True)


def test_control_only_publishes_eligible_live_sessions(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    live = normalize(raw('live-id', input='cat /etc/shadow'), KEY)
    synthetic = normalize(raw('synthetic-id', input='cat /etc/shadow'), KEY, synthetic=True)
    assert live['warden']['live_session_key'] == session_key('live-id')
    assert 'live_session_key' not in synthetic['warden']
    closed = normalize(raw('closed-id', 'cowrie.session.closed'), KEY)
    expired = (datetime.now(timezone.utc) - timedelta(seconds=store.stale_seconds + 10)).isoformat()
    for event in (live, synthetic, closed, normalize(raw('closed-id', input='cat /etc/shadow'), KEY),
                  normalize(raw('old-id', input='cat /etc/shadow', timestamp=expired), KEY),
                  normalize(raw('standard-id', input='pwd'), KEY)):
        assert store.ingest(event)
    control = json.loads(store.control.read_text())
    assert control['version'] == 1 and control['mode'] == 'enhanced' and control['actors']
    assert control['sessions'].keys() == {session_key('live-id')}
    assert control['sessions'][session_key('live-id')]['profile'] == 'enhanced'
    assert control['sessions'][session_key('live-id')]['expires'] > time.time()
    assert 'live-id' not in store.control.read_text()
    assert 'live_session_key' not in store.sessions()[0]
    assert 'live_session_key' not in store.events()[0]['document']['warden']
    with store.connect() as db:
        keys = {row['live_session_key'] for row in db.execute('SELECT live_session_key FROM sessions')}
    assert session_key('live-id') in keys and session_key('synthetic-id') not in keys
    store.set_mode('enhanced', live_adaptation=False)
    assert json.loads(store.control.read_text())['sessions'] == {}
    store.set_mode('baseline', live_adaptation=True)
    assert json.loads(store.control.read_text())['sessions'] == {}


def test_existing_session_table_migrates_and_links_on_next_event(tmp_path):
    path = tmp_path / 'legacy.sqlite3'
    event = normalize(raw('legacy-id', input='cat /etc/shadow'), KEY)
    sid, stamp = event['warden']['session_id'], event['@timestamp']
    with sqlite3.connect(path) as db:
        db.execute('''CREATE TABLE sessions (
            id TEXT PRIMARY KEY, synthetic INTEGER NOT NULL, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, closed INTEGER NOT NULL DEFAULT 0,
            event_count INTEGER NOT NULL DEFAULT 0, login_failures INTEGER NOT NULL DEFAULT 0,
            commands INTEGER NOT NULL DEFAULT 0, profile TEXT NOT NULL DEFAULT 'baseline')''')
        db.execute('INSERT INTO sessions(id,synthetic,first_seen,last_seen) VALUES (?,0,?,?)', (sid, stamp, stamp))
    store = Store(path)
    assert store.sessions()[0]['id'] == sid
    assert json.loads(store.control.read_text())['sessions'] == {}
    assert store.ingest(event)
    assert json.loads(store.control.read_text())['sessions'].keys() == {session_key('legacy-id')}


@pytest.mark.parametrize('fields', [
    {'token_id': 'database_config', 'profile': 'enhanced'},
    {'token_id': ENHANCED, 'profile': 'high-risk'},
    {'token_id': [ENHANCED], 'profile': 'enhanced'},
    {'token_id': ENHANCED, 'profile': 'enhanced', 'session': None},
])
def test_adaptation_rejects_unregistered_and_mismatched_values(fields):
    with pytest.raises(ValueError):
        normalize(raw('live-id', 'warden.session.adapted', **fields), KEY)


def test_adaptation_is_live_only_and_uses_catalog_path():
    untrusted = raw('live-id', 'warden.session.adapted', token_id=ENHANCED, profile='enhanced', path='/untrusted')
    with pytest.raises(ValueError):
        normalize(untrusted, KEY, synthetic=True)
    with pytest.raises(ValueError):
        normalize(untrusted, KEY)
    defaulted = normalize(raw('live-id', 'warden.session.adapted', token_id=ENHANCED, profile='enhanced'), KEY)
    assert defaulted['warden']['decoy_path'] == NIGHTLY
    alt = normalize(raw('live-id', 'warden.session.adapted', token_id=ENHANCED, profile='enhanced', path=NIGHTLY_ALT), KEY)
    assert alt['warden']['decoy_path'] == NIGHTLY_ALT
    fb = normalize(raw('live-id', 'warden.session.adapted', token_id=ENHANCED, profile='enhanced', path=NIGHTLY_FALLBACK), KEY)
    assert fb['warden']['decoy_path'] == NIGHTLY_FALLBACK


class FakeFS:
    """Subset of Cowrie's virtual FS, including lexical checks and directory aliases."""

    def __init__(self):
        self.dirs = {path: [] for path in ('/', '/home', '/home/user', '/opt', '/var', BACKUPS, '/tmp')}
        self.files = {}
        self.links = {}
        self.generated_files = {}
        self.newcount = 0

    def resolve_path(self, path, cwd):
        return '/' + posixpath.normpath(posixpath.join(cwd, path)).lstrip('/')

    def lexists(self, path):
        return path in self.dirs or path in self.files or path in self.links

    def exists(self, path):
        return self.getfile(path) is not None

    def islink(self, path):
        return path in self.links

    def isdir(self, path):
        return self.links.get(path, path) in self.dirs

    def mkdir(self, path, uid, gid, size, mode):
        assert self.isdir(posixpath.dirname(path)) and not self.lexists(path)
        self.dirs[path] = []
        self.newcount += 1

    def mkfile(self, path, uid, gid, size, mode):
        assert self.isdir(posixpath.dirname(path))
        self.files[path] = [b'', None]
        self.newcount += 1
        return True

    def getfile(self, path, follow_symlinks=True):
        if follow_symlinks:
            path = self.links.get(path, path)
        return self.dirs.get(path, self.files.get(path))

    def get_path(self, path):
        path = self.resolve_path(path, '/')
        path = self.links.get(path, path)
        if path not in self.dirs:
            raise FileNotFoundError(path)
        return [name for name in (*self.dirs, *self.files) if name != '/' and posixpath.dirname(name) == path]

    def listdir(self, path):
        return [posixpath.basename(name) for name in self.get_path(path)]

    def file_contents(self, path):
        path = self.links.get(path, path)
        return self.files[path][CONTENTS]

    def unlink_entry(self, node, parent):
        for entries in (self.dirs, self.files):
            for path, entry in entries.items():
                if entry is node and posixpath.dirname(path) == parent:
                    del entries[path]
                    return


@pytest.fixture
def adapter(monkeypatch, tmp_path):
    class Events:
        def __init__(self, session):
            self.identity = {'session': session, 'src_ip': '192.0.2.10'}
            self.rows = []

        def dispatch(self, event, message, **fields):
            self.rows.append(raw(self.identity['session'], event, **fields))

    class Protocol:
        def __init__(self, session='first'):
            self.events = Events(session)
            self.user = SimpleNamespace(username='fictional-user', uid=1000, gid=1000,
                                        server=SimpleNamespace(hostname='original-host'))
            self.hostname = self.user.server.hostname
            self.fs = FakeFS()
            self.cwd = '/home/user'

        def getProtoTransport(self):
            return SimpleNamespace(events=self.events)

        def connectionMade(self):
            return 'connected'

        def call_command(self, pp, cmd, *args):
            return cmd(*args)

        def run(self, command='echo', *args):
            self.events.dispatch('cowrie.command.input', '', input=' '.join((command, *args)))
            pp = SimpleNamespace(cwd=self.cwd, argv0=command)
            handlers = {'ls': lambda *a: self.fs.listdir([x for x in a if not x.startswith('-')][-1] if [x for x in a if not x.startswith('-')] else self.cwd), 'cat': self.fs.file_contents, 'cd': self.cd}
            return self.call_command(pp, handlers.get(command, lambda *_: 'ran'), *args)

        def cd(self, path):
            path = self.fs.resolve_path(path, self.cwd)
            if self.fs.isdir(path):
                self.cwd = path

    fs = ModuleType('cowrie.shell.fs')
    fs.A_CONTENTS, fs.A_REALFILE = CONTENTS, REALFILE
    protocol = ModuleType('cowrie.shell.protocol')
    protocol.HoneyPotBaseProtocol = Protocol
    monkeypatch.setitem(sys.modules, fs.__name__, fs)
    monkeypatch.setitem(sys.modules, protocol.__name__, protocol)
    monkeypatch.setattr(adaptive_hook, 'MANIFEST', CONFIG / 'deception_profiles.json')
    monkeypatch.setattr(adaptive_hook, 'CONTROL', tmp_path / 'control.json')
    monkeypatch.setattr(adaptive_hook, 'cached_control', {})
    monkeypatch.setattr(adaptive_hook, 'control_signature', None)
    monkeypatch.setattr(adaptive_hook, 'control_loaded', False)
    monkeypatch.setattr(adaptive_hook, '_refresh_inflight', False)
    monkeypatch.setattr(adaptive_hook, '_background_refresher', None)
    adaptive_hook.install()
    adaptive_hook.install()  # Installing twice must not stack hooks.
    return Protocol


def publish(profile=None, *, session='first', mode='enhanced', enabled=True, expires=None):
    control = {'version': 1, 'mode': mode, 'actors': {}, 'live_adaptation': enabled, 'sessions': {}}
    if profile:
        control['sessions'][session_key(session)] = {
            'profile': profile, 'expires': time.time() + 60 if expires is None else expires,
        }
    adaptive_hook.CONTROL.write_text(json.dumps(control), encoding='utf-8')


def drops(protocol):
    return [row['token_id'] for row in protocol.events.rows if row['eventid'] == 'warden.session.adapted']


def test_unvisited_drop_is_session_private_inert_and_monotonic(adapter):
    publish()
    first, second = adapter(), adapter('second')
    for protocol in (first, second):
        assert protocol.connectionMade() == 'connected'
    original_files = {path: tuple(node) for path, node in first.fs.files.items()}
    assert set(file_hashes('standard')) < original_files.keys()

    publish('enhanced')
    assert first.run() == second.run() == 'ran'
    assert not second.fs.exists(NIGHTLY) and drops(second) == []
    first_nonce = json.loads(first.fs.file_contents('/opt/warden/profile.json').decode())['nonce']
    contents = live_decoy_contents(ENHANCED, first_nonce).encode()
    assert first.fs.getfile(NIGHTLY) == [contents, None]
    assert first.run('cat', NIGHTLY) == contents
    assert drops(first) == [ENHANCED]
    assert first.events.rows[-1]['eventid'] == 'warden.honeytoken.read'
    assert first.events.rows[-1]['token_id'] == ENHANCED

    publish('high-risk', enabled=False)
    first.run()
    assert not first.fs.exists(SERVICE)
    publish('high-risk')
    first.run()
    assert first.fs.exists(SERVICE)
    first.fs.files[NIGHTLY] = [b'replaced', None]
    assert first.run('cat', NIGHTLY) == b'replaced'
    assert first.events.rows[-1]['eventid'] == 'cowrie.command.input'
    publish('enhanced')
    first.run()
    publish('high-risk')
    first.run()
    assert first.fs.file_contents(NIGHTLY) == b'replaced'
    assert drops(first) == [ENHANCED, HIGH_RISK]
    assert {path: tuple(node) for path, node in first.fs.files.items() if path.startswith('/opt/warden/')} == original_files
    assert first.hostname == first.user.server.hostname == 'original-host'


@pytest.mark.parametrize('inspection', ['list', 'cd', 'cwd', 'alias', 'get_path'])
def test_visited_directory_is_never_mutated(adapter, inspection):
    publish(enabled=False)
    protocol = adapter()
    protocol.connectionMade()
    if inspection == 'list':
        assert protocol.run('ls', '/var/./backups') == []
    elif inspection == 'cd':
        protocol.run('cd', '/var/backups')
        protocol.run('cd', '/home/user')
    elif inspection == 'cwd':
        protocol.cwd = BACKUPS
        protocol.run()
        protocol.cwd = '/home/user'
    elif inspection == 'alias':
        protocol.fs.links['/alias'] = BACKUPS
        assert protocol.run('ls', '/alias') == []
        del protocol.fs.links['/alias']
    else:
        assert protocol.fs.get_path(BACKUPS) == []
    for profile in ('enhanced', 'high-risk'):
        publish(profile)
        protocol.run()
    # Visited /var/backups is never mutated; drops automatically pick unvisited fallback directories.
    assert protocol.fs.listdir(BACKUPS) == []
    assert protocol.fs.exists(NIGHTLY_ALT)
    assert protocol.fs.exists(SERVICE)
    assert drops(protocol) == [ENHANCED, HIGH_RISK]


def test_missing_parents_are_created_only_below_unvisited_directories(adapter):
    publish()
    first, second = adapter(), adapter('second')
    for protocol in (first, second):
        protocol.connectionMade()
        del protocol.fs.dirs[BACKUPS]
    second.run('ls', '/var')
    publish('enhanced')
    first.run()
    assert first.fs.isdir(BACKUPS) and first.fs.exists(NIGHTLY)
    publish('high-risk', session='second')
    second.run()
    # /var was visited so /var/backups is never created; drops land in unvisited /srv/* paths instead.
    assert not second.fs.lexists(BACKUPS)
    assert second.fs.exists(NIGHTLY_ALT) and second.fs.exists(SERVICE)


def test_ssh_channels_with_same_session_share_directory_history(adapter):
    publish()
    first, next_channel = adapter(), adapter()
    next_channel.fs, next_channel.events = first.fs, first.events
    first.connectionMade()
    assert first.run('ls', BACKUPS) == []
    publish('enhanced')
    next_channel.connectionMade()
    next_channel.run()
    assert not first.fs.exists(NIGHTLY) and first.fs.exists(NIGHTLY_ALT)


def test_collision_and_symlink_parent_are_not_changed(adapter):
    publish()
    first, second = adapter(), adapter('second')
    for protocol in (first, second):
        protocol.connectionMade()
    first.fs.files[NIGHTLY] = [b'original file', None]
    del second.fs.dirs[BACKUPS]
    second.fs.links[BACKUPS] = '/opt/warden'
    publish('enhanced')
    first.run()
    publish('enhanced', session='second')
    second.run()
    # Existing file and symlink parent stay untouched; drop safely falls back to candidate #2.
    assert first.fs.files[NIGHTLY] == [b'original file', None] and first.fs.exists(NIGHTLY_ALT)
    assert second.fs.islink(BACKUPS) and not second.fs.exists('/opt/warden/nightly_db.env') and second.fs.exists(NIGHTLY_ALT)


def test_failed_drop_rolls_back_created_directories(adapter, monkeypatch):
    publish()
    protocol = adapter()
    protocol.connectionMade()
    del protocol.fs.dirs[BACKUPS]
    count = protocol.fs.newcount
    monkeypatch.setattr(protocol.fs, 'mkfile', lambda *args: False)
    publish('enhanced')
    assert protocol.run() == 'ran'
    assert not protocol.fs.lexists(BACKUPS)
    assert protocol.fs.newcount == count and drops(protocol) == []


def test_tracking_saturation_does_not_forget_previously_visited_paths(adapter):
    publish()
    protocol = adapter()
    protocol.connectionMade()
    for i in range(adaptive_hook.MAX_VISITED + 1):
        with pytest.raises(FileNotFoundError):
            protocol.fs.listdir(f'/missing-{i}')
    publish('enhanced')
    protocol.run()
    session = protocol._warden_live_session
    assert session.saturated and len(session.visited) <= adaptive_hook.MAX_VISITED
    assert not protocol.fs.exists(NIGHTLY) and drops(protocol) == []


def test_control_cache_and_fail_open_command_handling(adapter, monkeypatch):
    publish('enhanced', expires=time.time() - 5)
    protocol = adapter()
    protocol.connectionMade()
    cached = adaptive_hook.read_control()
    assert adaptive_hook.read_control() is cached
    assert protocol.run() == 'ran' and not protocol.fs.exists(NIGHTLY)
    for contents in (b'{broken', b'\xff', b'[]', b'{"mode":"enhanced","live_adaptation":true,"sessions":[]}'):
        adaptive_hook.CONTROL.write_bytes(contents)
        assert protocol.run() == 'ran' and not protocol.fs.exists(NIGHTLY)
    adaptive_hook.CONTROL.unlink()
    assert protocol.run() == 'ran' and not protocol.fs.exists(NIGHTLY)
    publish('enhanced')
    with monkeypatch.context() as blocked:
        def denied(*args, **kwargs):
            raise PermissionError('test control read failure')
        blocked.setattr(type(adaptive_hook.CONTROL), 'open', denied)
        assert protocol.run() == 'ran' and not protocol.fs.exists(NIGHTLY)
    publish('enhanced', mode='baseline')
    assert protocol.run() == 'ran' and not protocol.fs.exists(NIGHTLY)
    publish('enhanced')
    assert protocol.run() == 'ran' and drops(protocol) == [ENHANCED]


def test_replay_escalates_session_and_exposes_drop_and_confirmed_read(adapter, tmp_path, monkeypatch):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    app = create_app(settings)
    store = app.state.store
    monkeypatch.setattr(adaptive_hook, 'CONTROL', store.control)
    settings.logs.mkdir()
    log = settings.logs / 'cowrie.json'
    collector = Collector(store, settings.logs, settings.privacy_key)
    protocol = adapter('replay-id')
    protocol.connectionMade()

    def replay():
        with log.open('a', encoding='utf-8') as file:
            for row in protocol.events.rows:
                file.write(json.dumps(row) + '\n')
        protocol.events.rows.clear()
        assert collector.poll() > 0

    protocol.events.dispatch('cowrie.command.input', '', input='cat /etc/shadow')
    replay()
    session = store.sessions()[0]
    sid = session['id']
    assert session['desired_profile'] == 'enhanced'
    protocol.run('cat', NIGHTLY)
    replay()
    assert store.sessions()[0]['desired_profile'] == 'high-risk'
    protocol.run('cat', SERVICE)
    replay()

    client = TestClient(app)
    headers = {'X-Warden-Key': settings.api_key}
    detail = client.get(f'/sessions/{sid}', headers=headers).json()
    assert detail['profile_snapshot']['profile'] == 'standard'
    assert [(drop['profile'], drop['path']) for drop in detail['live_adaptations']] == [
        ('enhanced', NIGHTLY), ('high-risk', SERVICE),
    ]
    assert {(alert['token_id'], alert['interaction'], alert['severity']) for alert in detail['alerts']} == {
        (token, interaction, 'high') for token in (ENHANCED, HIGH_RISK)
        for interaction in ('attempted_access', 'read_confirmed')
    }
    dashboard = client.get('/dashboard/data', headers=headers).json()
    assert dashboard['live_adaptations'] == detail['live_adaptations'][::-1]
    events = [row['document'] for row in dashboard['timeline']]
    assert [item['warden']['decoy_path'] for item in events if item['event']['action'] == 'warden.session.adapted'] == [SERVICE, NIGHTLY]
    protocol.events.dispatch('cowrie.session.closed', '')
    replay()
    assert json.loads(store.control.read_text())['sessions'] == {}
    with store.connect() as db:
        assert db.execute('SELECT live_session_key FROM sessions WHERE id=?', (sid,)).fetchone()['live_session_key'] is None
    next_connection = adapter('new-connection-id')
    next_connection.connectionMade()
    assert next_connection.hostname == 'warden-vault'
    assert next_connection.events.rows[0]['profile'] == 'high-risk'
    assert all(next_connection.fs.exists(path) for path in file_hashes('high-risk'))
    assert not next_connection.fs.exists(NIGHTLY) and not next_connection.fs.exists(SERVICE)


def test_second_channel_with_fresh_fs_keeps_history_and_initial_snapshot(adapter, tmp_path):
    publish()
    first, second_channel = adapter('multi-chan'), adapter('multi-chan')
    second_channel.events = first.events  # Same SSH transport/session, fresh per-channel FakeFS.
    first.connectionMade()
    first_marker = json.loads(first.fs.file_contents('/opt/warden/profile.json').decode('utf-8'))
    assert first.run('ls', BACKUPS) == []
    publish('enhanced', session='multi-chan')
    second_channel.connectionMade()
    second_marker = json.loads(second_channel.fs.file_contents('/opt/warden/profile.json').decode('utf-8'))
    assert second_marker['nonce'] == first_marker['nonce']
    assert second_marker['warden_profile'] == first_marker['warden_profile']
    snapshots = [row for row in first.events.rows if row['eventid'] == 'warden.profile.snapshot']
    assert len(snapshots) == 1
    second_channel.run()
    assert not second_channel.fs.exists(NIGHTLY) and second_channel.fs.exists(NIGHTLY_ALT)

    # Defense-in-depth: Store ignores a duplicate snapshot for an already-snapshotted session.
    store = Store(tmp_path / 'snap.sqlite3')
    first_snap = normalize(snapshots[0], KEY)
    assert store.ingest(first_snap)
    sid = first_snap['warden']['session_id']
    assert store.verify_profile(sid, first_marker['nonce'], file_hashes('standard', first_marker['nonce']))['application_status'] == 'applied'
    duplicate = dict(snapshots[0], nonce='f' * 32, timestamp=(datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat())
    assert store.ingest(normalize(duplicate, KEY))
    stored = store.snapshot(sid)
    assert 'nonce' not in stored
    assert stored['manifest_hash'] == manifest_hash('standard', first_marker['nonce']) and stored['application_status'] == 'applied'


@pytest.mark.parametrize('scenario', ['find_var', 'ls_then_find', 'find_cwd', 'ls_recursive', 'find_alias'])
def test_recursive_traversal_marks_descendant_decoy_directories_visited(adapter, scenario):
    publish(enabled=False)
    protocol = adapter()
    protocol.connectionMade()
    if scenario == 'find_var':
        protocol.run('find', '/var')
    elif scenario == 'ls_then_find':
        protocol.run('ls', '/var')
        protocol.run('find', '/var', '-name', '*.env')
    elif scenario == 'find_cwd':
        protocol.cwd = '/var'
        protocol.run('find', '-type', 'f')
        protocol.cwd = '/home/user'
    elif scenario == 'ls_recursive':
        protocol.run('ls', '-laR', '/var')
    else:
        protocol.fs.links['/var_alias'] = '/var'
        protocol.run('find', '/var_alias')
        del protocol.fs.links['/var_alias']
    for profile in ('enhanced', 'high-risk'):
        publish(profile)
        protocol.run()
    # Nothing under visited /var is mutated; drops land in unvisited /srv/* directories instead.
    assert not protocol.fs.exists(NIGHTLY) and protocol.fs.listdir(BACKUPS) == []
    assert protocol.fs.exists(NIGHTLY_ALT) and protocol.fs.exists(SERVICE)


def test_find_root_uses_tmp_fallback_and_confirmed_read_works(adapter, tmp_path, monkeypatch):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    app = create_app(settings)
    store = app.state.store
    monkeypatch.setattr(adaptive_hook, 'CONTROL', store.control)
    settings.logs.mkdir()
    log = settings.logs / 'cowrie.json'
    collector = Collector(store, settings.logs, settings.privacy_key)
    protocol = adapter('find-root-id')
    protocol.connectionMade()

    def replay():
        with log.open('a', encoding='utf-8') as file:
            for row in protocol.events.rows:
                file.write(json.dumps(row) + '\n')
        protocol.events.rows.clear()
        assert collector.poll() > 0

    # Attacker scans the entire filesystem first, marking every regular candidate directory visited.
    protocol.run('find', '/')
    protocol.events.dispatch('cowrie.command.input', '', input='cat /etc/shadow')
    replay()
    protocol.run('echo', 'next')
    assert not any(protocol.fs.exists(p) for p in LIVE_DECOYS[ENHANCED]['paths'])
    assert protocol.fs.exists(NIGHTLY_FALLBACK)
    # Reading the /tmp fallback decoy triggers both attempted_access and confirmed read alerts.
    nonce = json.loads(protocol.fs.file_contents('/opt/warden/profile.json').decode())['nonce']
    contents = live_decoy_contents(ENHANCED, nonce).encode()
    assert protocol.run('cat', NIGHTLY_FALLBACK) == contents
    replay()
    protocol.run('echo', 'high')
    assert not any(protocol.fs.exists(p) for p in LIVE_DECOYS[HIGH_RISK]['paths'])
    assert protocol.fs.exists(SERVICE_FALLBACK)
    assert protocol.run('cat', SERVICE_FALLBACK) == live_decoy_contents(HIGH_RISK, nonce).encode()
    replay()

    sid = store.sessions()[0]['id']
    assert [(d['token_id'], d['path']) for d in store.adaptations(sid)] == [
        (ENHANCED, NIGHTLY_FALLBACK),
        (HIGH_RISK, SERVICE_FALLBACK),
    ]
    alerts = {(a['token_id'], a['interaction']) for a in store.alerts()}
    assert (ENHANCED, 'attempted_access') in alerts and (ENHANCED, 'read_confirmed') in alerts
    assert (HIGH_RISK, 'attempted_access') in alerts and (HIGH_RISK, 'read_confirmed') in alerts


def test_tmp_fallback_never_overwrites_existing_file_or_follows_symlink(adapter):
    publish(enabled=False)
    first, second = adapter('fb-collision'), adapter('fb-symlink')
    for p in (first, second):
        p.connectionMade()
        p.run('find', '/')
    first.fs.files[NIGHTLY_FALLBACK] = [b'keep-me', None]
    del second.fs.dirs['/tmp']
    second.fs.links['/tmp'] = '/opt/warden'
    publish('enhanced', session='fb-collision')
    first.run()
    publish('enhanced', session='fb-symlink')
    second.run()
    assert first.fs.files[NIGHTLY_FALLBACK] == [b'keep-me', None] and drops(first) == []
    assert second.fs.islink('/tmp') and not second.fs.exists('/opt/warden/cron-db-backup.env') and drops(second) == []


def test_reading_enhanced_decoy_in_backups_still_drops_high_risk_in_separate_dir(adapter):
    publish()
    protocol = adapter('two-step')
    protocol.connectionMade()
    publish('enhanced', session='two-step')
    protocol.run('ls', BACKUPS)
    assert protocol.fs.exists(NIGHTLY)
    nonce = json.loads(protocol.fs.file_contents('/opt/warden/profile.json').decode())['nonce']
    assert protocol.run('cat', NIGHTLY) == live_decoy_contents(ENHANCED, nonce).encode()
    # Now /var/backups is visited, and high-risk escalates: service_tokens drops into unvisited /srv/deploy!
    publish('high-risk', session='two-step')
    protocol.run('echo', 'still-here')
    assert protocol.fs.exists(SERVICE) and not protocol.fs.exists('/var/backups/service_tokens.txt')
    assert drops(protocol) == [ENHANCED, HIGH_RISK]


def test_live_decoy_watermarked_credentials_trigger_replay_and_static_mode_disables_drops(adapter, tmp_path, monkeypatch):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    app = create_app(settings)
    store = app.state.store
    monkeypatch.setattr(adaptive_hook, 'CONTROL', store.control)
    protocol = adapter('watermark-live')
    protocol.connectionMade()
    nonce = json.loads(protocol.fs.file_contents('/opt/warden/profile.json').decode())['nonce']
    for row in protocol.events.rows:
        store.ingest(normalize(row, settings.privacy_key))
    protocol.events.rows.clear()

    store.ingest(normalize(raw('watermark-live', input='cat /etc/shadow'), settings.privacy_key))
    protocol.run('echo', 'trigger-enhanced')
    for row in protocol.events.rows:
        store.ingest(normalize(row, settings.privacy_key))
    protocol.events.rows.clear()

    nightly_cred = token_credential(ENHANCED, nonce)
    assert nightly_cred['username'].encode() in protocol.fs.file_contents(NIGHTLY)
    assert nightly_cred['password'].encode() in protocol.fs.file_contents(NIGHTLY)
    # Replaying the dropped live decoy's credential in another session triggers credential_reused without leaking plaintext or nonce.
    store.ingest(normalize(raw('attacker-return', 'cowrie.login.failed',
                               username=nightly_cred['username'], password=nightly_cred['password']),
                           settings.privacy_key))
    latest = store.alerts()[0]
    assert latest['token_id'] == ENHANCED and latest['interaction'] == 'credential_reused'
    serialized = json.dumps(store.events(limit=100))
    assert nonce not in serialized and nightly_cred['username'] not in serialized and nightly_cred['password'] not in serialized

    # Static mode disables mid-session live drops while keeping base /opt/warden decoys active.
    store.set_mode('static')
    assert store.engine_state() == {'mode': 'static', 'live_adaptation': False}
    assert json.loads(store.control.read_text())['sessions'] == {}
    static_proto = adapter('static-live')
    static_proto.connectionMade()
    assert static_proto.fs.exists('/opt/warden/backup_credentials.txt')
    publish('high-risk', session='static-live', mode='static', enabled=False)
    static_proto.run('echo', 'still-static')
    assert not static_proto.fs.exists(NIGHTLY) and not static_proto.fs.exists(SERVICE) and drops(static_proto) == []


def test_second_channel_opened_after_live_drop_and_symlink_reads_emit_confirmed(adapter):
    publish()
    ch1, ch2 = adapter('post-drop-chan'), adapter('post-drop-chan')
    ch2.events = ch1.events
    ch1.connectionMade()
    publish('enhanced', session='post-drop-chan')
    ch1.run('echo', 'drop-now')
    assert ch1.fs.exists(NIGHTLY) and drops(ch1) == [ENHANCED]

    # Channel 2 opens AFTER channel 1 already dropped nightly_db_env; it must mirror the file without re-emitting adapted.
    ch2.connectionMade()
    assert ch2.fs.exists(NIGHTLY) and drops(ch1) == [ENHANCED]
    assert ch2.fs.file_contents(NIGHTLY) == ch1.fs.file_contents(NIGHTLY)

    # Reading either a base decoy or live decoy through a virtual symlink still emits read_confirmed.
    ch2.events.rows.clear()
    ch2.fs.links['/tmp/base_link'] = '/opt/warden/backup_credentials.txt'
    ch2.fs.links['/tmp/live_link'] = NIGHTLY
    ch2.run('cat', '/tmp/base_link')
    ch2.run('cat', '/tmp/live_link')
    reads = [row['token_id'] for row in ch2.events.rows if row['eventid'] == 'warden.honeytoken.read']
    assert reads == ['backup_credentials', ENHANCED]


def test_full_capacity_control_json_stays_under_hook_byte_cap(tmp_path):
    store = Store(tmp_path / 'full.sqlite3')
    future = time.time() + 3600
    stamp = datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    with store.connect() as db:
        for i in range(300):
            h = hashlib.sha256(f'k-{i}'.encode()).hexdigest()
            db.execute('INSERT INTO actor_profiles VALUES (?,?,?,?,?)', (h, 'high-risk', i + 1, stamp, future))
            db.execute('INSERT INTO source_profiles VALUES (?,?,?,?,?)', (h, 'high-risk', i + 1, stamp, future))
            db.execute('''INSERT INTO issued_honeytokens
                          (origin_session_id,actor_key,source_key,token_id,profile,user_hmac,pass_hmac,
                           decoy_user_key,synthetic,issued_at,expires) VALUES (?,?,?,?,?,?,?,?,0,?,?)''',
                       (h, h, h, 'backup_credentials', 'high-risk', h, h, h, stamp, future))
            db.execute('''INSERT INTO sessions(id,synthetic,first_seen,last_seen,closed,desired_profile,live_session_key)
                          VALUES (?,0,?,?,0,'high-risk',?)''', (h, stamp, stamp, h))
    store.publish_control()
    size = store.control.stat().st_size
    assert size < adaptive_hook.MAX_CONTROL_BYTES


def test_control_size_cap_and_nonblocking_cached_refresh(adapter, monkeypatch):
    publish('enhanced')
    protocol = adapter()
    protocol.connectionMade()
    oversized = b'{"mode":"enhanced","live_adaptation":true,"pad":"' + b'x' * adaptive_hook.MAX_CONTROL_BYTES + b'"}'
    adaptive_hook.CONTROL.write_bytes(oversized)
    assert adaptive_hook.read_control() == {}
    assert protocol.run() == 'ran' and not protocol.fs.exists(NIGHTLY)

    # When the background refresher is active and loaded, get_control performs no synchronous FS I/O.
    publish('enhanced')
    expected = adaptive_hook.read_control()
    monkeypatch.setattr(adaptive_hook, '_background_refresher', SimpleNamespace(running=True))
    with monkeypatch.context() as no_io:
        def forbid_stat(*args, **kwargs):
            raise AssertionError('Reactor thread must not synchronously stat control.json')
        no_io.setattr(type(adaptive_hook.CONTROL), 'stat', forbid_stat)
        assert adaptive_hook.get_control() is expected
        assert protocol.run() == 'ran' and protocol.fs.exists(NIGHTLY)

    # Single-flight refresh schedules only one worker at a time and resets cleanly afterward.
    scheduled = []
    fake_reactor = SimpleNamespace(callInThread=lambda fn: scheduled.append(fn))
    adaptive_hook._schedule_control_refresh(fake_reactor)
    adaptive_hook._schedule_control_refresh(fake_reactor)
    assert len(scheduled) == 1
    scheduled[0]()
    adaptive_hook._schedule_control_refresh(fake_reactor)
    assert len(scheduled) == 2


def test_stale_dashboard_toggle_cannot_overwrite_baseline_mode(tmp_path):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    client = TestClient(create_app(settings))
    headers = {'X-Warden-Key': settings.api_key}
    assert client.post('/engine/mode', headers=headers, json={}).status_code == 422
    assert client.post('/engine/mode', headers=headers, json={'mode': 'baseline'}).status_code == 200
    # Stale dashboard tab clicks toggle without sending mode.
    stale = client.post('/engine/mode', headers=headers, json={'live_adaptation': False})
    assert stale.status_code == 200
    assert stale.json()['mode'] == 'baseline' and stale.json()['live_adaptation'] is False
    # Switching back to enhanced preserves the original enabled preference (not clobbered while in baseline).
    back = client.post('/engine/mode', headers=headers, json={'mode': 'enhanced'})
    assert back.status_code == 200 and back.json()['live_adaptation'] is True
    # In enhanced mode, omitting mode toggles live_adaptation cleanly without changing mode.
    toggled = client.post('/engine/mode', headers=headers, json={'live_adaptation': False})
    assert toggled.status_code == 200
    assert toggled.json()['mode'] == 'enhanced' and toggled.json()['live_adaptation'] is False
