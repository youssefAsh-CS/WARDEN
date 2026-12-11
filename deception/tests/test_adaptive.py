import json
import posixpath
import sqlite3
import sys
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

from config import adaptive_hook
from warden.normalize import normalize
from warden.storage import Store
from warden.risk import DEFAULT_RULES, level, load_rules
from warden.behavior import MANIFEST, TOKENS, actor_key, decoy_user_key, file_hashes, manifest_hash, profile_files, session_credentials, source_key
import pytest

KEY=b'unit-test-privacy-key'


def event(command=None, n=0, sid='one', code='cowrie.command.input', synthetic=False, **extra):
    raw=dict(eventid=code, timestamp=(datetime.now(timezone.utc)+timedelta(microseconds=n)).isoformat(),
             session=sid,src_ip='192.0.2.50',username='fictional-user')
    raw.update(extra)
    if command is not None:
        raw['input']=command
    return normalize(raw, KEY, synthetic)


def test_bands():
    assert [level(x) for x in [0,24,25,49,50,100]] == ['LOW','LOW','MEDIUM','MEDIUM','HIGH','HIGH']


def test_dedup_and_repetition_cap(tmp_path):
    store=Store(tmp_path/'db.sqlite3')
    item=event('uname -a')
    assert store.ingest(item)
    assert not store.ingest(item)
    for n in range(10):
        store.ingest(event('uname -r',n))
        store.ingest(event('echo fictional-secret',n))
    s=store.sessions()[0]
    assert s['risk_score']==8
    assert s['behaviors']==['system_discovery']
    assert len(store.history(s['id']))==21
    assert 'fictional-secret' not in json.dumps(store.events(limit=100))


def test_multilabel_and_real_alert_attempt(tmp_path):
    store=Store(tmp_path/'db.sqlite3')
    for n in range(3):
        store.ingest(event(n=n,code='cowrie.login.failed',password='synthetic'))
    store.ingest(event('ls /opt/warden'))
    store.ingest(event('cat /opt/warden/backup_credentials.txt'))
    session=store.sessions()[0]
    assert set(session['behaviors'])=={'password_guessing','file_discovery','credential_seeking','honeytoken_interaction'}
    assert session['risk_score']==71
    assert store.alerts()[0]['interaction']=='attempted_access'
    assert store.decisions()[-1]['application_status']=='recommended'
    assert session['risk_score'] <= 100
    assert Store(store.path).sessions()[0]['risk_score']==71


def test_actor_and_session_isolation(tmp_path):
    store=Store(tmp_path/'db.sqlite3')
    store.ingest(event('cat /opt/warden/backup_credentials.txt',sid='one'))
    store.ingest(event('echo harmless',sid='two'))
    sessions=store.sessions()
    assert sorted(x['risk_score'] for x in sessions)==[0,35]
    store.set_mode('baseline',reset=True)
    store.ingest(event('cat /etc/shadow',sid='baseline'))
    assert store.sessions()[0]['risk_score']==0
    assert json.loads(store.control.read_text())['actors']=={}


def test_echo_and_cat_stdin_are_not_honeytoken_reads():
    for command in ['echo backup_credentials.txt','cat <<EOF','echo "cat backup_credentials.txt"']:
        result=event(command)
        assert result['warden']['honeytoken_attempts']==[]


def test_profile_requires_separate_matching_proof(tmp_path):
    store=Store(tmp_path/'db.sqlite3')
    store.ingest(event('cat /opt/warden/backup_credentials.txt'))
    decision=store.decisions()[0]
    raw=dict(eventid='warden.profile.snapshot',timestamp=datetime.now(timezone.utc).isoformat(),
             session='new-connection',src_ip='192.0.2.50',username='fictional-user',
             profile='enhanced',decision_id=decision['id'],nonce='a'*32,
             manifest_hash=manifest_hash('enhanced','a'*32),application_status='applied_pending_verification')
    snapshot_event=normalize(raw,KEY)
    store.ingest(snapshot_event)
    sid=snapshot_event['warden']['session_id']
    assert store.decisions()[0]['application_status']=='applied_pending_verification'
    with pytest.raises(ValueError):store.verify_profile(sid,'b'*32,file_hashes('enhanced','b'*32))
    with pytest.raises(ValueError):store.verify_profile(sid,'a'*32,file_hashes('enhanced','b'*32))
    with pytest.raises(ValueError):store.verify_profile(sid,'a'*32,file_hashes('enhanced'))
    with pytest.raises(ValueError):store.verify_profile(sid,'a'*32,{'wrong':'0'*64})
    assert store.verify_profile(sid,'a'*32,file_hashes('enhanced','a'*32))['application_status']=='applied'
    assert store.decisions()[0]['application_status']=='applied'


def test_synthetic_input_cannot_change_live_control(tmp_path):
    store=Store(tmp_path/'db.sqlite3')
    for n in range(3):
        item=event('cat /opt/warden/backup_credentials.txt',n)
        item['warden']['synthetic']=True
        store.ingest(item)
    assert json.loads(store.control.read_text())['actors']=={}
    assert all(x['application_status']=='simulated' for x in store.decisions())


def test_baseline_has_no_honeytoken_alerts(tmp_path):
    store=Store(tmp_path/'db.sqlite3');store.set_mode('baseline')
    store.ingest(event('head /opt/warden/database_config.ini'))
    store.ingest(event(code='warden.honeytoken.read', token_id='database_config', interaction='read_confirmed'))
    assert store.alerts()==[] and store.sessions()[0]['risk_score']==0


def test_unhashable_snapshot_fields_raise_value_error_and_do_not_stall_collector(tmp_path):
    from warden.collector import Collector
    for bad in (dict(profile=[]), dict(application_status={}), dict(token_id=[])):
        item = dict(eventid='warden.profile.snapshot', timestamp=datetime.now(timezone.utc).isoformat(),
                    session='bad', src_ip='192.0.2.50', profile='standard',
                    application_status='applied_pending_verification', nonce='a' * 32, manifest_hash='0' * 64)
        item.update(bad)
        if 'token_id' in bad:
            item['eventid'] = 'warden.honeytoken.read'
        with pytest.raises(ValueError):
            normalize(item, KEY)
    logs = tmp_path / 'logs'
    logs.mkdir()
    bad_row = dict(eventid='warden.profile.snapshot', timestamp=datetime.now(timezone.utc).isoformat(),
                   session='bad', src_ip='192.0.2.50', profile=[], application_status='applied_pending_verification',
                   nonce='a' * 32, manifest_hash='0' * 64)
    good_row = dict(eventid='cowrie.command.input', timestamp=datetime.now(timezone.utc).isoformat(),
                    session='good', src_ip='192.0.2.50', input='uname -a')
    (logs / 'cowrie.json').write_text(json.dumps(bad_row) + '\n' + json.dumps(good_row) + '\n', encoding='utf-8')
    store = Store(tmp_path / 'db.sqlite3')
    assert Collector(store, logs, KEY).poll() == 2
    assert store.metrics()['rejected'] == 1 and store.metrics()['accepted'] == 1


def test_static_mode_keeps_base_decoys_scoring_and_replay_without_adaptive_upgrades(tmp_path, monkeypatch, cowrie_connection):
    store = Store(tmp_path / 'db.sqlite3')
    monkeypatch.setattr(adaptive_hook, 'CONTROL', store.control)
    store.set_mode('static')
    protocol, observations = cowrie_connection('fictional-user', '192.0.2.50', 'static-conn')
    assert protocol.connectionMade() == 'connected'
    [(action, snap_fields)] = observations
    assert action == 'warden.profile.snapshot'
    assert snap_fields['profile'] == 'standard'
    assert snap_fields['application_status'] == 'applied_pending_verification'
    assert len(protocol.fs.nodes) == len(profile_files('standard')) + 3  # /opt, /opt/warden, profile.json

    snap_event = event(sid='static-conn', code=action, src_ip='192.0.2.50', **snap_fields)
    store.ingest(snap_event)
    store.ingest(event('cat /opt/warden/backup_credentials.txt', sid='static-conn'))
    store.ingest(event(sid='static-conn', code='warden.honeytoken.read', token_id='backup_credentials', interaction='read_confirmed'))
    session = store.sessions()[0]
    assert session['risk_score'] == 45
    assert session['desired_profile'] == 'standard'
    assert store.decisions() == []
    assert {a['interaction'] for a in store.alerts()} == {'attempted_access', 'read_confirmed'}

    cred = session_credentials('standard', snap_fields['nonce'])[0]
    store.ingest(event(sid='static-replay', code='cowrie.login.failed',
                       username=cred['username'], password=cred['password']))
    assert store.alerts()[0]['interaction'] == 'credential_reused'
    assert store.decisions() == []


@pytest.fixture
def cowrie_connection(monkeypatch):
    class FileSystem:
        shared = {'/opt': [None, None]}

        def __init__(self):
            self.nodes = self.shared

        def mkdir(self, path, *metadata):
            self.nodes = self.nodes.copy()
            self.nodes[path] = [None, None]

        def mkfile(self, path, *metadata):
            self.mkdir(path)
            return True

        def exists(self, path):
            return path in self.nodes

        def getfile(self, path):
            return self.nodes[path]

        def resolve_path(self, path, cwd):
            return posixpath.normpath(posixpath.join(cwd, path))

        def file_contents(self, path):
            assert path.startswith('/')
            return self.nodes[path][1]

    class Protocol:
        def getProtoTransport(self):
            return SimpleNamespace(events=self.events)

        def connectionMade(self):
            return 'connected'

    monkeypatch.setitem(sys.modules, 'cowrie.shell.protocol', SimpleNamespace(HoneyPotBaseProtocol=Protocol))
    monkeypatch.setitem(sys.modules, 'cowrie.shell.fs', SimpleNamespace(A_REALFILE=0, A_CONTENTS=1))
    monkeypatch.setattr(adaptive_hook, 'MANIFEST', DEFAULT_RULES.with_name('deception_profiles.json'))
    adaptive_hook.install()

    def make(username='fictional-user', ip='192.0.2.50', sid='one'):
        session = Protocol()
        session.fs = FileSystem()
        session.user = SimpleNamespace(uid=1000, gid=1000, username=username, server=SimpleNamespace())
        observations = []
        session.events = SimpleNamespace(
            identity={'src_ip': ip, 'session': sid},
            dispatch=lambda action, message, **fields: observations.append((action, fields)),
        )
        return session, observations

    return make


@pytest.mark.parametrize(('profile', 'extras', 'digest'), [
    ('standard', [], '31ef3dbfee430e3db7b124bf1929068a25e2210dac57b352c5b84597bdf4571a'),
    ('enhanced', ['recovery_plan'], 'fd2409eb319fb5c5be41af8c9f81a97c49a90d50f15c80950edc06b9c292b873'),
    ('high-risk', ['recovery_plan', 'service_accounts'], 'b123d964914a941124ce69537d0d03f245c33db8b1735b7bafc810f3d138440d'),
])
def test_profile_files_and_relative_cowrie_reads(tmp_path, monkeypatch, cowrie_connection, profile, extras, digest):
    base = ['backup_credentials', 'database_config', 'internal_network', 'admin_notes']
    expected = {TOKENS[token]['path'] for token in base + extras}
    nonce = 'a' * 32
    files = profile_files(profile, nonce)
    assert set(files) == expected
    assert manifest_hash(profile) == digest
    assert manifest_hash(profile, nonce) != digest
    monkeypatch.setattr(adaptive_hook.secrets, 'token_hex', lambda size: nonce)
    control = tmp_path / 'control.json'
    control.write_text(json.dumps({'mode': 'enhanced', 'actors': {
        actor_key('192.0.2.50', 'fictional-user'): {
            'expires': 4102444800, 'profile': profile, 'decision_id': 1,
        }
    }}), encoding='utf-8')
    monkeypatch.setattr(adaptive_hook, 'CONTROL', control)

    session, observations = cowrie_connection()
    second_channel, _ = cowrie_connection()
    second_fs = second_channel.fs
    if profile == 'standard':
        session.cwd = '/opt/warden'
    else:
        session.cmdstack = [SimpleNamespace(cwd='/opt/warden')]

    assert session.connectionMade() == 'connected'
    assert set(session.fs.nodes) == expected | {'/opt', '/opt/warden', '/opt/warden/profile.json'}
    assert second_fs.nodes == {'/opt': [None, None]}
    assert 'file_contents' not in second_fs.__dict__
    [(action, snapshot)] = observations
    assert action == 'warden.profile.snapshot'
    assert snapshot['manifest_hash'] == manifest_hash(profile, nonce)
    assert snapshot['application_status'] == 'applied_pending_verification'
    assert {path: session.fs.getfile(path)[1] for path in expected} == {
        path: content.encode() for path, content in files.items()
    }
    observations.clear()

    for token in ['backup_credentials', *extras]:
        path = TOKENS[token]['path']
        assert session.fs.file_contents(posixpath.basename(path)) == files[path].encode()
    assert [(action, fields['token_id'], fields['interaction']) for action, fields in observations] == [
        ('warden.honeytoken.read', token, 'read_confirmed') for token in ['backup_credentials', *extras]
    ]

    # A second SSH channel sharing the same Cowrie filesystem must not re-run self-checks,
    # replace profile.json, or stack a second read hook.
    observations.clear()
    original_marker = session.fs.nodes['/opt/warden/profile.json'][1]
    second_channel.fs = session.fs
    second_channel.user = session.user
    second_channel.cwd = '/opt/warden'
    second_channel.events = session.events
    assert second_channel.connectionMade() == 'connected'
    assert observations == []
    assert session.fs.nodes['/opt/warden/profile.json'][1] == original_marker
    assert second_channel.fs.file_contents('backup_credentials.txt') == files[TOKENS['backup_credentials']['path']].encode()
    assert [(action, fields['token_id']) for action, fields in observations] == [
        ('warden.honeytoken.read', 'backup_credentials'),
    ]


def test_per_channel_fresh_fs_reuses_connection_nonce_and_preserves_replay(tmp_path, monkeypatch, cowrie_connection):
    store = Store(tmp_path / 'db.sqlite3')
    monkeypatch.setattr(adaptive_hook, 'CONTROL', store.control)
    channel1, observations = cowrie_connection('fictional-user', '192.0.2.50', 'multi-chan')
    channel2, _ = cowrie_connection('fictional-user', '192.0.2.50', 'multi-chan')
    # Cowrie 3.1.8 shares transport.events across channels on one SSH connection,
    # while allocating a brand-new HoneyPotFilesystem for each channel.
    channel2.events = channel1.events
    assert channel1.fs is not channel2.fs

    assert channel1.connectionMade() == 'connected'
    [(action, snap_fields)] = observations
    assert action == 'warden.profile.snapshot'
    snap_event = event(sid='multi-chan', code=action, src_ip='192.0.2.50', **snap_fields)
    store.ingest(snap_event)
    sid = snap_event['warden']['session_id']
    store.verify_profile(sid, snap_fields['nonce'], file_hashes('standard', snap_fields['nonce']))
    assert store.snapshot(sid)['application_status'] == 'applied'

    observations.clear()
    assert channel2.connectionMade() == 'connected'
    # Channel 2 must reuse channel 1's exact nonce & files without emitting a conflicting snapshot.
    assert observations == []
    path = TOKENS['backup_credentials']['path']
    assert channel2.fs.file_contents(path) == channel1.fs.file_contents(path)
    assert channel2.fs.nodes['/opt/warden/profile.json'][1] == channel1.fs.nodes['/opt/warden/profile.json'][1]
    assert [(a, f['token_id']) for a, f in observations] == [
        ('warden.honeytoken.read', 'backup_credentials'),
        ('warden.honeytoken.read', 'backup_credentials'),
    ]
    # Replaying the exact credential displayed on channel 2 triggers credential_reused and keeps verification intact.
    cred = session_credentials('standard', snap_fields['nonce'])[0]
    assert cred['password'].encode() in channel2.fs.nodes[path][1]
    store.ingest(event(sid='replay-from-ch2', code='cowrie.login.failed',
                       username=cred['username'], password=cred['password']))
    assert store.alerts()[0]['interaction'] == 'credential_reused'
    assert store.alerts()[0]['origin_session_id'] == sid
    assert store.snapshot(sid)['application_status'] == 'applied'


def test_ingest_tolerates_explicit_null_source(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    item = event('uname -a')
    item['source'] = None
    assert store.ingest(item)
    assert store.sessions()[0]['risk_score'] == 8


def issue_credentials(store, sid, nonce, profile='standard', synthetic=False, status='applied_pending_verification'):
    snapshot = event(sid=sid, code='warden.profile.snapshot', synthetic=synthetic, profile=profile,
                     nonce=nonce, manifest_hash=manifest_hash(profile, nonce), application_status=status)
    assert store.ingest(snapshot)
    return snapshot['warden']['session_id'], session_credentials(profile, nonce)


def test_watermarks_change_with_nonce_and_keep_static_templates():
    first, second = 'a' * 32, 'b' * 32
    static = profile_files('high-risk')
    assert set(cred['token_id'] for cred in session_credentials('standard', first)) == {
        'backup_credentials', 'database_config',
    }
    for nonce in (first, second):
        files = profile_files('high-risk', nonce)
        assert files == adaptive_hook.profile_files(MANIFEST, 'high-risk', nonce)
        for cred in session_credentials('high-risk', nonce):
            path = TOKENS[cred['token_id']]['path']
            assert cred['username'] in files[path] and cred['password'] in files[path]
            assert cred['username'] not in static[path] and cred['password'] not in static[path]
        assert 'WARDEN FICTIONAL LAB ONLY' in files[TOKENS['database_config']['path']]
        assert '192.0.2.25' in files[TOKENS['database_config']['path']]
    assert manifest_hash('high-risk', first) != manifest_hash('high-risk', second)
    for a, b in zip(session_credentials('high-risk', first), session_credentials('high-risk', second), strict=True):
        assert a['username'] != b['username'] and a['password'] != b['password']


@pytest.mark.parametrize('action,auth_points', [('cowrie.login.failed', 10), ('cowrie.login.success', 0)])
@pytest.mark.parametrize('match_type', ['password', 'username', 'credential_pair'])
def test_login_replay_classification_and_persistent_profile(tmp_path, action, auth_points, match_type):
    store = Store(tmp_path / 'db.sqlite3')
    origin, (token, _) = issue_credentials(store, 'origin', 'a' * 32)
    username = 'unrelated-name' if match_type == 'password' else token['username']
    password = 'unrelated-password' if match_type == 'username' else token['password']
    replay = event(sid='replay', code=action, username=username, password=password, src_ip='192.0.2.60')
    warden = replay['warden']
    warden['_future_transient'] = 'private-marker'
    assert store.ingest(replay)
    assert not store.ingest(replay)
    assert replay['warden'] is warden and '_observed_credentials' in warden and 'honeytoken_replays' not in warden

    sid = warden['session_id']
    session = next(row for row in store.sessions() if row['id'] == sid)
    assert session['desired_profile'] == 'high-risk'
    assert session['risk_score'] == 40 + auth_points and 'T1078' in session['techniques']
    [history] = store.history(sid)
    assert history['delta'] == 40 + auth_points and '+40' in history['explanation']
    [alert] = store.alerts()
    assert (alert['interaction'], alert['severity'], alert['origin_session_id']) == ('credential_reused', 'high', origin)
    assert all(detail in alert['explanation'] for detail in (origin[:10], match_type, 'login'))
    assert store.events()[-1]['document']['warden']['honeytoken_replays'] == [
        dict(token_id=token['token_id'], origin_session_id=origin, match_type=match_type, via='login'),
    ]
    with store.connect() as db:
        documents = db.execute('SELECT document FROM events').fetchall()
        issued = db.execute('SELECT * FROM issued_honeytokens').fetchall()
    for (document,) in documents:
        assert all(value not in document for value in (username, password, token['username'], token['password'], 'private-marker'))
        assert not any(key.startswith('_') for key in json.loads(document)['warden'])
    assert all(token['username'] not in row and token['password'] not in row for row in issued)
    assert store.decisions()[-1]['profile'] == 'high-risk'
    store.ingest(event('echo harmless', sid='replay', username=None, src_ip=None))
    assert next(row for row in store.sessions() if row['id'] == sid)['desired_profile'] == 'high-risk'


@pytest.mark.parametrize('action', ['cowrie.command.input', 'cowrie.command.failed'])
def test_shell_credential_replay_without_command_text(tmp_path, action):
    store = Store(tmp_path / 'db.sqlite3')
    origin, (_, database) = issue_credentials(store, 'origin', 'a' * 32)
    command = f"mysql -u {database['username']} -p{database['password']} --database=private-marker"
    item = event(command, sid='shell', code=action, username=None)
    assert store.ingest(item)
    [alert] = store.alerts()
    assert alert['origin_session_id'] == origin and 'credential_pair via command' in alert['explanation']
    [history] = store.history(item['warden']['session_id'])
    assert history['delta'] == 40
    encoded = json.dumps(store.events())
    for secret in (command, 'private-marker', database['username'], database['password'], '_observed_credentials'):
        assert secret not in encoded
    assert store.decisions()[-1]['actor_key'] is None
    assert store.decisions()[-1]['source_key'] == source_key('192.0.2.50')


def test_command_matching_caps_and_deduplicates_by_token_and_origin(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    origin_a, (a, _) = issue_credentials(store, 'first', 'a' * 32)
    origin_b, (b, _) = issue_credentials(store, 'second', 'b' * 32)
    text = f"{a['username']} {a['password']} {b['password']}"
    observed = event('echo ' + (text + ' ') * 20, sid='replay')
    for field in ('user_hmacs', 'pass_hmacs'):
        assert len(observed['warden']['_observed_credentials'][field]) == 16
    store.ingest(observed)
    assert {(a['origin_session_id'], a['token_id']) for a in store.alerts()} == {
        (origin_a, 'backup_credentials'), (origin_b, 'backup_credentials'),
    }
    assert {r['origin_session_id']: r['match_type'] for r in store.events()[-1]['document']['warden']['honeytoken_replays']} == {
        origin_a: 'credential_pair', origin_b: 'password',
    }
    assert store.history(observed['warden']['session_id'])[0]['delta'] == 80


def test_legacy_alerts_survive_registry_migration(tmp_path):
    path = tmp_path / 'db.sqlite3'
    with sqlite3.connect(path) as db:
        db.executescript('''CREATE TABLE honeytoken_alerts (
            id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, event_id TEXT NOT NULL,
            timestamp TEXT NOT NULL, token_id TEXT NOT NULL, interaction TEXT NOT NULL,
            severity TEXT NOT NULL, risk_score INTEGER NOT NULL, explanation TEXT NOT NULL,
            synthetic INTEGER NOT NULL, UNIQUE(event_id,token_id,interaction));
            INSERT INTO honeytoken_alerts VALUES (1,'prior-session','prior-event','2026-01-01T00:00:00Z',
                'backup_credentials','read_confirmed','high',25,'Legacy explanation',0);
        ''')
    store = Store(path)
    [alert] = Store(path).alerts()
    assert (alert['id'], alert['session_id'], alert['interaction'], alert['explanation']) == (
        1, 'prior-session', 'read_confirmed', 'Legacy explanation',
    )
    origin, (token, _) = issue_credentials(store, 'new-origin', 'a' * 32)
    store.ingest(event(sid='new-session', code='cowrie.login.success', password=token['password']))
    assert store.alerts()[0]['origin_session_id'] == origin


def test_registry_expiry_mode_reset_and_synthetic_isolation(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    _, (live, _) = issue_credentials(store, 'origin', 'a' * 32)
    synthetic_sid, (synthetic, _) = issue_credentials(store, 'origin', 'b' * 32, synthetic=True)
    issue_credentials(store, 'baseline', 'c' * 32, status='baseline')
    issue_credentials(store, 'failed', 'd' * 32, status='failed')
    store.ingest(event('cat /etc/shadow', sid='live-scan'))
    store.ingest(event('ls', sid='live-scan'))
    control = json.loads(store.control.read_text())
    assert control['version'] == 1 and control['actors'] and control['sources']
    assert set(control['decoy_usernames']) == {decoy_user_key(item['username']) for item in session_credentials('standard', 'a' * 32)}

    def replay(token, sid, synthetic=False):
        store.ingest(event(sid=sid, code='cowrie.login.success', synthetic=synthetic,
                           username=token['username'], password=token['password']))

    replay(synthetic, 'live-probe')
    replay(live, 'synthetic-probe', synthetic=True)
    assert store.alerts() == []
    with store.connect() as db:
        db.execute('UPDATE issued_honeytokens SET expires=0 WHERE decoy_user_key=?', (decoy_user_key(live['username']),))
    replay(live, 'expired-probe')
    assert store.alerts() == []
    assert decoy_user_key(live['username']) not in json.loads(store.control.read_text())['decoy_usernames']

    store.set_mode('baseline', reset=True)
    assert json.loads(store.control.read_text()) == dict(
        version=1, mode='baseline', live_adaptation=False, actors={}, sources={}, decoy_usernames={}, sessions={},
    )
    with store.connect() as db:
        assert {tuple(row) for row in db.execute('SELECT DISTINCT origin_session_id,synthetic FROM issued_honeytokens')} == {
            (synthetic_sid, 1),
        }
    replay(synthetic, 'baseline-probe', synthetic=True)
    assert store.alerts() == []
    store.set_mode('enhanced')
    replay(synthetic, 'included-probe', synthetic=True)
    assert len(store.alerts(synthetic=True)) == 1 and not store.alerts(synthetic=False)


def test_cross_username_source_fallback_links_decision_and_decoy_wins(tmp_path, monkeypatch, cowrie_connection):
    store = Store(tmp_path / 'db.sqlite3')
    monkeypatch.setattr(adaptive_hook, 'CONTROL', store.control)
    ip_a, ip_b, ip_c = '192.0.2.50', '192.0.2.60', '192.0.2.70'
    store.ingest(event('cat /opt/warden/backup_credentials.txt', sid='root-scan', username='root', src_ip=ip_a))
    [decision] = store.decisions()
    assert decision['actor_key'] == actor_key(ip_a, 'root') and decision['source_key'] == source_key(ip_a)

    def connect(username, ip, sid):
        protocol, observations = cowrie_connection(username, ip, sid)
        assert protocol.connectionMade() == 'connected'
        [(action, fields)] = observations
        snapshot = event(sid=sid, code=action, src_ip=ip, **fields)
        store.ingest(snapshot)
        return snapshot['warden'], fields['nonce']

    snapshot, nonce = connect('admin', ip_a, 'admin-connect')
    assert (snapshot['profile'], snapshot['decision_id']) == ('enhanced', decision['id'])
    assert 'nonce' not in snapshot
    assert 'nonce' not in store.snapshot(snapshot['session_id'])
    assert nonce not in json.dumps(store.events(limit=100))
    assert store.decisions()[0]['application_status'] == 'applied_pending_verification'
    store.verify_profile(snapshot['session_id'], nonce, file_hashes('enhanced', nonce))
    assert store.decisions()[0]['application_status'] == 'applied'

    decoy = session_credentials('enhanced', nonce)[0]['username']
    assert connect(decoy, ip_b, 'decoy-connect')[0]['profile'] == 'high-risk'
    store.ingest(event('cat /opt/warden/backup_credentials.txt', sid='second-scan', username=decoy, src_ip=ip_c))
    assert json.loads(store.control.read_text())['sources'][source_key(ip_c)]['profile'] == 'enhanced'
    preferred, _ = connect(decoy, ip_c, 'decoy-and-source')
    assert (preferred['profile'], preferred['decision_id']) == ('high-risk', None)


def test_overlapping_connections_preserve_pending_decision_and_verify_either(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    ip = '192.0.2.50'
    store.ingest(event('cat /opt/warden/backup_credentials.txt', sid='scan', username='root', src_ip=ip))
    [decision] = store.decisions()
    nonce1, nonce2 = '1' * 32, '2' * 32
    s1 = event(sid='conn-root', code='warden.profile.snapshot', src_ip=ip, username='root',
               profile='enhanced', decision_id=decision['id'], nonce=nonce1,
               manifest_hash=manifest_hash('enhanced', nonce1), application_status='applied_pending_verification')
    s2 = event(sid='conn-admin', code='warden.profile.snapshot', src_ip=ip, username='admin',
               profile='enhanced', decision_id=decision['id'], nonce=nonce2,
               manifest_hash=manifest_hash('enhanced', nonce2), application_status='applied_pending_verification')
    store.ingest(s1)
    store.ingest(s2)
    assert store.decisions()[0]['applied_session_id'] == s1['warden']['session_id']
    store.verify_profile(s1['warden']['session_id'], nonce1, file_hashes('enhanced', nonce1))
    assert store.decisions()[0]['application_status'] == 'applied'
    assert store.decisions()[0]['applied_session_id'] == s1['warden']['session_id']


def test_baseline_backlog_and_old_snapshots_do_not_register_or_revive_tokens(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    now = datetime.now(timezone.utc)
    # 2-day-old snapshot must already be expired even when ingested in enhanced mode.
    old_nonce = 'e' * 32
    old_snap = normalize(dict(
        eventid='warden.profile.snapshot', timestamp=(now - timedelta(days=2)).isoformat(),
        session='old-session', src_ip='192.0.2.50', username='fictional-user',
        profile='standard', decision_id=None, nonce=old_nonce,
        manifest_hash=manifest_hash('standard', old_nonce), application_status='applied_pending_verification',
    ), KEY)
    store.ingest(old_snap)
    old_cred = session_credentials('standard', old_nonce)[0]
    store.ingest(event(sid='replay-old', code='cowrie.login.failed', username=old_cred['username'], password=old_cred['password']))
    assert store.alerts() == []

    # Backlogged snapshot from before a baseline reset must not register during baseline OR after returning to enhanced.
    pre_reset_nonce = 'f' * 32
    pre_reset_snap = normalize(dict(
        eventid='warden.profile.snapshot', timestamp=(now - timedelta(seconds=5)).isoformat(),
        session='backlog-session', src_ip='192.0.2.50', username='fictional-user',
        profile='standard', decision_id=None, nonce=pre_reset_nonce,
        manifest_hash=manifest_hash('standard', pre_reset_nonce), application_status='applied_pending_verification',
    ), KEY)
    store.set_mode('baseline', reset=True)
    store.ingest(pre_reset_snap)
    store.set_mode('enhanced')
    pre_reset_snap2 = normalize(dict(
        eventid='warden.profile.snapshot', timestamp=(now - timedelta(seconds=4)).isoformat(),
        session='backlog-session-2', src_ip='192.0.2.50', username='fictional-user',
        profile='standard', decision_id=None, nonce='9' * 32,
        manifest_hash=manifest_hash('standard', '9' * 32), application_status='applied_pending_verification',
    ), KEY)
    store.ingest(pre_reset_snap2)
    for nonce in (pre_reset_nonce, '9' * 32):
        cred = session_credentials('standard', nonce)[0]
        store.ingest(event(sid='after-reset-' + nonce[:4], code='cowrie.login.failed',
                           username=cred['username'], password=cred['password']))
    assert store.alerts() == []


def test_legacy_unwatermarked_snapshot_remains_verifiable(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    legacy_nonce = '7' * 32
    legacy_snap = event(sid='legacy-conn', code='warden.profile.snapshot',
                        profile='enhanced', decision_id=None, nonce=legacy_nonce,
                        manifest_hash=manifest_hash('enhanced'), application_status='applied_pending_verification')
    store.ingest(legacy_snap)
    sid = legacy_snap['warden']['session_id']
    assert store.verify_profile(sid, legacy_nonce, file_hashes('enhanced'))['application_status'] == 'applied'


def test_source_inherited_upgrade_records_enhanced_as_previous(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    ip = '192.0.2.50'
    store.ingest(event('cat /opt/warden/backup_credentials.txt', sid='root-enh', username='root', src_ip=ip))
    store.ingest(event(code='warden.honeytoken.read', sid='admin-hi', username='admin', src_ip=ip,
                       token_id='backup_credentials', interaction='read_confirmed'))
    decisions = store.decisions()
    assert decisions[-1]['previous'] == 'enhanced'
    assert decisions[-1]['profile'] == 'high-risk'


def test_mysql_attached_username_and_password_match_credential_pair(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    origin, (_, db_cred) = issue_credentials(store, 'mysql-origin', '8' * 32)
    store.ingest(event(f"mysql -u{db_cred['username']} -p{db_cred['password']}", sid='mysql-reuse'))
    [alert] = store.alerts()
    assert alert['interaction'] == 'credential_reused'
    assert alert['origin_session_id'] == origin
    assert 'credential_pair' in alert['explanation']


def test_load_rules_handles_malformed_attempt_regardless_of_key_order(tmp_path):
    rules = load_rules()['rules']
    reordered = {'version': 1, 'rules': {'honeytoken_read': rules['honeytoken_read'], 'honeytoken_attempt': None}}
    for name, value in rules.items():
        if name not in reordered['rules']:
            reordered['rules'][name] = value
    path = tmp_path / 'reordered.json'
    path.write_text(json.dumps(reordered), encoding='utf-8')
    with pytest.raises(ValueError, match='Invalid scoring rule'):
        load_rules(path)


def test_source_rank_cannot_downgrade_and_control_ties_are_stable(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    ip = '192.0.2.50'
    store.ingest(event(code='warden.honeytoken.read', username='root', token_id='backup_credentials', interaction='read_confirmed'))
    store.ingest(event('cat /opt/warden/backup_credentials.txt', sid='different', username='admin'))
    control = json.loads(store.control.read_text())
    source = control['sources'][source_key(ip)]
    actor = control['actors'][actor_key(ip, 'admin')]
    assert source['profile'] == 'high-risk' and actor['profile'] == 'enhanced'
    assert actor['expires'] - source['expires'] == pytest.approx(2700, abs=2)
    equal = dict(profile='high-risk', expires=200)
    lookup = dict(mode='enhanced', actors={'actor': dict(equal, decision_id=1)},
                  decoy_usernames={'decoy': dict(equal, decision_id=None)}, sources={'src': dict(equal, decision_id=2)})
    assert adaptive_hook.select_profile(lookup, 'actor', 'decoy', 'src', 100) == ('high-risk', 1)
    assert adaptive_hook.select_profile(lookup, 'absent', 'decoy', 'src', 100) == ('high-risk', None)
    assert adaptive_hook.select_profile(lookup, 'actor', 'decoy', 'src', 200) == ('standard', None)


def read_event(token):
    return event(code='warden.honeytoken.read', token_id=token, interaction='read_confirmed')


@pytest.mark.parametrize(('token', 'severity'), [('recovery_plan', 'medium'), ('service_accounts', 'high')])
def test_adaptive_lures_normalize_and_raise_both_alerts(tmp_path, token, severity):
    store = Store(tmp_path / 'db.sqlite3')
    store.ingest(event('cat ' + TOKENS[token]['path']))
    store.ingest(read_event(token))
    assert {(alert['token_id'], alert['interaction'], alert['severity']) for alert in store.alerts()} == {
        (token, 'attempted_access', severity), (token, 'read_confirmed', severity),
    }


@pytest.mark.parametrize(('token', 'attempt_score', 'confirmed_score', 'band', 'profile'), [
    ('internal_network', 15, 20, 'LOW', 'standard'),
    ('backup_credentials', 35, 45, 'MEDIUM', 'high-risk'),
])
def test_confirmed_read_upgrades_prior_attempt(tmp_path, token, attempt_score, confirmed_score, band, profile):
    store = Store(tmp_path / 'db.sqlite3')
    store.ingest(event('cat ' + TOKENS[token]['path']))
    assert store.sessions()[0]['risk_score'] == attempt_score
    store.ingest(read_event(token))
    session = store.sessions()[0]
    assert (session['risk_score'], session['risk_level'], session['desired_profile']) == (confirmed_score, band, profile)
    evidence = next(row for row in store.history(session['id']) if row['score'] == confirmed_score)
    assert evidence['delta'] == confirmed_score - attempt_score
    assert 'upgraded prior 15-point attempt' in evidence['explanation']
    with store.connect() as db:
        assert {row[0] for row in db.execute('SELECT rule FROM risk_evidence WHERE evidence=?', (token,))} == {
            'honeytoken_attempt', 'honeytoken_read',
        }


def test_high_severity_read_fast_tracks_and_persists_across_later_events(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    # Direct confirmed high-severity read (e.g. via glob) skips enhanced straight to high-risk.
    store.ingest(read_event('database_config'))
    session = store.sessions()[0]
    assert session['risk_score'] == 25
    assert session['desired_profile'] == 'high-risk'
    assert store.decisions()[-1]['profile'] == 'high-risk'
    assert 'fast-tracks to high-risk' in store.decisions()[-1]['reason']
    # A later harmless command must not downgrade desired_profile back to enhanced.
    store.ingest(event('echo still-here', n=1))
    assert store.sessions()[0]['desired_profile'] == 'high-risk'
    # Medium-severity read plus recon stays at enhanced rather than fast-tracking.
    store.ingest(event('ls /opt/warden', n=2, sid='medium-only'))
    store.ingest(event(code='warden.honeytoken.read', n=3, sid='medium-only',
                       token_id='internal_network', interaction='read_confirmed'))
    medium = next(s for s in store.sessions() if s['risk_score'] == 26)
    assert medium['desired_profile'] == 'enhanced'


def test_high_severity_read_fast_tracks_even_after_read_cap(tmp_path):
    store = Store(tmp_path / 'db.sqlite3')
    store.ingest(read_event('internal_network'))
    store.ingest(read_event('admin_notes'))
    assert store.sessions()[0]['risk_score'] == 40
    assert store.sessions()[0]['desired_profile'] == 'enhanced'
    store.ingest(read_event('backup_credentials'))
    session = store.sessions()[0]
    assert session['risk_score'] == 40
    assert session['desired_profile'] == 'high-risk'
    assert store.decisions()[-1]['profile'] == 'high-risk'


@pytest.mark.parametrize(('additional', 'expected_score'), [
    ('ls', 51), ('uname', 53), ('internal_network', 65),
])
def test_additional_evidence_escalates_to_high_risk(tmp_path, additional, expected_score):
    store = Store(tmp_path / 'db.sqlite3')
    store.ingest(event('cat /opt/warden/backup_credentials.txt'))
    store.ingest(read_event('backup_credentials'))
    store.ingest(read_event(additional) if additional in TOKENS else event(additional))
    session = store.sessions()[0]
    assert (session['risk_score'], session['risk_level'], session['desired_profile']) == (
        expected_score, 'HIGH', 'high-risk',
    )


@pytest.mark.parametrize(('token', 'points', 'credential_points'), [
    ('internal_network', 20, 0), ('service_accounts', 25, 20),
])
def test_read_without_attempt_scores_full_weight_and_subsumes_later_attempt(tmp_path, token, points, credential_points):
    store = Store(tmp_path / 'db.sqlite3')
    store.ingest(read_event(token))
    assert store.sessions()[0]['risk_score'] == points
    store.ingest(event('cat ' + TOKENS[token]['path']))
    session = store.sessions()[0]
    assert session['risk_score'] == points + credential_points
    assert any(row['delta'] == credential_points and 'subsumed by prior confirmed read' in row['explanation']
               for row in store.history(session['id']))


@pytest.mark.parametrize('bad_points', [
    None, [], {'high': 25}, {'medium': 20, 'high': 25, 'low': 10},
    {'medium': True, 'high': 25}, {'medium': 20, 'high': 25.0},
    {'medium': '20', 'high': 25}, {'medium': -1, 'high': 25}, {'medium': 20, 'high': 101},
    {'medium': 10, 'high': 25},
])
def test_load_rules_rejects_invalid_read_severity_points(tmp_path, bad_points):
    rules = load_rules()
    rules['rules']['honeytoken_read']['severity_points'] = bad_points
    path = tmp_path / 'rules.json'
    path.write_text(json.dumps(rules), encoding='utf-8')
    with pytest.raises(ValueError, match='severity_points'):
        load_rules(path)


def test_subsumed_attempt_does_not_consume_attempt_cap_regardless_of_order(tmp_path):
    store_attempt_first = Store(tmp_path / 'attempt_first.sqlite3')
    store_attempt_first.ingest(event('cat /opt/warden/internal_network.txt', n=1))
    store_attempt_first.ingest(read_event('internal_network'))
    store_attempt_first.ingest(event('cat /opt/warden/admin_notes.txt', n=2))
    store_attempt_first.ingest(event('cat /opt/warden/recovery_plan.txt', n=3))

    store_read_first = Store(tmp_path / 'read_first.sqlite3')
    store_read_first.ingest(read_event('internal_network'))
    store_read_first.ingest(event('cat /opt/warden/internal_network.txt', n=1))
    store_read_first.ingest(event('cat /opt/warden/admin_notes.txt', n=2))
    store_read_first.ingest(event('cat /opt/warden/recovery_plan.txt', n=3))

    assert store_attempt_first.sessions()[0]['risk_score'] == 50
    assert store_read_first.sessions()[0]['risk_score'] == 50


@pytest.mark.parametrize(('command', 'token'), [
    ("awk '{print $1}' /opt/warden/backup_credentials.txt", 'backup_credentials'),
    ('base64 database_config.ini', 'database_config'),
    ('cp recovery_plan.txt /tmp/copy', 'recovery_plan'),
    ('cp -t /tmp /opt/warden/recovery_plan.txt', 'recovery_plan'),
    ('tar -cf /tmp/example.tar /opt/warden/admin_notes.txt', 'admin_notes'),
    ('tar -f /tmp/example.tar -c /opt/warden/admin_notes.txt', 'admin_notes'),
    ('tac /opt/warden/internal_network.txt', 'internal_network'),
    ('< /opt/warden/backup_credentials.txt', 'backup_credentials'),
    ('0< /opt/warden/backup_credentials.txt', 'backup_credentials'),
    ('cat </opt/warden/database_config.ini', 'database_config'),
    ('2>/tmp/err cat /opt/warden/backup_credentials.txt', 'backup_credentials'),
    ('while read line; do echo "$line"; done < /opt/warden/service_accounts.txt', 'service_accounts'),
    ('cat < "/opt/warden/recovery_plan.txt"', 'recovery_plan'),
    ("cat <<-'EOF'\n\tcat backup_credentials.txt\n\tEOF\ncat <recovery_plan.txt", 'recovery_plan'),
])
def test_expanded_readers_and_input_redirection(command, token):
    assert event(command)['warden']['honeytoken_attempts'] == [token]


@pytest.mark.parametrize('command', [
    'cat <<backup_credentials.txt', 'cat <<< backup_credentials.txt',
    'echo ok <<< < backup_credentials.txt',
    'cat <<EOF\ncat backup_credentials.txt\nEOF',
    'echo "<" /opt/warden/backup_credentials.txt',
    r'echo \< /opt/warden/backup_credentials.txt',
    'cat >backup_credentials.txt',
    'cp /tmp/plain /opt/warden/backup_credentials.txt',
    'scp /tmp/plain user@192.0.2.5:/opt/warden/backup_credentials.txt',
    'tar -cf /opt/warden/backup_credentials.txt /tmp/plain',
    'tar -f /opt/warden/backup_credentials.txt -c /tmp/plain',
    'echo ok; ' * 16 + '< backup_credentials.txt',
    '> /tmp/output; ' * 16 + '< backup_credentials.txt',
])
def test_redirection_false_positives_and_segment_bound(command):
    parsed = event(command)['warden']
    assert parsed['honeytoken_attempts'] == []
    assert all(sig['rule'] != 'credential_seeking' for sig in parsed['behavior_evidence'])
