import json
from datetime import datetime, timezone, timedelta

from warden.normalize import normalize
from warden.storage import Store
from warden.risk import level
from warden.behavior import file_hashes,manifest_hash
import pytest

KEY=b'unit-test-privacy-key'


def event(command=None, n=0, sid='one', code='cowrie.command.input', **extra):
    raw=dict(eventid=code, timestamp=(datetime.now(timezone.utc)+timedelta(microseconds=n)).isoformat(),
             session=sid,src_ip='192.0.2.50',username='fictional-user',**extra)
    if command is not None:
        raw['input']=command
    return normalize(raw,KEY)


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
             manifest_hash=manifest_hash('enhanced'),application_status='applied_pending_verification')
    snapshot_event=normalize(raw,KEY)
    store.ingest(snapshot_event)
    sid=snapshot_event['warden']['session_id']
    assert store.decisions()[0]['application_status']=='applied_pending_verification'
    with pytest.raises(ValueError):store.verify_profile(sid,'b'*32,file_hashes('enhanced'))
    with pytest.raises(ValueError):store.verify_profile(sid,'a'*32,{'wrong':'0'*64})
    assert store.verify_profile(sid,'a'*32,file_hashes('enhanced'))['application_status']=='applied'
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
    assert store.alerts()==[] and store.sessions()[0]['risk_score']==0
