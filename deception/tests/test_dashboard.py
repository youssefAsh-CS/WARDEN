from datetime import datetime, timezone

from fastapi.testclient import TestClient
from warden.api import create_app
from warden.behavior import manifest_hash, session_credentials
from warden.normalize import normalize
from warden.settings import Settings


def test_dashboard_never_embeds_key_and_data_requires_auth(tmp_path):
    settings=Settings(tmp_path/'data',tmp_path/'logs')
    with TestClient(create_app(settings)) as client:
        page=client.get('/')
        assert page.status_code==200 and 'WARDEN' in page.text
        assert 'id="mode-slider"' in page.text and 'data-mode="static"' in page.text and 'id="mode-reset"' in page.text
        assert settings.api_key not in page.text
        assert "frame-ancestors 'none'" in page.headers['content-security-policy']
        for path in ['/dashboard/data','/alerts','/honeytokens/catalog','/sessions/missing']:
            assert client.get(path).status_code==401
        headers={'X-Warden-Key':settings.api_key}
        data=client.get('/dashboard/data',headers=headers).json()
        assert data['total_events']==0 and data['ingest_latency_p95_ms'] is None
        assert client.post('/engine/mode',headers=headers,json={'mode':'static'}).status_code==200
        assert client.get('/health').json()['engine_mode']=='static'
        assert client.post('/engine/mode',headers=headers,json={'mode':'baseline'}).status_code==200
        assert client.get('/health').json()['engine_mode']=='baseline'


def test_synthetic_events_excluded_from_live_dashboard(tmp_path):
    settings=Settings(tmp_path/'data',tmp_path/'logs')
    with TestClient(create_app(settings)) as client:
        headers={'X-Warden-Key':settings.api_key}
        item={'eventid':'cowrie.command.input','timestamp':'2026-11-29T12:00:00Z',
              'session':'synthetic','src_ip':'192.0.2.1','input':'cat /opt/warden/database_config.ini'}
        assert client.post('/lab/events',headers=headers,json=item).json()['synthetic']
        data=client.get('/dashboard/data',headers=headers).json()
        assert data['total_events']==0 and data['sessions']==[] and data['alerts']==[]


def test_catalog_includes_adaptive_lures_with_compatible_fields(tmp_path):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    with TestClient(create_app(settings)) as client:
        response = client.get('/honeytokens/catalog', headers={'X-Warden-Key': settings.api_key})
    assert response.status_code == 200
    catalog = response.json()
    assert set(catalog) == {'backup_credentials', 'database_config', 'internal_network',
                            'admin_notes', 'recovery_plan', 'service_accounts',
                            'nightly_db_env', 'service_tokens'}
    assert catalog['recovery_plan'] == {
        'path': '/opt/warden/recovery_plan.txt', 'severity': 'medium', 'synthetic': True,
    }
    assert catalog['service_accounts'] == {
        'path': '/opt/warden/service_accounts.txt', 'severity': 'high', 'synthetic': True,
    }


def test_events_api_reports_credential_reuse_without_plaintext_or_transient_fields(tmp_path):
    settings = Settings(tmp_path / 'data', tmp_path / 'logs')
    app = create_app(settings)
    nonce = 'a' * 32
    token = session_credentials('standard', nonce)[0]
    common = dict(timestamp=datetime.now(timezone.utc).isoformat(), src_ip='192.0.2.1')
    snapshot = normalize(dict(common, eventid='warden.profile.snapshot', session='origin', nonce=nonce,
                              profile='standard', manifest_hash=manifest_hash('standard', nonce),
                              application_status='applied_pending_verification'), settings.privacy_key)
    login = normalize(dict(common, eventid='cowrie.login.success', session='later',
                           username=token['username'], password=token['password']), settings.privacy_key)
    assert app.state.store.ingest(snapshot) and app.state.store.ingest(login)
    with TestClient(app) as client:
        headers = {'X-Warden-Key': settings.api_key}
        response = client.get('/events', headers=headers)
        export_resp = client.get('/export', headers=headers)
        dash_data = client.get('/dashboard/data', headers=headers)
        session_resp = client.get('/sessions/' + snapshot['warden']['session_id'], headers=headers)
        dashboard = client.get('/static/app.js')
    assert response.status_code == 200
    for body in (response.text, export_resp.text, dash_data.text, session_resp.text):
        assert token['username'] not in body and token['password'] not in body
        assert nonce not in body
        assert '_observed_credentials' not in body and '_issued_credentials' not in body
    assert response.json()[-1]['document']['warden']['honeytoken_replays'] == [
        dict(token_id=token['token_id'], origin_session_id=snapshot['warden']['session_id'],
             match_type='credential_pair', via='login'),
    ]
    assert 'CREDENTIAL REUSED' in dashboard.text
