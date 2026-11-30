from fastapi.testclient import TestClient
from warden.api import create_app
from warden.settings import Settings


def test_dashboard_never_embeds_key_and_data_requires_auth(tmp_path):
    settings=Settings(tmp_path/'data',tmp_path/'logs')
    with TestClient(create_app(settings)) as client:
        page=client.get('/')
        assert page.status_code==200 and 'WARDEN' in page.text
        assert settings.api_key not in page.text
        assert "frame-ancestors 'none'" in page.headers['content-security-policy']
        for path in ['/dashboard/data','/alerts','/honeytokens/catalog','/sessions/missing']:
            assert client.get(path).status_code==401
        headers={'X-Warden-Key':settings.api_key}
        data=client.get('/dashboard/data',headers=headers).json()
        assert data['total_events']==0 and data['ingest_latency_p95_ms'] is None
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
