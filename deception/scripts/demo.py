"""Replay explicitly synthetic events through the real local HTTP API."""
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from warden.settings import api_url


def request(path, payload=None, method=None):
    headers = {'X-Warden-Key': (ROOT / 'data/api.key').read_text().strip()}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers['Content-Type'] = 'application/json'
    req = Request(api_url() + path, data=data, headers=headers,
                  method=method or ('POST' if payload is not None else 'GET'))
    with urlopen(req, timeout=10) as response:
        return json.load(response)


def main():
    sid = 'seminar-' + uuid.uuid4().hex[:12]
    at = datetime.now(timezone.utc)
    codes = ['cowrie.session.connect', 'cowrie.login.failed', 'cowrie.login.failed',
             'cowrie.login.failed', 'cowrie.login.success', 'cowrie.command.input', 'cowrie.session.closed']
    accepted = 0
    elapsed = []
    for i, code in enumerate(codes):
        item = dict(eventid=code, timestamp=(at + timedelta(milliseconds=i * 50)).isoformat(),
                    session=sid, src_ip='192.0.2.10', src_port=50000,
                    username='labuser', password='SYNTHETIC-REPLAY-NOT-A-LOGIN', input='uname -a')
        start = time.perf_counter()
        accepted += request('/lab/events', item)['accepted']
        elapsed.append((time.perf_counter() - start) * 1000)
    duplicate = request('/lab/events', item)
    token = request('/honeytokens', method='POST')
    alert = request('/honeytokens/access', {'token': token['token'], 'session': sid})
    sessions = request('/sessions')
    run_sid = duplicate['session_id']
    result = {'mode': 'synthetic HTTP demonstration', 'accepted_cowrie_events': accepted,
              'duplicate_rejected': not duplicate['accepted'], 'honeytoken_alert': alert['alert'],
              'http_latency_ms_mean': round(sum(elapsed) / len(elapsed), 3),
              'health': request('/health'), 'session': next(x for x in sessions if x['id'] == run_sid),
              'decisions': [x for x in request('/decisions') if x['session_id'] == run_sid]}
    (ROOT / 'reports').mkdir(exist_ok=True)
    (ROOT / 'reports/demo.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
