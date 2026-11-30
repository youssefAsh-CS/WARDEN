"""Actual localhost SSH capture, ingestion, mapping and source-to-store latency checks."""
import json
import socket
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from warden.normalize import normalize
from warden.settings import Settings
from warden.storage import Store
from lab_client import credentials,SSH_PORT

ROOT = Path(__file__).resolve().parent.parent


def main():
    report = {'kind': 'actual localhost Cowrie SSH with synthetic credentials', 'status': 'blocked'}
    output = ROOT / 'reports/live-check.json'
    try:
        import paramiko
        username,password=credentials()
        settings = Settings.local()
        store = Store(settings.db)
        before = max((x['cursor'] for x in store.events(limit=10000)), default=0)
        started = datetime.now(timezone.utc)
        log = settings.logs / 'cowrie.json'
        baseline = log.stat().st_size if log.exists() else 0
        # Pin the key learned directly from the local container, rather than trust arbitrary hosts.
        probe = paramiko.Transport(('127.0.0.1', SSH_PORT))
        probe.start_client(timeout=10)
        server_key = probe.get_remote_server_key()
        probe.close()
        class PinnedPolicy(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                if key != server_key:
                    raise paramiko.SSHException('Local server key changed')

        for i in range(4):
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(PinnedPolicy())
            try:
                client.connect('127.0.0.1', port=SSH_PORT, username=username,
                               password='WARDEN-SYNTHETIC-WRONG' if i < 3 else password,
                               look_for_keys=False, allow_agent=False, timeout=10, auth_timeout=15, banner_timeout=10)
                if i < 3:
                    raise AssertionError('Cowrie accepted a wrong synthetic password')
                # Cowrie closes an exec connection after one command; use one emulated shell.
                channel = client.invoke_shell()
                channel.settimeout(10)
                channel.sendall(b'whoami\nuname -a\nid\n')
                received = bytearray()
                while b'uid=' not in received:
                    chunk = channel.recv(4096)
                    if not chunk or len(received) > 65536:
                        raise AssertionError('Expected emulated discovery output was not received')
                    received.extend(chunk)
                channel.close()
            except paramiko.AuthenticationException:
                if i == 3:
                    raise
            finally:
                client.close()
        # Wait for close events and the real background collector, never invoke ingest manually.
        deadline = time.monotonic() + 15
        raw = []
        while time.monotonic() < deadline:
            if log.exists():
                with log.open('rb') as f:
                    f.seek(baseline)
                    raw = [json.loads(line) for line in f if line.endswith(b'\n')]
            sessions = {x.get('session') for x in raw if x.get('eventid') in {'cowrie.login.failed', 'cowrie.login.success'}
                        and x.get('username') == username}
            measured = [x for x in raw if x.get('session') in sessions]
            counts = Counter(x.get('eventid') for x in measured)
            documents = {x['document']['event']['id']: x['document'] for x in store.events(after=before, limit=10000)}
            ids = {normalize(x, settings.privacy_key)['event']['id'] for x in measured}
            if counts['cowrie.session.closed'] >= 4 and ids <= documents.keys():
                break
            time.sleep(.25)
        expected = {'cowrie.session.connect': 4, 'cowrie.login.failed': 3, 'cowrie.login.success': 1,
                    'cowrie.command.input': 3, 'cowrie.session.closed': 4}
        observed = {name: counts[name] for name in expected}
        capture_correct = sum(min(observed[k], n) for k, n in expected.items())
        latencies = []
        correct = 0
        mapping = {'cowrie.login.failed': ('authentication', 'failure'), 'cowrie.login.success': ('authentication', 'success'),
                   'cowrie.command.input': ('process', 'unknown'), 'cowrie.session.connect': ('network', 'unknown'),
                   'cowrie.session.closed': ('network', 'unknown')}
        checked = 0
        for item in measured:
            normalized = normalize(item, settings.privacy_key)
            document = documents.get(normalized['event']['id'])
            if document:
                latency = (datetime.fromisoformat(document['event']['ingested'].replace('Z', '+00:00')) -
                           datetime.fromisoformat(item['timestamp'].replace('Z', '+00:00'))).total_seconds() * 1000
                latencies.append(latency)
            if item['eventid'] in mapping:
                checked += 1
                category, outcome = mapping[item['eventid']]
                correct += bool(document and document['event']['category'] == [category]
                                and document['event']['outcome'] == outcome
                                and document['source']['ip'] == item['src_ip']
                                and 'password' not in document
                                and document.get('user',{}).get('name','[REDACTED]') == '[REDACTED]'
                                and 'WARDEN-SYNTHETIC-WRONG' not in json.dumps(document))
        latencies.sort()
        passed = observed == expected and ids <= documents.keys() and correct == checked and len(sessions) == 4
        report.update(status='passed' if passed else 'failed', started_utc=started.isoformat(),
                      expected=expected, observed=observed, sessions=len(sessions),
                      expected_capture_fraction=capture_correct / sum(expected.values()),
                      raw_events=len(measured), stored_events=len(ids & documents.keys()),
                      checked_events=checked, mapping_correct=correct,
                      mapping_accuracy=correct / checked if checked else None,
                      source_to_ingest_ms={'p50': round(statistics.median(latencies), 3),
                                          'p95': round(latencies[max(0, int(len(latencies)*.95)-1)], 3),
                                          'max': round(max(latencies), 3)} if latencies else None,
                      limitations='Loopback lab only. Source-to-ingest timestamp precedes SQLite commit and assumes Docker/Windows clock agreement. Expected events cover only this SSH scenario.')
    except Exception as error:
        report.update(status='blocked', blocker=type(error).__name__,
                      next_action='Start Docker/Cowrie and the API, install requirements-integration.txt, rerun this script.')
    output.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
