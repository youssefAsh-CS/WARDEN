"""Fixture-grounded processing accuracy and service latency; never claims live capture."""
import json
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from warden.normalize import normalize
from warden.storage import Store


def main():
    key = b'benchmark-synthetic-only'
    n = 1000
    samples = []
    correct = 0
    at = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / 'benchmark.sqlite3')
        for i in range(n):
            failed = i % 2 == 0
            raw = dict(eventid='cowrie.login.failed' if failed else 'cowrie.command.input',
                       timestamp=(at + timedelta(milliseconds=i)).isoformat(), session=f'fixture-{i//10}',
                       src_ip='192.0.2.10', username='synthetic-user', password='SYNTHETIC_SECRET',
                       input='uname -a SECRET_ARG')
            start = time.perf_counter_ns()
            event = normalize(raw, key, synthetic=True)
            store.ingest(event)
            samples.append((time.perf_counter_ns() - start) / 1e6)
            correct += (event['event']['category'] == ['authentication' if failed else 'process']
                        and event['event']['outcome'] == ('failure' if failed else 'unknown')
                        and event['source']['ip'] == '192.0.2.10'
                        and 'SYNTHETIC_SECRET' not in json.dumps(event)
                        and 'SECRET_ARG' not in json.dumps(event)
                        and 'synthetic-user' not in json.dumps(event))
        duplicates = sum(not store.ingest(normalize(dict(eventid='cowrie.login.failed' if i % 2 == 0 else 'cowrie.command.input',
                          timestamp=(at + timedelta(milliseconds=i)).isoformat(), session=f'fixture-{i//10}',
                          src_ip='192.0.2.10', username='synthetic-user', password='SYNTHETIC_SECRET',
                          input='uname -a SECRET_ARG'), key, synthetic=True)) for i in range(n))
        metrics = store.metrics()
    samples.sort()
    result = {'kind': 'synthetic fixture benchmark; normalize plus SQLite commit', 'samples': n,
              'correct_samples': correct, 'processing_accuracy': correct / n,
              'checks': ['category', 'outcome', 'source IP', 'credential/username/argument exclusion'],
              'duplicates_rejected': duplicates, 'metrics': metrics,
              'latency_ms': {'p50': round(statistics.median(samples), 3),
                             'p95': round(samples[int(n * .95) - 1], 3),
                             'p99': round(samples[int(n * .99) - 1], 3),
                             'mean': round(statistics.mean(samples), 3)},
              'limitations': 'Fixture accuracy only; no detection efficacy, dwell-time improvement, or project completion percentage established.'}
    output = Path(__file__).resolve().parent.parent / 'reports/benchmark.json'
    output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
