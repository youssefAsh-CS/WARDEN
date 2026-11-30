"""Render concise seminar evidence from measured JSON/XML reports."""
import json
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent


def main():
    exp=json.loads((ROOT/'reports/experiments.json').read_text())
    live=json.loads((ROOT/'reports/adaptive-live.json').read_text())
    security=json.loads((ROOT/'reports/security-check.json').read_text())
    persist=json.loads((ROOT/'reports/adaptive-persistence.json').read_text())
    suite=ET.parse(ROOT/'reports/tests.xml').getroot()
    node=suite if suite.tag=='testsuite' else suite.find('testsuite')
    base,enh=exp['summary']['baseline'],exp['summary']['enhanced']
    overhead=exp['processing_overhead']
    lines=['# Controlled experimental results','',f"Measured: {exp['started_utc']} to {exp['finished_utc']}",'',
           '12 labeled scenarios authored separately from development fixtures; 2 repetitions per mode;',
           '24 SSH sessions per mode / 48 total. Labels describe observed behavior, not malicious intent.',
           'Baseline is the same pinned Cowrie/relay/normalization with WARDEN scoring/lures/adaptation off.',
           'It is a capability comparison, not a comparison against another detection algorithm.','',
           '| Metric | Baseline | Enhanced |','| --- | ---: | ---: |',
           f"| Expected / captured core events | {base['expected_events']} / {base['captured_events']} | {enh['expected_events']} / {enh['captured_events']} |",
           f"| Micro precision / recall / F1 (including unknown) | {base['classification']['micro_precision']} / {base['classification']['micro_recall']} / {base['classification']['micro_f1']} | {enh['classification']['micro_precision']} / {enh['classification']['micro_recall']} / {enh['classification']['micro_f1']} |",
           f"| Honeytoken attempts detected | {base['attempt_detections']}/{base['honeytoken_cases']} | {enh['attempt_detections']}/{enh['honeytoken_cases']} |",
           f"| Instrumented confirmed decoy reads | {base['confirmed_reads']}/{base['honeytoken_cases']} | {enh['confirmed_reads']}/{enh['honeytoken_cases']} |",
           f"| False-positive sessions | {base['false_positive_sessions']}/{base['benign_sessions']} | {enh['false_positive_sessions']}/{enh['benign_sessions']} |",
           f"| Decision-step p95 (before commit/publication) | {base['decision_p95_ms']} ms, n={base['decision_samples']} | {enh['decision_p95_ms']} ms, n={enh['decision_samples']} |",'',
           'False positive means HIGH heuristic risk or a honeytoken alert on a labeled benign session.',
           'Six benign sessions per mode are far too few to estimate operational false-positive rates.','',
           '| Enhanced label | TP / FP / FN | Precision | Recall | F1 |','| --- | --- | ---: | ---: | ---: |']
    for label,row in enh['classification']['per_label'].items():
        lines.append(f"| {label} | {row['tp']} / {row['fp']} / {row['fn']} | {row['precision']} | {row['recall']} | {row['f1']} |")
    lines += ['', 'The held-out `cat /proc/version` scenario is missed in both repetitions. Unknown is predicted',
              'instead of system discovery; this reduces recall and produces two false unknown labels.',
              'No rule was tuned to erase this measured miss.','',
              '## Independent live adaptation and isolation','',
              f"Status: **{live['status']}**. Actual profile sequence: {' → '.join(live['profiles'])}.",
              f"Independently verified transitions: {len(live['independently_verified'])}/2 (one controlled run; not a general reliability estimate).",
              'A separate SSH client reads each file, checks actual returned bytes and submits hashes/nonce.',
              f"Concurrent Standard session unchanged: {live['held_standard_session_unchanged']}; High-risk-only file absent there: {live['high_risk_file_absent_from_standard']}.",
              f"Runtime isolation: {sum(security['checks'].values())}/{len(security['checks'])} configured checks passed; each process guard denied five probes before network/process operations.",
              f"New risk/history/decision persistence across API restart: {persist['status']}.",
              'These checks do not prove resistance to arbitrary container escape or distinguish clients sharing an IP/account.','',
              '## Processing overhead','',
              f"120 synthetic fixtures per mode, normalize + SQLite commit + control publication: baseline mean {overhead['baseline']['mean_ms']} ms, enhanced mean {overhead['enhanced']['mean_ms']} ms; observed difference {overhead['mean_added_ms']} ms.",
              f"p95: baseline {overhead['baseline']['p95_ms']} ms / enhanced {overhead['enhanced']['p95_ms']} ms.",
              'Sequential runs include filesystem/cache/scheduling noise and are not a CPU profiler or a causal benchmark.',
              'Live decision timing excludes commit and snapshot publication. Dashboard ingest timing additionally depends on Docker/Windows clock agreement.','',
              '## Regression and reproducibility','',
              f"JUnit: {node.attrib.get('tests')} tests, {node.attrib.get('failures')} failures, {node.attrib.get('errors')} errors.",
              'One upstream Starlette/httpx deprecation warning remains; no new dependency was added for the upgrade.',
              'Run `.\\scripts\\test.ps1 -Experiments` for paired scenarios; `.\\scripts\\demo.ps1 -NoBrowser` for verified actuation.',
              f"Scoring config SHA-256: `{exp['rules_sha256']}`.",
              'Raw per-case truth, predictions, event counts and timings: `reports/experiments.json`.',
              'Other evidence: `adaptive-live.json`, `security-check.json`, `adaptive-persistence.json`, `tests.xml`.',
              'No conclusions about real attackers, population-level accuracy, improved dwell time or whole-project completion are established.']
    (ROOT/'docs/EXPERIMENTAL_RESULTS.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('Updated docs/EXPERIMENTAL_RESULTS.md from measured evidence.')


if __name__=='__main__':main()
