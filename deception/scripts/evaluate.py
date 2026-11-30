"""Paired controlled live SSH experiments; labels are separate from development fixtures."""
import hashlib
import json
import statistics
import sys
import tempfile
import time
from datetime import datetime,timezone
from pathlib import Path

from lab_client import ROOT,Shell,connect,credentials,request,SSH_PORT


def percentile(values,p=.95):
    return round(sorted(values)[max(0,int(len(values)*p)-1)],3) if values else None


def guessing_shell(count):
    import paramiko
    import socket
    import uuid
    user,password=credentials()
    transport=paramiko.Transport(socket.create_connection(('127.0.0.1',SSH_PORT),timeout=10))
    transport.start_client(timeout=10)
    for _ in range(count):
        try:
            transport.auth_password(user,'WRONG-SYNTHETIC-'+uuid.uuid4().hex)
            raise AssertionError('Wrong password accepted')
        except paramiko.AuthenticationException:
            pass
    transport.auth_password(user,password)
    shell=object.__new__(Shell)
    shell.client=transport
    shell.channel=transport.open_session();shell.channel.get_pty();shell.channel.invoke_shell();shell.channel.settimeout(15)
    return shell


def observe(after):
    return request(f'/events?after={after}&limit=1000&synthetic=false')


def run_case(case,mode,repeat):
    request('/engine/mode',{'mode':mode,'reset_recommendations':True})
    recent=request('/dashboard/data')['timeline']
    before=recent[0]['cursor'] if recent else 0
    shell=guessing_shell(case['failed_authentications']) if case.get('failed_authentications') else Shell()
    for cmd in case['commands']:
        shell.run(cmd)
    shell.close()
    deadline=time.monotonic()+12
    sid=None;rows=[]
    while time.monotonic()<deadline:
        rows=observe(before)
        candidates={x['document']['warden']['session_id'] for x in rows if x['document']['event']['action']=='warden.profile.snapshot'}
        if len(candidates)>1:raise AssertionError('Concurrent authenticated traffic invalidated the controlled case')
        if candidates:
            sid=next(iter(candidates))
            documents=[x['document'] for x in rows if x['document']['warden'].get('session_id')==sid]
            if any(x['event']['action']=='cowrie.session.closed' for x in documents):break
        time.sleep(.15)
    if sid is None:raise AssertionError('No live session snapshot captured')
    documents=[x['document'] for x in rows if x['document']['warden'].get('session_id')==sid]
    detail=request('/sessions/'+sid)
    counts={name:sum(d['event']['action']==name for d in documents) for name in ['cowrie.session.connect','cowrie.session.closed','cowrie.login.success','cowrie.login.failed','cowrie.command.input']}
    expected={'cowrie.session.connect':1,'cowrie.session.closed':1,'cowrie.login.success':1,
              'cowrie.login.failed':case.get('failed_authentications',0),'cowrie.command.input':2*len(case['commands'])}
    expected_total=sum(expected.values())
    captured=sum(min(counts[k],v) for k,v in expected.items())
    alerts=detail['alerts']
    return {'case':case['id'],'repeat':repeat,'mode':mode,'session_id':sid,
            'truth':case['labels'],'predicted':detail['session']['behaviors'],
            'risk':detail['session']['risk_score'],'benign':case.get('benign',False),
            'expected_core_events':expected_total,'captured_core_events':captured,
            'expected_counts':expected,'actual_counts':counts,'exact_capture':counts==expected,
            'honeytoken_case':bool(case.get('token')),
            'attempt_detected':any(x['interaction']=='attempted_access' for x in alerts),
            'read_confirmed':any(x['interaction']=='read_confirmed' for x in alerts),
            'decision_ms':[x['decision_ms'] for x in detail['risk_history']],
            'alerts':len(alerts),'closed':bool(detail['session']['closed'])}


def summarize(rows):
    labels=['password_guessing','system_discovery','file_discovery','credential_seeking','honeytoken_interaction','unknown']
    scores={};tpall=fpall=fnall=0
    for label in labels:
        tp=sum(label in x['truth'] and label in x['predicted'] for x in rows)
        fp=sum(label not in x['truth'] and label in x['predicted'] for x in rows)
        fn=sum(label in x['truth'] and label not in x['predicted'] for x in rows)
        p=tp/(tp+fp) if tp+fp else 0;r=tp/(tp+fn) if tp+fn else 0
        scores[label]={'tp':tp,'fp':fp,'fn':fn,'precision':round(p,4),'recall':round(r,4),'f1':round(2*p*r/(p+r),4) if p+r else 0}
        tpall+=tp;fpall+=fp;fnall+=fn
    p=tpall/(tpall+fpall) if tpall+fpall else 0;r=tpall/(tpall+fnall) if tpall+fnall else 0
    tokens=[x for x in rows if x['honeytoken_case']];benign=[x for x in rows if x['benign']]
    latencies=[v for x in rows for v in x['decision_ms']]
    return {'sessions':len(rows),'expected_events':sum(x['expected_core_events'] for x in rows),
            'captured_events':sum(x['captured_core_events'] for x in rows),'all_capture_counts_exact':all(x['exact_capture'] for x in rows),
            'classification':{'per_label':scores,'micro_precision':round(p,4),'micro_recall':round(r,4),'micro_f1':round(2*p*r/(p+r),4) if p+r else 0},
            'honeytoken_cases':len(tokens),'attempt_detections':sum(x['attempt_detected'] for x in tokens),
            'confirmed_reads':sum(x['read_confirmed'] for x in tokens),
            'benign_sessions':len(benign),'false_positive_sessions':sum(x['risk']>=50 or x['alerts']>0 for x in benign),
            'false_positive_definition':'HIGH heuristic risk or honeytoken alert on a labeled benign session',
            'false_positive_rate':sum(x['risk']>=50 or x['alerts']>0 for x in benign)/len(benign) if benign else None,
            'decision_samples':len(latencies),'decision_p95_ms':percentile(latencies)}


def processing_overhead(scenarios):
    from warden.normalize import normalize
    from warden.storage import Store
    result={}
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ['baseline','enhanced']:
            store=Store(Path(tmp)/mode/'test.sqlite3');store.set_mode(mode)
            durations=[]
            for i in range(120):
                command=scenarios[i%11]['commands'][0]
                item=dict(eventid='cowrie.command.input',timestamp=datetime.now(timezone.utc).isoformat(),
                          session=f'fixture-{i}',src_ip='192.0.2.90',input=command,username='fictional-user')
                at=time.perf_counter_ns();store.ingest(normalize(item,b'overhead-fixture',synthetic=True))
                durations.append((time.perf_counter_ns()-at)/1e6)
            result[mode]={'samples':len(durations),'mean_ms':round(statistics.mean(durations),3),'p95_ms':percentile(durations)}
    result['mean_added_ms']=round(result['enhanced']['mean_ms']-result['baseline']['mean_ms'],3)
    result['method']='Synthetic controlled fixtures; normalization + SQLite commit + control publication, sequential runs; not a CPU profiler.'
    return result


def main():
    output=ROOT/'reports/experiments.json'
    cases=json.loads((ROOT/'evaluation/heldout_scenarios.json').read_text())
    report={'status':'in_progress','started_utc':datetime.now(timezone.utc).isoformat(),'scenario_count':len(cases),
            'repetitions':2,'rows':[],'limitations':['Small, authored lab set; separate from unit fixtures, not a blind independent benchmark.',
                'Baseline uses the same isolated Cowrie/relay/normalization with WARDEN scoring, lures and adaptation disabled.',
                'Commands may fail in Cowrie emulation: behavior labels describe intent evidenced by command input.',
                'Counts exclude unauthenticated key-pinning probe connections.',
                'Heuristic risk is not attack probability. No detection/dwell-time generalization is established.']}
    try:
        for mode in ['baseline','enhanced']:
            for repeat in range(2):
                for case in cases:
                    row=run_case(case,mode,repeat)
                    report['rows'].append(row)
                    print(f'{mode} {repeat+1} {case["id"]}: {row["captured_core_events"]}/{row["expected_core_events"]}, labels={row["predicted"]}',flush=True)
                    output.write_text(json.dumps(report,indent=2),encoding='utf-8')
        report['summary']={mode:summarize([x for x in report['rows'] if x['mode']==mode]) for mode in ['baseline','enhanced']}
        report['processing_overhead']=processing_overhead(cases)
        report['rules_sha256']=hashlib.sha256((ROOT/'config/risk_rules.json').read_bytes()).hexdigest()
        report['status']='passed' if all(x['exact_capture'] for x in report['rows']) else 'capture_mismatch'
    except Exception as error:
        report.update(status='failed',error=type(error).__name__)
    finally:
        request('/engine/mode',{'mode':'enhanced','reset_recommendations':True})
        report['finished_utc']=datetime.now(timezone.utc).isoformat()
        output.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in {'rows','limitations'}},indent=2))
    return 0 if report['status']=='passed' else 1


if __name__=='__main__':
    raise SystemExit(main())
