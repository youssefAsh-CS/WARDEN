"""Real, independently checked Standard -> Enhanced -> High-risk demonstration."""
import json
import time
import sqlite3
from pathlib import Path

from lab_client import ROOT,Shell,request,marker_and_proof


def wait_profile(profile,actor,after):
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        rows=request(f'/decisions?after={after}&limit=1000')
        control=json.loads((ROOT/'data/runtime/control.json').read_text())
        candidate=control['actors'].get(actor,{})
        if any(x['profile']==profile and x['actor_key']==actor and x['application_status']=='recommended'
               and candidate.get('profile')==profile and candidate.get('decision_id')==x['id'] for x in rows):
            return  # Observe actual published state, not an old DB decision or an uncommitted publication.
        time.sleep(.2)
    raise AssertionError('Expected live profile recommendation not observed')


def main():
    report={'kind':'real localhost SSH adaptive demonstration','status':'failed'}
    held=None
    try:
        request('/engine/mode',{'mode':'enhanced','reset_recommendations':True})
        with sqlite3.connect(ROOT/'data/warden.sqlite3') as db:
            cutoff=db.execute('SELECT coalesce(max(id),0) FROM decisions').fetchone()[0]
        report['phase']='initial standard snapshot'
        held=Shell()
        first=held.marker()
        assert first['warden_profile']=='standard'
        for command in ['arch','uptime','ls /var','pwd']:
            held.run(command)
        report['phase']='wait for enhanced publication'
        wait_profile('enhanced',first['actor_key'],cutoff)
        report['phase']='independent enhanced verification'
        second,second_proof=marker_and_proof()
        assert second['warden_profile']=='enhanced' and second_proof['application_status']=='applied'
        report['phase']='wait for high-risk publication'
        wait_profile('high-risk',first['actor_key'],cutoff)
        report['phase']='independent high-risk verification'
        third,third_proof=marker_and_proof()
        assert third['warden_profile']=='high-risk' and third_proof['application_status']=='applied'
        report['phase']='active-session isolation'
        retained=held.marker()
        assert retained['nonce']==first['nonce'] and retained['warden_profile']=='standard'
        missing=held.run('cat /opt/warden/service_accounts.txt')
        assert 'No such file or directory' in missing
        report.update(status='passed',profiles=[first['warden_profile'],second['warden_profile'],third['warden_profile']],
                      independently_verified=['enhanced','high-risk'],
                      adaptation_attempts=2,verified_adaptations=2,adaptation_success_rate=1.0,
                      held_standard_session_unchanged=True,high_risk_file_absent_from_standard=True,
                      enhanced_decision_id=second['decision_id'],high_risk_decision_id=third['decision_id'],
                      recent_alert_records=len(request('/alerts')),
                      verification='Independent SSH reads of every profile file, matched hashes via authenticated API',
                      limitation='Controlled synthetic-account traffic. Identity scope is source address plus account, not reliable attacker attribution.')
    except Exception as error:
        report.update(error=type(error).__name__)
    finally:
        if held:held.close()
    (ROOT/'reports/adaptive-live.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2))
    return 0 if report['status']=='passed' else 1


if __name__=='__main__':
    raise SystemExit(main())
