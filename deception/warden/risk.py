"""Explainable, capped heuristics. Scores are not attack probabilities."""
import json
from pathlib import Path

DEFAULT_RULES = Path(__file__).resolve().parent.parent / 'config/risk_rules.json'


def load_rules(path=DEFAULT_RULES):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    required = {'authentication_failure', 'system_discovery', 'file_discovery',
                'credential_seeking', 'honeytoken_attempt', 'honeytoken_read'}
    if set(data.get('rules', {})) != required:
        raise ValueError('Missing or unknown scoring rules')
    for rule in data['rules'].values():
        if set(rule) != {'points', 'cap'} or any(type(v) is not int for v in rule.values()):
            raise ValueError('Invalid scoring rule')
        if not 0 <= rule['points'] <= 100 or not 1 <= rule['cap'] <= 20:
            raise ValueError('Scoring rule out of bounds')
    return data


def level(score):
    return 'HIGH' if score >= 50 else 'MEDIUM' if score >= 25 else 'LOW'


def apply(db, sid, event, session, config):
    score = session['risk_score']
    labels = set(json.loads(session['behaviors']))
    techniques = set(json.loads(session['techniques']))
    explanations = []
    signals = list(event['warden'].get('behavior_evidence', []))
    action = event['event']['action']
    if action == 'cowrie.login.failed':
        signals.append(dict(rule='authentication_failure', key=event['event']['id'],
                            reason='Failed authentication observed', techniques=[]))
        if session['login_failures'] >= 3:
            labels.add('password_guessing')
            techniques.add('T1110.001')
            explanations.append('At least three failures in this session support password guessing')
    if action == 'warden.honeytoken.read':
        token = event['warden']['honeytoken_id']
        signals.append(dict(rule='honeytoken_read', key=token, label='honeytoken_interaction',
                            techniques=[], reason=f'Cowrie confirmed virtual-file read: {token}'))
    if action == 'warden.honeytoken.access':
        signals.append(dict(rule='honeytoken_attempt', key='simulated', label='honeytoken_interaction',
                            techniques=[], reason='Explicit synthetic-access simulation'))
    for signal in signals:
        if signal.get('label'):
            labels.add(signal['label'])
        techniques.update(signal['techniques'])
        rule = config['rules'][signal['rule']]
        count = db.execute('SELECT count(*) FROM risk_evidence WHERE session_id=? AND rule=?', (sid, signal['rule'])).fetchone()[0]
        seen = db.execute('SELECT 1 FROM risk_evidence WHERE session_id=? AND rule=? AND evidence=?',
                          (sid, signal['rule'], signal['key'])).fetchone()
        if seen or count >= rule['cap']:
            explanations.append(signal['reason'] + ': repeated evidence or rule cap; +0')
            continue
        db.execute('INSERT INTO risk_evidence VALUES (?,?,?)', (sid, signal['rule'], signal['key']))
        delta = min(rule['points'], 100 - score)
        score += delta
        explanations.append(signal['reason'] + f': +{delta}')
    return score, sorted(labels), sorted(techniques), '; '.join(explanations) or 'No scored behavior; +0'
