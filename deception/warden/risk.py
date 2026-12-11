"""Explainable, capped heuristics. Scores are not attack probabilities."""
import json
from pathlib import Path

from .behavior import REGISTERED_TOKENS

DEFAULT_RULES = Path(__file__).resolve().parent.parent / 'config/risk_rules.json'


def load_rules(path=DEFAULT_RULES):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    required = {'authentication_failure', 'system_discovery', 'file_discovery',
                'credential_seeking', 'honeytoken_attempt', 'honeytoken_read', 'honeytoken_reuse'}
    rules = data.get('rules') if isinstance(data, dict) else None
    if not isinstance(rules, dict) or set(rules) != required:
        raise ValueError('Missing or unknown scoring rules')
    for name, rule in rules.items():
        fields = {'points', 'cap', 'severity_points'} if name == 'honeytoken_read' else {'points', 'cap'}
        if not isinstance(rule, dict) or set(rule) != fields or any(type(rule[key]) is not int for key in ('points', 'cap')):
            raise ValueError('Invalid scoring rule')
        if not 0 <= rule['points'] <= 100 or not 1 <= rule['cap'] <= 20:
            raise ValueError('Scoring rule out of bounds')
    points = rules['honeytoken_read']['severity_points']
    attempt_points = rules['honeytoken_attempt']['points']
    if (not isinstance(points, dict) or set(points) != {v['severity'] for v in REGISTERED_TOKENS.values()}
            or any(type(value) is not int or not 0 <= value <= 100 for value in points.values())):
        raise ValueError('Invalid honeytoken read severity_points')
    if any(value < attempt_points for value in points.values()):
        raise ValueError('Invalid honeytoken read severity_points: below attempt points')
    return data


def level(score):
    return 'HIGH' if score >= 50 else 'MEDIUM' if score >= 25 else 'LOW'


def replay_explanation(replay):
    origin = replay['origin_session_id'][:10]
    return f"Issued honeytoken {replay['token_id']} from session {origin} matched by {replay['match_type']} via {replay['via']}"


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
    for replay in event['warden'].get('honeytoken_replays', []):
        signals.append(dict(rule='honeytoken_reuse', key=f"{replay['token_id']}:{replay['origin_session_id']}",
                            label='honeytoken_interaction', techniques=['T1078'], reason=replay_explanation(replay)))
    for signal in signals:
        if signal.get('label'):
            labels.add(signal['label'])
        techniques.update(signal['techniques'])
        name, key, reason = signal['rule'], signal['key'], signal['reason']
        rule = config['rules'][name]
        if name == 'honeytoken_attempt':
            count = db.execute(
                "SELECT count(*) FROM risk_evidence a WHERE a.session_id=? AND a.rule='honeytoken_attempt' "
                "AND NOT EXISTS (SELECT 1 FROM risk_evidence r WHERE r.session_id=a.session_id "
                "AND r.rule='honeytoken_read' AND r.evidence=a.evidence)",
                (sid,),
            ).fetchone()[0]
        else:
            count = db.execute('SELECT count(*) FROM risk_evidence WHERE session_id=? AND rule=?', (sid, name)).fetchone()[0]
        seen = db.execute('SELECT 1 FROM risk_evidence WHERE session_id=? AND rule=? AND evidence=?',
                          (sid, name, key)).fetchone()
        points = rule['points']
        if name == 'honeytoken_attempt' and db.execute(
                "SELECT 1 FROM risk_evidence WHERE session_id=? AND rule='honeytoken_read' AND evidence=?",
                (sid, key)).fetchone():
            explanations.append(reason + ': subsumed by prior confirmed read; +0')
            continue
        if seen or count >= rule['cap']:
            explanations.append(reason + ': repeated evidence or rule cap; +0')
            continue
        if name == 'honeytoken_read':
            points = rule['severity_points'][REGISTERED_TOKENS[key]['severity']]
            if db.execute(
                    "SELECT 1 FROM risk_evidence WHERE session_id=? AND rule='honeytoken_attempt' AND evidence=?",
                    (sid, key)).fetchone():
                attempt_points = config['rules']['honeytoken_attempt']['points']
                if points > attempt_points:
                    reason += f' (upgraded prior {attempt_points}-point attempt to {points}-point confirmed read)'
                else:
                    reason += f' (confirmed prior {attempt_points}-point attempt)'
                points = max(0, points - attempt_points)
        db.execute('INSERT INTO risk_evidence VALUES (?,?,?)', (sid, name, key))
        delta = min(points, 100 - score)
        score += delta
        explanations.append(reason + f': +{delta}')
    return score, sorted(labels), sorted(techniques), '; '.join(explanations) or 'No scored behavior; +0'
