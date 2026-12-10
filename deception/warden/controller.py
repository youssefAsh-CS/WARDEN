"""Profile requests affect future sessions only; application requires observation."""
from .behavior import MANIFEST
PROFILES = MANIFEST['profiles']


def choose(session: dict, event: dict) -> tuple[str, str]:
    score = session['risk_score']
    if session.get('credential_reused'):
        return 'high-risk', f'Issued honeytoken credential reuse fast-tracks to high-risk (risk {score}/100)'
    if score >= 50:
        return 'high-risk', f'Heuristic risk {score}/100 reaches HIGH threshold'
    if session.get('high_severity_read'):
        return 'high-risk', f'Confirmed high-severity honeytoken read fast-tracks to high-risk (risk {score}/100)'
    if score >= 25 or 'credential_seeking' in session.get('labels', []):
        return 'enhanced', f'Risk {score}/100 or credential-seeking evidence justifies additional lures'
    return 'standard', f'Risk {score}/100 remains LOW without credential-seeking evidence'
