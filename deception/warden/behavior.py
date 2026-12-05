"""Classify bounded attacker text, retain only fixed labels and explanations."""
import hashlib
import json
import posixpath
import re
import shlex
from pathlib import Path

CONFIG = Path(__file__).resolve().parent.parent / 'config'
MANIFEST = json.loads((CONFIG / 'deception_profiles.json').read_text(encoding='utf-8'))
def live_decoy_paths(entry):
    candidates = list(entry.get('paths') or [entry['path']])
    fallback = entry.get('fallback_path')
    if fallback and fallback not in candidates:
        candidates.append(fallback)
    return candidates


TOKENS = MANIFEST['tokens']
LIVE_DECOYS = MANIFEST['live_decoys']
REGISTERED_TOKENS = {**TOKENS, **LIVE_DECOYS}
TOKEN_NAMES = {posixpath.basename(v['path']): k for k, v in TOKENS.items()}
for _token_id, _entry in LIVE_DECOYS.items():
    for _candidate_path in live_decoy_paths(_entry):
        TOKEN_NAMES[posixpath.basename(_candidate_path)] = _token_id
TECHNIQUES = {'password_guessing': ['T1110.001'], 'system_discovery': ['T1082'],
              'file_discovery': ['T1083'], 'credential_seeking': ['T1552.001'],
              'honeytoken_interaction': [], 'unknown': []}
READERS = {'cat', 'head', 'tail', 'less', 'more', 'grep', 'sed', 'strings'}


def actor_key(ip, username):
    return hashlib.sha256((ip + '\0' + username).encode('utf-8')).hexdigest()


def command_signals(text):
    signals, attempts = [], []
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=';&|<>')
        lex.whitespace_split = True
        words = list(lex)
    except ValueError:
        return signals, attempts
    segments, part = [], []
    for word in words:
        if word in {';', '&&', '||', '|', '&'}:
            if part:
                segments.append(part)
            part = []
        else:
            part.append(word)
    if part:
        segments.append(part)
    for words in segments[:16]:
        cmd = posixpath.basename(words[0])
        args = words[1:]
        if cmd in {'uname', 'hostname', 'uptime', 'lscpu', 'arch'}:
            signals.append(dict(label='system_discovery', rule='system_discovery', key=cmd,
                                techniques=['T1082'], reason=f'System information command: {cmd}'))
        elif cmd in {'id', 'whoami', 'users'}:
            signals.append(dict(label='system_discovery', rule='system_discovery', key=cmd,
                                techniques=['T1033'], reason=f'User identity command: {cmd}'))
        elif cmd in {'ls', 'find', 'locate', 'pwd', 'tree', 'stat', 'du'}:
            signals.append(dict(label='file_discovery', rule='file_discovery', key=cmd,
                                techniques=['T1083'], reason=f'File or directory discovery command: {cmd}'))
        if cmd in READERS | {'find', 'locate', 'ls', 'stat'}:
            sensitive = any(re.search(r'(password|credential|secret|shadow|\.ssh|id_rsa|database_config|service_accounts)', x, re.I) for x in args)
            if sensitive:
                signals.append(dict(label='credential_seeking', rule='credential_seeking', key=cmd,
                                    techniques=['T1552.001'], reason='Command targets a credential-related filename or search term'))
            if cmd in READERS:
                for arg in args:
                    token = TOKEN_NAMES.get(posixpath.basename(arg))
                    if token and token not in attempts:
                        attempts.append(token)
                        signals.append(dict(label='honeytoken_interaction', rule='honeytoken_attempt', key=token,
                                            techniques=[], reason=f'Read attempt references registered decoy: {token}'))
    return signals, attempts


def profile_files(profile):
    return {**{v['path']: v['contents'] for v in TOKENS.values()},
            **MANIFEST['profiles'][profile]['extra_files']}


def file_hashes(profile):
    return {k: hashlib.sha256(v.encode()).hexdigest() for k, v in profile_files(profile).items()}


def manifest_hash(profile):
    return hashlib.sha256(json.dumps(file_hashes(profile), sort_keys=True).encode()).hexdigest()
