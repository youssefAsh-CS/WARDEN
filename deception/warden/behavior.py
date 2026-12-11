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
TOKEN_NAMES = {
    **{posixpath.basename(v['path']): k for k, v in TOKENS.items()},
    **{posixpath.basename(p): k for k, v in LIVE_DECOYS.items() for p in live_decoy_paths(v)},
}
TECHNIQUES = {'password_guessing': ['T1110.001'], 'system_discovery': ['T1082'],
              'file_discovery': ['T1083'], 'credential_seeking': ['T1552.001'],
              'honeytoken_interaction': [], 'unknown': []}
READERS = {'cat', 'head', 'tail', 'less', 'more', 'grep', 'sed', 'strings', 'awk', 'cut',
           'nl', 'tac', 'base64', 'xxd', 'od', 'cp', 'scp', 'tar', 'wc', 'diff'}
SEPARATORS = {';', '&&', '||', '|', '&', '\n'}
SENSITIVE_NAME = re.compile(r'(password|credential|secret|shadow|\.ssh|id_rsa|database_config|service_accounts)', re.I)
COMMAND_TOKEN = re.compile(
    r"""(?P<operator>(?:\d+(?=[<>]))?(?:<<<|<<-|<<|<>|<&|&>>|&>|>>|>&|>\||[<>])|&&|\|\||[;&|\n])"""
    r"""|(?P<word>(?:[^ \t\r\n;&|<>'"\\#]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S])+)"""
    r"""|[ \t\r]+|\#[^\n]*|(?P<invalid>.)"""
)


def actor_key(ip, username):
    return hashlib.sha256((ip + '\0' + username).encode('utf-8')).hexdigest()


def source_key(ip):
    return hashlib.sha256(('src\0' + ip).encode('utf-8')).hexdigest()


def decoy_user_key(username):
    return hashlib.sha256(('decoy-user\0' + username).encode('utf-8')).hexdigest()


def _command_segments(text):
    # Keep operators distinct from quoted or escaped words before removing quotes.
    segments, words, inputs = [], [], []
    heredocs = []
    redirect = None
    has_redirect = False
    offset = 0
    while offset < len(text):
        match = COMMAND_TOKEN.match(text, offset)
        offset = match.end()
        operator = match['operator']
        if match['invalid']:
            return []
        if operator in SEPARATORS:
            if redirect is not None:
                return []
            if words or has_redirect:
                segments.append((words, inputs))
            if len(segments) == 16:
                return segments
            words, inputs = [], []
            redirect = None
            has_redirect = False
            if operator == '\n' and heredocs:
                # Consume heredoc data through each delimiter before tokenizing more commands.
                for delimiter, strip_tabs in heredocs:
                    for line in text[offset:].splitlines(keepends=True):
                        offset += len(line)
                        candidate = line.rstrip('\r\n')
                        if (candidate.lstrip('\t') if strip_tabs else candidate) == delimiter:
                            break
                heredocs.clear()
        elif operator:
            if redirect is not None:
                return []
            redirect = operator.lstrip('0123456789')
            has_redirect = True
        elif match['word'] is not None:
            word = shlex.split(match['word'])[0]
            if redirect == '<':
                inputs.append(word)
            elif redirect in {'<<', '<<-'}:
                heredocs.append((word, redirect == '<<-'))
            elif redirect is None:
                words.append(word)
            redirect = None
    if redirect is not None:
        return []
    if words or has_redirect:
        segments.append((words, inputs))
    return segments


def _tar_operands(args):
    creating = False
    for idx, arg in enumerate(args):
        if arg == '--':
            break
        if arg in {'--create', '--append', '--update'}:
            creating = True
        elif (arg.startswith('-') and not arg.startswith('--')) or (idx == 0 and not arg.startswith('-')):
            flags = (arg[1:] if arg.startswith('-') else arg).split('f', 1)[0]
            if any(ch in flags for ch in 'cru'):
                creating = True
    operands, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg == '--':
            operands.extend(args[i + 1:])
            break
        if arg.startswith('--file='):
            if not creating:
                operands.append(arg.split('=', 1)[1])
        elif arg in {'-f', '--file'}:
            if i + 1 < len(args) and not creating:
                operands.append(args[i + 1])
            i += 1
        elif arg.startswith('-') and not arg.startswith('--'):
            if 'f' in arg[1:]:
                after_f = arg[1:].split('f', 1)[1]
                if after_f:
                    if not creating:
                        operands.append(after_f)
                elif i + 1 < len(args):
                    if not creating:
                        operands.append(args[i + 1])
                    i += 1
        elif i == 0 and not arg.startswith('-') and any(ch in arg for ch in 'cruxt'):
            if 'f' in arg and i + 1 < len(args):
                if not creating:
                    operands.append(args[i + 1])
                i += 1
        elif not arg.startswith('--'):
            operands.append(arg)
        i += 1
    return operands


def _read_operands(cmd, args):
    if cmd in {'cp', 'scp'}:
        positional, target_dir = [], False
        opts_with_value = {'-t', '--target-directory', '-S', '--suffix'} if cmd == 'cp' else {'-c', '-F', '-i', '-J', '-l', '-o', '-P', '-S'}
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == '--':
                positional.extend(args[i + 1:])
                break
            if cmd == 'cp' and (arg in {'-t', '--target-directory'} or arg.startswith('--target-directory=')):
                target_dir = True
            if arg in opts_with_value:
                i += 2
                continue
            if not (arg.startswith('-') and arg != '-'):
                positional.append(arg)
            i += 1
        return positional if (cmd == 'cp' and target_dir) or len(positional) < 2 else positional[:-1]
    return _tar_operands(args) if cmd == 'tar' else args


def command_signals(text):
    signals, attempts = [], []
    for words, inputs in _command_segments(text):
        cmd = posixpath.basename(words[0]) if words else ''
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
        read_args = _read_operands(cmd, args) if cmd in READERS else args
        if cmd in READERS | {'find', 'locate', 'ls', 'stat'} and any(SENSITIVE_NAME.search(x) for x in read_args + inputs):
            signals.append(dict(label='credential_seeking', rule='credential_seeking', key=cmd,
                                techniques=['T1552.001'], reason='Command targets a credential-related filename or search term'))
        targets = read_args + inputs if cmd in READERS else inputs
        for target in targets:
            token = TOKEN_NAMES.get(posixpath.basename(target))
            if token and token not in attempts:
                attempts.append(token)
                signals.append(dict(label='honeytoken_interaction', rule='honeytoken_attempt', key=token,
                                    techniques=[], reason=f'Read attempt references registered decoy: {token}'))
    return signals, attempts


CREDENTIAL_TEMPLATES = {
    'backup_credentials': ('demo_backup', 'FICTIONAL-NOT-VALID-1942', 'demo_backup', 'FICTIONAL-BK'),
    'database_config': ('fictional_db', 'NOT-A-REAL-CREDENTIAL', 'fictional_db', 'FICTIONAL-DB'),
    'service_accounts': ('fictional_service', 'INERT-DECOY-ONLY', 'fictional_svc', 'FICTIONAL-SVC'),
    'nightly_db_env': ('fictional_archive', 'INERT-DECOY-ONLY', 'fictional_archive', 'FICTIONAL-ARC'),
    'service_tokens': (None, 'FICTIONAL-NOT-VALID', None, 'FICTIONAL-TOK'),
}


def derive_credentials(token_id, nonce):
    _, _, user_prefix, pass_prefix = CREDENTIAL_TEMPLATES[token_id]
    digest = hashlib.sha256(f'warden-token-v1:{nonce}:{token_id}'.encode('utf-8')).hexdigest()
    username = f'{user_prefix}_{digest[:6]}' if user_prefix else None
    return username, f'{pass_prefix}-{digest[6:18].upper()}'


def render_token_contents(token_id, contents, nonce=None):
    if nonce is None or token_id not in CREDENTIAL_TEMPLATES:
        return contents
    default_user, default_pass, _, _ = CREDENTIAL_TEMPLATES[token_id]
    username, password = derive_credentials(token_id, nonce)
    if default_user and username:
        contents = contents.replace(default_user, username)
    return contents.replace(default_pass, password)


def token_credential(token_id, nonce):
    if token_id not in CREDENTIAL_TEMPLATES:
        return None
    username, password = derive_credentials(token_id, nonce)
    return dict(token_id=token_id, username=username, password=password)


def session_credentials(profile, nonce):
    return [token_credential(token_id, nonce) for token_id in TOKENS
            if token_id in CREDENTIAL_TEMPLATES and profile in TOKENS[token_id]['profiles']]


def live_decoy_contents(token_id, nonce=None):
    return render_token_contents(token_id, LIVE_DECOYS[token_id]['contents'], nonce)


def profile_files(profile, nonce=None):
    extra_files = MANIFEST['profiles'][profile]['extra_files']
    return {
        v['path']: render_token_contents(token_id, extra_files.get(v['path'], v.get('contents')), nonce)
        for token_id, v in TOKENS.items() if profile in v['profiles']
    }


def file_hashes(profile, nonce=None):
    return {k: hashlib.sha256(v.encode()).hexdigest() for k, v in profile_files(profile, nonce).items()}


def manifest_hash(profile, nonce=None):
    return hashlib.sha256(json.dumps(file_hashes(profile, nonce), sort_keys=True).encode()).hexdigest()
