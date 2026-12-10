"""WARDEN adapter for pinned Cowrie 3.1.8. No host command execution or shared FS edits."""
import hashlib
import ipaddress
import json
import secrets
import stat
import time
from pathlib import Path

CONTROL = Path('/warden/runtime/control.json')
MANIFEST = Path('/warden/deception_profiles.json')
PROFILE_RANK = {'standard': 0, 'enhanced': 1, 'high-risk': 2}

# Keep this derivation in sync with warden.behavior. Cowrie only has the manifest and control file.
CREDENTIAL_TEMPLATES = {
    'backup_credentials': ('demo_backup', 'FICTIONAL-NOT-VALID-1942', 'demo_backup', 'FICTIONAL-BK'),
    'database_config': ('fictional_db', 'NOT-A-REAL-CREDENTIAL', 'fictional_db', 'FICTIONAL-DB'),
    'service_accounts': ('fictional_service', 'INERT-DECOY-ONLY', 'fictional_svc', 'FICTIONAL-SVC'),
}


def derive_credentials(token_id, nonce):
    _, _, user_prefix, pass_prefix = CREDENTIAL_TEMPLATES[token_id]
    digest = hashlib.sha256(f'warden-token-v1:{nonce}:{token_id}'.encode('utf-8')).hexdigest()
    return f'{user_prefix}_{digest[:6]}', f'{pass_prefix}-{digest[6:18].upper()}'


def profile_files(catalog, profile, nonce):
    extra_files = catalog['profiles'][profile]['extra_files']
    files = {v['path']: extra_files.get(v['path'], v.get('contents'))
             for v in catalog['tokens'].values() if profile in v['profiles']}
    for token_id, (default_user, default_pass, _, _) in CREDENTIAL_TEMPLATES.items():
        path = catalog['tokens'][token_id]['path']
        if path in files:
            username, password = derive_credentials(token_id, nonce)
            files[path] = files[path].replace(default_user, username).replace(default_pass, password)
    return files


def select_profile(control, actor, decoy_user, src_key, now):
    if control['mode'] == 'enhanced':
        candidates = (control.get(table, {}).get(key, {}) for table, key in (
            ('actors', actor), ('decoy_usernames', decoy_user), ('sources', src_key),
        ))
        selected = max((entry for entry in candidates if entry.get('expires', 0) > now),
                       key=lambda entry: PROFILE_RANK[entry['profile']], default=None)
        if selected is not None:
            return selected['profile'], selected['decision_id']
    return 'standard', None


def install():
    from cowrie.shell.protocol import HoneyPotBaseProtocol
    from cowrie.shell.fs import A_CONTENTS, A_REALFILE
    original = HoneyPotBaseProtocol.connectionMade
    if getattr(original, '_warden_adapter', False):
        return
    catalog = json.loads(MANIFEST.read_text(encoding='utf-8'))
    token_paths = {v['path']: k for k,v in catalog['tokens'].items()}

    def connect(self):
        fs = getattr(self, 'fs', None)
        existing = getattr(fs, '_warden_state', None)
        if existing is not None:
            # Additional SSH channels sharing a filesystem keep the initial snapshot immutable.
            existing['protocol'] = self
            if existing['hostname']:
                self.hostname = existing['hostname']
                self.user.server.hostname = existing['hostname']
            return original(self)
        transport = self.getProtoTransport()
        events = transport.events
        identity = events.identity
        session_state = getattr(events, '_warden_session_state', None)
        reused = session_state is not None
        nonce = session_state['nonce'] if reused else secrets.token_hex(16)
        profile = session_state['profile'] if reused else 'standard'
        decision_id = session_state['decision_id'] if reused else None
        status = 'applied_pending_verification'
        mode = session_state['mode'] if reused else 'enhanced'
        try:
            if reused:
                actor = session_state['actor']
                files = session_state['files']
                digest = session_state['digest']
            else:
                src_ip = str(ipaddress.ip_address(identity['src_ip']))
                username = self.user.username
                actor = hashlib.sha256((src_ip + '\0' + username).encode('utf-8')).hexdigest()
                src_key = hashlib.sha256(('src\0' + src_ip).encode('utf-8')).hexdigest()
                decoy_user = hashlib.sha256(('decoy-user\0' + username).encode('utf-8')).hexdigest()
                control = json.loads(CONTROL.read_text(encoding='utf-8'))
                mode = control['mode']
                profile, decision_id = select_profile(control, actor, decoy_user, src_key, time.time())
                files = profile_files(catalog, profile, nonce)
                hashes = {k:hashlib.sha256(v.encode()).hexdigest() for k,v in files.items()}
                digest = hashlib.sha256(json.dumps(hashes,sort_keys=True).encode()).hexdigest()
            if mode == 'baseline':
                status = 'baseline'
            else:
                # mkfile/mkdir trigger Cowrie's own copy-on-write tree before any mutation.
                fs = self.fs
                for directory in ['/opt','/opt/warden']:
                    if not fs.exists(directory):
                        fs.mkdir(directory,self.user.uid,self.user.gid,4096,stat.S_IFDIR|0o755)
                for path,content in files.items():
                    if not fs.mkfile(path,self.user.uid,self.user.gid,len(content.encode()),stat.S_IFREG|0o444):
                        raise RuntimeError('Virtual file limit')
                    node = fs.getfile(path)
                    node[A_REALFILE] = None
                    node[A_CONTENTS] = content.encode()
                hostname = catalog['profiles'][profile]['hostname']
                if hostname:
                    self.hostname = hostname
                    self.user.server.hostname = hostname
                marker = dict(warden_profile=profile,decision_id=decision_id,nonce=nonce,
                              manifest_hash=digest,session=identity['session'],actor_key=actor)
                marker_bytes = json.dumps(marker,sort_keys=True).encode()
                fs.mkfile('/opt/warden/profile.json',self.user.uid,self.user.gid,len(marker_bytes),stat.S_IFREG|0o444)
                fs.getfile('/opt/warden/profile.json')[A_CONTENTS] = marker_bytes
                read_original = fs.file_contents
                if any(read_original(k) != v.encode() for k,v in files.items()):
                    raise RuntimeError('Virtual file validation failed')
                state = {'protocol': self, 'hostname': hostname}
                # Instrument this filesystem instance only, after operator self-checks.
                def observed_read(path):
                    protocol = state['protocol']
                    cwd = getattr(protocol, 'cwd', '/') or '/'
                    # Cowrie 3.1.8 stores the active working directory on its command stack.
                    stack = getattr(protocol, 'cmdstack', ())
                    if stack:
                        cwd = getattr(stack[-1], 'cwd', None) or cwd
                    resolved = fs.resolve_path(path, cwd)
                    value = read_original(resolved)
                    token = token_paths.get(resolved)
                    if token and resolved in files and value == files[resolved].encode():
                        events.dispatch('warden.honeytoken.read','',token_id=token,
                                        interaction='read_confirmed',username=protocol.user.username)
                    return value
                observed_read._warden_observed_read = True
                fs.file_contents = observed_read
                fs._warden_state = state
            if not reused:
                events._warden_session_state = dict(
                    mode=mode, profile=profile, decision_id=decision_id,
                    nonce=nonce, digest=digest, actor=actor, files=files,
                )
        except Exception:
            status = 'failed'
            digest = hashlib.sha256(b'failed').hexdigest()
            reused = False
        if not reused:
            events.dispatch('warden.profile.snapshot','',profile=profile,decision_id=decision_id,
                            nonce=nonce,manifest_hash=digest,application_status=status,
                            username=self.user.username)
        return original(self)

    connect._warden_adapter = True
    HoneyPotBaseProtocol.connectionMade = connect
