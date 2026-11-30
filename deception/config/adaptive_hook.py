"""WARDEN adapter for pinned Cowrie 3.1.8. No host command execution or shared FS edits."""
import hashlib
import json
import posixpath
import secrets
import stat
import time
from pathlib import Path

CONTROL = Path('/warden/runtime/control.json')
MANIFEST = Path('/warden/deception_profiles.json')


def install():
    from cowrie.shell.protocol import HoneyPotBaseProtocol
    from cowrie.shell.fs import A_CONTENTS, A_REALFILE
    original = HoneyPotBaseProtocol.connectionMade
    if getattr(original, '_warden_adapter', False):
        return
    catalog = json.loads(MANIFEST.read_text(encoding='utf-8'))
    token_paths = {v['path']: k for k,v in catalog['tokens'].items()}

    def connect(self):
        transport = self.getProtoTransport()
        events = transport.events
        identity = events.identity
        actor = hashlib.sha256((identity['src_ip']+'\0'+self.user.username).encode()).hexdigest()
        nonce = secrets.token_hex(16)
        profile, decision_id = 'standard', None
        status, mode = 'applied_pending_verification', 'enhanced'
        try:
            control = json.loads(CONTROL.read_text(encoding='utf-8'))
            mode = control['mode']
            selected = control.get('actors', {}).get(actor, {})
            if mode == 'enhanced' and selected.get('expires',0) > time.time():
                profile, decision_id = selected['profile'], selected['decision_id']
            if profile not in catalog['profiles']:
                raise ValueError('Unknown operator profile')
            files = {**{v['path']:v['contents'] for v in catalog['tokens'].values()},
                     **catalog['profiles'][profile]['extra_files']}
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
                # Instrument this filesystem instance only, after operator self-checks.
                def observed_read(path):
                    resolved = fs.resolve_path(path,posixpath.dirname(path))
                    value = read_original(path)
                    token = token_paths.get(resolved)
                    if token:
                        events.dispatch('warden.honeytoken.read','',token_id=token,
                                        interaction='read_confirmed',username=self.user.username)
                    return value
                fs.file_contents = observed_read
        except Exception:
            status = 'failed'
            digest = hashlib.sha256(b'failed').hexdigest()
        events.dispatch('warden.profile.snapshot','',profile=profile,decision_id=decision_id,
                        nonce=nonce,manifest_hash=digest,application_status=status,
                        username=self.user.username)
        return original(self)

    connect._warden_adapter = True
    HoneyPotBaseProtocol.connectionMade = connect
