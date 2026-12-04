"""WARDEN adapter for pinned Cowrie 3.1.8. No host command execution or shared FS edits."""
import hashlib
import json
import os
import posixpath
import secrets
import stat
import time
from pathlib import Path

CONTROL = Path('/warden/runtime/control.json')
MANIFEST = Path('/warden/deception_profiles.json')
LIVE_RANK = {'enhanced': 1, 'high-risk': 2}
MAX_VISITED = 256
DIRECTORY_COMMANDS = {'cd', 'ls', 'find', 'stat', 'du', 'tree', 'test', '[', 'readlink', 'file', 'df'}


def read_control():
    global control_signature, cached_control
    try:
        info = CONTROL.stat()
        signature = info.st_mtime_ns, info.st_size
        if signature != control_signature:
            with CONTROL.open(encoding='utf-8') as stream:
                info = os.fstat(stream.fileno())
                signature = info.st_mtime_ns, info.st_size
                try:
                    parsed = json.load(stream)
                except (ValueError, RecursionError):
                    parsed = None
            cached_control = parsed if isinstance(parsed, dict) else {}
            control_signature = signature
    except OSError:
        control_signature, cached_control = None, {}
    return cached_control


control_signature, cached_control = None, {}


class LiveSession:
    def __init__(self, fs, key, decoys):
        self.fs = fs
        self.isdir = fs.isdir
        self.read_file = fs.file_contents
        self.key = key
        self.decoys = decoys
        self.base_tokens = {}
        self.paths = {}
        self.rank = 0
        self.visited = set()
        self.saturated = False
        self.applying = False
        self.directories = {directory for _, path, _ in decoys.values()
                            for directory in self.parents(path)}

    @staticmethod
    def parents(path):
        parent = posixpath.dirname(path)
        while parent != '/':
            yield parent
            parent = posixpath.dirname(parent)

    def observe_directory(self, path, cwd='/', require_directory=False):
        if self.applying or self.saturated:
            return
        try:
            if len(path) > 4096:
                self.saturated = True
                return
            path = self.fs.resolve_path(path, cwd)
            if path in self.visited:
                return
            candidates = {path}
            if path not in self.directories:
                if require_directory and not self.isdir(path):
                    return
                # Cowrie follows virtual symlinks in getfile. Record catalog parents
                # inspected through an alias even if the alias is later removed.
                node = self.fs.getfile(path)
                if node is not None:
                    candidates.update(directory for directory in self.directories
                                      if self.fs.getfile(directory) is node)
        except Exception:
            self.saturated = True
            return
        if len(self.visited | candidates) > MAX_VISITED:
            self.saturated = True
            return
        self.visited.update(candidates)

    def watch_filesystem(self):
        fs = self.fs
        listdir, get_path, isdir = fs.listdir, fs.get_path, fs.isdir

        def observed_listdir(path):
            self.observe_directory(path)
            return listdir(path)

        def observed_get_path(path, *args, **kwargs):
            # Tab completion and glob expansion can look up directory entries directly.
            self.observe_directory(path)
            return get_path(path, *args, **kwargs)

        def observed_isdir(path):
            result = isdir(path)
            if result:
                self.observe_directory(path)
            return result

        fs.listdir, fs.get_path, fs.isdir = observed_listdir, observed_get_path, observed_isdir

    def apply(self, control, user, events, contents_index, realfile_index):
        if (self.saturated or control.get('mode') != 'enhanced' or control.get('live_adaptation') is not True):
            return
        sessions = control.get('sessions')
        selected = sessions.get(self.key) if isinstance(sessions, dict) else None
        if not isinstance(selected, dict):
            return
        profile, expires = selected.get('profile'), selected.get('expires')
        if (not isinstance(profile, str) or type(expires) not in (int, float)
                or not time.time() < expires < float('inf')):
            return
        rank = LIVE_RANK.get(profile, 0)
        if rank <= self.rank:
            return
        self.rank = rank
        self.applying = True
        try:
            for token, (target_profile, path, contents) in self.decoys.items():
                if profile == target_profile and self.drop(path, contents, user, contents_index, realfile_index):
                    self.paths[path] = (token, contents)
                    events.dispatch('warden.session.adapted', '', profile=profile, token_id=token,
                                    username=user.username)
        finally:
            self.applying = False

    def drop(self, path, contents, user, contents_index, realfile_index):
        fs = self.fs
        parent = posixpath.dirname(path)
        if parent in self.visited or fs.lexists(path) or path in fs.generated_files:
            return False
        missing = []
        for directory in reversed(list(self.parents(path))):
            if fs.lexists(directory):
                if fs.islink(directory) or not fs.isdir(directory):
                    return False
            elif directory in self.visited or posixpath.dirname(directory) in self.visited:
                return False
            else:
                missing.append(directory)
        created = []
        count = fs.newcount
        try:
            for directory in missing:
                fs.mkdir(directory, user.uid, user.gid, 4096, stat.S_IFDIR | 0o755)
                created.append(directory)
            if not fs.mkfile(path, user.uid, user.gid, len(contents), stat.S_IFREG | 0o444):
                raise RuntimeError('Virtual file limit')
            created.append(path)
            node = fs.getfile(path)
            node[realfile_index] = None
            node[contents_index] = contents
        except Exception:
            for entry in reversed(created):
                fs.unlink_entry(fs.getfile(entry, follow_symlinks=False), posixpath.dirname(entry))
            fs.newcount = count
            return False
        return True


def install():
    from cowrie.shell.protocol import HoneyPotBaseProtocol
    from cowrie.shell.fs import A_CONTENTS, A_REALFILE
    original = HoneyPotBaseProtocol.connectionMade
    if getattr(original, '_warden_adapter', False):
        return
    catalog = json.loads(MANIFEST.read_text(encoding='utf-8'))
    token_paths = {v['path']: k for k,v in catalog['tokens'].items()}
    live_decoys = {}
    for token, entry in catalog.get('live_decoys', {}).items():
        path = entry['path']
        if (entry['profile'] not in LIVE_RANK or not path.startswith('/') or path.startswith('//')
                or path != posixpath.normpath(path) or posixpath.dirname(path) == '/'
                or path == '/opt/warden' or path.startswith('/opt/warden/')):
            raise ValueError('Invalid live decoy in operator catalog')
        live_decoys[token] = (entry['profile'], path, entry['contents'].encode('utf-8'))
    original_command = HoneyPotBaseProtocol.call_command

    def connect(self):
        transport = self.getProtoTransport()
        events = transport.events
        identity = events.identity
        actor = hashlib.sha256((identity['src_ip']+'\0'+self.user.username).encode()).hexdigest()
        nonce = secrets.token_hex(16)
        profile, decision_id = 'standard', None
        status, mode = 'applied_pending_verification', 'enhanced'
        fs = self.fs
        key = hashlib.sha256(identity['session'].encode('utf-8')).hexdigest()
        # Multiple SSH channels can share one Cowrie FS and event identity.
        session = getattr(fs, '_warden_live_session', None)
        first_shell = session is None
        if first_shell:
            session = LiveSession(fs, key, live_decoys)
            fs._warden_live_session = session
        self._warden_live_session = session
        session.applying = True
        try:
            control = read_control()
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
                if any(session.read_file(k) != v.encode() for k,v in files.items()):
                    raise RuntimeError('Virtual file validation failed')
                session.base_tokens = token_paths
        except Exception:
            status = 'failed'
            digest = hashlib.sha256(b'failed').hexdigest()
        finally:
            session.applying = False
        # Instrument this filesystem instance only, after operator self-checks.
        if first_shell:
            def observed_read(path):
                resolved = fs.resolve_path(path,posixpath.dirname(path))
                value = session.read_file(path)
                token = session.base_tokens.get(resolved)
                live = session.paths.get(resolved)
                if live and value == live[1]:
                    node = fs.getfile(resolved)
                    if node is not None and node[A_REALFILE] is None:
                        token = live[0]
                if token:
                    events.dispatch('warden.honeytoken.read','',token_id=token,
                                    interaction='read_confirmed',username=self.user.username)
                return value

            fs.file_contents = observed_read
            session.watch_filesystem()
        events.dispatch('warden.profile.snapshot','',profile=profile,decision_id=decision_id,
                        nonce=nonce,manifest_hash=digest,application_status=status,
                        username=self.user.username)
        return original(self)

    def call_command(self, pp, cmd, *args):
        session = getattr(self, '_warden_live_session', None)
        if session is not None:
            try:
                cwd = pp.cwd
                session.observe_directory(cwd)
                session.apply(read_control(), self.user, self.events, A_CONTENTS, A_REALFILE)
                if posixpath.basename(pp.argv0 or '') in DIRECTORY_COMMANDS:
                    for path in args[:MAX_VISITED]:
                        if not path.startswith('-'):
                            session.observe_directory(path, cwd, require_directory=True)
            except Exception:
                # Adapter or filesystem failures must leave Cowrie's command handling available.
                pass
        return original_command(self, pp, cmd, *args)

    connect._warden_adapter = True
    HoneyPotBaseProtocol.connectionMade = connect
    HoneyPotBaseProtocol.call_command = call_command
