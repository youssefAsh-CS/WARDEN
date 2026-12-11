"""WARDEN adapter for pinned Cowrie 3.1.8. No host command execution or shared FS edits."""
import hashlib
import ipaddress
import json
import os
import posixpath
import secrets
import stat
import threading
import time
from pathlib import Path

CONTROL = Path('/warden/runtime/control.json')
MANIFEST = Path('/warden/deception_profiles.json')
PROFILE_RANK = {'standard': 0, 'enhanced': 1, 'high-risk': 2}
LIVE_RANK = {'enhanced': 1, 'high-risk': 2}
MAX_VISITED = 256
MAX_CONTROL_BYTES = 524_288
CONTROL_REFRESH_SECONDS = 0.25
DIRECTORY_COMMANDS = {'cd', 'ls', 'find', 'stat', 'du', 'tree', 'test', '[', 'readlink', 'file', 'df', 'grep', 'egrep', 'fgrep', 'rg'}
RECURSIVE_COMMANDS = {'find', 'du', 'tree'}

# Keep this derivation in sync with warden.behavior. Cowrie only has the manifest and control file.
CREDENTIAL_TEMPLATES = {
    'backup_credentials': ('demo_backup', 'FICTIONAL-NOT-VALID-1942', 'demo_backup', 'FICTIONAL-BK'),
    'database_config': ('fictional_db', 'NOT-A-REAL-CREDENTIAL', 'fictional_db', 'FICTIONAL-DB'),
    'service_accounts': ('fictional_service', 'INERT-DECOY-ONLY', 'fictional_svc', 'FICTIONAL-SVC'),
    'nightly_db_env': ('fictional_archive', 'INERT-DECOY-ONLY', 'fictional_archive', 'FICTIONAL-ARC'),
    'service_tokens': (None, 'FICTIONAL-NOT-VALID', None, 'FICTIONAL-TOK'),
}

_control_lock = threading.Lock()
_refresh_lock = threading.Lock()
control_signature, cached_control, control_loaded = None, {}, False
_refresh_inflight, _background_refresher = False, None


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


def profile_files(catalog, profile, nonce):
    extra_files = catalog['profiles'][profile]['extra_files']
    return {
        v['path']: render_token_contents(token_id, extra_files.get(v['path'], v.get('contents')), nonce)
        for token_id, v in catalog['tokens'].items() if profile in v['profiles']
    }


def select_profile(control, actor, decoy_user, src_key, now):
    if control.get('mode') == 'enhanced':
        candidates = (control.get(table, {}).get(key, {}) for table, key in (
            ('actors', actor), ('decoy_usernames', decoy_user), ('sources', src_key),
        ))
        selected = max((entry for entry in candidates if isinstance(entry, dict) and entry.get('expires', 0) > now
                        and entry.get('profile') in PROFILE_RANK),
                       key=lambda entry: PROFILE_RANK[entry['profile']], default=None)
        if selected is not None:
            return selected['profile'], selected.get('decision_id')
    return 'standard', None


def read_control():
    global control_signature, cached_control, control_loaded
    with _control_lock:
        try:
            info = CONTROL.stat()
            signature = info.st_mtime_ns, info.st_size
            if info.st_size > MAX_CONTROL_BYTES:
                cached_control, control_signature = {}, signature
            elif signature != control_signature:
                with CONTROL.open('rb') as stream:
                    info = os.fstat(stream.fileno())
                    signature = info.st_mtime_ns, info.st_size
                    raw = stream.read(MAX_CONTROL_BYTES + 1) if info.st_size <= MAX_CONTROL_BYTES else b''
                try:
                    parsed = json.loads(raw.decode('utf-8')) if raw and len(raw) <= MAX_CONTROL_BYTES else None
                except (ValueError, UnicodeError, RecursionError):
                    parsed = None
                cached_control = parsed if isinstance(parsed, dict) else {}
                control_signature = signature
        except OSError:
            control_signature, cached_control = None, {}
        control_loaded = True
        return cached_control


def _refresh_control_worker():
    global _refresh_inflight
    try:
        read_control()
    finally:
        with _refresh_lock:
            _refresh_inflight = False


def _schedule_control_refresh(reactor):
    global _refresh_inflight
    with _refresh_lock:
        if _refresh_inflight:
            return
        _refresh_inflight = True
    try:
        reactor.callInThread(_refresh_control_worker)
    except Exception:
        with _refresh_lock:
            _refresh_inflight = False


def start_control_refresher():
    global _background_refresher
    if _background_refresher is not None:
        return
    try:
        from twisted.internet import reactor
        from twisted.internet.task import LoopingCall
    except Exception:
        return

    def begin():
        global _background_refresher
        if _background_refresher is None:
            loop = LoopingCall(_schedule_control_refresh, reactor)
            _background_refresher = loop
            loop.start(CONTROL_REFRESH_SECONDS, now=True)

    if getattr(reactor, 'running', False):
        begin()
    elif hasattr(reactor, 'callWhenRunning'):
        reactor.callWhenRunning(begin)


def get_control():
    if _background_refresher is not None and getattr(_background_refresher, 'running', False) and control_loaded:
        return cached_control
    return read_control()


def command_is_recursive(cmd_name, args):
    if cmd_name in RECURSIVE_COMMANDS:
        return True
    if cmd_name == 'ls':
        return any(arg == '--recursive' or (arg.startswith('-') and not arg.startswith('--') and 'R' in arg[1:])
                   for arg in args)
    if cmd_name in {'grep', 'egrep', 'fgrep', 'rg'}:
        return any(arg in {'--recursive', '--dereference-recursive'}
                   or (arg.startswith('-') and not arg.startswith('--') and ('r' in arg[1:] or 'R' in arg[1:]))
                   for arg in args)
    return False


def command_directory_targets(cmd_name, args, cwd, recursive):
    if cmd_name == 'find':
        targets = []
        for arg in args[:MAX_VISITED]:
            if arg.startswith('-') or arg in {'(', '!'}:
                break
            targets.append(arg)
        return targets or [cwd]
    targets, after_double_dash = [], False
    for arg in args[:MAX_VISITED]:
        if not after_double_dash and arg == '--':
            after_double_dash = True
            continue
        if after_double_dash or not arg.startswith('-'):
            targets.append(arg)
    if recursive and (not targets or cmd_name in {'grep', 'egrep', 'fgrep', 'rg'}):
        targets.append(cwd)
    return targets


class TransportState:
    def __init__(self, key):
        self.key = key
        self.visited = set()
        self.saturated = False
        self.rank = 0
        self.dropped = {}
        self.snapshot = None


class LiveSession:
    def __init__(self, fs, state, decoys, protocol):
        self.fs = fs
        self.protocol = protocol
        self.isdir = getattr(fs, 'isdir', None)
        self.read_file = fs.file_contents
        self.state = state
        self.key = state.key
        self.decoys = decoys
        self.paths = set()
        self.nodes = {}
        self.visited = state.visited
        self.applying = False
        self.directories = {directory for _, paths, _, _ in decoys.values()
                            for path in paths for directory in self.parents(path)}

    @property
    def saturated(self):
        return self.state.saturated

    @saturated.setter
    def saturated(self, value):
        self.state.saturated = value

    @property
    def rank(self):
        return self.state.rank

    @rank.setter
    def rank(self, value):
        self.state.rank = value

    @staticmethod
    def parents(path):
        parent = posixpath.dirname(path)
        while parent != '/':
            yield parent
            parent = posixpath.dirname(parent)

    def _descendant_catalog_dirs(self, root_path, root_node=None):
        prefix = '/' if root_path == '/' else root_path.rstrip('/') + '/'
        matched = set()
        for directory in self.directories:
            if directory == root_path or directory.startswith(prefix):
                matched.add(directory)
            elif root_node is not None and any(self.fs.getfile(a) is root_node for a in (directory, *self.parents(directory))):
                matched.add(directory)
        return matched

    def observe_directory(self, path, cwd='/', require_directory=False, recursive=False):
        if self.applying or self.saturated:
            return
        try:
            if len(path) > 4096:
                self.saturated = True
                return
            path = self.fs.resolve_path(path, cwd)
            if path in self.visited and not recursive:
                return
            candidates = {path}
            node = self.fs.getfile(path)
            if path not in self.directories:
                if require_directory and (self.isdir is None or not self.isdir(path)):
                    return
                if node is not None:
                    candidates.update(d for d in self.directories if self.fs.getfile(d) is node)
            if recursive:
                candidates.update(self._descendant_catalog_dirs(path, node))
        except Exception:
            self.saturated = True
            return
        if len(self.visited | candidates) > MAX_VISITED:
            self.saturated = True
            return
        self.visited.update(candidates)

    def watch_filesystem(self):
        fs = self.fs
        if not all(hasattr(fs, attr) for attr in ('listdir', 'get_path', 'isdir')):
            return
        listdir, get_path, isdir = fs.listdir, fs.get_path, fs.isdir

        def observed_listdir(path):
            self.observe_directory(path)
            return listdir(path)

        def observed_get_path(path, *args, **kwargs):
            self.observe_directory(path)
            return get_path(path, *args, **kwargs)

        def observed_isdir(path):
            result = isdir(path)
            if result:
                self.observe_directory(path)
            return result

        fs.listdir, fs.get_path, fs.isdir = observed_listdir, observed_get_path, observed_isdir

    def apply(self, control, user, events, contents_index, realfile_index):
        if self.saturated or control.get('mode') != 'enhanced' or control.get('live_adaptation') is not True:
            return
        sessions = control.get('sessions')
        selected = sessions.get(self.key) if isinstance(sessions, dict) else None
        if not isinstance(selected, dict):
            return
        profile, expires = selected.get('profile'), selected.get('expires')
        if not isinstance(profile, str) or type(expires) not in (int, float) or not time.time() < expires < float('inf'):
            return
        rank = LIVE_RANK.get(profile, 0)
        if rank <= self.rank:
            return
        self.rank = rank
        nonce = self.state.snapshot[2] if self.state.snapshot else None
        self.applying = True
        try:
            for token, (target_profile, candidate_paths, fallback_path, template_text) in self.decoys.items():
                if LIVE_RANK.get(target_profile, 0) <= rank and token not in self.state.dropped:
                    contents = render_token_contents(token, template_text, nonce).encode('utf-8')
                    chosen = self.drop_decoy(candidate_paths, fallback_path, contents, user, contents_index, realfile_index)
                    if chosen:
                        self.state.dropped[token] = (chosen, contents)
                        self.register_decoy_path(chosen, token, contents)
                        payload = dict(profile=target_profile, token_id=token, path=chosen, username=user.username)
                        if nonce:
                            payload['nonce'] = nonce
                        events.dispatch('warden.session.adapted', '', **payload)
        finally:
            self.applying = False

    def register_decoy_path(self, path, token, contents):
        self.paths.add(path)
        node = self.fs.getfile(path)
        if node is not None:
            self.nodes[id(node)] = (token, contents)

    def sync_dropped(self, user, contents_index, realfile_index):
        for token, (path, contents) in self.state.dropped.items():
            if path not in self.paths and self.drop(path, contents, user, contents_index, realfile_index, allow_visited=True):
                self.register_decoy_path(path, token, contents)

    def drop_decoy(self, candidate_paths, fallback_path, contents, user, contents_index, realfile_index):
        for path in candidate_paths:
            if self.drop(path, contents, user, contents_index, realfile_index, allow_visited=False):
                return path
        if fallback_path and self.drop(fallback_path, contents, user, contents_index, realfile_index, allow_visited=True):
            return fallback_path
        return None

    def drop(self, path, contents, user, contents_index, realfile_index, allow_visited=False):
        fs = self.fs
        parent = posixpath.dirname(path)
        if (not allow_visited and parent in self.visited) or fs.lexists(path) or path in fs.generated_files:
            return False
        missing = []
        for directory in reversed(list(self.parents(path))):
            if fs.lexists(directory):
                if fs.islink(directory) or not fs.isdir(directory):
                    return False
            elif not allow_visited and (directory in self.visited or posixpath.dirname(directory) in self.visited):
                return False
            else:
                missing.append(directory)
        created, count = [], fs.newcount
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


def _validate_decoy_path(path, *, tmp_only=False):
    if (not isinstance(path, str) or not path.startswith('/') or path.startswith('//')
            or path != posixpath.normpath(path) or posixpath.dirname(path) == '/'
            or path == '/opt/warden' or path.startswith('/opt/warden/')):
        raise ValueError('Invalid live decoy in operator catalog')
    if tmp_only and posixpath.dirname(path) != '/tmp':
        raise ValueError('Live decoy fallback must reside directly under /tmp')


def _load_live_decoys(catalog):
    live_decoys = {}
    for token, entry in catalog.get('live_decoys', {}).items():
        if entry.get('profile') not in LIVE_RANK:
            raise ValueError('Invalid live decoy in operator catalog')
        raw_paths = entry.get('paths')
        if raw_paths is None:
            candidate_paths = [entry['path']]
        elif isinstance(raw_paths, list) and raw_paths:
            candidate_paths = list(dict.fromkeys(raw_paths))
        else:
            raise ValueError('Invalid live decoy in operator catalog')
        for path in candidate_paths:
            _validate_decoy_path(path)
        fallback_path = entry.get('fallback_path')
        if fallback_path is not None:
            _validate_decoy_path(fallback_path, tmp_only=True)
        live_decoys[token] = (entry['profile'], tuple(candidate_paths), fallback_path, entry['contents'])
    return live_decoys


def install():
    from cowrie.shell.protocol import HoneyPotBaseProtocol
    from cowrie.shell.fs import A_CONTENTS, A_REALFILE
    original = HoneyPotBaseProtocol.connectionMade
    if getattr(original, '_warden_adapter', False):
        return
    catalog = json.loads(MANIFEST.read_text(encoding='utf-8'))
    token_paths = {v['path']: k for k, v in catalog['tokens'].items()}
    live_decoys = _load_live_decoys(catalog)
    original_command = getattr(HoneyPotBaseProtocol, 'call_command', None)

    def connect(self):
        transport = self.getProtoTransport()
        events = transport.events
        identity = events.identity
        fs = self.fs
        key = hashlib.sha256(identity['session'].encode('utf-8')).hexdigest()
        transport_state = getattr(events, '_warden_transport_state', None)
        first_channel = transport_state is None
        if first_channel:
            transport_state = TransportState(key)
            events._warden_transport_state = transport_state
        session = getattr(fs, '_warden_live_session', None)
        first_fs = session is None
        if first_fs:
            session = LiveSession(fs, transport_state, live_decoys, self)
            fs._warden_live_session = session
        else:
            session.protocol = self
        self._warden_live_session = session
        profile, decision_id = 'standard', None
        nonce = secrets.token_hex(16)
        status, mode = 'applied_pending_verification', 'enhanced'
        digest = hashlib.sha256(b'failed').hexdigest()
        hostname = None
        session.applying = True
        try:
            if first_channel or transport_state.snapshot is None:
                src_ip = str(ipaddress.ip_address(identity['src_ip']))
                username = self.user.username
                actor = hashlib.sha256((src_ip + '\0' + username).encode('utf-8')).hexdigest()
                src_key = hashlib.sha256(('src\0' + src_ip).encode('utf-8')).hexdigest()
                decoy_user = hashlib.sha256(('decoy-user\0' + username).encode('utf-8')).hexdigest()
                control = get_control()
                mode = control['mode']
                profile, decision_id = select_profile(control, actor, decoy_user, src_key, time.time())
                files = profile_files(catalog, profile, nonce)
                hashes = {k: hashlib.sha256(v.encode()).hexdigest() for k, v in files.items()}
                digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
                hostname = catalog['profiles'][profile]['hostname']
                if mode == 'baseline':
                    status = 'baseline'
                transport_state.snapshot = (profile, decision_id, nonce, digest, status, mode, actor, files, hostname)
            else:
                profile, decision_id, nonce, digest, status, mode, actor, files, hostname = transport_state.snapshot
            if mode != 'baseline' and status != 'failed':
                if hostname:
                    self.hostname = hostname
                    self.user.server.hostname = hostname
                if first_fs:
                    for directory in ('/opt', '/opt/warden'):
                        if not fs.exists(directory):
                            fs.mkdir(directory, self.user.uid, self.user.gid, 4096, stat.S_IFDIR | 0o755)
                    for path, content in files.items():
                        encoded = content.encode()
                        if not fs.mkfile(path, self.user.uid, self.user.gid, len(encoded), stat.S_IFREG | 0o444):
                            raise RuntimeError('Virtual file limit')
                        node = fs.getfile(path)
                        node[A_REALFILE] = None
                        node[A_CONTENTS] = encoded
                    marker = dict(warden_profile=profile, decision_id=decision_id, nonce=nonce,
                                  manifest_hash=digest, session=identity['session'], actor_key=actor)
                    marker_bytes = json.dumps(marker, sort_keys=True).encode()
                    fs.mkfile('/opt/warden/profile.json', self.user.uid, self.user.gid, len(marker_bytes), stat.S_IFREG | 0o444)
                    fs.getfile('/opt/warden/profile.json')[A_CONTENTS] = marker_bytes
                    if any(session.read_file(k) != v.encode() for k, v in files.items()):
                        raise RuntimeError('Virtual file validation failed')
                    for path, content in files.items():
                        if path in token_paths:
                            node = fs.getfile(path)
                            if node is not None:
                                session.nodes[id(node)] = (token_paths[path], content.encode())
                    if not first_channel and transport_state.dropped:
                        session.sync_dropped(self.user, A_CONTENTS, A_REALFILE)
        except Exception:
            status = 'failed'
            digest = hashlib.sha256(b'failed').hexdigest()
            if first_channel:
                transport_state.snapshot = (profile, decision_id, nonce, digest, status, mode, '', {}, None)
        finally:
            session.applying = False
        if first_fs:
            def observed_read(path):
                protocol = session.protocol
                cwd = getattr(protocol, 'cwd', '/') or '/'
                stack = getattr(protocol, 'cmdstack', ())
                if stack:
                    cwd = getattr(stack[-1], 'cwd', None) or cwd
                resolved = fs.resolve_path(path, cwd)
                value = session.read_file(resolved)
                node = fs.getfile(resolved)
                matched = session.nodes.get(id(node)) if node is not None and node[A_REALFILE] is None else None
                if matched and value == matched[1]:
                    events.dispatch('warden.honeytoken.read', '', token_id=matched[0],
                                    interaction='read_confirmed', username=protocol.user.username)
                return value

            fs.file_contents = observed_read
            session.watch_filesystem()
        if first_channel:
            events.dispatch('warden.profile.snapshot', '', profile=profile, decision_id=decision_id,
                            nonce=nonce, manifest_hash=digest, application_status=status,
                            username=self.user.username)
        return original(self)

    def call_command(self, pp, cmd, *args):
        session = getattr(self, '_warden_live_session', None)
        if session is not None:
            try:
                cwd = pp.cwd
                session.observe_directory(cwd)
                session.apply(get_control(), self.user, self.events, A_CONTENTS, A_REALFILE)
                cmd_name = posixpath.basename(pp.argv0 or '')
                if cmd_name in DIRECTORY_COMMANDS:
                    recursive = command_is_recursive(cmd_name, args)
                    for path in command_directory_targets(cmd_name, args, cwd, recursive):
                        session.observe_directory(path, cwd, require_directory=True, recursive=recursive)
            except Exception:
                pass
        return original_command(self, pp, cmd, *args)

    connect._warden_adapter = True
    HoneyPotBaseProtocol.connectionMade = connect
    if original_command is not None:
        HoneyPotBaseProtocol.call_command = call_command
    start_control_refresher()
