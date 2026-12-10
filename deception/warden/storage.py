import json
import secrets
import sqlite3
import os
import threading
import time
import configparser
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .controller import choose
from .behavior import TOKENS, file_hashes, manifest_hash, source_key
from .normalize import nonce_digest
from .risk import apply as apply_risk, load_rules, level, replay_explanation

PUBLISH_LOCK = threading.Lock()
PROFILE_RANK = {'standard': 0, 'enhanced': 1, 'high-risk': 2}
ALERT_TABLE = """CREATE TABLE IF NOT EXISTS honeytoken_alerts (
    id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, event_id TEXT NOT NULL,
    timestamp TEXT NOT NULL, token_id TEXT NOT NULL, interaction TEXT NOT NULL,
    severity TEXT NOT NULL, risk_score INTEGER NOT NULL, explanation TEXT NOT NULL,
    synthetic INTEGER NOT NULL, origin_session_id TEXT NOT NULL DEFAULT '',
    UNIQUE(event_id,token_id,interaction,origin_session_id))"""


class Store:
    def __init__(self, path: Path, rules_path=None):
        self.path = path
        self.rules = load_rules() if rules_path is None else load_rules(rules_path)
        cfg=configparser.ConfigParser();cfg.read(Path(__file__).resolve().parent.parent/'config/cowrie.cfg')
        self.stale_seconds=max(cfg.getint('honeypot','idle_timeout',fallback=180),cfg.getint('honeypot','authentication_timeout',fallback=120))+60
        self.control = path.parent / 'runtime' / 'control.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
                  session_id TEXT, synthetic INTEGER NOT NULL, document TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions (
                  id TEXT PRIMARY KEY, synthetic INTEGER NOT NULL,
                  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                  closed INTEGER NOT NULL DEFAULT 0, event_count INTEGER NOT NULL DEFAULT 0,
                  login_failures INTEGER NOT NULL DEFAULT 0, commands INTEGER NOT NULL DEFAULT 0,
                  profile TEXT NOT NULL DEFAULT 'baseline');
                CREATE TABLE IF NOT EXISTS decisions (
                  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                  event_id TEXT NOT NULL, previous TEXT NOT NULL, profile TEXT NOT NULL,
                  reason TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'simulation');
                CREATE TABLE IF NOT EXISTS checkpoints (
                  path TEXT PRIMARY KEY, identity TEXT NOT NULL, offset INTEGER NOT NULL,
                  anchor TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, created TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_session ON events(session_id,seq);
                CREATE TABLE IF NOT EXISTS risk_evidence (
                  session_id TEXT NOT NULL, rule TEXT NOT NULL, evidence TEXT NOT NULL,
                  PRIMARY KEY(session_id,rule,evidence));
                CREATE TABLE IF NOT EXISTS risk_history (
                  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, event_id TEXT UNIQUE NOT NULL,
                  timestamp TEXT NOT NULL, before_score INTEGER NOT NULL, score INTEGER NOT NULL,
                  delta INTEGER NOT NULL, explanation TEXT NOT NULL, decision_ms REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS actor_profiles (
                  actor_key TEXT PRIMARY KEY, profile TEXT NOT NULL, decision_id INTEGER NOT NULL,
                  timestamp TEXT NOT NULL, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS source_profiles (
                  source_key TEXT PRIMARY KEY, profile TEXT NOT NULL, decision_id INTEGER NOT NULL,
                  timestamp TEXT NOT NULL, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS issued_honeytokens (
                  id INTEGER PRIMARY KEY, origin_session_id TEXT NOT NULL, actor_key TEXT, source_key TEXT,
                  token_id TEXT NOT NULL, profile TEXT NOT NULL, user_hmac TEXT NOT NULL,
                  pass_hmac TEXT NOT NULL, decoy_user_key TEXT NOT NULL, synthetic INTEGER NOT NULL,
                  issued_at TEXT NOT NULL, expires REAL NOT NULL, UNIQUE(origin_session_id,token_id));
                CREATE INDEX IF NOT EXISTS issued_pass ON issued_honeytokens(synthetic,pass_hmac);
                CREATE INDEX IF NOT EXISTS issued_user ON issued_honeytokens(synthetic,user_hmac);
                CREATE TABLE IF NOT EXISTS profile_snapshots (
                  session_id TEXT PRIMARY KEY, profile TEXT NOT NULL, decision_id INTEGER,
                  nonce TEXT NOT NULL, manifest_hash TEXT NOT NULL, application_status TEXT NOT NULL,
                  timestamp TEXT NOT NULL, verified_at TEXT);
                CREATE TABLE IF NOT EXISTS engine_settings (name TEXT PRIMARY KEY,value TEXT NOT NULL);
                INSERT OR IGNORE INTO engine_settings VALUES ('mode','enhanced');
            """)
            db.execute('BEGIN IMMEDIATE')
            db.execute(ALERT_TABLE)
            if 'origin_session_id' not in {row['name'] for row in db.execute('PRAGMA table_info(honeytoken_alerts)')}:
                db.execute('ALTER TABLE honeytoken_alerts RENAME TO previous_honeytoken_alerts')
                db.execute(ALERT_TABLE)
                db.execute('''INSERT INTO honeytoken_alerts
                              (id,session_id,event_id,timestamp,token_id,interaction,severity,risk_score,explanation,synthetic)
                              SELECT * FROM previous_honeytoken_alerts''')
                db.execute('DROP TABLE previous_honeytoken_alerts')
            db.execute('CREATE INDEX IF NOT EXISTS alerts_session ON honeytoken_alerts(session_id,interaction)')
            columns = {
                'sessions': {'risk_score':'INTEGER NOT NULL DEFAULT 0', 'risk_level':"TEXT NOT NULL DEFAULT 'LOW'",
                             'behaviors':"TEXT NOT NULL DEFAULT '[]'", 'techniques':"TEXT NOT NULL DEFAULT '[]'",
                             'actor_key':'TEXT', 'source_ip':'TEXT', 'desired_profile':"TEXT NOT NULL DEFAULT 'standard'"},
                'decisions': {'application_status':"TEXT NOT NULL DEFAULT 'simulated'", 'timestamp':'TEXT',
                              'actor_key':'TEXT', 'applied_session_id':'TEXT', 'verified_at':'TEXT',
                              'verification_method':'TEXT', 'source_key':'TEXT'},
            }
            for table, additions in columns.items():
                existing = {x['name'] for x in db.execute(f'PRAGMA table_info({table})')}
                for name, declaration in additions.items():
                    if name not in existing:
                        db.execute(f'ALTER TABLE {table} ADD COLUMN {name} {declaration}')
        self.publish_control()

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def count(self, db, name: str, amount: int = 1):
        db.execute("INSERT INTO counters VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value", (name, amount))

    @staticmethod
    def credential_replays(db, observed, synthetic, now):
        users, passwords = set(observed['user_hmacs']), set(observed['pass_hmacs'])
        if not (users or passwords):
            return []
        queries = []
        parameters = []
        for column, hashes in (('user_hmac', users), ('pass_hmac', passwords)):
            if hashes:
                queries.append(f'''SELECT id,token_id,origin_session_id,user_hmac,pass_hmac FROM issued_honeytokens
                                   WHERE synthetic=? AND expires>? AND {column} IN ({','.join('?' for _ in hashes)})''')
                parameters.extend((synthetic, now, *hashes))
        rows = db.execute(' UNION '.join(queries) + ' ORDER BY id', parameters)
        replays = []
        for row in rows:  # Each row is unique per token and origin, even when both fingerprints match.
            pass_match = row['pass_hmac'] in passwords
            if pass_match:
                match_type = 'credential_pair' if row['user_hmac'] in users else 'password'
            else:
                match_type = 'username'
            replays.append(dict(token_id=row['token_id'], origin_session_id=row['origin_session_id'],
                                match_type=match_type, via=observed['via']))
        return replays

    def insert(self, db, event: dict) -> bool:
        started = time.perf_counter_ns()
        transient = event['warden']
        w = {key: value for key, value in transient.items() if not key.startswith('_')}
        event = {**event, 'warden': w}
        sid, synthetic = w.get('session_id'), int(w['synthetic'])
        inserted = db.execute("INSERT OR IGNORE INTO events(id,session_id,synthetic,document) VALUES (?,?,?,?)",
                              (event['event']['id'], sid, synthetic, json.dumps(event))).rowcount
        self.count(db, "accepted" if inserted else "duplicates")
        if not inserted or not sid:
            return bool(inserted)
        at = event["@timestamp"]
        action = event["event"]["action"]
        db.execute("""INSERT INTO sessions(id,synthetic,first_seen,last_seen,closed,event_count,login_failures,commands)
                      VALUES (?,?,?,?,?,1,?,?) ON CONFLICT(id) DO UPDATE SET
                      first_seen=min(first_seen,excluded.first_seen), last_seen=max(last_seen,excluded.last_seen),
                      closed=max(closed,excluded.closed), event_count=event_count+1,
                      login_failures=login_failures+excluded.login_failures, commands=commands+excluded.commands""",
                   (sid, synthetic, at, at, int(action == "cowrie.session.closed"),
                    int(action == "cowrie.login.failed"), int(action == "cowrie.command.input")))
        session = dict(db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone())
        before_score = session['risk_score']
        actor = w.get('actor_key') or session['actor_key']
        source = (event.get('source') or {}).get('ip') or session['source_ip']
        src_key = w.get('source_key') or (source_key(source) if source else None)
        now = time.time()
        event_ts = datetime.fromisoformat(at.replace('Z', '+00:00')).timestamp()
        mode = db.execute("SELECT value FROM engine_settings WHERE name='mode'").fetchone()[0]
        reset_row = db.execute("SELECT value FROM engine_settings WHERE name='reset_at'").fetchone()
        reset_at = float(reset_row[0]) if reset_row else 0.0
        token_expires = event_ts + 86400
        telemetry_on = mode in {'static', 'enhanced'}
        if (action == 'warden.profile.snapshot' and telemetry_on
                and w['application_status'] not in {'failed', 'baseline'}
                and token_expires > now and (synthetic or event_ts >= reset_at)):
            db.executemany('''INSERT INTO issued_honeytokens
                              (origin_session_id,actor_key,source_key,token_id,profile,user_hmac,pass_hmac,
                               decoy_user_key,synthetic,issued_at,expires) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                              ON CONFLICT(origin_session_id,token_id) DO NOTHING''',
                           ((sid, actor, src_key, item['token_id'], w['profile'], item['user_hmac'], item['pass_hmac'],
                             item['decoy_user_key'], synthetic, at, token_expires)
                            for item in transient.get('_issued_credentials', [])))
        replays = []
        if telemetry_on:
            if observed := transient.get('_observed_credentials'):
                replays = self.credential_replays(db, observed, synthetic, now)
                if replays:
                    w['honeytoken_replays'] = replays
            score, labels, techniques, explanation = apply_risk(db, sid, event, session, self.rules)
        else:
            score, labels, techniques, explanation = before_score, json.loads(session['behaviors']), json.loads(session['techniques']), 'Baseline mode: scoring and adaptation disabled'
        high_read = (telemetry_on and (
            (action == 'warden.honeytoken.read' and TOKENS[event['warden']['honeytoken_id']]['severity'] == 'high')
            or db.execute(
                "SELECT 1 FROM honeytoken_alerts WHERE session_id=? AND interaction='read_confirmed' AND severity='high'",
                (sid,),
            ).fetchone() is not None
        ))
        credential_reused = telemetry_on and (bool(replays) or db.execute(
            "SELECT 1 FROM honeytoken_alerts WHERE session_id=? AND interaction='credential_reused' LIMIT 1", (sid,),
        ).fetchone() is not None)
        session.update(risk_score=score, labels=labels, high_severity_read=high_read, credential_reused=credential_reused)
        if mode == 'enhanced':
            profile, reason = choose(session, event)
        elif mode == 'static':
            profile, reason = 'standard', 'Static mode: base decoys and telemetry active; adaptive profile upgrades disabled'
        else:
            profile, reason = 'standard', 'Baseline mode: decoys, scoring and adaptation disabled'
        db.execute('''UPDATE sessions SET risk_score=?,risk_level=?,behaviors=?,techniques=?,actor_key=?,source_ip=?,
                      desired_profile=?,profile=? WHERE id=?''',
                   (score, level(score), json.dumps(labels), json.dumps(techniques), actor, source, profile, profile, sid))
        if replays or action in {'cowrie.login.failed','cowrie.command.input','warden.honeytoken.read','warden.honeytoken.access'}:
            db.execute('INSERT INTO risk_history(session_id,event_id,timestamp,before_score,score,delta,explanation,decision_ms) VALUES (?,?,?,?,?,?,?,?)',
                       (sid,event['event']['id'],at,before_score,score,score-before_score,explanation,(time.perf_counter_ns()-started)/1e6))
        fresh = (datetime.now(timezone.utc)-datetime.fromisoformat(at.replace('Z','+00:00'))).total_seconds() < 3600
        if profile != 'standard' and mode == 'enhanced' and fresh:
            self.record_decision(db, event['event']['id'], sid, at, now, synthetic, actor, src_key, profile, reason)
        attempts = list(event['warden'].get('honeytoken_attempts', [])) if telemetry_on else []
        if action == 'warden.honeytoken.read':
            attempts = [event['warden']['honeytoken_id']]
        for token in attempts:
            interaction = 'read_confirmed' if action == 'warden.honeytoken.read' else 'attempted_access'
            reason_text = ('Virtual filesystem returned registered decoy bytes; does not prove human comprehension' if interaction == 'read_confirmed'
                           else 'Input references a registered decoy; successful access is not established')
            db.execute('''INSERT OR IGNORE INTO honeytoken_alerts(session_id,event_id,timestamp,token_id,interaction,severity,risk_score,explanation,synthetic)
                          VALUES (?,?,?,?,?,?,?,?,?)''',
                       (sid,event['event']['id'],at,token,interaction,TOKENS[token]['severity'],score,reason_text,synthetic))
        for replay in replays:
            token = replay['token_id']
            db.execute('''INSERT OR IGNORE INTO honeytoken_alerts
                          (session_id,event_id,timestamp,token_id,interaction,severity,risk_score,explanation,synthetic,origin_session_id)
                          VALUES (?,?,?,?,'credential_reused',?,?,?,?,?)''',
                       (sid,event['event']['id'],at,token,TOKENS[token]['severity'],score,replay_explanation(replay),
                        synthetic,replay['origin_session_id']))
        if action == 'warden.profile.snapshot' and not synthetic:
            db.execute('''INSERT INTO profile_snapshots VALUES (?,?,?,?,?,?,?,NULL)
                          ON CONFLICT(session_id) DO UPDATE SET
                            profile=excluded.profile, decision_id=excluded.decision_id,
                            nonce=excluded.nonce, manifest_hash=excluded.manifest_hash,
                            application_status=excluded.application_status, timestamp=excluded.timestamp,
                            verified_at=NULL
                          WHERE profile_snapshots.application_status != 'applied' ''',
                       (sid,w['profile'],w['decision_id'],w.get('nonce_digest') or w['nonce'],w['manifest_hash'],w['application_status'],at))
            if w['decision_id']:
                db.execute("""UPDATE decisions SET application_status=?,applied_session_id=?
                              WHERE id=? AND profile=? AND application_status!='applied'
                              AND (applied_session_id IS NULL OR applied_session_id=?)
                              AND (actor_key=? OR source_key=?) AND mode='live'""",
                           (w['application_status'],sid,w['decision_id'],w['profile'],sid,actor,src_key))
        w.update(risk_score=score,risk_level=level(score),behaviors=labels or ['unknown'],
                 techniques=techniques,engine_mode=mode,decision_ms=(time.perf_counter_ns()-started)/1e6)
        db.execute('UPDATE events SET document=? WHERE id=?',(json.dumps(event),event['event']['id']))
        return True

    @staticmethod
    def record_decision(db, event_id, sid, at, now, synthetic, actor, src_key, profile, reason):
        decision_mode = 'simulated' if synthetic else 'live'
        if db.execute('SELECT 1 FROM decisions WHERE session_id=? AND profile=? AND mode=?',
                      (sid, profile, decision_mode)).fetchone():
            return
        profiles = []
        previous = 'standard'
        if not synthetic:
            for table, column, key, ttl in (('actor_profiles', 'actor_key', actor, 3600),
                                            ('source_profiles', 'source_key', src_key, 900)):
                if key is None:
                    continue
                row = db.execute(f'SELECT profile FROM {table} WHERE {column}=? AND expires>?', (key, now)).fetchone()
                profiles.append((table, key, ttl, row['profile'] if row else 'standard'))
            upgraded = [current for _, _, _, current in profiles if PROFILE_RANK[profile] > PROFILE_RANK[current]]
            if not upgraded:
                return
            previous = max(upgraded, key=lambda p: PROFILE_RANK[p])
        cursor = db.execute('''INSERT INTO decisions
                              (session_id,event_id,previous,profile,reason,mode,application_status,timestamp,actor_key,source_key)
                              VALUES (?,?,?,?,?,?,?,?,?,?)''',
                            (sid,event_id,previous,profile,reason,decision_mode,
                             'simulated' if synthetic else 'recommended',at,actor,src_key))
        for table, key, ttl, current in profiles:
            if PROFILE_RANK[profile] >= PROFILE_RANK[current]:
                db.execute(f'INSERT OR REPLACE INTO {table} VALUES (?,?,?,?,?)', (key,profile,cursor.lastrowid,at,now+ttl))

    def ingest(self, event: dict) -> bool:
        with self.connect() as db:
            result = self.insert(db, event)
        self.publish_control()
        return result

    def events(self, after: int = 0, limit: int = 100, synthetic: bool | None = None):
        with self.connect() as db:
            rows = db.execute("SELECT seq,document FROM events WHERE seq>? AND (? IS NULL OR synthetic=?) ORDER BY seq LIMIT ?",
                              (after, synthetic, synthetic, limit)).fetchall()
        return [{"cursor": row["seq"], "document": json.loads(row["document"])} for row in rows]

    def sessions(self, limit: int = 100, synthetic=None):
        with self.connect() as db:
            rows = db.execute('''SELECT sessions.*,profile_snapshots.profile AS observed_profile,
                                 profile_snapshots.application_status AS application_status
                                 FROM sessions LEFT JOIN profile_snapshots ON profile_snapshots.session_id=sessions.id
                                 WHERE (? IS NULL OR sessions.synthetic=?) ORDER BY sessions.last_seen DESC LIMIT ?''',
                              (synthetic,synthetic,limit)).fetchall()
        result = []
        for row in rows:
            session = dict(row)
            session["synthetic"] = bool(session["synthetic"])
            session['behaviors'] = json.loads(session['behaviors']) or ['unknown']
            session['techniques'] = json.loads(session['techniques'])
            last = datetime.fromisoformat(session['last_seen'].replace('Z','+00:00'))
            session['status'] = 'completed' if session['closed'] else ('stale' if (datetime.now(timezone.utc)-last).total_seconds()>self.stale_seconds else 'active')
            session["dwell_seconds"] = max(0, (datetime.fromisoformat(session["last_seen"].replace("Z", "+00:00")) -
                                               datetime.fromisoformat(session["first_seen"].replace("Z", "+00:00"))).total_seconds())
            result.append(session)
            session['duration_seconds'] = ((datetime.now(timezone.utc)-datetime.fromisoformat(session['first_seen'].replace('Z','+00:00'))).total_seconds()
                                           if session['status']=='active' else session['dwell_seconds'])
        return result

    def mode(self):
        with self.connect() as db:
            return db.execute("SELECT value FROM engine_settings WHERE name='mode'").fetchone()[0]

    def set_mode(self, mode, reset=False):
        if mode not in {'baseline','static','enhanced'}:
            raise ValueError('Unknown engine mode')
        with self.connect() as db:
            db.execute("UPDATE engine_settings SET value=? WHERE name='mode'",(mode,))
            if reset:
                db.execute('DELETE FROM actor_profiles')
                db.execute('DELETE FROM source_profiles')
                db.execute('DELETE FROM issued_honeytokens WHERE synthetic=0')
                db.execute("INSERT OR REPLACE INTO engine_settings VALUES ('reset_at',?)", (str(time.time()),))
        self.publish_control()

    def publish_control(self):
        with PUBLISH_LOCK:
            with self.connect() as db:
                # Cross-process serialization: file publication and DB snapshot share one write lock.
                db.execute('BEGIN IMMEDIATE')
                mode = db.execute("SELECT value FROM engine_settings WHERE name='mode'").fetchone()[0]
                now = time.time()
                actors = {x['actor_key']:dict(profile=x['profile'],decision_id=x['decision_id'],expires=x['expires'])
                          for x in db.execute('SELECT * FROM actor_profiles WHERE expires>?',(now,))}
                sources = {x['source_key']:dict(profile=x['profile'],decision_id=x['decision_id'],expires=x['expires'])
                           for x in db.execute('SELECT * FROM source_profiles WHERE expires>?',(now,))}
                decoy_usernames = {
                    x['decoy_user_key']: dict(profile='high-risk',decision_id=None,expires=x['expires'])
                    for x in db.execute('''SELECT decoy_user_key,MAX(expires) AS expires FROM issued_honeytokens
                                           WHERE synthetic=0 AND expires>? GROUP BY decoy_user_key
                                           ORDER BY MAX(id) DESC LIMIT 2000''', (now,))
                }
                value = json.dumps({'version':1,'mode':mode,'actors':actors,'sources':sources,
                                    'decoy_usernames':decoy_usernames},sort_keys=True)
                self.control.parent.mkdir(parents=True,exist_ok=True)
                if self.control.exists() and self.control.read_text(encoding='utf-8') == value:
                    return
                tmp = self.control.with_suffix(f'.{os.getpid()}.{threading.get_ident()}.tmp')
                tmp.write_text(value,encoding='utf-8')
                os.replace(tmp,self.control)

    def history(self, sid):
        with self.connect() as db:
            return [dict(x) for x in db.execute('SELECT * FROM risk_history WHERE session_id=? ORDER BY id',(sid,))]

    def alerts(self, limit=100, synthetic=None):
        with self.connect() as db:
            return [dict(x) for x in db.execute('SELECT * FROM honeytoken_alerts WHERE (? IS NULL OR synthetic=?) ORDER BY id DESC LIMIT ?',(synthetic,synthetic,limit))]

    def summary(self):
        with self.connect() as db:
            rows = db.execute('SELECT seq,document FROM events WHERE synthetic=0 ORDER BY seq DESC LIMIT 80').fetchall()
            timeline = [{'cursor':x['seq'],'document':json.loads(x['document'])} for x in rows]
            auth = {x[0]:x[1] for x in db.execute("SELECT json_extract(document,'$.event.action'),count(*) FROM events WHERE synthetic=0 GROUP BY 1")}
            total = db.execute('SELECT count(*) FROM events WHERE synthetic=0').fetchone()[0]
        sessions = self.sessions(1000,False)
        latencies=[]
        decisions=[]
        for row in timeline:
            d=row['document']
            latency=(datetime.fromisoformat(d['event']['ingested'].replace('Z','+00:00'))-datetime.fromisoformat(d['@timestamp'].replace('Z','+00:00'))).total_seconds()*1000
            if latency>=0:
                latencies.append(latency)
            if 'decision_ms' in d['warden']:
                decisions.append(d['warden']['decision_ms'])
        def p95(values):
            return round(sorted(values)[max(0,int(len(values)*.95)-1)],3) if values else None
        return {'total_events':total,'authentication_success':auth.get('cowrie.login.success',0),
                'authentication_failure':auth.get('cowrie.login.failed',0),'sessions':sessions,
                'active_sessions':sum(x['status']=='active' for x in sessions),
                'completed_sessions':sum(x['status']=='completed' for x in sessions),
                'stale_sessions':sum(x['status']=='stale' for x in sessions),
                'timeline':timeline,'alerts':self.alerts(50,False),
                'decisions':[x for x in self.decisions(limit=10000) if x['mode']=='live'][-50:][::-1],
                'ingest_latency_p95_ms':p95(latencies),'decision_p95_ms':p95(decisions),
                'latency_samples':len(latencies),'session_window_limit':1000}

    def snapshot(self, sid):
        with self.connect() as db:
            row = db.execute('SELECT * FROM profile_snapshots WHERE session_id=?',(sid,)).fetchone()
            if not row:
                return None
            result = dict(row)
            result.pop('nonce', None)
            return result

    def verify_profile(self, sid, nonce, hashes):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            snap = db.execute('SELECT * FROM profile_snapshots WHERE session_id=?',(sid,)).fetchone()
            if not snap or snap['nonce'] not in {nonce, nonce_digest(nonce)} or snap['application_status'] in {'failed','baseline'}:
                raise ValueError('No matching application snapshot')
            watermarked = (hashes == file_hashes(snap['profile'], nonce)
                           and snap['manifest_hash'] == manifest_hash(snap['profile'], nonce))
            legacy = (hashes == file_hashes(snap['profile'])
                      and snap['manifest_hash'] == manifest_hash(snap['profile']))
            if not (watermarked or legacy):
                raise ValueError('Independent SSH file hashes do not match the requested profile')
            now = datetime.now(timezone.utc).isoformat()
            db.execute("UPDATE profile_snapshots SET application_status='applied',verified_at=? WHERE session_id=?",(now,sid))
            if snap['decision_id']:
                session = db.execute('SELECT actor_key,source_ip FROM sessions WHERE id=?', (sid,)).fetchone()
                actor = session['actor_key'] if session else None
                src_key = source_key(session['source_ip']) if session and session['source_ip'] else None
                db.execute("""UPDATE decisions
                              SET application_status='applied',applied_session_id=?,verified_at=?,
                                  verification_method='independent_ssh_file_hashes'
                              WHERE id=? AND profile=? AND application_status!='applied' AND mode='live'
                              AND (applied_session_id=? OR actor_key=? OR source_key=?)""",
                           (sid,now,snap['decision_id'],snap['profile'],sid,actor,src_key))
        return self.snapshot(sid)

    def decisions(self, after: int = 0, limit: int = 100):
        with self.connect() as db:
            return [dict(x) for x in db.execute("SELECT * FROM decisions WHERE id>? ORDER BY id LIMIT ?", (after, limit))]

    def metrics(self):
        with self.connect() as db:
            counters = {x["name"]: x["value"] for x in db.execute("SELECT * FROM counters")}
            counters["live_events"] = db.execute("SELECT count(*) FROM events WHERE synthetic=0").fetchone()[0]
            counters["synthetic_events"] = db.execute("SELECT count(*) FROM events WHERE synthetic=1").fetchone()[0]
        return counters

    def issue_token(self):
        token = "warden-demo-" + secrets.token_hex(16)
        with self.connect() as db:
            db.execute("INSERT INTO tokens VALUES (?,?)", (token, datetime.now(timezone.utc).isoformat()))
        return token

    def has_token(self, token: str):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM tokens WHERE id=?", (token,)).fetchone() is not None
