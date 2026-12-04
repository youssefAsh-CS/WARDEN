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
from .behavior import REGISTERED_TOKENS, file_hashes, manifest_hash
from .risk import apply as apply_risk, load_rules, level

PUBLISH_LOCK = threading.Lock()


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
                CREATE TABLE IF NOT EXISTS honeytoken_alerts (
                  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, event_id TEXT NOT NULL,
                  timestamp TEXT NOT NULL, token_id TEXT NOT NULL, interaction TEXT NOT NULL,
                  severity TEXT NOT NULL, risk_score INTEGER NOT NULL, explanation TEXT NOT NULL,
                  synthetic INTEGER NOT NULL, UNIQUE(event_id,token_id,interaction));
                CREATE TABLE IF NOT EXISTS actor_profiles (
                  actor_key TEXT PRIMARY KEY, profile TEXT NOT NULL, decision_id INTEGER NOT NULL,
                  timestamp TEXT NOT NULL, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS profile_snapshots (
                  session_id TEXT PRIMARY KEY, profile TEXT NOT NULL, decision_id INTEGER,
                  nonce TEXT NOT NULL, manifest_hash TEXT NOT NULL, application_status TEXT NOT NULL,
                  timestamp TEXT NOT NULL, verified_at TEXT);
                CREATE TABLE IF NOT EXISTS session_adaptations (
                  id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, event_id TEXT UNIQUE NOT NULL,
                  timestamp TEXT NOT NULL, profile TEXT NOT NULL, token_id TEXT NOT NULL, path TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS adaptations_session ON session_adaptations(session_id,id);
                CREATE TABLE IF NOT EXISTS engine_settings (name TEXT PRIMARY KEY,value TEXT NOT NULL);
                INSERT OR IGNORE INTO engine_settings VALUES ('mode','enhanced');
                INSERT OR IGNORE INTO engine_settings VALUES ('live_adaptation','1');
            """)
            db.execute('BEGIN IMMEDIATE')
            columns = {
                'sessions': {'risk_score':'INTEGER NOT NULL DEFAULT 0', 'risk_level':"TEXT NOT NULL DEFAULT 'LOW'",
                             'behaviors':"TEXT NOT NULL DEFAULT '[]'", 'techniques':"TEXT NOT NULL DEFAULT '[]'",
                             'actor_key':'TEXT', 'source_ip':'TEXT', 'desired_profile':"TEXT NOT NULL DEFAULT 'standard'",
                             'live_session_key':'TEXT'},
                'decisions': {'application_status':"TEXT NOT NULL DEFAULT 'simulated'", 'timestamp':'TEXT',
                              'actor_key':'TEXT', 'applied_session_id':'TEXT', 'verified_at':'TEXT',
                              'verification_method':'TEXT'},
            }
            for table, additions in columns.items():
                existing = {x['name'] for x in db.execute(f'PRAGMA table_info({table})')}
                for name, declaration in additions.items():
                    if name not in existing:
                        db.execute(f'ALTER TABLE {table} ADD COLUMN {name} {declaration}')
            db.execute('''CREATE INDEX IF NOT EXISTS live_sessions_by_time ON sessions(last_seen)
                          WHERE synthetic=0 AND closed=0 AND live_session_key IS NOT NULL
                          AND desired_profile IN ('enhanced','high-risk')''')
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

    def insert(self, db, event: dict) -> bool:
        started = time.perf_counter_ns()
        # The container join key is internal; public telemetry keeps the keyed pseudonym.
        event = {**event, 'warden': dict(event['warden'])}
        live_session_key = event['warden'].pop('live_session_key', None)
        sid = event["warden"].get("session_id")
        inserted = db.execute("INSERT OR IGNORE INTO events(id,session_id,synthetic,document) VALUES (?,?,?,?)",
                              (event["event"]["id"], sid, int(event["warden"]["synthetic"]), json.dumps(event))).rowcount
        self.count(db, "accepted" if inserted else "duplicates")
        if not inserted or not sid:
            return bool(inserted)
        at = event["@timestamp"]
        action = event["event"]["action"]
        db.execute("""INSERT INTO sessions(id,synthetic,first_seen,last_seen,closed,event_count,login_failures,commands,live_session_key)
                      VALUES (?,?,?,?,?,1,?,?,?) ON CONFLICT(id) DO UPDATE SET
                      first_seen=min(first_seen,excluded.first_seen), last_seen=max(last_seen,excluded.last_seen),
                      closed=max(closed,excluded.closed), event_count=event_count+1,
                      login_failures=login_failures+excluded.login_failures, commands=commands+excluded.commands,
                      live_session_key=coalesce(sessions.live_session_key,excluded.live_session_key)""",
                   (sid, int(event["warden"]["synthetic"]), at, at, int(action == "cowrie.session.closed"),
                    int(action == "cowrie.login.failed"), int(action == "cowrie.command.input"),
                    live_session_key if not event['warden']['synthetic'] else None))
        session = dict(db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone())
        before_score = session['risk_score']
        actor = event['warden'].get('actor_key') or session['actor_key']
        source = event.get('source', {}).get('ip') or session['source_ip']
        mode = db.execute("SELECT value FROM engine_settings WHERE name='mode'").fetchone()[0]
        if mode == 'enhanced':
            score, labels, techniques, explanation = apply_risk(db, sid, event, session, self.rules)
        else:
            score, labels, techniques, explanation = before_score, json.loads(session['behaviors']), json.loads(session['techniques']), 'Baseline mode: scoring and adaptation disabled'
        session.update(risk_score=score, labels=labels)
        profile, reason = choose(session, event)
        synthetic = event['warden']['synthetic']
        db.execute('''UPDATE sessions SET risk_score=?,risk_level=?,behaviors=?,techniques=?,actor_key=?,source_ip=?,
                      desired_profile=?,profile=? WHERE id=?''',
                   (score, level(score), json.dumps(labels), json.dumps(techniques), actor, source, profile, profile, sid))
        if action in {'cowrie.login.failed','cowrie.command.input','warden.honeytoken.read','warden.honeytoken.access'}:
            db.execute('INSERT INTO risk_history(session_id,event_id,timestamp,before_score,score,delta,explanation,decision_ms) VALUES (?,?,?,?,?,?,?,?)',
                       (sid,event['event']['id'],at,before_score,score,score-before_score,explanation,(time.perf_counter_ns()-started)/1e6))
        previous = db.execute('SELECT * FROM actor_profiles WHERE actor_key=? AND expires>?',(actor,time.time())).fetchone() if actor else None
        rank = {'standard':0,'enhanced':1,'high-risk':2}
        fresh = (datetime.now(timezone.utc)-datetime.fromisoformat(at.replace('Z','+00:00'))).total_seconds() < 3600
        should_request = (profile != 'standard' and mode == 'enhanced' and fresh and
                          (synthetic or actor) and (synthetic or not previous or rank[profile] > rank[previous['profile']]))
        already = db.execute('SELECT 1 FROM decisions WHERE session_id=? AND profile=? AND mode=?',
                             (sid,profile,'simulated' if synthetic else 'live')).fetchone()
        if should_request and not already:
            status = 'simulated' if synthetic else 'recommended'
            cursor = db.execute('''INSERT INTO decisions(session_id,event_id,previous,profile,reason,mode,application_status,timestamp,actor_key)
                                   VALUES (?,?,?,?,?,?,?,?,?)''',
                                (sid,event['event']['id'],previous['profile'] if previous else 'standard',profile,reason,
                                 'simulated' if synthetic else 'live',status,at,actor))
            if not synthetic:
                db.execute('INSERT OR REPLACE INTO actor_profiles VALUES (?,?,?,?,?)', (actor,profile,cursor.lastrowid,at,time.time()+3600))
        attempts = list(event['warden'].get('honeytoken_attempts', [])) if mode == 'enhanced' else []
        if action == 'warden.honeytoken.read':
            attempts = [event['warden']['honeytoken_id']]
        for token in attempts:
            interaction = 'read_confirmed' if action == 'warden.honeytoken.read' else 'attempted_access'
            reason_text = ('Virtual filesystem returned registered decoy bytes; does not prove human comprehension' if interaction == 'read_confirmed'
                           else 'Input references a registered decoy; successful access is not established')
            db.execute('''INSERT OR IGNORE INTO honeytoken_alerts(session_id,event_id,timestamp,token_id,interaction,severity,risk_score,explanation,synthetic)
                          VALUES (?,?,?,?,?,?,?,?,?)''',
                       (sid,event['event']['id'],at,token,interaction,REGISTERED_TOKENS[token]['severity'],score,reason_text,int(synthetic)))
        if action == 'warden.session.adapted' and not synthetic:
            w = event['warden']
            db.execute('''INSERT INTO session_adaptations(session_id,event_id,timestamp,profile,token_id,path)
                          VALUES (?,?,?,?,?,?)''',
                       (sid,event['event']['id'],at,w['profile'],w['honeytoken_id'],w['decoy_path']))
        if action == 'warden.profile.snapshot' and not synthetic:
            w = event['warden']
            inserted_snapshot = db.execute(
                'INSERT OR IGNORE INTO profile_snapshots VALUES (?,?,?,?,?,?,?,NULL)',
                (sid, w['profile'], w['decision_id'], w['nonce'], w['manifest_hash'], w['application_status'], at)
            ).rowcount
            if inserted_snapshot and w['decision_id']:
                db.execute("UPDATE decisions SET application_status=?,applied_session_id=? WHERE id=? AND actor_key=? AND profile=? AND application_status!='applied'",
                           (w['application_status'],sid,w['decision_id'],actor,w['profile']))
        event['warden'].update(risk_score=score,risk_level=level(score),behaviors=labels or ['unknown'],
                               techniques=techniques,engine_mode=mode,decision_ms=(time.perf_counter_ns()-started)/1e6)
        db.execute('UPDATE events SET document=? WHERE id=?',(json.dumps(event),event['event']['id']))
        return True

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
            session.pop('live_session_key')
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

    @staticmethod
    def _engine_state(db):
        settings = dict(db.execute("SELECT name,value FROM engine_settings"))
        mode = settings['mode']
        return {'mode': mode, 'live_adaptation': mode == 'enhanced' and settings['live_adaptation'] == '1'}

    def engine_state(self):
        with self.connect() as db:
            return self._engine_state(db)

    def live_adaptation(self):
        return self.engine_state()['live_adaptation']

    def set_mode(self, mode=None, reset=False, live_adaptation=None):
        if mode is not None and mode not in {'baseline','enhanced'}:
            raise ValueError('Unknown engine mode')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current_mode = db.execute("SELECT value FROM engine_settings WHERE name='mode'").fetchone()[0]
            effective_mode = current_mode if mode is None else mode
            if mode is not None:
                db.execute("UPDATE engine_settings SET value=? WHERE name='mode'",(mode,))
            if live_adaptation is not None and (mode is not None or effective_mode == 'enhanced'):
                db.execute("UPDATE engine_settings SET value=? WHERE name='live_adaptation'",
                           ('1' if live_adaptation else '0',))
            if reset:
                db.execute('DELETE FROM actor_profiles')
        self.publish_control()

    def publish_control(self):
        with PUBLISH_LOCK:
            with self.connect() as db:
                # Cross-process serialization: file publication and DB snapshot share one write lock.
                db.execute('BEGIN IMMEDIATE')
                state = self._engine_state(db)
                now = time.time()
                actors = {x['actor_key']:dict(profile=x['profile'],decision_id=x['decision_id'],expires=x['expires'])
                          for x in db.execute('SELECT * FROM actor_profiles WHERE expires>? ORDER BY expires DESC LIMIT 512',(now,))}
                sessions = {}
                if state['live_adaptation']:
                    cutoff = datetime.fromtimestamp(now - self.stale_seconds, timezone.utc)
                    rows = db.execute('''SELECT live_session_key,desired_profile,last_seen FROM sessions
                                         WHERE synthetic=0 AND closed=0 AND live_session_key IS NOT NULL
                                         AND desired_profile IN ('enhanced','high-risk') AND last_seen>?
                                         ORDER BY last_seen DESC LIMIT 512''',
                                      (cutoff.isoformat(timespec='microseconds').replace('+00:00','Z'),))
                    for row in rows:
                        last_seen = datetime.fromisoformat(row['last_seen'].replace('Z','+00:00')).timestamp()
                        sessions[row['live_session_key']] = dict(profile=row['desired_profile'],
                                                                 expires=last_seen + self.stale_seconds)
                value = json.dumps({'version':1,**state,'actors':actors,'sessions':sessions},sort_keys=True).encode('utf-8')
                self.control.parent.mkdir(parents=True,exist_ok=True)
                try:
                    if self.control.read_bytes() == value:
                        return
                except FileNotFoundError:
                    pass
                tmp = self.control.with_suffix(f'.{os.getpid()}.{threading.get_ident()}.tmp')
                tmp.write_bytes(value)
                os.replace(tmp,self.control)

    def history(self, sid):
        with self.connect() as db:
            return [dict(x) for x in db.execute('SELECT * FROM risk_history WHERE session_id=? ORDER BY id',(sid,))]

    def alerts(self, limit=100, synthetic=None):
        with self.connect() as db:
            return [dict(x) for x in db.execute('SELECT * FROM honeytoken_alerts WHERE (? IS NULL OR synthetic=?) ORDER BY id DESC LIMIT ?',(synthetic,synthetic,limit))]

    def adaptations(self, sid=None, limit=50):
        with self.connect() as db:
            if sid is not None:
                return [dict(x) for x in db.execute('SELECT * FROM session_adaptations WHERE session_id=? ORDER BY id', (sid,))]
            return [dict(x) for x in db.execute('SELECT * FROM session_adaptations ORDER BY id DESC LIMIT ?', (limit,))]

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
                'live_adaptations':self.adaptations(),
                'decisions':[x for x in self.decisions(limit=10000) if x['mode']=='live'][-50:][::-1],
                'ingest_latency_p95_ms':p95(latencies),'decision_p95_ms':p95(decisions),
                'latency_samples':len(latencies),'session_window_limit':1000}

    def snapshot(self, sid):
        with self.connect() as db:
            row = db.execute('SELECT * FROM profile_snapshots WHERE session_id=?',(sid,)).fetchone()
            return dict(row) if row else None

    def verify_profile(self, sid, nonce, hashes):
        with self.connect() as db:
            snap = db.execute('SELECT * FROM profile_snapshots WHERE session_id=?',(sid,)).fetchone()
            if not snap or snap['nonce'] != nonce or snap['application_status'] in {'failed','baseline'}:
                raise ValueError('No matching application snapshot')
            if hashes != file_hashes(snap['profile']) or snap['manifest_hash'] != manifest_hash(snap['profile']):
                raise ValueError('Independent SSH file hashes do not match the requested profile')
            now = datetime.now(timezone.utc).isoformat()
            db.execute("UPDATE profile_snapshots SET application_status='applied',verified_at=? WHERE session_id=?",(now,sid))
            if snap['decision_id']:
                db.execute("UPDATE decisions SET application_status='applied',verified_at=?,verification_method='independent_ssh_file_hashes' WHERE id=? AND applied_session_id=?",
                           (now,snap['decision_id'],sid))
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
