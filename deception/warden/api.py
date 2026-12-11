import asyncio
import json
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .collector import Collector
from .controller import PROFILES
from .normalize import MAX_LINE, normalize
from .settings import Settings
from .storage import Store
from .operational import Operational
from .settings import ROOT, api_port
from .behavior import LIVE_DECOYS, REGISTERED_TOKENS, live_decoy_paths


def create_app(settings: Settings | None = None):
    settings = settings or Settings.local()
    store = Store(settings.db)
    key, privacy_key = settings.api_key, settings.privacy_key
    collector = Collector(store, settings.logs, privacy_key)
    operational = Operational()

    @asynccontextmanager
    async def lifespan(app):
        stop = threading.Event()
        thread = threading.Thread(target=collector.run, args=(stop, settings.poll_seconds), daemon=True)
        thread.start()
        monitor = threading.Thread(target=operational.run,args=(stop,),daemon=True)
        monitor.start()
        yield
        stop.set()
        await asyncio.to_thread(thread.join, 5)
        await asyncio.to_thread(monitor.join, 9)

    app = FastAPI(title="WARDEN Adaptive Deception Engine", version="0.2.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store, app.state.collector = store, collector

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, error):
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        if request.headers.get('content-length','').isdigit() and int(request.headers['content-length'])>MAX_LINE:
            return JSONResponse({'detail':'Request too large'},status_code=413)
        # Reject DNS rebinding/browser cross-origin access, even with a permissive Host.
        host = request.headers.get("host", "").split(":")[0]
        if host not in {"127.0.0.1", "localhost", "testserver"}:
            return JSONResponse({"detail": "Local host required"}, status_code=403)
        if request.headers.get("origin") not in {None, f"http://127.0.0.1:{api_port()}", f"http://localhost:{api_port()}"}:
            return JSONResponse({"detail": "Origin rejected"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        return response

    def authorize(x_warden_key: Annotated[str | None, Header()] = None):
        if x_warden_key is None or not secrets.compare_digest(x_warden_key, key):
            raise HTTPException(401, "Local API key required")

    auth = [Depends(authorize)]

    @app.get("/health")
    def health():
        state = store.engine_state()
        return {"status": "degraded" if collector.last_error else "ok",
                "collector_error": collector.last_error, "cowrie_log_present": settings.logs.joinpath("cowrie.json").is_file(),
                "controller_mode": "adaptive", "engine_mode": state['mode'], "live_adaptation": state['live_adaptation'],
                "operational": operational.value, "metrics": store.metrics()}

    app.mount('/static',StaticFiles(directory=ROOT/'warden/static'),name='static')

    @app.get('/')
    def dashboard():
        return FileResponse(ROOT/'warden/static/index.html')

    @app.get('/dashboard/data',dependencies=auth)
    def dashboard_data():
        return {**store.summary(), **store.engine_state(), 'operational': operational.value,
                'collector_error': collector.last_error, 'profiles': PROFILES}

    @app.get('/sessions/{sid}',dependencies=auth)
    def session_detail(sid:str):
        session=next((x for x in store.sessions(10000) if x['id']==sid),None)
        if not session:
            raise HTTPException(404,'Unknown session')
        return {'session':session,'risk_history':store.history(sid),
                'profile_snapshot':store.snapshot(sid),
                'live_adaptations':store.adaptations(sid),
                'alerts':[x for x in store.alerts(1000) if x['session_id']==sid]}

    @app.get('/honeytokens/catalog',dependencies=auth)
    def token_catalog():
        catalog = {}
        for k, v in REGISTERED_TOKENS.items():
            item = {'path': v['path'], 'severity': v['severity'], 'synthetic': True}
            if k in LIVE_DECOYS:
                item['paths'] = live_decoy_paths(v)
                if v.get('fallback_path'):
                    item['fallback_path'] = v['fallback_path']
            catalog[k] = item
        return catalog

    @app.get('/alerts',dependencies=auth)
    def honeytoken_alerts(limit:int=Query(100,ge=1,le=1000)):
        return store.alerts(limit)

    class EngineMode(BaseModel):
        model_config = ConfigDict(extra="forbid")
        mode:Literal['baseline','static','enhanced'] | None=None
        reset_recommendations:bool=False
        live_adaptation:bool | None=None

    @app.post('/engine/mode',dependencies=auth)
    def engine_mode(body:EngineMode):
        if body.mode is None and body.live_adaptation is None and not body.reset_recommendations:
            raise HTTPException(422,'At least one engine setting is required')
        store.set_mode(body.mode,body.reset_recommendations,body.live_adaptation)
        return {**store.engine_state(),'active_sessions_changed':False}

    class ProfileProof(BaseModel):
        session_id:str=Field(pattern=r'^[0-9a-f]{64}$')
        nonce:str=Field(pattern=r'^[0-9a-f]{32}$')
        hashes:dict[str,str]=Field(max_length=16)

    @app.post('/profiles/verify',dependencies=auth)
    def verify_profile(body:ProfileProof):
        try:
            return store.verify_profile(body.session_id,body.nonce,body.hashes)
        except ValueError:
            raise HTTPException(422,'SSH proof did not match an observed profile snapshot') from None

    @app.get("/events", dependencies=auth)
    def events(after: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000), synthetic: bool | None = None):
        return store.events(after, limit, synthetic)

    @app.get("/sessions", dependencies=auth)
    def sessions(limit: int = Query(100, ge=1, le=1000)):
        return store.sessions(limit)

    @app.get("/decisions", dependencies=auth)
    def decisions(after: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
        return store.decisions(after, limit)

    @app.get("/profiles", dependencies=auth)
    def profiles():
        return {"mode": "adaptive", "profiles": PROFILES,
                "live_adaptation": store.live_adaptation(),
                "application": 'Future-session persona snapshots require independent SSH file-hash verification.'}

    @app.get("/export", dependencies=auth)
    def export(after: int = Query(0, ge=0), limit: int = Query(1000, ge=1, le=10000), synthetic: bool | None = None):
        page = store.events(after, limit, synthetic)
        cursor = page[-1]["cursor"] if page else after
        return StreamingResponse((json.dumps(row["document"]) + "\n" for row in page),
                                 media_type="application/x-ndjson", headers={"X-Next-Cursor": str(cursor)})

    @app.post("/lab/events", dependencies=auth)
    async def lab_event(request: Request):
        # Stream with a hard bound; don't buffer arbitrary request bodies or echo invalid input.
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_LINE:
                raise HTTPException(413, "Event too large")
        try:
            raw = json.loads(body)
            if not isinstance(raw, dict) or str(raw.get("eventid", "")).startswith("warden."):
                raise ValueError("Invalid event")
            event = normalize(raw, privacy_key, synthetic=True)
        except (ValueError, ValidationError, UnicodeError, RecursionError):
            raise HTTPException(422, "Invalid Cowrie event") from None
        return {"accepted": store.ingest(event), "id": event["event"]["id"],
                "session_id": event["warden"].get("session_id"), "synthetic": True}

    @app.post("/honeytokens", dependencies=auth)
    def issue_token():
        token = store.issue_token()
        return {"token": token, "synthetic": True,
                "lure": {"kind": "synthetic-file", "path": "/opt/lab/credentials-demo.txt",
                         "contents": f"DEMO ONLY - no real credentials\naccess_token={token}\n"}}

    class TokenAccess(BaseModel):
        model_config = ConfigDict(extra="forbid")
        token: str = Field(pattern=r"^warden-demo-[0-9a-f]{32}$")
        session: str = Field(default="honeytoken-demo", min_length=1, max_length=128)

    @app.post("/honeytokens/access", dependencies=auth)
    def access_token(body: TokenAccess):
        if not store.has_token(body.token):
            raise HTTPException(404, "Unknown synthetic token")
        raw = {"eventid": "warden.honeytoken.access", "timestamp": datetime.now(timezone.utc).isoformat(),
               "session": body.session, "src_ip": "127.0.0.1"}
        event = normalize(raw, privacy_key, synthetic=True)
        event["warden"]["honeytoken_id"] = body.token
        store.ingest(event)
        return {"alert": True, "synthetic": True, "id": event["event"]["id"]}

    return app


app = create_app()
