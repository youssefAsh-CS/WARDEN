import os, re, json, uuid, asyncio, datetime
from collections import defaultdict
from fastapi import FastAPI, Header, HTTPException, Body
from fastapi.responses import HTMLResponse
from main import analyze, save_decision, BASE

app = FastAPI(title="WARDEN")
TOKEN = os.getenv("WARDEN_TOKEN", "change-me")
WINDOW = int(os.getenv("WARDEN_WINDOW", "30"))   # seconds to group alerts
MAX_EVIDENCE = 20
LOG_CHARS = 300
STORE = os.path.join(BASE, "incidents.json")

buffers = defaultdict(list)
INCIDENTS = {}

# ---------- persistence (survives restarts) ----------
def load_store():
    if os.path.exists(STORE):
        try:
            with open(STORE, encoding="utf-8") as f:
                INCIDENTS.update(json.load(f))
        except json.JSONDecodeError:
            pass

def save_store():
    with open(STORE, "w", encoding="utf-8") as f:
        json.dump(INCIDENTS, f, indent=2, ensure_ascii=False)

load_store()

# ---------- Alert Gate ----------
SECRET_RE = re.compile(r"(password|passwd|token|secret|api[_-]?key)\s*[=:]\s*\S+", re.I)

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

def clean_log(text: str) -> str:
    text = CONTROL_RE.sub(" ", str(text or ""))        # no line breaks of any kind
    text = SECRET_RE.sub(lambda m: m.group(1) + "=[REDACTED]", text)
    return text[:LOG_CHARS]

def clean_token(value, default="-") -> str:
    """Structured fields (ip, user, agent, rule id) become one safe token."""
    s = re.sub(r"[^\w.\-:@/]", "_", str(value if value not in (None, "") else default))
    return s[:64]

def build_evidence(alerts):
    groups = {}
    for a in alerts:
        d, r = a.get("data", {}) or {}, a.get("rule", {}) or {}
        user = clean_token(d.get("dstuser") or d.get("srcuser"))
        key = (clean_token(r.get("id"), "?"), clean_token(d.get("srcip")), user)
        if key not in groups:
            groups[key] = {"count": 0, "desc": clean_log(r.get("description", "")),
                           "level": clean_token(r.get("level"), "?"),
                           "agent": clean_token((a.get("agent", {}) or {}).get("name"), "?"),
                           "log": clean_log(a.get("full_log"))}
        groups[key]["count"] += 1
    lines = []
    for i, (key, g) in enumerate(list(groups.items())[:MAX_EVIDENCE], 1):
        lines.append(f"E{i}: [rule {key[0]} L{g['level']}] {g['desc']} | agent={g['agent']} "
                     f"srcip={key[1]} user={key[2]} | {g['log']} (x{g['count']})")
    return "\n".join(lines)

async def flush(key):
    await asyncio.sleep(WINDOW)
    alerts = buffers.pop(key, [])
    if not alerts:
        return
    evidence = build_evidence(alerts)
    iid = uuid.uuid4().hex[:8]
    try:
        result, proposal = await asyncio.to_thread(analyze, evidence)
        error = None
    except Exception as e:                      # LLM down, bad key, timeout...
        result, proposal, error = None, None, f"{type(e).__name__}: {e}"
    INCIDENTS[iid] = {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "evidence": evidence,
        "result": result.model_dump() if result else None,
        "proposal": proposal,
        "error": error,
        "status": "pending" if proposal else "needs_manual_review",
    }
    save_store()
    print(f"Incident {iid}: {INCIDENTS[iid]['status']}" + (f" ({error})" if error else ""))

# ---------- endpoints ----------
@app.post("/alert")
async def alert(a: dict, x_warden_token: str = Header(None)):
    if x_warden_token != TOKEN:
        raise HTTPException(401, "bad token")
    key = ((a.get("agent", {}) or {}).get("name"), (a.get("data", {}) or {}).get("srcip"))
    is_new = key not in buffers
    buffers[key].append(a)
    if is_new:
        asyncio.create_task(flush(key))
    return {"queued": True}

def view(with_status: bool):
    out = {}
    for k, v in INCIDENTS.items():
        item = {"time": v.get("time"),
                "priority": (v["result"] or {}).get("priority"),
                "techniques": (v["result"] or {}).get("attack_techniques"),
                "summary": (v["result"] or {}).get("summary"),
                "evidence": v["evidence"].splitlines()}
        if v["proposal"]:
            # hide fields that only repeat what is already shown above
            item["proposal"] = {a: b for a, b in v["proposal"].items()
                                if a not in ("evidence_ids", "status")}
        else:
            item["proposal"] = None
        if v.get("error"):                  # only shown when something went wrong
            item["error"] = v["error"]
        if with_status:                     # the dashboard needs it for the buttons
            item["status"] = v["status"]
        if v.get("reviewer"):               # who stamped it, and when
            item["reviewer"] = v["reviewer"]
            item["decided_at"] = v.get("decided_at")
        out[k] = item
    return out

@app.get("/incidents")
def incidents():
    return view(False)

@app.get("/ui-data", include_in_schema=False)
def ui_data():
    return view(True)

@app.post("/incidents/{iid}/{choice}")
def decide(iid: str, choice: str, body: dict | None = Body(None)):
    inc = INCIDENTS.get(iid)
    if not inc or not inc["proposal"] or choice not in ("approve", "reject"):
        raise HTTPException(404, "not found or invalid choice")
    if inc["status"] != "pending":
        raise HTTPException(409, f"already {inc['status']}")
    reviewer = " ".join(str((body or {}).get("reviewer") or "").split())[:60] or None
    inc["status"] = "approved" if choice == "approve" else "rejected"
    inc["proposal"]["status"] = inc["status"]
    inc["reviewer"] = reviewer
    inc["decided_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    save_decision(inc["evidence"], inc["result"], inc["proposal"], reviewer)
    save_store()
    return {"status": inc["status"]}

# ---------- dashboard (dashboard.html next to this file) ----------
@app.get("/", response_class=HTMLResponse)
def home():
    with open(os.path.join(BASE, "dashboard.html"), encoding="utf-8") as f:
        return f.read()
