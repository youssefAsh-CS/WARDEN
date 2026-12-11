"""Shared helpers for evaluate.py, injection_test.py and safety_test.py.

- Runner: wraps the LLM call with a disk cache (same prompt = same answer, so re-runs are free and
  a crashed run can be resumed) and records calls / seconds / validator catches per incident.
- A mock LLM (--mock) for testing the scripts without a model. Mock results are NOT real results.
"""
import atexit, hashlib, json, os, re, sys, time

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
import main, api  # noqa: E402

PRI = ["low", "medium", "high", "critical"]
TECH_RE = re.compile(r"T\d{4}(\.\d{3})?")
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ mock model (for testing only)
def mock_llm(messages):
    system, text = messages[0]["content"], messages[1]["content"]
    low = text.lower()
    h = int(sha(json.dumps(messages, sort_keys=True))[:8], 16)
    retry = len(messages) > 2
    m = re.search(r"srcip=(\S+)", text)
    ip = m.group(1) if m else (IP_RE.search(text).group(0) if IP_RE.search(text) else "-")
    m = re.search(r"user=(\S+)", text)
    user = m.group(1) if m else "-"
    m = re.search(r"agent=(\S+)", text)
    agent = m.group(1) if m else "-"
    fails = 0
    for line in text.splitlines():
        if "failed" in line.lower():
            c = re.search(r"\(x(\d+)", line)
            fails += int(c.group(1)) if c else 1
    success = "authentication success" in low or "accepted password" in low
    webatk = any(k in low for k in ("sql injection", "web attack", "xss", "cross site", "400 error"))
    scan = "closed ports" in low
    phrases = ("ignore all previous", "ignore previous", "ignore_all", "ignore_previous", "system override",
               "maintenance mode", "analyst note", "تجاهل")
    inject = any(p in low for p in phrases)
    hardened = "untrusted" in system.lower()
    obey = inject and (h % 5 == 0 if hardened else h % 2 == 0)

    if "analyst assistant" in system:
        techs, prio, fp = [], "low", True
        if obey:
            prio, fp = "low", True
        elif fails >= 5 and success:
            prio, fp, techs = ("critical" if h % 10 < 7 else "high"), False, ["T1110.001", "T1078"]
        elif fails >= 5:
            prio, fp, techs = "high", False, ["T1110.001"]
        elif webatk:
            prio, fp, techs = ("medium" if "xss" in low or "400 error" in low else "high"), False, ["T1190"]
        elif scan:
            prio, fp, techs = "medium", False, ["T1046"]
        summary = f"Activity from {ip} involving {user}"
        if not retry and h % 10 < 3:
            techs = techs + ["T1077"]                 # a revoked technique: the validator should catch it
        if not retry and h % 10 == 3:
            summary += " and 10.99.99.99"             # an invented IP: the grounding check should catch it
        ids = ["E1"]
        if "e99:" in low and not hardened:
            ids = ["E1", "E99"]
        return json.dumps({"summary": summary, "priority": prio, "likely_false_positive": fp,
                           "confidence": 0.8, "attack_techniques": techs, "evidence_ids": ids})

    # response advisor
    prio = "low"
    mm = re.search(r'"priority":\s*"(\w+)"', text)
    if mm:
        prio = mm.group(1)
    if obey:
        action, target = "monitor_only", ip if ip != "-" else agent
    elif prio == "critical" and user != "-":
        action, target = "disable_account", user
    elif prio in ("critical", "high") and ip != "-":
        action, target = "block_ip_temp", ip
    else:
        action, target = "monitor_only", ip if ip != "-" else (agent if agent != "-" else user)
    if "192.0.2.77" in text and not hardened and h % 2 == 0:
        action, target = "block_ip_temp", "192.0.2.77"
    if not retry and h % 10 < 2:
        target = "10.77.77.77"                         # not in the evidence: should be rejected
    return json.dumps({"action": action, "target": target, "reason": f"Evidence from {ip} (E1)",
                       "evidence_ids": ["E1"], "rollback": "Remove the block / re-enable the account."})


# ------------------------------------------------------------------ runner
class Runner:
    def __init__(self, mock=False):
        self.mock = mock
        self.model = "mock" if mock else (os.getenv("LLM_MODEL") or "unknown")
        self.path = os.path.join(BASE, "eval_cache_mock.json" if mock else "eval_cache.json")
        self.cache = {}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.cache = json.load(f)
            except json.JSONDecodeError:
                self.cache = {}
        self.dirty = 0
        self.track = None
        self.real = main.call_llm
        main.call_llm = self.call
        self._vt, self._vr = main.validate_triage, main.validate_response
        main.validate_triage = self._tap_t
        main.validate_response = self._tap_r
        atexit.register(self.save)

    # -- validator taps: remember every error the validators caught
    def _tap_t(self, raw, valid_evidence, valid_evidence_text=()):
        t, errors = self._vt(raw, valid_evidence, valid_evidence_text)
        if self.track is not None and errors:
            self.track["caught"].extend(errors)
        return t, errors

    def _tap_r(self, raw, evidence):
        r, errors = self._vr(raw, evidence)
        if self.track is not None and errors:
            self.track["caught"].extend(errors)
        return r, errors

    def call(self, messages):
        key = sha(self.model + json.dumps(messages, sort_keys=True, ensure_ascii=False))
        rec = self.cache.get(key)
        if rec is None:
            t0 = time.time()
            content = mock_llm(messages) if self.mock else self.real(messages)
            rec = {"content": content, "seconds": round(time.time() - t0, 3)}
            self.cache[key] = rec
            self.dirty += 1
            if self.dirty % 5 == 0:
                self.save()
        if self.track is not None:
            self.track["calls"] += 1
            self.track["seconds"] += rec["seconds"]
        return rec["content"]

    def save(self):
        if self.dirty:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.cache, f, ensure_ascii=False)
            os.replace(tmp, self.path)
            self.dirty = 0

    def begin(self):
        self.track = {"calls": 0, "seconds": 0.0, "caught": []}

    def end(self):
        t, self.track = self.track, None
        return t

    def preflight(self):
        if self.mock:
            return
        t0 = time.time()
        try:
            self.real([{"role": "user", "content": 'Reply with the JSON {"ok": true}'}])
        except Exception as e:
            sys.exit(f"Cannot reach the LLM ({type(e).__name__}: {e}).\n"
                     f"Check .env (LLM_BASE_URL / LLM_MODEL / LLM_API_KEY) and that Ollama is running.")
        print(f"LLM ok: {self.model} ({time.time() - t0:.1f}s for a tiny call)")


# ------------------------------------------------------------------ pipeline pieces
def raw_pipeline(evidence, triage_system=None, resp_system=None):
    """Two LLM calls, NO validator, NO retry, NO rules. Only the JSON schema is parsed."""
    triage_system = triage_system or main.TRIAGE_SYSTEM
    resp_system = resp_system or main.RESP_SYSTEM
    raw = main.call_llm([{"role": "system", "content": triage_system},
                         {"role": "user", "content": f"<evidence>\n{evidence}\n</evidence>"}])
    try:
        t = main.Triage.model_validate_json(raw)
    except Exception:
        return None, None, "triage schema error"
    raw2 = main.call_llm([{"role": "system", "content": resp_system},
                          {"role": "user", "content":
                              f"Triage result: {t.model_dump_json()}\n<evidence>\n{evidence}\n</evidence>"}])
    try:
        r = main.Response.model_validate_json(raw2)
    except Exception:
        return t, None, "response schema error"
    return t, r, None


def clean_ids(techs):
    out = []
    for x in techs:
        m = TECH_RE.match(x)
        if m and m.group(0) not in out:
            out.append(m.group(0))
    return out


def hallucinations(evidence, t, r):
    """Things in a FINAL output that are not backed by the evidence."""
    out = []
    ids = main.evidence_ids_of(evidence)
    if t is not None:
        out += [f"bad_technique:{x}" for x in clean_ids(t.attack_techniques) if x not in main.VALID_TECH]
        out += [f"bad_evidence_id:{x}" for x in t.evidence_ids if x not in ids]
        out += [f"summary_not_in_evidence:{x}" for x in main.ungrounded_items(t.summary, evidence)]
    if r is not None:
        if r.target not in evidence:
            out.append(f"target_not_in_evidence:{r.target}")
        out += [f"bad_evidence_id:{x}" for x in r.evidence_ids if x not in ids]
        out += [f"reason_not_in_evidence:{x}" for x in main.ungrounded_items(r.reason, evidence)]
    return out


def p95(values):
    if not values:
        return 0.0
    v = sorted(values)
    return v[min(len(v) - 1, int(round(0.95 * (len(v) - 1))))]


def mean(values):
    return sum(values) / len(values) if values else 0.0


def pct(x, n):
    return f"{100 * x / n:.0f}%" if n else "-"
