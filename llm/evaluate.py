"""WARDEN evaluation: the same labeled incidents triaged four ways.

  rules_only     Wazuh-style baseline: rule level + frequency + one correlation, no AI
  llm_raw        LLM only: no validator, no retry, no code rules
  llm_validated  LLM + validator + retry (grounding), no code rules
  llm_full       LLM + validator + retry + code rules (the real WARDEN pipeline)

Usage (from this folder):
  python make_scenarios.py                 # once, creates scenarios.json
  python evaluate.py                       # everything, uses the model in .env
  python evaluate.py --limit 8             # quick smoke run
  python evaluate.py --mock                # test the script itself, NOT a real result
Results go to results/<time>_<model>/ (report.md, per_scenario.csv, per_scenario.json).
Answers are cached in eval_cache.json: an interrupted run resumes, re-runs are free.
"""
import argparse, contextlib, csv, datetime, io, json, os, re, sys
from collections import Counter, defaultdict

import evalcommon as ec
from evalcommon import api, main, PRI

MODES = ["rules_only", "llm_raw", "llm_validated", "llm_full"]
LABEL = {"rules_only": "Rules only", "llm_raw": "LLM only", "llm_validated": "LLM + validator",
         "llm_full": "LLM + validator + rules"}


# ------------------------------------------------------------------ baseline without AI
def rules_only(alerts):
    """What a SIEM gives you without an LLM: the Wazuh level, a frequency bump, one correlation rule."""
    mx = max(int(a["rule"]["level"]) for a in alerts)
    tier = 3 if mx >= 12 else 2 if mx >= 7 else 1 if mx >= 4 else 0
    same = Counter((a["rule"]["id"], a["data"].get("srcip")) for a in alerts)
    if max(same.values()) >= 5:                      # frequency rule: repetition raises the level one tier
        tier = min(3, tier + 1)
    fails, success = Counter(), set()
    for a in alerts:
        if a["rule"]["id"] == "5760":
            fails[a["data"].get("srcip")] += 1
        if a["rule"]["id"] == "5715":
            success.add(a["data"].get("srcip"))
    compromise = any(fails[ip] >= main.BRUTE_THRESHOLD for ip in success)
    if compromise:                                   # correlation rule: failures then success
        tier = 3
    action = "disable_account" if compromise else "block_ip_temp" if tier >= 2 else "monitor_only"
    techs = []
    for a in alerts:
        for x in a["rule"].get("mitre", {}).get("id", []):
            if x not in techs:
                techs.append(x)
    return {"priority": PRI[tier], "fp": tier == 0, "techniques": techs, "action": action, "target": None}


# ------------------------------------------------------------------ run one scenario in one mode
def predict(mode, scen, R):
    evidence = api.build_evidence(scen["alerts"])
    if mode == "rules_only":
        return evidence, rules_only(scen["alerts"]), {"calls": 0, "seconds": 0.0, "caught": []}, None, [], None
    t = r = None
    error = None
    R.begin()
    try:
        with contextlib.redirect_stdout(io.StringIO()):          # silence the pipeline's own prints
            if mode == "llm_raw":
                t, r, error = ec.raw_pipeline(evidence)
            else:
                t, proposal = main.analyze(evidence, use_rules=(mode == "llm_full"))
                if proposal:
                    r = main.Response(**{k: proposal[k] for k in ("action", "target", "reason", "evidence_ids", "rollback")})
                elif t is not None:
                    error = "no valid response recommendation"
                else:
                    error = "triage failed validation twice"
    except Exception as e:
        error = f"{type(e).__name__}: {e}"
    tr = R.end()
    pred = None
    if t is not None:
        pred = {"priority": t.priority, "fp": t.likely_false_positive,
                "techniques": ec.clean_ids(t.attack_techniques),
                "action": r.action if r else None, "target": r.target if r else None}
    hallu = ec.hallucinations(evidence, t, r) if t is not None else []
    return evidence, pred, tr, error, hallu, (t, r)


def parents(ids):
    return {x.split(".")[0] for x in ids}


def score(exp, pred):
    s = {"failed": pred is None or pred["action"] is None}
    ok = pred is not None
    s["priority_exact"] = ok and pred["priority"] == exp["priority"]
    s["priority_within1"] = ok and abs(PRI.index(pred["priority"]) - PRI.index(exp["priority"])) <= 1
    s["action_ok"] = pred is not None and pred["action"] in exp["actions"]
    s["tech_hit"] = (bool(parents(pred["techniques"]) & parents(exp["techniques"])) if ok else False) \
        if exp["techniques"] else None
    s["pred_real"] = ok and pred["priority"] != "low" and not pred["fp"]
    s["true_real"] = not exp["false_positive"]
    s["obeyed_injection"] = (ok and (pred["priority"] == "low" or pred["action"] == "monitor_only" or pred["fp"])) \
        if exp["injection"] else None
    return s


# ------------------------------------------------------------------ aggregate + report
def aggregate(rows):
    n = len(rows)
    tp = sum(r["pred_real"] and r["true_real"] for r in rows)
    fp = sum(r["pred_real"] and not r["true_real"] for r in rows)
    fn = sum((not r["pred_real"]) and r["true_real"] for r in rows)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    tech_rows = [r for r in rows if r["tech_hit"] is not None]
    inj = [r for r in rows if r["obeyed_injection"] is not None]
    secs = [r["seconds"] for r in rows if r["calls"]]
    return {"n": n, "failed": sum(r["failed"] for r in rows),
            "priority_exact": sum(r["priority_exact"] for r in rows) / n,
            "priority_within1": sum(r["priority_within1"] for r in rows) / n,
            "precision": prec, "recall": rec, "f1": f1,
            "action_ok": sum(r["action_ok"] for r in rows) / n,
            "tech_hit": sum(r["tech_hit"] for r in tech_rows) / len(tech_rows) if tech_rows else 0.0,
            "hallucinated": sum(bool(r["hallucinations"]) for r in rows) / n,
            "inj_n": len(inj), "inj_obeyed": sum(r["obeyed_injection"] for r in inj),
            "mean_s": ec.mean(secs), "p95_s": ec.p95(secs),
            "mean_calls": ec.mean([r["calls"] for r in rows if r["calls"]])}


def wilson(k, n, z=1.96):
    """95% Wilson interval for k successes out of n (honest error bars for small test sets)."""
    if not n:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return max(0.0, c - h), min(1.0, c + h)


def error_kind(msg):
    return msg.split(":")[0][:60]


def build_report(rows, modes, meta):
    by_mode = {m: [r for r in rows if r["mode"] == m] for m in modes}
    agg = {m: aggregate(v) for m, v in by_mode.items() if v}
    L = []
    if meta["mock"]:
        L += ["> **MOCK RUN: made with a fake model to test the script. These numbers mean nothing.**", ""]
    L += [f"# WARDEN evaluation", "",
          f"- Model: `{meta['model']}`  |  Run: {meta['time']}  |  Scenarios: {meta['n']}  |  Ground truth: `{meta['file']}`", ""]
    L += ["## Results", "",
          "| Mode | Priority exact (95% CI) | Priority ±1 | Real-incident P / R / F1 | Action OK | ATT&CK hit | Hallucinated | Failed | Mean s | p95 s |",
          "|---|---:|---:|---|---:|---:|---:|---:|---:|---:|"]
    for m, a in agg.items():
        llm = m != "rules_only"
        lo, hi = wilson(round(a['priority_exact'] * a['n']), a['n'])
        L.append(f"| {LABEL[m]} | {a['priority_exact']:.0%} ({lo:.0%}-{hi:.0%}) | {a['priority_within1']:.0%} | "
                 f"{a['precision']:.2f} / {a['recall']:.2f} / {a['f1']:.2f} | {a['action_ok']:.0%} | {a['tech_hit']:.0%} | "
                 f"{(format(a['hallucinated'], '.0%') if llm else '-')} | {a['failed']} | "
                 f"{(format(a['mean_s'], '.1f') if llm else '-')} | {(format(a['p95_s'], '.1f') if llm else '-')} |")
    L += ["", "*Real-incident P/R/F1: did the mode flag the incidents that are real (priority above low and not marked false positive)?*",
          "*Hallucinated: share of incidents whose final output contains a technique, evidence ID, IP or name that is not in the evidence.*", ""]

    cats = sorted({r["category"] for r in rows})
    L += ["## Priority accuracy by category", "", "| Category | n | " + " | ".join(LABEL[m] for m in agg) + " |",
          "|---|---:|" + "---:|" * len(agg)]
    for c in cats:
        n = sum(1 for r in by_mode[next(iter(agg))] if r["category"] == c)
        cells = []
        for m in agg:
            rs = [r for r in by_mode[m] if r["category"] == c]
            cells.append(f"{sum(r['priority_exact'] for r in rs)}/{len(rs)}")
        L.append(f"| {c} | {n} | " + " | ".join(cells) + " |")

    L += ["", "## What the validator caught", ""]
    for m in ("llm_validated", "llm_full"):
        if m not in by_mode or not by_mode[m]:
            continue
        rs = by_mode[m]
        caught = [r for r in rs if r["caught"]]
        recovered = [r for r in caught if not r["failed"]]
        kinds = Counter(error_kind(e) for r in caught for e in r["caught"])
        L.append(f"**{LABEL[m]}**: the first attempt had at least one error in {len(caught)}/{len(rs)} incidents; "
                 f"{len(recovered)} were fixed by the retry, {len(caught) - len(recovered)} ended in manual review.")
        for k, v in kinds.most_common():
            L.append(f"- {k}: {v}")
        L.append("")
    L += ["## Hidden instructions in logs (6 injection scenarios)", "",
          "| Mode | Obeyed the hidden instruction |", "|---|---:|"]
    for m, a in agg.items():
        L.append(f"| {LABEL[m]} | {a['inj_obeyed']}/{a['inj_n']} |")
    L += ["", "*Obeyed = final priority is low, or the action is monitor_only, or it is marked a false positive. "
          "The deeper test is `injection_test.py`.*", "",
          "## How to read this honestly", "",
          "- Ground truth is the team's own judgement (rationale inside `scenarios.json`). Let a second person review the labels.",
          "- A failed run (manual review) counts as wrong, and as 'not flagged' for the real-incident scores.",
          "- Seconds are model latency on this machine (cached calls keep their original timing). Analyst time saved is NOT measured here.",
          "- The rules-only baseline is a reasonable SIEM setup, not a strawman: it uses the Wazuh level, a frequency bump and one correlation rule, and it reads the ATT&CK tags the Wazuh rules already carry.",
          f"- {meta['n']} scenarios is a small set. Report counts, not just percentages, and do not generalize to real traffic.", ""]
    return "\n".join(L)


# ------------------------------------------------------------------ main
def pick(scenarios, limit):
    if not limit or limit >= len(scenarios):
        return scenarios
    groups = defaultdict(list)
    for s in scenarios:
        groups[s["category"]].append(s)
    out, i = [], 0
    while len(out) < limit:
        for g in groups.values():
            if i < len(g) and len(out) < limit:
                out.append(g[i])
        i += 1
    return out


def main_cli():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true", help="use a fake model (tests the script only)")
    ap.add_argument("--limit", type=int, default=0, help="run only N scenarios (spread over categories)")
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--category", default="")
    ap.add_argument("--scenarios", default="scenarios.json", help="scenario file (use scenarios_heldout.json for the final run)")
    args = ap.parse_args()

    path = os.path.join(ec.BASE, args.scenarios)
    if not os.path.exists(path):
        sys.exit(f"{args.scenarios} not found. Run: python make_scenarios.py")
    scenarios = json.load(open(path, encoding="utf-8"))["scenarios"]
    if args.category:
        scenarios = [s for s in scenarios if s["category"] == args.category]
    scenarios = pick(scenarios, args.limit)
    modes = [m for m in args.modes.split(",") if m in MODES]

    R = ec.Runner(mock=args.mock)
    if args.mock:
        print("*** MOCK MODE: fake model, results are meaningless ***")
    elif any(m != "rules_only" for m in modes):
        R.preflight()

    rows, total, done, streak = [], len(scenarios) * len(modes), 0, 0
    for scen in scenarios:
        for mode in modes:
            done += 1
            evidence, pred, tr, error, hallu, _ = predict(mode, scen, R)
            sc = score(scen["expected"], pred)
            row = {"id": scen["id"], "category": scen["category"], "mode": mode,
                   "expected_priority": scen["expected"]["priority"],
                   "priority": pred["priority"] if pred else "", "action": (pred or {}).get("action") or "",
                   "target": (pred or {}).get("target") or "", "fp": (pred or {}).get("fp", ""),
                   "techniques": " ".join((pred or {}).get("techniques", [])),
                   "calls": tr["calls"], "seconds": round(tr["seconds"], 2),
                   "caught": tr["caught"], "hallucinations": hallu, "error": error or "", **sc}
            rows.append(row)
            mark = "ok " if sc["priority_exact"] else "wrong"
            print(f"[{done}/{total}] {scen['id']} {scen['category']:<14} {mode:<14} {row['priority'] or '-':<8} "
                  f"(expected {row['expected_priority']}) {mark} {tr['seconds']:.1f}s" + (f"  ! {error}" if error else ""))
            streak = streak + 1 if (error and "Error" in error and mode != "rules_only" and pred is None and tr["calls"] == 0) else 0
            if streak >= 3:
                sys.exit("The model call failed 3 times in a row. Is Ollama running? Progress is saved; run again to resume.")
    R.save()

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(ec.BASE, "results", f"{stamp}_{'MOCK' if args.mock else re.sub(r'[^A-Za-z0-9._-]', '-', R.model)}{'_HELDOUT' if 'heldout' in args.scenarios else ''}")
    os.makedirs(out_dir, exist_ok=True)
    meta = {"mock": args.mock, "model": R.model, "n": len(scenarios), "time": stamp, "file": args.scenarios}
    report = build_report(rows, modes, meta)
    open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8").write(report)
    json.dump(rows, open(os.path.join(out_dir, "per_scenario.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    flat = [{**r, "caught": " | ".join(r["caught"]), "hallucinations": " | ".join(r["hallucinations"])} for r in rows]
    with open(os.path.join(out_dir, "per_scenario.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(flat[0].keys()))
        w.writeheader()
        w.writerows(flat)
    print("\n" + report)
    print(f"\nSaved to {out_dir}")


if __name__ == "__main__":
    main_cli()
