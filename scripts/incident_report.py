#!/usr/bin/env python3
"""Helpers for `make incident`: alert/SLI sampler, SLO checks, summary renderer, evidence scrub. Stdlib only.

  incident_report.py watch <run>        sample Prometheus ALERTS, Alertmanager and the SLI every ~5 s into
                                        evidence/<run>/raw/alerts.jsonl until evidence/<run>/raw/watch.stop exists
  incident_report.py q <promql>         first value of an instant query (empty output = no data)
  incident_report.py slo-ok             exit 0 when the SLO is back inside budget, prints the values (see SLO_*)
  incident_report.py alerts             "alertname state" of every Api* alert in Prometheus, one per line
  incident_report.py fact <run> k v     append a measured fact to evidence/<run>/facts.jsonl
  incident_report.py render <run> [--incomplete]
                                        write summary.md, sli.tsv from timeline/falco/alerts/facts
  incident_report.py scrub <run> <secret-file>...
                                        exit 1 if any secret value, connection string or 64-hex digest is in the evidence
  incident_report.py --selfcheck        fixtures, no cluster needed (CI gate: `make selfcheck`)

Prometheus and Alertmanager are read through `kubectl get --raw` (the API server proxies the Services), so nothing here
needs a port-forward. Alert times are SAMPLED: each is the first poll that saw the state, so the resolution is the poll
interval plus Prometheus' own 15 s rule evaluation.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import timeline as tl  # noqa: E402  (same directory; MTTD/MTTR arithmetic has one implementation)

ROOT = os.path.join(HERE, "..", "evidence")
PROM = "/api/v1/namespaces/monitoring/services/prometheus-server:80/proxy/api/v1/query"
AM = "/api/v1/namespaces/monitoring/services/prometheus-alertmanager:9093/proxy/api/v2/alerts"
ALERTS = ["ApiErrorBudgetBurn", "ApiLatencyBudgetBurn", "ApiDown", "ApiNoTraffic", "ApiRequestsCanceledHigh"]
SLO_AVAIL_MIN = 0.995   # 5xx ratio <= 0.5 % budget
SLO_P99_MAX = 0.5       # seconds, POST /transfers
INTERVAL = 5.0
HEX64 = re.compile(r"[0-9a-f]{64}")
PODNAME = re.compile(r"\b(api|postgres)-[0-9a-f]{8,10}-([a-z0-9]{5})\b")  # ReplicaSet hash: gitleaks generic-api-key matches it
CONNSTR = re.compile(r"postgres(ql)?://|DATABASE_URL=", re.I)
SLI = {
    "avail": "slo:availability:ratio_rate5m",
    "p99": "slo:latency:p99_5m",
    "canceled": "slo:canceled:ratio_rate5m",
    "budget": "slo:error_budget_remaining:ratio",
    "rps": 'sum(rate(http_requests_total{job="api",route="POST /transfers"}[1m]))',
    "up": 'sum(up{job="api"})',
    # kubelet /readyz probes that hit their 3 s timeout are client hang-ups: counted here, not in the SLI (docs/decisions.md)
    "readyz_cancel": 'sum(rate(http_requests_canceled_total{job="api",route="GET /readyz"}[1m]))',
}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def kget(path):
    p = subprocess.run(["kubectl", "get", "--raw", path], capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError("kubectl get --raw failed: " + p.stderr.strip()[:200])
    return json.loads(p.stdout)


def prom(expr):
    r = kget(PROM + "?query=" + urllib.parse.quote(expr, safe=""))
    if r.get("status") != "success":
        raise RuntimeError("prometheus: " + str(r)[:200])
    return r["data"]["result"]


def scalar(expr):
    """First sample value as float, or None for no data / NaN."""
    res = prom(expr)
    if not res:
        return None
    v = float(res[0]["value"][1])
    return None if v != v else v


def sample():
    s = {"t": now_iso(), "prom": [], "am": [], "sli": {}, "pods": ""}
    try:
        for r in prom('ALERTS{alertname=~"Api.*"}'):
            s["prom"].append({"alertname": r["metric"].get("alertname"), "state": r["metric"].get("alertstate")})
        for a in kget(AM):
            s["am"].append({"alertname": a["labels"].get("alertname"), "state": a["status"]["state"]})
        for k, e in SLI.items():
            s["sli"][k] = scalar(e)
        p = subprocess.run(["kubectl", "-n", "lab", "get", "pod", "-l", "app=api", "-o", "jsonpath="
                            "{range .items[*]}{.metadata.name}:{.status.containerStatuses[0].ready}:{.status.containerStatuses[0].restartCount} {end}"],
                           capture_output=True, text=True, timeout=20)
        s["pods"] = p.stdout.strip() if p.returncode == 0 else "?"
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as e:
        s["error"] = str(e)[:200]  # a failed poll is recorded, never read as "no alerts"
    return s


def watch(run):
    d = os.path.join(ROOT, run, "raw")
    os.makedirs(d, exist_ok=True)
    stop = os.path.join(d, "watch.stop")
    if os.path.exists(stop):
        os.remove(stop)
    with open(os.path.join(d, "alerts.jsonl"), "a", encoding="utf-8") as f:
        while not os.path.exists(stop):
            t0 = time.time()
            f.write(json.dumps(sample()) + "\n")
            f.flush()
            time.sleep(max(0.0, INTERVAL - (time.time() - t0)))
    return 0


def episodes(samples, key):
    """key(sample) -> {alertname: state}. Episode = run of consecutive samples where the alert is present.
    Samples with an error are skipped (unknown, not 'absent'). -> {name: [dict(start, pending, firing, end)]}"""
    out, open_ = {}, {}
    for s in samples:
        if "error" in s:
            continue
        cur = key(s)
        for name, state in cur.items():
            e = open_.get(name)
            if e is None:
                e = open_[name] = {"start": s["t"], "pending": None, "firing": None, "end": None}
                out.setdefault(name, []).append(e)
            if state == "pending" and e["pending"] is None:
                e["pending"] = s["t"]
            if state in ("firing", "active") and e["firing"] is None:
                e["firing"] = s["t"]
        for name in list(open_):
            if name not in cur:
                open_.pop(name)["end"] = s["t"]
    return out


def prom_key(s):
    return {a["alertname"]: a["state"] for a in s["prom"]}


def am_key(s):
    return {a["alertname"]: a["state"] for a in s["am"]}


def rel(t, start):
    if t is None:
        return "-"
    d = tl.parse_t(t)
    return "%s (%+.0f s)" % (d.strftime("%H:%M:%S"), (d - start).total_seconds())


def last_fact(facts, k, default=None):
    v = default
    for o in facts:
        if o.get("k") == k:
            v = o.get("v")
    return v


def num(x, fmt="%.4f", none="n/a"):
    try:
        return fmt % float(x)
    except (TypeError, ValueError):
        return none


def read_lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.readlines()
    except OSError:
        return []


def render(run, root=ROOT, incomplete=False):
    d = os.path.join(root, run)
    tlines = read_lines(os.path.join(d, "timeline.jsonl"))
    flines = read_lines(os.path.join(d, "falco.jsonl"))
    samples = [o for o, _ in tl.read_jsonl(read_lines(os.path.join(d, "raw", "alerts.jsonl")))[0]]
    facts = [o for o, _ in tl.read_jsonl(read_lines(os.path.join(d, "facts.jsonl")))[0]]
    r = tl.compute(tlines, flines)
    start = r["start"]
    if start is None:
        raise SystemExit("render: no stage-1 start mark in the timeline")
    marks = []
    for o, _ in tl.read_jsonl(tlines)[0]:
        try:
            marks.append((tl.parse_t(o["t"]), int(o["stage"]), o["event"]))
        except (KeyError, ValueError, TypeError):
            continue
    marks.sort()
    by = {}
    for t, st, ev in marks:
        by.setdefault((st, ev), t)
    pe = episodes(samples, prom_key)
    ae = episodes(samples, am_key)
    ok_samples = [s for s in samples if "error" not in s]
    bad_polls = len(samples) - len(ok_samples)

    f = lambda k, dflt=None: last_fact(facts, k, dflt)  # noqa: E731
    b0, b1 = f("budget_before"), f("budget_after")
    win_5xx, win_tot = f("win_5xx"), f("win_total")
    try:
        win_ratio = float(win_5xx) / float(win_tot)
    except (TypeError, ValueError, ZeroDivisionError):
        win_ratio = None
    consumed = None if win_ratio is None else win_ratio / 0.005 * 100  # % of the budget the window's own traffic allows

    def slis(k, lo=None, hi=None, fn=max):
        vals = []
        for s in ok_samples:
            t = tl.parse_t(s["t"])
            if (lo is None or t >= lo) and (hi is None or t <= hi):
                v = s["sli"].get(k)
                if v is not None:
                    vals.append(v)
        return fn(vals) if vals else None

    def series(k, lo=None, hi=None):
        out = []
        for s in ok_samples:
            t = tl.parse_t(s["t"])
            v = s["sli"].get(k)
            if v is not None and (lo is None or t >= lo) and (hi is None or t <= hi):
                out.append((t, v))
        return out

    end = r["restore"] or by.get((5, "contain-done")) or None
    p99_peak = slis("p99", start, end, max)
    avail_min = slis("avail", start, end, min)
    canc_peak = slis("canceled", start, end, max)
    t_burn, t_c0, t_cd, t_cut = by.get((5, "burn-start")), by.get((5, "contain-start")), by.get((5, "contain-done")), by.get((5, "sessions-terminated"))
    av = series("avail", start, end)
    t_avail_min = min(av, key=lambda x: x[1])[0] if av else None
    t_first_bad = next((t for t, v in av if v < 1.0), None)  # the first poll whose 5-minute availability is below 1.0
    p99_pre_cut = slis("p99", t_burn, t_cut, max) if (t_burn and t_cut) else None
    t_p99_peak = max(series("p99", start, end), key=lambda x: x[1])[0] if series("p99", start, end) else None
    hhmmss = lambda t: "n/a" if t is None else t.strftime("%H:%M:%S")  # noqa: E731
    sec = lambda a, b: None if (a is None or b is None) else (b - a).total_seconds()  # noqa: E731
    pre_contain, fix_s, drain = sec(start, t_c0), r["contain"], sec(t_cd, r["restore"])
    stage13_s, wait_s = sec(start, t_burn), sec(t_burn, t_c0)

    L = []
    w = L.append
    w("# Incident run %s%s" % (run, " (INCOMPLETE: the run stopped before the restore was measured)" if incomplete else ""))
    w("")
    w("One scripted incident against this lab's own API in its own kind cluster (`make incident RUN=%s`). "
      "One committed run, one machine, times UTC. Generated by `scripts/incident_report.py render`; do not edit by hand." % run)
    w("")
    w("## Result")
    w("")
    w("| Measure | Value | Definition |")
    w("|---|---|---|")
    w("| MTTD | %s | first lab-rule Falco alert (event time) at or after the stage-1 start, minus that start. %s |" % (tl.fmt(r["mttd"], "not detected"), tl.CAVEAT))
    w("| Detect-to-contain | %s | `contain-start` minus the first counted Falco alert. NOT a response-time benchmark: the scripted responder deliberately HOLDS the CPU burn until `ApiLatencyBudgetBurn` fires (or %s s pass), so the SLO alerts can be observed. Hold result: %s |" % (
        tl.fmt(r["d2c"], "n/a"), f("hold_max", "?"), f("hold_result", "not recorded")))
    w("| Containment duration | %s | `contain-done` minus `contain-start`: build, sign and push v2, rotate the DB credential, terminate the old DB sessions, roll v2, and every check of `scripts/recover.sh` |" % tl.fmt(r["contain"], "not finished"))
    w("| MTTR | %s | `restore` mark minus the stage-1 (ATTACK) start, not minus detection. It is the sum of three parts: %s from the attack start to `contain-start` (%s of stages 1 to 3 up to the burn start, then %s of burn during which the scripted responder deliberately WAITS for `ApiLatencyBudgetBurn`) + %s of fix (`contain-start` to `contain-done`) + %s of SLO-window draining (`contain-done` to `restore`: the 5-minute SLI window, no work is done, %s of the MTTR, so about half and not \"most\"). Only the middle part is the fix. The `restore` mark is back-dated to the first of the two confirming polls |" % (
        tl.fmt(r["mttr"], "not restored"), tl.fmt(pre_contain, "n/a"), tl.fmt(stage13_s, "n/a"), tl.fmt(wait_s, "n/a"), tl.fmt(fix_s, "n/a"), tl.fmt(drain, "n/a"),
        "n/a" if (drain is None or not r["mttr"]) else "%.0f %%" % (100 * drain / r["mttr"])))
    w("| Window 5xx ratio vs the 0.5 %% budget ratio | %s | about %s 5xx of about %s user requests over the incident window (stage-1 start to the restore check, %s s; `increase()`, so extrapolated and not whole numbers). This is NOT a monthly-budget figure and NOT the 30-day error budget consumed: it is only this window's 5xx ratio divided by the 0.5 %% budget ratio. How it relates to the cumulative series is in the Error budget section |" % (
        "n/a" if win_ratio is None else "%.3f %% 5xx = %.0f %% of the 0.5 %% budget ratio" % (100 * win_ratio, consumed), num(win_5xx, "%.0f"), num(win_tot, "%.0f"), f("win_s", "?")))
    w("")
    w("**What \"restored\" means (MTTR).** The `restore` mark is written only when both hold: (1) the API serves from the fixed `v2` "
      "image, deployed by signed digest, with the rotated DB credential, and the old sessions were terminated (that is `contain-done`, "
      "written by `recover.sh` after all of its checks passed); and (2) the SLO query is back inside budget on a sample taken AFTER "
      "`contain-done`: `slo:availability:ratio_rate5m >= %s` (5xx ratio within the 0.5 %% budget) and `slo:latency:p99_5m <= %s s` "
      "(non-empty, POST /transfers), and `ApiDown` not active, on two polls at least 10 s apart; the mark is written after the second poll confirms but carries the time of the first of them (back-dated by at least 10 s). "
      "So MTTR is NOT the moment the attacker lost access (that is `contain-done`, at %s after the stage-1 start), and it includes the 5-minute "
      "rate window of the SLO queries: old slow or failed requests keep the 5m ratio and p99 red for up to 5 minutes after the fix. "
      "It is a measured property of this SLI, not a customer-visible recovery time." % (
          SLO_AVAIL_MIN, SLO_P99_MAX, ("%.1f s" % (by[(5, "contain-done")] - start).total_seconds()) if (5, "contain-done") in by else "n/a"))
    w("")
    w("Restore sample: %s" % f("restore_values", "not recorded"))
    w("")
    w("## Timeline")
    w("")
    w("| Time (UTC) | +s from stage-1 start | Stage | Event |")
    w("|---|---|---|---|")
    rows = [(t, "%d" % st, ev) for t, st, ev in marks]
    if r["first_t"] is not None:
        rows.append((r["first_t"], "-", "first counted Falco alert (event time)"))
    for t, st, ev in sorted(rows, key=lambda x: x[0]):
        w("| %s | %+.1f | %s | %s |" % (t.strftime("%H:%M:%S.%f")[:-3], (t - start).total_seconds(), st, ev))
    w("")
    w("Stages: 0 warm-up, 1 shell through `/diag`, 2 Kyverno, 3 NetworkPolicy, 5 SRE view (CPU burn, containment, restore). Stage 4 (cloud identity) is not run.")
    w("")
    w("## Alerts")
    w("")
    w("Prometheus `ALERTS{alertname=~\"Api.*\"}` and the Alertmanager API, polled about every %.0f s (%d polls, %d failed and ignored). "
      "A time is the first poll that saw the state, so it is accurate to the poll interval plus the 15 s rule evaluation, not better. "
      "`+s` is relative to the stage-1 start." % (INTERVAL, len(samples), bad_polls))
    w("")
    w("| Alert | Pending | Firing | Resolved (first poll without it) |")
    w("|---|---|---|---|")
    fired = {}
    for name in ALERTS:
        eps = pe.get(name, [])
        if not eps:
            w("| %s | never | never | - |" % name)
            fired[name] = False
            continue
        fired[name] = any(e["firing"] for e in eps)
        for e in eps:
            w("| %s | %s | %s | %s |" % (name, rel(e["pending"], start), rel(e["firing"], start) if e["firing"] else "never reached firing", rel(e["end"], start) if e["end"] else "still active at the last poll"))
    w("")
    w("| Alertmanager | First active | Cleared |")
    w("|---|---|---|")
    for name in ALERTS:
        eps = ae.get(name, [])
        if not eps:
            w("| %s | never | - |" % name)
        for e in eps:
            w("| %s | %s | %s |" % (name, rel(e["start"], start), rel(e["end"], start) if e["end"] else "still active at the last poll"))
    w("")
    cd = t_cd
    for name in ALERTS:
        for e in pe.get(name, []):
            if e["firing"] and cd is not None and tl.parse_t(e["firing"]) > cd:
                w("`%s` reached FIRING %.0f s AFTER contain-done. It went pending at %s (the first poll whose 5-minute window held the 5xx) and the rule's `for: 2m` set the fire time (%s); the 5-minute window explains the later CLEAR (%s), not the fire time. This is not a failure of the fix." % (
                    name, (tl.parse_t(e["firing"]) - cd).total_seconds(), rel(e["pending"], start), rel(e["firing"], start), rel(e["end"], start) if e["end"] else "still active at the last poll"))
                w("")
    w("Alerts that fired live in this run: %s. Did not fire: %s." % (
        ", ".join(n for n in ALERTS if fired.get(n)) or "none", ", ".join(n for n in ALERTS if not fired.get(n)) or "none"))
    w("")
    w("## CPU burn")
    w("")
    w("%s `yes` processes (bounded by `timeout %s`) started in the compromised v1 container through the `/diag` injection, inside its 250m CPU limit. "
      "Burners seen running: %s. cgroup `cpu.stat` nr_throttled %s -> %s; API container restarts %s -> %s." % (
          f("burners", "?"), f("burn_secs", "?"), f("burners_seen", "?"), f("throttled_before", "?"), f("throttled_after", "?"),
          f("restarts_before", "?"), f("restarts_after", "?")))
    w("")
    lat = (pe.get("ApiLatencyBudgetBurn") or [None])[0]
    if lat and t_burn is not None and lat["firing"]:
        w("Time to alert, from the `burn-start` mark: `ApiLatencyBudgetBurn` pending after %.0f s and FIRING after %.0f s. Each is the first sampler poll that saw the state, so it is accurate to the ~5 s poll plus the 15 s rule evaluation, not to the rule's own firing instant." % (
            sec(t_burn, tl.parse_t(lat["pending"])) if lat["pending"] else float("nan"), sec(t_burn, tl.parse_t(lat["firing"]))))
        w("")
    w("From the polls between the stage-1 start and the restore: peak `slo:latency:p99_5m` = %s s at %s (SLO %s s), lowest `slo:availability:ratio_rate5m` = %s at %s (SLO %s), peak canceled share = %s. "
      "The peak is NOT the burn's effect alone: it came after the old pod's database sessions were cut (the `sessions-terminated` mark, %s). Before the cut, the burn alone had pushed p99 to %s s." % (
          num(p99_peak, "%.3f"), hhmmss(t_p99_peak), SLO_P99_MAX, num(avail_min, "%.4f"), hhmmss(t_avail_min), SLO_AVAIL_MIN, num(canc_peak, "%.3f"), hhmmss(t_cut), num(p99_pre_cut, "%.3f")))
    w("")
    if t_first_bad is not None and t_cut is not None and t_first_bad > t_cut:
        w("The 5xx came from cutting the old pod's database sessions before v2 was Ready (the containment order disclosed under Limits), not from the CPU burn. "
          "5-minute availability was exactly 1.0 on every poll from the stage-1 start until %s and first fell below 1.0 at %s, after `sessions-terminated` (%s); "
          "the burn alone made requests slow but not fail. The lowest availability (%s at %s) is NOT the worst moment: it came after the fix, while the 5-minute window was draining and still held the cut's 5xx, so it is a window artefact (consistent with how a 5-minute rate behaves, not separately measured)." % (
              hhmmss(max((t for t, v in av if t < t_first_bad), default=None)), hhmmss(t_first_bad), hhmmss(t_cut), num(avail_min, "%.4f"), hhmmss(t_avail_min)))
    elif t_first_bad is not None:
        w("5-minute availability first fell below 1.0 at %s; whether that was the burn or the session cut (%s) cannot be separated from these polls." % (hhmmss(t_first_bad), hhmmss(t_cut)))
    if not fired.get("ApiLatencyBudgetBurn"):
        w("")
        w("**`ApiLatencyBudgetBurn` did NOT fire in this run.** The burn did not slow POST /transfers enough, or not for long enough, for p99 to stay over 500 ms for the rule's 2 minutes. This alert is then still only covered by the promtool test.")
    w("")
    w("Pod readiness (api pods as `name:Ready:restarts`, state changes only, from the same polls). Kubelet `/readyz` probes that time out "
      "are counted as canceled requests, not as failures, so they are NOT in `ApiDown` (docs/decisions.md, known gap); peak canceled `/readyz` rate "
      "in this run: %s per second." % num(slis("readyz_cancel", start, end, max), "%.3f"))
    w("")
    w("| Time (UTC) | +s | api pods |")
    w("|---|---|---|")
    prev = None
    for s_ in ok_samples:
        pods = s_.get("pods", "")
        if pods != prev:
            t_ = tl.parse_t(s_["t"])
            w("| %s | %+.0f | %s |" % (t_.strftime("%H:%M:%S"), (t_ - start).total_seconds(), pods or "none"))
            prev = pods
    w("")
    w("## Error budget")
    w("")
    if win_ratio is not None:
        w("Incident window (%s s): about %s 5xx of about %s user requests = %.3f %% 5xx, which is %.0f %% of the 0.5 %% budget ratio. "
          "This is the window's own 5xx ratio. It is NOT a monthly-budget figure and NOT the 30-day error budget consumed. "
          "The window is long and mostly healthy traffic, which dilutes the ratio." % (
              f("win_s", "?"), num(win_5xx, "%.0f"), num(win_tot, "%.0f"), 100 * win_ratio, consumed))
        w("")
    try:
        hist = (1 - float(b0)) * 0.005 * 100
        recon = ("That series is `1 - (5xx / requests over everything the 2-day series holds) / 0.005`. Before the run it was %s, which means the earlier history of this cluster "
                 "(outages such as `slo-t1`) already had a 5xx ratio of about %.1f %%. This window's %.3f %% is lower than that, so adding it pulled the average down and the "
                 "remaining-budget figure ROSE to %s. Both statements hold: the window alone exceeded the 0.5 %% budget ratio, and it was still milder than the history it was added to." % (
                     num(b0, "%.3f"), hist, 100 * win_ratio, num(b1, "%.3f"))) if win_ratio is not None and win_ratio < hist / 100 else (
                 "Compare the two figures with care: the series is `1 - (5xx / requests over everything the 2-day series holds) / 0.005`, so it moves with the whole history, not only this window.")
    except (TypeError, ValueError):
        recon = "The cumulative series could not be read."
    w("`slo:error_budget_remaining:ratio` (1 = untouched, 0 = spent, negative = SLO missed) before the attack: %s, after the restore: %s. %s "
      "Do NOT read that difference as the cost of this incident." % (num(b0, "%.3f"), num(b1, "%.3f"), recon))
    w("")
    w("Caveat: this is NOT a 30-day budget. Prometheus keeps 2 days in an emptyDir, so the series covers \"since it began, 2 days at most\", "
      "and it is lost if the Prometheus pod restarts. The value before the run already includes earlier runs and outages on this cluster "
      "(for example `slo-t1`), so the delta is the meaningful number, not the absolute level.")
    w("")
    w("## Evidence")
    w("")
    w("- Falco: [falco.jsonl](falco.jsonl) (every lab-rule alert from the stage-1 start to the end of the run; image digests replaced by `<digest>`), [first-alert.json](first-alert.json)")
    w("- Kyverno: [kyverno-unsigned.txt](kyverno-unsigned.txt), [kyverno-privileged.txt](kyverno-privileged.txt)")
    w("- NetworkPolicy: [stage3.txt](stage3.txt)")
    w("- Recovery and proofs: [recovery.txt](recovery.txt), [final-state.txt](final-state.txt); image references in [image.txt](image.txt) (before) and [image-after.txt](image-after.txt) (after)")
    w("- SLI per poll: [sli.tsv](sli.tsv); MTTD/MTTR as `timeline.py` prints them: [report.txt](report.txt); marks: [timeline.jsonl](timeline.jsonl)")
    w("- CloudTrail: not yet recorded (the AWS half of the lab is not started; no AWS resource exists).")
    w("- Screenshots of the Grafana dashboard for this window (taken by the author afterwards; the times on the axes are UTC+7, so 01:00 on the axis is 18:00 UTC the day before): [grafana-incident-slo-latency-falco.png](grafana-incident-slo-latency-falco.png) (availability vs the SLO, requests per second by code, p99 latency by route, Falco alerts per 5 min), [grafana-incident-alerts-probes.png](grafana-incident-alerts-probes.png) (alerts pending or firing, canceled share, readyz probe failures), [grafana-final-state-panels.png](grafana-final-state-panels.png) (the summary tiles after recovery).")
    w("  - Read the Falco panel with care: it shows about 170 alerts per 5 minutes at its peak, but the stage 1 to 3 attack itself is only 16 alerts (minute 18:00). The rest are the 16 CPU-burner processes the scripted incident starts (`timeout 780 yes` and its `setsid` wrapper), because the lab rule fires once per spawned process (see docs/decisions.md). The panel also lags the burn start (18:01:32) because it sums over 5 minutes.")
    w("  - The summary tiles in the last image are cumulative, not this incident: \"Error budget remaining\" (about -1599 %) is the series since Prometheus began, which already holds earlier outages and test runs of this cluster (see Error budget above), and the Falco tile (698) is the total since Falcosidekick started, including the author's and the tooling's own test attacks.")
    w("")
    w("## Limits of this run")
    w("")
    w("- One committed run on one machine; not a distribution. MTTD is a sensor-latency floor (see its definition), not attacker dwell time or time-to-human.")
    w("- Detect-to-contain is dominated by the deliberate hold, see above; it says nothing about how fast a human or a real responder would act.")
    w("- Terminating the old DB sessions comes BEFORE the v2 rollout (cut the attacker first), so legitimate traffic sees errors from the old pod until v2 is Ready. That cost is the 5xx counted in the window figure above.")
    w("- Any `Lab API*` Falco alert counts as detection; keep the cluster quiet during a measured run.")
    if bad_polls:
        w("- %d alert poll(s) failed (kubectl or API error) and were skipped, so an alert time can be late by those gaps." % bad_polls)
    text = PODNAME.sub(r"\1-<rs>-\2", "\n".join(L) + "\n")
    with open(os.path.join(d, "summary.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    with open(os.path.join(d, "sli.tsv"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("t\tavailability_5m\tp99_5m_s\tcanceled_5m\terror_budget_remaining\ttransfers_per_s_1m\tapi_targets_up\treadyz_cancel_per_s\n")
        for s in ok_samples:
            v = s["sli"]
            fh.write("\t".join([s["t"]] + [("" if v.get(k) is None else "%.6g" % v[k]) for k in ("avail", "p99", "canceled", "budget", "rps", "up", "readyz_cancel")]) + "\n")
    return text


def scrub(run, secret_files, root=ROOT):
    """Findings (list of str). Secret values: anywhere under evidence/<run> (raw included). Connection strings: anywhere.
    64-hex strings: in committed files only (not raw/, not image*.txt, the convention of evidence/t2)."""
    d = os.path.join(root, run)
    secrets = []
    for p in secret_files:
        try:
            with open(p, encoding="utf-8") as fh:
                v = fh.read().strip()
        except OSError:
            continue
        if len(v) >= 8:
            secrets.append((os.path.basename(p), v))
    out = []
    for dp, _, fns in os.walk(d):
        for fn in fns:
            path = os.path.join(dp, fn)
            relp = os.path.relpath(path, d).replace(os.sep, "/")
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except OSError:
                continue
            for name, v in secrets:
                if v in txt:
                    out.append("%s contains a secret value (%s)" % (relp, name))
            if CONNSTR.search(txt):
                out.append("%s contains a connection string" % relp)
            if not relp.startswith("raw/") and not re.fullmatch(r"image[^/]*\.txt", relp) and HEX64.search(txt):
                out.append("%s contains a 64-hex string" % relp)
            if not relp.startswith("raw/") and PODNAME.search(txt):
                out.append("%s contains a pod name with its ReplicaSet hash" % relp)
    return out


# ---------------------------------------------------------------- selfcheck
def _selfcheck():
    def smp(t, prom_=(), am=(), **sli):
        base = {"avail": 1.0, "p99": 0.02, "canceled": 0.0, "budget": 0.5, "rps": 6.0, "up": 1}
        base.update(sli)
        return {"t": t, "prom": [{"alertname": a, "state": s} for a, s in prom_], "am": [{"alertname": a, "state": "active"} for a in am], "sli": base,
                "pods": "api-84cd4fccf8-4sshs:true:0" if t < "2026-12-04T10:02:00Z" else "api-5f9c8d7b6-abcde:true:0"}

    S = [
        smp("2026-12-04T10:00:05Z"),
        smp("2026-12-04T10:00:40Z", [("ApiLatencyBudgetBurn", "pending")], p99=0.9),
        {"t": "2026-12-04T10:00:45Z", "prom": [], "am": [], "sli": {}, "error": "boom"},  # failed poll: not 'resolved'
        smp("2026-12-04T10:01:10Z", [("ApiLatencyBudgetBurn", "firing")], p99=1.4),
        smp("2026-12-04T10:01:20Z", [("ApiLatencyBudgetBurn", "firing")], ["ApiLatencyBudgetBurn"], p99=1.2),
        smp("2026-12-04T10:02:30Z", [], ["ApiLatencyBudgetBurn"]),
        smp("2026-12-04T10:02:40Z", [("ApiDown", "pending")], budget=0.4),
        smp("2026-12-04T10:03:00Z", [("ApiDown", "pending")]),
        smp("2026-12-04T10:03:10Z", budget=0.25),
    ]
    e = episodes(S, prom_key)
    lat = e["ApiLatencyBudgetBurn"][0]
    assert lat["pending"] == "2026-12-04T10:00:40Z" and lat["firing"] == "2026-12-04T10:01:10Z" and lat["end"] == "2026-12-04T10:02:30Z", lat
    assert e["ApiDown"][0]["firing"] is None and e["ApiDown"][0]["end"] == "2026-12-04T10:03:10Z", e["ApiDown"]
    assert episodes(S, am_key)["ApiLatencyBudgetBurn"][0]["end"] == "2026-12-04T10:02:40Z"
    # a failed poll in the middle does not split or close an episode
    assert len(e["ApiLatencyBudgetBurn"]) == 1

    T = [
        '{"t": "2026-12-04T10:00:00.000Z", "stage": 1, "event": "start"}',
        '{"t": "2026-12-04T10:00:30.000Z", "stage": 5, "event": "burn-start"}',
        '{"t": "2026-12-04T10:01:00.000Z", "stage": 5, "event": "contain-start"}',
        '{"t": "2026-12-04T10:01:50.000Z", "stage": 5, "event": "contain-done"}',
        '{"t": "2026-12-04T10:03:10.000Z", "stage": 5, "event": "restore"}',
    ]
    F = [tl.A("2026-12-04T10:00:01.500Z")]
    facts = [{"k": "budget_before", "v": "0.5"}, {"k": "budget_after", "v": "0.25"}, {"k": "hold_max", "v": "600"},
             {"k": "hold_result", "v": "ApiLatencyBudgetBurn firing"}, {"k": "win_5xx", "v": "12"}, {"k": "win_total", "v": "1200"}, {"k": "win_s", "v": "190"}]
    with tempfile.TemporaryDirectory() as tmp:
        d = os.path.join(tmp, "x")
        os.makedirs(os.path.join(d, "raw"))
        for name, lines in (("timeline.jsonl", T), ("falco.jsonl", F)):
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        with open(os.path.join(d, "raw", "alerts.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(json.dumps(s) for s in S) + "\n")
        with open(os.path.join(d, "facts.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(json.dumps(x) for x in facts) + "\n")
        text = render("x", root=tmp)
        assert "| MTTD | 1.500 s |" in text and "| MTTR | 190.000 s |" in text, text
        assert "| Detect-to-contain | 58.500 s |" in text and "| Containment duration | 50.000 s |" in text, text
        assert "| Window 5xx ratio vs the 0.5 % budget ratio | 1.000 % 5xx = 200 % of the 0.5 % budget ratio |" in text, text
        assert "NOT a monthly-budget figure" in text and "Error budget consumed" not in text, text
        assert "60.000 s from the attack start to `contain-start`" in text and "+ 50.000 s of fix" in text and "+ 80.000 s of SLO-window draining" in text, text
        assert "42 % of the MTTR" in text, text
        assert "FIRING after 40 s" in text and "pending after 10 s" in text, text
        assert "10:01:10 (+70 s)" in text and "10:02:30 (+150 s)" in text, text
        assert "Did not fire: ApiErrorBudgetBurn, ApiDown, ApiNoTraffic, ApiRequestsCanceledHigh" in text, text
        assert "`ApiLatencyBudgetBurn` did NOT fire" not in text and "| ApiDown | 10:02:40 (+160 s) | never reached firing |" in text, text
        assert "cloudtrail" not in text.lower().replace("cloudtrail: not yet recorded", ""), text
        assert "to be added by the author" not in text, text
        assert "grafana-incident-slo-latency-falco.png" in text and "grafana-final-state-panels.png" in text, text
        assert "cumulative, not this incident" in text and "16 CPU-burner processes" in text, text
        assert os.path.getsize(os.path.join(d, "sli.tsv")) > 50
        assert "| 10:02:30 | +150 | api-<rs>-abcde:true:0 |" in text and "5f9c8d7b6" not in text, text
        # without a latency episode the summary says so plainly
        with open(os.path.join(d, "raw", "alerts.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(smp("2026-12-04T10:00:05Z")) + "\n")
        assert "`ApiLatencyBudgetBurn` did NOT fire" in render("x", root=tmp)
        # scrub: clean, then planted secret / connection string / digest
        sec = os.path.join(tmp, "pw")
        with open(sec, "w", encoding="utf-8") as fh:
            fh.write("0123456789abcdef0123456789abcdef\n")
        assert scrub("x", [sec], root=tmp) == [], scrub("x", [sec], root=tmp)
        with open(os.path.join(d, "bad.txt"), "w", encoding="utf-8") as fh:
            fh.write("pw=0123456789abcdef0123456789abcdef postgres://u@h/db " + "a" * 64)
        got = scrub("x", [sec], root=tmp)
        assert len(got) == 3 and all("bad.txt" in g for g in got), got
        os.remove(os.path.join(d, "bad.txt"))
        with open(os.path.join(d, "pod.txt"), "w", encoding="utf-8") as fh:
            fh.write("pod api-84cd4fccf8-4sshs")
        assert any("pod name" in g for g in scrub("x", [sec], root=tmp))
        os.remove(os.path.join(d, "pod.txt"))
        with open(os.path.join(d, "raw", "ok.txt"), "w", encoding="utf-8") as fh:
            fh.write("a" * 64)  # raw/ is exempt from the digest rule only
        with open(os.path.join(d, "image-after.txt"), "w", encoding="utf-8") as fh:
            fh.write("kind-registry:5000/api@sha256:" + "b" * 64)
        assert scrub("x", [sec], root=tmp) == []
        with open(os.path.join(d, "raw", "ok.txt"), "w", encoding="utf-8") as fh:
            fh.write("0123456789abcdef0123456789abcdef")
        assert len(scrub("x", [sec], root=tmp)) == 1  # a secret in raw/ still fails
    print("incident_report selfcheck ok")
    return 0


def main(a):
    if a[1:] == ["--selfcheck"]:
        return _selfcheck()
    if len(a) == 3 and a[1] == "watch" and tl.RUN_RE.match(a[2]):
        return watch(a[2])
    if len(a) == 3 and a[1] == "q":
        v = scalar(a[2])
        print("" if v is None else repr(v))
        return 0
    if a[1:] == ["alerts"]:
        for r in prom('ALERTS{alertname=~"Api.*"}'):
            print(r["metric"].get("alertname"), r["metric"].get("alertstate"))
        return 0
    if a[1:] == ["slo-ok"]:
        av, p9 = scalar(SLI["avail"]), scalar(SLI["p99"])
        down = [x for x in prom('ALERTS{alertname="ApiDown"}')]
        ok = av is not None and p9 is not None and av >= SLO_AVAIL_MIN and p9 <= SLO_P99_MAX and not down
        print("availability_5m=%s p99_5m=%s ApiDown_active=%s -> %s" % (av, p9, bool(down), "inside budget" if ok else "not yet"))
        return 0 if ok else 1
    if len(a) == 5 and a[1] == "fact" and tl.RUN_RE.match(a[2]):
        d = os.path.join(ROOT, a[2])
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "facts.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"k": a[3], "v": a[4]}) + "\n")
        return 0
    if len(a) in (3, 4) and a[1] == "render" and tl.RUN_RE.match(a[2]):
        render(a[2], incomplete=len(a) == 4 and a[3] == "--incomplete")
        return 0
    if len(a) >= 3 and a[1] == "scrub" and tl.RUN_RE.match(a[2]):
        bad = scrub(a[2], a[3:])
        for b in bad:
            print("scrub FAIL: " + b, file=sys.stderr)
        if not bad:
            print("scrub ok: no secret value, connection string or 64-hex digest in evidence/%s" % a[2])
        return 1 if bad else 0
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
