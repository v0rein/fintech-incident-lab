#!/usr/bin/env python3
"""Incident timeline: `mark` appends events, `report` computes MTTD and MTTR. Stdlib only.

  timeline.py mark <run> <stage> <event>        append {"t","stage","event"} to evidence/<run>/timeline.jsonl, print t
  timeline.py report <run> [--require-detected] MTTD / MTTR in seconds from evidence/<run>/{timeline,falco}.jsonl;
                                                with the flag, exit 1 when nothing was detected
  timeline.py first-alert <run>                 the counted alert with the earliest EVENT time (not log order)
  timeline.py --selfcheck                       fixtures, no cluster needed (CI gate: `make selfcheck`)

MTTD = FIRST lab-rule Falco alert at or after the stage-1 start mark, minus that mark. The lab rules fire once per
spawned process, so one attack gives several alerts; an alert before the start (warm-up canary, an earlier run)
never counts. MTTR = the `restore` mark (any stage; Task 12 writes it) minus the stage-1 start.

What MTTD is NOT: it is the gap between "injection request sent" and the kernel event time of the injected shell's
execve, taken on one VM clock. A sensor-latency floor, not attacker dwell time, not time-to-human, not Telegram
delivery. Any `Lab API*` alert counts, so an unrelated `kubectl exec` during the run would also count as detection.

falco.jsonl lines are Sidekick payloads; attack.sh adds `_received` (the `kubectl logs --timestamps` time of the
line). receipt - event time is a clock sanity check: Falco derives event times from boot time, which can drift
after a host sleep, so a delta above ~1 s is flagged.
"""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "evidence")
RUN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
CAVEAT = "event-time basis, same-VM clock, single run, excludes the warm-up canary, alert delivery and human response"
MAX_SKEW = 1.0  # seconds, receipt - event time


def parse_t(s):
    """ISO-8601 UTC ('Z' or +00:00, any fraction length) -> aware datetime. Falco uses nanoseconds."""
    s = s.strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # datetime keeps microseconds only
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        raise ValueError("no timezone")
    return d.astimezone(timezone.utc)


def read_jsonl(lines):
    """[(object, original line)] plus the count of lines skipped as malformed (blank lines are not counted)."""
    out, bad = [], 0
    for ln in lines:
        if not ln.strip():
            continue
        try:
            o = json.loads(ln)
            if not isinstance(o, dict):
                raise ValueError("not an object")
            out.append((o, ln.rstrip("\n")))
        except ValueError:
            bad += 1
    return out, bad


def compute(timeline_lines, falco_lines):
    """-> dict(start, mttd, mttr, skipped, first, delta, max_skew).
    mttd / mttr: float seconds, or None when not detected / not restored.
    first: the counted alert line with the earliest EVENT time (Sidekick log order is not event order).
    delta: receipt - event time of that alert, None if no `_received`. max_skew: largest |delta| over counted alerts."""
    tl, skipped = read_jsonl(timeline_lines)
    fa, bad = read_jsonl(falco_lines)
    skipped += bad
    start, restore = None, None
    for o, _ in tl:
        try:
            t, stage, ev = parse_t(o["t"]), int(o["stage"]), o["event"]
        except (KeyError, TypeError, ValueError, AttributeError):
            skipped += 1
            continue
        if stage == 1 and ev == "start":
            start = t if start is None else min(start, t)
        elif ev == "restore":
            restore = t if restore is None else max(restore, t)
    alerts = []  # (event time, receipt time or None, original line)
    for o, line in fa:
        try:
            rule, t = o["rule"], parse_t(o["time"])
        except (KeyError, TypeError, ValueError, AttributeError):
            skipped += 1
            continue
        if not (isinstance(rule, str) and rule.startswith("Lab API")):
            continue
        try:
            recv = parse_t(o["_received"])
        except (KeyError, TypeError, ValueError, AttributeError):
            recv = None
        alerts.append((t, recv, line))
    r = {"start": start, "mttd": None, "mttr": None, "skipped": skipped, "first": None, "delta": None, "max_skew": None}
    if start is None:
        return r
    hits = [a for a in alerts if a[0] >= start]
    if hits:
        t, recv, line = min(hits, key=lambda a: a[0])
        r["mttd"] = (t - start).total_seconds()
        r["first"] = line
        if recv is not None:
            r["delta"] = (recv - t).total_seconds()
        skews = [abs((a[1] - a[0]).total_seconds()) for a in hits if a[1] is not None]
        r["max_skew"] = max(skews) if skews else None
    if restore is not None and restore >= start:
        r["mttr"] = (restore - start).total_seconds()
    return r


def fmt(v, missing):
    return missing if v is None else "%.3f s" % v


def load(run, root):
    d = os.path.join(root, run)
    with open(os.path.join(d, "timeline.jsonl"), encoding="utf-8") as f:
        tl = f.readlines()
    try:
        with open(os.path.join(d, "falco.jsonl"), encoding="utf-8") as f:
            fa = f.readlines()
    except OSError:
        fa = []  # no alert file = nothing was detected
    return tl, fa


def report(run, root=ROOT, require_detected=False):
    """Print the report; return the exit code: 0 ok, 1 not detected (only with require_detected), 2 unusable input."""
    try:
        tl, fa = load(run, root)
    except OSError as e:
        print("report: cannot read timeline: %s" % e, file=sys.stderr)
        return 2
    r = compute(tl, fa)
    if r["start"] is None:
        print("report: no stage-1 start mark in the timeline", file=sys.stderr)
        return 2
    print("MTTD: " + fmt(r["mttd"], "not detected"))
    print("MTTR: " + fmt(r["mttr"], "not restored"))
    print("sidekick receipt - event time (first alert): " + fmt(r["delta"], "n/a"))
    if r["max_skew"] is not None and r["max_skew"] > MAX_SKEW:
        print("WARN: receipt and event time differ by %.3f s (> %.0f s): Falco event time may have drifted from the "
              "host clock (host sleep?), so MTTD is not trustworthy" % (r["max_skew"], MAX_SKEW))
    print("caveat: " + CAVEAT)
    if r["skipped"]:
        print("note: skipped %d malformed line(s)" % r["skipped"], file=sys.stderr)
    if require_detected and r["mttd"] is None:
        print("report FAIL: not detected (no lab-rule alert at or after the stage-1 start)", file=sys.stderr)
        return 1
    return 0


def first_alert(run, root=ROOT):
    """The counted alert line with the earliest event time, or None."""
    tl, fa = load(run, root)
    return compute(tl, fa)["first"]


def mark(run, stage, event, root=ROOT):
    if not RUN_RE.match(run):
        sys.exit("mark: bad run id %r" % run)
    if not re.fullmatch(r"[0-9]+", stage):
        sys.exit("mark: stage must be an integer, got %r" % stage)
    t = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    d = os.path.join(root, run)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "timeline.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"t": t, "stage": int(stage), "event": event}) + "\n")
    return t


def A(t, rule="Lab API unexpected process", recv=None):
    o = {"time": t, "rule": rule}
    if recv:
        o["_received"] = recv
    return json.dumps(o)


def selfcheck():
    start = '{"t": "2026-12-04T10:00:00.000Z", "stage": 1, "event": "start"}'
    mid = '{"t": "2026-12-04T10:00:30.000Z", "stage": 3, "event": "start"}'
    restore = '{"t": "2026-12-04T10:01:35.000Z", "stage": 5, "event": "restore"}'
    tl = [start, mid, restore]

    # correct MTTD / MTTR; Falco's nanosecond timestamps parse
    r = compute(tl, [A("2026-12-04T10:00:12.000000000Z")])
    assert r["mttd"] == 12.0 and r["mttr"] == 95.0, r

    # earliest alert at/after start, not a later one (input order scrambled), not one before start
    r = compute(tl, [A("2026-12-04T10:00:20Z"), A("2026-12-04T10:00:05.5Z"), A("2026-12-04T09:59:50Z"),
                     A("2026-12-04T10:00:40Z")])
    assert r["mttd"] == 5.5, r
    # an alert exactly at start counts (at or after)
    assert compute(tl, [A("2026-12-04T10:00:00.000Z")])["mttd"] == 0.0

    # first = the earliest by EVENT time, not the first in log order
    r = compute(tl, [A("2026-12-04T10:00:20Z"), A("2026-12-04T10:00:05.5Z"), A("2026-12-04T09:59:50Z")])
    assert json.loads(r["first"])["time"] == "2026-12-04T10:00:05.5Z", r

    # only alerts before start, or other rules: not detected, never 0
    r = compute(tl, [A("2026-12-04T09:59:59.999Z"), A("2026-12-04T10:00:03Z", rule="Terminal shell in container")])
    assert r["mttd"] is None and r["first"] is None and r["start"] is not None, r
    assert compute(tl, [])["mttd"] is None

    # no restore mark: not restored
    r = compute([start], [A("2026-12-04T10:00:12Z")])
    assert r["mttd"] == 12.0 and r["mttr"] is None, r

    # malformed lines (garbage, wrong type, bad time, missing fields) are skipped and counted, never crash
    r = compute(["{not json", start, "[1]", '{"t":"nope","stage":1,"event":"start"}', restore],
                ["garbage", '{"rule":"Lab API x"}', '{"time":"bad","rule":"Lab API x"}', A("2026-12-04T10:00:08Z")])
    assert r["mttd"] == 8.0 and r["mttr"] == 95.0 and r["skipped"] == 6, r

    # no start mark at all
    assert compute([mid], [A("2026-12-04T10:00:08Z")])["start"] is None

    # receipt - event time: reported for the first alert, skew taken over all counted alerts
    r = compute(tl, [A("2026-12-04T10:00:12Z", recv="2026-12-04T10:00:12.006Z"),
                     A("2026-12-04T10:00:13Z", recv="2026-12-04T10:00:18Z")])
    assert abs(r["delta"] - 0.006) < 1e-6 and abs(r["max_skew"] - 5.0) < 1e-6, r
    assert compute(tl, [A("2026-12-04T10:00:12Z")])["delta"] is None

    with tempfile.TemporaryDirectory() as tmp:
        # mark writes a parsable line with the documented keys; bad ids are rejected
        t = mark("run1", "1", "start", root=tmp)
        with open(os.path.join(tmp, "run1", "timeline.jsonl"), encoding="utf-8") as f:
            o = json.loads(f.read())
        assert set(o) == {"t", "stage", "event"} and o["t"] == t and o["stage"] == 1, o
        parse_t(o["t"])
        for bad in ("../x", "a/b", ""):
            try:
                mark(bad, "1", "x", root=tmp)
            except SystemExit:
                continue
            raise AssertionError("accepted bad run id %r" % bad)

        # report() end to end through the file I/O path
        def write(run, tl_lines, fa_lines):
            os.makedirs(os.path.join(tmp, run), exist_ok=True)
            with open(os.path.join(tmp, run, "timeline.jsonl"), "w", encoding="utf-8") as f:
                f.write("\n".join(tl_lines) + "\n")
            if fa_lines is not None:
                with open(os.path.join(tmp, run, "falco.jsonl"), "w", encoding="utf-8") as f:
                    f.write("\n".join(fa_lines) + "\n")

        def run_report(run, **kw):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = report(run, root=tmp, **kw)
            return rc, out.getvalue(), err.getvalue()

        write("ok", tl, [A("2026-12-04T09:59:00Z"), A("2026-12-04T10:00:30Z"),
                         A("2026-12-04T10:00:12Z", recv="2026-12-04T10:00:12.006Z")])
        rc, out, err = run_report("ok")
        assert rc == 0 and "MTTD: 12.000 s\n" in out and "MTTR: 95.000 s\n" in out, (rc, out, err)
        assert "receipt - event time (first alert): 0.006 s\n" in out and "caveat: " + CAVEAT in out, out
        assert "WARN" not in out, out
        assert json.loads(first_alert("ok", root=tmp))["time"] == "2026-12-04T10:00:12Z"

        # clock drift is flagged, not silently passed
        write("drift", tl, [A("2026-12-04T10:00:12Z", recv="2026-12-04T10:00:17Z")])
        rc, out, _ = run_report("drift")
        assert rc == 0 and "WARN" in out and "MTTD: 12.000 s" in out, (rc, out)

        # not detected: report says so (never 0); --require-detected turns it into a non-zero exit
        for fa in ([A("2026-12-04T09:59:00Z")], None):  # alert only before start / no falco.jsonl at all
            write("none", tl, fa)
            rc, out, _ = run_report("none")
            assert rc == 0 and "MTTD: not detected\n" in out and "caveat: " in out, (rc, out)
            rc, out, err = run_report("none", require_detected=True)
            assert rc == 1 and "MTTD: not detected" in out and "not detected" in err, (rc, out, err)
        assert first_alert("none", root=tmp) is None
        write("ok2", tl, [A("2026-12-04T10:00:12Z")])
        assert run_report("ok2", require_detected=True)[0] == 0

        # no restore mark: not restored; no start mark: unusable input
        write("norestore", [start], [A("2026-12-04T10:00:12Z")])
        assert "MTTR: not restored\n" in run_report("norestore")[1]
        write("nostart", [mid], [A("2026-12-04T10:00:12Z")])
        assert run_report("nostart")[0] == 2
        assert run_report("missing-run")[0] == 2
    print("timeline selfcheck ok")


def main(argv):
    if argv[1:] == ["--selfcheck"]:
        return selfcheck()
    if len(argv) == 5 and argv[1] == "mark":
        print(mark(argv[2], argv[3], argv[4]))
        return 0
    if len(argv) in (3, 4) and argv[1] == "report":
        if not RUN_RE.match(argv[2]) or (len(argv) == 4 and argv[3] != "--require-detected"):
            sys.exit(__doc__)
        return report(argv[2], require_detected=len(argv) == 4)
    if len(argv) == 3 and argv[1] == "first-alert":
        if not RUN_RE.match(argv[2]):
            sys.exit("first-alert: bad run id %r" % argv[2])
        line = first_alert(argv[2])
        if line is None:
            print("first-alert: no counted alert", file=sys.stderr)
            return 1
        print(line)
        return 0
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
