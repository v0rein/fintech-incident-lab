#!/usr/bin/env python3
"""Incident timeline: `mark` appends events, `report` computes MTTD and MTTR. Stdlib only.

  timeline.py mark <run> <stage> <event>   append {"t","stage","event"} to evidence/<run>/timeline.jsonl, print t
  timeline.py report <run>                 MTTD / MTTR in seconds from evidence/<run>/{timeline,falco}.jsonl
  timeline.py --selfcheck                  fixtures, no cluster needed (CI gate: `make selfcheck`)

MTTD = FIRST lab-rule Falco alert at or after the stage-1 start mark, minus that mark. The lab rules fire once per
spawned process, so one attack gives several alerts; an alert before the start (warm-up canary, an earlier run)
never counts. MTTR = the `restore` mark (any stage; Task 12 writes it) minus the stage-1 start.
"""
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "evidence")
RUN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def parse_t(s):
    """ISO-8601 UTC ('Z' or +00:00, any fraction length) -> aware datetime. Falco uses nanoseconds."""
    s = s.strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # datetime keeps microseconds only
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        raise ValueError("no timezone")
    return d.astimezone(timezone.utc)


def read_jsonl(lines):
    """Parsed objects plus the count of lines skipped as malformed (blank lines are not counted)."""
    out, bad = [], 0
    for ln in lines:
        if not ln.strip():
            continue
        try:
            o = json.loads(ln)
            if not isinstance(o, dict):
                raise ValueError("not an object")
            out.append(o)
        except ValueError:
            bad += 1
    return out, bad


def compute(timeline_lines, falco_lines):
    """-> dict(start, mttd, mttr, skipped). mttd / mttr are float seconds, or None when not detected / not restored."""
    tl, skipped = read_jsonl(timeline_lines)
    fa, bad = read_jsonl(falco_lines)
    skipped += bad
    start, restore = None, None
    for o in tl:
        try:
            t, stage, ev = parse_t(o["t"]), int(o["stage"]), o["event"]
        except (KeyError, TypeError, ValueError, AttributeError):
            skipped += 1
            continue
        if stage == 1 and ev == "start":
            start = t if start is None else min(start, t)
        elif ev == "restore":
            restore = t if restore is None else max(restore, t)
    alerts = []
    for o in fa:
        try:
            rule, t = o["rule"], parse_t(o["time"])
        except (KeyError, TypeError, ValueError, AttributeError):
            skipped += 1
            continue
        if isinstance(rule, str) and rule.startswith("Lab API"):
            alerts.append(t)
    mttd = mttr = None
    if start is not None:
        hits = [t for t in alerts if t >= start]
        if hits:
            mttd = (min(hits) - start).total_seconds()
        if restore is not None and restore >= start:
            mttr = (restore - start).total_seconds()
    return {"start": start, "mttd": mttd, "mttr": mttr, "skipped": skipped}


def fmt(v, missing):
    return missing if v is None else "%.3f s" % v


def report(run, root=ROOT):
    d = os.path.join(root, run)
    try:
        with open(os.path.join(d, "timeline.jsonl"), encoding="utf-8") as f:
            tl = f.readlines()
    except OSError as e:
        sys.exit("report: cannot read timeline: %s" % e)
    try:
        with open(os.path.join(d, "falco.jsonl"), encoding="utf-8") as f:
            fa = f.readlines()
    except OSError:
        fa = []  # no alert file = nothing was detected
    r = compute(tl, fa)
    if r["start"] is None:
        sys.exit("report: no stage-1 start mark in the timeline")
    print("MTTD: " + fmt(r["mttd"], "not detected"))
    print("MTTR: " + fmt(r["mttr"], "not restored"))
    if r["skipped"]:
        print("note: skipped %d malformed line(s)" % r["skipped"], file=sys.stderr)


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


def A(t, rule="Lab API unexpected process"):
    return json.dumps({"time": t, "rule": rule})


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

    # only alerts before start, or other rules: not detected, never 0
    r = compute(tl, [A("2026-12-04T09:59:59.999Z"), A("2026-12-04T10:00:03Z", rule="Terminal shell in container")])
    assert r["mttd"] is None and r["start"] is not None, r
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

    # mark writes a parsable line with the documented keys; bad ids are rejected
    with tempfile.TemporaryDirectory() as tmp:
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
    print("timeline selfcheck ok")


def main(argv):
    if argv[1:] == ["--selfcheck"]:
        return selfcheck()
    if len(argv) == 5 and argv[1] == "mark":
        print(mark(argv[2], argv[3], argv[4]))
        return
    if len(argv) == 3 and argv[1] == "report":
        if not RUN_RE.match(argv[2]):
            sys.exit("report: bad run id %r" % argv[2])
        return report(argv[2])
    sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
