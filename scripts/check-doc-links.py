#!/usr/bin/env python3
"""Fail if a markdown file points at a repo file that does not exist.

Checks the docs a reader follows from the README: relative links `[text](path)` and backticked repo paths such as
`evidence/r1/summary.md`. Standard library only, offline. It does not follow http(s) links and does not judge
whether a document is right, only that what it points at is there.

    python3 scripts/check-doc-links.py            check the default document set
    python3 scripts/check-doc-links.py FILE...    check these files
    python3 scripts/check-doc-links.py --selfcheck
"""
import os
import re
import sys
import tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DEFAULT = ["README.md", "docs/decisions.md", "docs/postmortem-r1.md", "docs/compliance-map.md",
           "evidence/r1/summary.md"]
# A backticked token counts as a repo path when it starts with one of these directories or is a known root file.
DIRS = ("evidence/", "docs/", "scripts/", "deploy/", "policies/", "falco/", "monitoring/", "internal/", "cmd/",
        ".github/", "terraform/")
ROOT_FILES = {"Makefile", "tools.env", "Dockerfile", "go.mod", "README.md"}
LINK = re.compile(r"\[[^\]]*\]\(([^)\s#]+)(?:#[^)]*)?\)")
TICK = re.compile(r"`([A-Za-z0-9_./-]+)`")


def candidates(text):
    for m in LINK.finditer(text):
        t = m.group(1)
        if "://" in t or t.startswith(("mailto:", "#")):
            continue
        yield "link", t
    for m in TICK.finditer(text):
        t = m.group(1)
        if t in ROOT_FILES or (t.startswith(DIRS) and "." in os.path.basename(t)):
            yield "path", t


def check(path, root=ROOT):
    """Return a list of problems for one markdown file."""
    full = os.path.join(root, path)
    if not os.path.isfile(full):
        return [f"{path}: the document itself does not exist"]
    with open(full, encoding="utf-8") as fh:
        text = fh.read()
    base = os.path.dirname(full)
    bad = []
    for kind, t in sorted(set(candidates(text))):
        if "<" in t or "*" in t:      # placeholders such as evidence/<run>/ or globs are not paths
            continue
        # links are relative to the document; backticked repo paths are relative to the repo root.
        options = [os.path.join(base, t)] if kind == "link" else [os.path.join(root, t), os.path.join(base, t)]
        if not any(os.path.exists(o) for o in options):
            bad.append(f"{path}: {kind} {t!r} does not exist")
    return bad


def _selfcheck():
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "docs"))
        os.makedirs(os.path.join(d, "evidence", "r1"))
        for rel in ("evidence/r1/summary.md", "docs/other.md", "Makefile"):
            with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                fh.write("x\n")
        good = ("See [the summary](../evidence/r1/summary.md#timeline), `evidence/r1/summary.md`, `Makefile`, "
                "[web](https://example.com/a.md), a placeholder `evidence/<run>/summary.md` and `scripts/*.sh`, "
                "and [a sibling](other.md).\n")
        with open(os.path.join(d, "docs", "good.md"), "w", encoding="utf-8") as fh:
            fh.write(good)
        assert check("docs/good.md", d) == [], check("docs/good.md", d)
        with open(os.path.join(d, "docs", "bad.md"), "w", encoding="utf-8") as fh:
            fh.write("Broken [link](../evidence/r1/gone.md) and `evidence/r1/nope.json` and `scripts/missing.sh`.\n")
        got = check("docs/bad.md", d)
        assert len(got) == 3, got
        assert any("gone.md" in g for g in got) and any("nope.json" in g for g in got), got
        assert any("missing.sh" in g for g in got), got
        assert check("docs/absent.md", d) == ["docs/absent.md: the document itself does not exist"]
        # a bare name with no directory is not guessed at: it is not checked as a repo path
        with open(os.path.join(d, "docs", "bare.md"), "w", encoding="utf-8") as fh:
            fh.write("The file `summary.md` is in the run directory.\n")
        assert check("docs/bare.md", d) == [], check("docs/bare.md", d)
    print("check-doc-links selfcheck ok")


def main(argv):
    if "--selfcheck" in argv:
        _selfcheck()
        return 0
    files = [a for a in argv[1:] if not a.startswith("-")] or DEFAULT
    problems = []
    for f in files:
        problems += check(f)
    for p in problems:
        print("FAIL " + p)
    if not problems:
        print("check-doc-links ok: %d document(s)" % len(files))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
