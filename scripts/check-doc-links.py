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


def tracked(root):
    """Set of repo-relative paths git tracks, or None when this is not a git checkout (then fall back to the disk).

    CI sees a clean checkout, so a document that points at an untracked or gitignored file (evidence/r1/raw/ is the
    usual one) would pass here and fail there. Asking git for the answer makes both agree.
    """
    import subprocess
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return {p for p in out.decode("utf-8", "replace").split("\0") if p}


def exists(full, root, files):
    """True if full is a tracked file, or a directory containing a tracked file; plain disk check without git."""
    if files is None:
        return os.path.exists(full)
    rel = os.path.relpath(os.path.normpath(full), root).replace(os.sep, "/")
    return rel in files or any(f.startswith(rel.rstrip("/") + "/") for f in files)


def check(path, root=ROOT, files=None):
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
        if not any(exists(o, root, files) for o in options):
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
        # a file that exists on disk but is NOT tracked by git must fail (CI sees only tracked files)
        import subprocess
        subprocess.run(["git", "-C", d, "init", "-q"], check=True)
        subprocess.run(["git", "-C", d, "add", "evidence/r1/summary.md", "Makefile", "docs/other.md"], check=True)
        with open(os.path.join(d, "evidence", "r1", "untracked.txt"), "w", encoding="utf-8") as fh:
            fh.write("x\n")
        with open(os.path.join(d, "docs", "ut.md"), "w", encoding="utf-8") as fh:
            fh.write("See `evidence/r1/untracked.txt` and `evidence/r1/summary.md`.\n")
        gf = tracked(d)
        assert gf is not None and "evidence/r1/summary.md" in gf and "evidence/r1/untracked.txt" not in gf, gf
        got = check("docs/ut.md", d, gf)
        assert len(got) == 1 and "untracked.txt" in got[0], got
        assert check("docs/ut.md", d, None) == [], "without git the disk is the source of truth"
        # a bare name with no directory is not guessed at: it is not checked as a repo path
        with open(os.path.join(d, "docs", "bare.md"), "w", encoding="utf-8") as fh:
            fh.write("The file `summary.md` is in the run directory.\n")
        assert check("docs/bare.md", d) == [], check("docs/bare.md", d)
    print("check-doc-links selfcheck ok")


def main(argv):
    if "--selfcheck" in argv:
        _selfcheck()
        return 0
    docs = [a for a in argv[1:] if not a.startswith("-")] or DEFAULT
    problems = []
    git_files = tracked(ROOT)
    for f in docs:
        problems += check(f, ROOT, git_files)
    for p in problems:
        print("FAIL " + p)
    if not problems:
        print("check-doc-links ok: %d document(s)" % len(docs))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
