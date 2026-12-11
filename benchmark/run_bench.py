#!/usr/bin/env python3
"""Run every scanner on every corpus case and score the results.

Usage: python3 -I benchmark/run_bench.py CORPUS_DIR OUT_DIR

Needs on PATH (or via env vars): gitleaks (GITLEAKS), trufflehog (TRUFFLEHOG),
detect-secrets (DETECT_SECRETS). Writes OUT_DIR/raw/<tool>/<case>.txt,
OUT_DIR/results.json and OUT_DIR/results.md.

Scoring
  leak case  : found if any finding's path matches one of the case's `where`
               globs. A finding elsewhere in the case does not count.
  clean case : any finding at all (any severity) is a false alarm.
  info case  : reported only, not scored.
Each tool scans both the files on disk and the git history, the way its docs
describe: gitleaks dir + gitleaks git, trufflehog filesystem + trufflehog git,
detect-secrets scan --all-files (it has no history scan),
api-key-leak-check (one run covers both).
TruffleHog runs with --no-verification: the keys are fake, and verification
would send them to the providers.
"""
import fnmatch
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "..", "api-key-leak-check", "scripts", "scan_code.sh")
GITLEAKS = os.environ.get("GITLEAKS") or shutil.which("gitleaks")
TRUFFLEHOG = os.environ.get("TRUFFLEHOG") or shutil.which("trufflehog")
DETECT_SECRETS = os.environ.get("DETECT_SECRETS") or shutil.which("detect-secrets")
# The bash on PATH: on Windows, a bare "bash" in subprocess finds WSL's System32\bash.exe first.
BASH = os.environ.get("BASH_BIN") or shutil.which("bash") or "bash"


def run(cmd, cwd=None, env=None):
    t = time.perf_counter()
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return p.stdout, p.stderr, time.perf_counter() - t


def rel(path, repo):
    path = path.replace("\\", "/")
    for pre in (os.path.realpath(repo) + "/", repo.rstrip("/") + "/"):
        if path.startswith(pre):
            path = path[len(pre):]
    return path[2:] if path.startswith("./") else path


# Each scanner returns (findings, seconds, raw_text); a finding is (path, where, label).
def akl(repo, gitleaks_on):
    env = dict(os.environ)
    if gitleaks_on and GITLEAKS:
        env["PATH"] = os.path.dirname(GITLEAKS) + os.pathsep + env["PATH"]
    # Forward slashes: Git Bash on Windows reads a backslash path as escapes.
    cmd = [BASH, SCAN.replace(os.sep, "/")] + ([] if gitleaks_on else ["--no-gitleaks"]) + [repo.replace(os.sep, "/")]
    out, err, s = run(cmd, env=env)
    found = []
    for line in out.splitlines():
        parts = [x.strip() for x in line.split(" | ")]
        if len(parts) < 4 or parts[0] not in ("HIGH", "MEDIUM", "LOW"):
            continue
        loc = parts[2]
        if "@" in loc:
            path, where = loc.split("@", 1)[0], "history"
        else:
            path, where = re.sub(r":\d+$", "", loc), "file"
        found.append((path, where, f"{parts[0]} {parts[1]}"))
    return found, s, out + err


def gitleaks(repo):
    found, total, raw = [], 0.0, ""
    for mode in ("dir", "git"):
        out, err, s = run([GITLEAKS, mode, repo, "--report-format", "json", "--report-path", "-",
                           "--exit-code", "0", "--no-banner", "--log-level", "error", "--redact"])
        total += s
        raw += f"## {mode}\n{out}\n{err}"
        for f in json.loads(out or "[]") or []:
            found.append((rel(f["File"], repo), "file" if mode == "dir" else "history", f["RuleID"]))
    return found, total, raw


def trufflehog(repo, with_filtered=False):
    found, total, raw = [], 0.0, ""
    extra = ["--results=verified,unverified,unknown,filtered_unverified"] if with_filtered else []
    for mode, target in (("filesystem", repo), ("git", "file://" + repo)):
        out, err, s = run([TRUFFLEHOG, mode, target, "--no-verification", "--json", "--no-update"] + extra)
        total += s
        raw += f"## {mode}\n{err[-2000:]}\n"
        for line in out.splitlines():
            try:
                f = json.loads(line)
            except ValueError:
                continue
            if "DetectorName" not in f:
                continue
            raw += json.dumps({k: f.get(k) for k in ("DetectorName", "SourceMetadata")}) + "\n"
            data = f.get("SourceMetadata", {}).get("Data", {})
            if mode == "filesystem":
                found.append((rel(data.get("Filesystem", {}).get("file", "?"), repo), "file", f["DetectorName"]))
            else:
                found.append((rel(data.get("Git", {}).get("file", "?"), repo), "history", f["DetectorName"]))
    return found, total, raw


def detect_secrets(repo):
    out, err, s = run([DETECT_SECRETS, "scan", "--all-files", "."], cwd=repo)
    found = []
    for path, items in (json.loads(out or "{}").get("results") or {}).items():
        for it in items:
            found.append((rel(path, repo), "file", it["type"]))
    return found, s, out + err


TOOLS = {
    "api-key-leak-check": lambda r: akl(r, True),
    "api-key-leak-check (no gitleaks)": lambda r: akl(r, False),
    "gitleaks": gitleaks,
    "trufflehog": trufflehog,
    # Unverified results that TruffleHog hides as likely false positives (e.g.
    # the fake key happens to contain a dictionary word). A live key would be
    # verified instead and shown, so this column is TruffleHog's ceiling.
    "trufflehog (incl. filtered)": lambda r: trufflehog(r, True),
    "detect-secrets": detect_secrets,
}


def matches(path, globs):
    return any(fnmatch.fnmatch(path, g) for g in globs)


def main(corpus, outdir):
    corpus = os.path.realpath(corpus)
    cases = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(corpus, "*.json")))]
    os.makedirs(outdir, exist_ok=True)
    versions = {
        "api-key-leak-check": run(["bash", SCAN, "--version"])[0].strip(),
        "gitleaks": run([GITLEAKS, "version"])[0].strip(),
        "trufflehog": (lambda o: (o[0] + o[1]).strip())(run([TRUFFLEHOG, "--version"])),
        "detect-secrets": run([DETECT_SECRETS, "--version"])[0].strip(),
    }
    results = {"versions": versions, "cases": cases, "runs": {}}
    # ONLY="tool,tool" re-runs just those tools and keeps the others from an
    # earlier results.json in OUT_DIR (the other scanners did not change).
    only = [t for t in os.environ.get("ONLY", "").split(",") if t]
    prev = os.path.join(outdir, "results.json")
    if only and os.path.exists(prev):
        results["runs"] = json.load(open(prev))["runs"]
    for tool, fn in TOOLS.items():
        if only and tool not in only:
            continue
        rawdir = os.path.join(outdir, "raw", re.sub(r"[^a-z0-9]+", "-", tool.lower()).strip("-"))
        os.makedirs(rawdir, exist_ok=True)
        per = {}

        def one(c):
            repo = os.path.join(corpus, c["id"])
            found, secs, raw = fn(repo)
            with open(os.path.join(rawdir, c["id"] + ".txt"), "w") as fh:
                fh.write(raw)
            hit = [f for f in found if matches(f[0], c["where"])]
            return c["id"], {"findings": sorted(set(found)), "hit": bool(hit), "seconds": round(secs, 3)}
        # Cases run in parallel, so per-case times are not a speed measure;
        # speed is measured separately on real repos (bench_realworld.sh).
        with ThreadPoolExecutor(max_workers=int(os.environ.get("JOBS", "4"))) as ex:
            for cid, r in ex.map(one, cases):
                per[cid] = r
            results["runs"][tool] = per
        print(f"ran {tool}", file=sys.stderr)
    with open(os.path.join(outdir, "results.json"), "w") as fh:
        json.dump(results, fh, indent=1)
    with open(os.path.join(outdir, "results.md"), "w") as fh:
        fh.write(report(results))
    print(report(results))


def report(res):
    cases, runs = res["cases"], res["runs"]
    tools = list(runs)
    by = lambda t, e: [c for c in cases if c["track"] == t and c["expect"] == e]
    L = []
    L.append("Versions: " + ", ".join(f"{k} {v}" for k, v in res["versions"].items()) + "\n")
    L.append("| Track | " + " | ".join(tools) + " |")
    L.append("|---|" + "---|" * len(tools))

    def row(name, cs, f):
        L.append(f"| {name} | " + " | ".join(f(t, cs) for t in tools) + " |")
    hits = lambda t, cs: f"{sum(runs[t][c['id']]['hit'] for c in cs)}/{len(cs)}"
    row("Key detection (D, found)", by("D", "leak"), hits)
    row("Leak paths (P, found)", by("P", "leak"), hits)
    row("Clean cases flagged (N, lower is better)", by("N", "clean"),
        lambda t, cs: f"{sum(bool(runs[t][c['id']]['findings']) for c in cs)}/{len(cs)}")
    row("Findings on clean cases", by("N", "clean"), lambda t, cs: str(sum(len(runs[t][c['id']]['findings']) for c in cs)))
    L.append("")
    L.append("| Case | Title | " + " | ".join(tools) + " |")
    L.append("|---|---|" + "---|" * len(tools))
    for c in cases:
        cells = []
        for t in tools:
            r = runs[t][c["id"]]
            if c["expect"] == "leak":
                cells.append("found" if r["hit"] else "**missed**")
            elif c["expect"] == "clean":
                cells.append("clean" if not r["findings"] else f"**{len(r['findings'])} false**")
            else:
                cells.append("flagged" if r["hit"] else "silent")
        L.append(f"| {c['id']} | {c['title']} | " + " | ".join(cells) + " |")
    L.append("")
    L.append("False alarms on clean cases, by tool:\n")
    for t in tools:
        fs = [(c["id"], f) for c in by("N", "clean") for f in runs[t][c["id"]]["findings"]]
        if fs:
            L.append(f"- **{t}**: " + "; ".join(f"{cid} `{p}` ({lab})" for cid, (p, w, lab) in fs))
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
