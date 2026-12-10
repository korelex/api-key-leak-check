#!/usr/bin/env python3
"""Speed and noise on real open-source AI repos.

Usage: python3 -I benchmark/bench_realworld.py REPOS_DIR OUT_DIR [RUNS]

REPOS_DIR holds full clones (see README for the exact repos and commits).
Each tool scans files and full git history, as in run_bench.py, RUNS times
(default 3), one tool at a time. Reports the median wall time and what the
last run found. Findings are not triaged here: see RESULTS.md for the triage.
"""
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_bench as rb  # noqa: E402

TOOLS = {k: v for k, v in rb.TOOLS.items() if k != "trufflehog (incl. filtered)"}
# ONLY="api-key-leak-check,api-key-leak-check (no gitleaks)" re-times just those tools.
if os.environ.get("ONLY"):
    TOOLS = {k: v for k, v in TOOLS.items() if k in os.environ["ONLY"].split(",")}


def main(repos_dir, outdir, runs):
    os.makedirs(outdir, exist_ok=True)
    res = {}
    for name in sorted(os.listdir(repos_dir)):
        repo = os.path.join(repos_dir, name)
        if not os.path.isdir(os.path.join(repo, ".git")):
            continue
        res[name] = {}
        for tool, fn in TOOLS.items():
            times = []
            for _ in range(runs):
                found, secs, raw = fn(repo)
                times.append(secs)
            res[name][tool] = {"median_s": round(statistics.median(times), 2), "times": [round(t, 2) for t in times],
                               "findings": len(set(found)), "items": sorted(set(found))}
            print(f"{name:20} {tool:34} {statistics.median(times):8.2f}s  findings={len(set(found))}", flush=True)
    with open(os.path.join(outdir, "realworld.json"), "w") as fh:
        json.dump(res, fh, indent=1)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 3)
