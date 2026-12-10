# Benchmark: api-key-leak-check vs gitleaks, TruffleHog and detect-secrets

Results and analysis: [RESULTS.md](RESULTS.md).

This folder holds everything needed to reproduce the numbers:

| File | What it does |
|---|---|
| `gen_corpus.py` | Builds the seeded test corpus: 111 small git repos, one per case, each with a ground-truth sidecar (`<case>.json`) |
| `run_bench.py` | Runs every scanner on every case, scores it, writes `results.json` and `results.md` |
| `bench_realworld.py` | Times every scanner on real open-source AI repos and records what each one reports |

The corpus is never committed. Its keys are fabricated at run time in each provider's real format, from a seeded random generator, so the corpus is identical on every machine and this repo holds no key-shaped string. None of the keys work.

## Reproduce

```bash
# Scanners used for RESULTS.md (Linux x64 release binaries)
#   gitleaks 8.30.0, trufflehog 3.92.4, detect-secrets 1.5.0 (pip), ripgrep for api-key-leak-check
pip install detect-secrets==1.5.0
# put gitleaks and trufflehog on PATH, or point GITLEAKS= / TRUFFLEHOG= at them

python3 -I benchmark/gen_corpus.py /tmp/bench/corpus              # seed 1337 by default
python3 -I benchmark/run_bench.py /tmp/bench/corpus /tmp/bench/out  # about 10 minutes on 4 cores
cat /tmp/bench/out/results.md

# Seed sensitivity: the same, with --seed 7 and --seed 2026

# Speed and real-world noise
git clone https://github.com/vercel/ai-chatbot.git   /tmp/realrepos/ai-chatbot
git clone https://github.com/mckaywrigley/chatbot-ui.git /tmp/realrepos/chatbot-ui
git clone https://github.com/openai/openai-cookbook.git  /tmp/realrepos/openai-cookbook
python3 -I benchmark/bench_realworld.py /tmp/realrepos /tmp/bench/real 3
```

TruffleHog always runs with `--no-verification`: verifying would send the fake keys to the providers.

## How cases are scored

Each case declares which paths count as finding it (`where` in the sidecar).

- **Leak case** (tracks D and P): found if any finding points at one of those paths, in the files or in git history. A finding somewhere else in the case does not count. For example, in P15 (Dockerfile copies a local `.env` into the image) only a finding on the Dockerfile counts; a tool that reports the key in the gitignored `.env` has found a local key, not the leak.
- **Clean case** (track N): any finding at any severity is a false alarm.
- **Judgment case** (track I): reported, not scored, because reasonable tools disagree.

Each tool scans the files on disk and the full git history, the way its docs describe: `gitleaks dir` + `gitleaks git`, `trufflehog filesystem` + `trufflehog git`, `detect-secrets scan --all-files` (it has no history scan), and one run of `scan_code.sh`, which covers both.

## Adding a case

Add a `case(...)` call in `gen_corpus.py` under the right track, with the files to commit (a list of commits; `None` deletes a file), any files that exist on disk only (`local=`, for gitignored files), and the `where` globs that count as a hit. Build every key with the `Keys` helpers, never as a literal.
