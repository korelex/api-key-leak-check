# Benchmark results: api-key-leak-check vs gitleaks, TruffleHog and detect-secrets

Run on 2026-12-09 with gitleaks 8.30.0, TruffleHog 3.92.4 and detect-secrets 1.5.0, on a 4-vCPU Linux container. api-key-leak-check was measured twice: as released in 1.1.0 (commit 6d07222), and again after the fixes this benchmark led to (same branch as this file). How to reproduce: [README.md](README.md).

## Current results (1.2.0, scanner on its own)

Since this benchmark, the scanner became standalone: over 100 key types are built in, and it no longer needs or suggests any other scanner. Re-run on 2026-12-11 on the 111-case corpus (seed 1337), with no other scanner installed:

| | api-key-leak-check 1.2.0, on its own | gitleaks 8.30.1, for reference |
|---|---|---|
| Key types found (of 60) | **60** | 56 |
| Leak paths found (of 30) | **30** | 16 |
| Clean cases flagged (of 19) | 1 (N04: the intended LOW note on public-by-design keys) | |

The gitleaks column is from the run in [PR #7](https://github.com/korelex/api-key-leak-check/pull/7). The sections below are the original 2026-12-09 run on 1.1.0, when the scanner could optionally use gitleaks for key types it did not know. They are kept as published.

## After the fixes

The first run (below) found four noise patterns and some gaps. We fixed them, added regression tests, and re-ran api-key-leak-check on the same corpus and repos. The other scanners did not change.

| | Before | After |
|---|---|---|
| Leak paths found (of 30) | 29 | **30** |
| Key types found without gitleaks (of 28) | 17 | **23** |
| Key types found with gitleaks (of 28) | 27–28 | 27–28 |
| Clean cases flagged, with gitleaks (of 15) | 3 | 2 |
| Clean cases flagged, without gitleaks (of 15) | 3 | **1** |
| openai-cookbook: findings printed (useful) | 70 (5) | **21 (5)** |
| chatbot-ui: HIGH findings (useful) | 10 (0) | **2 (0)** |
| openai-cookbook time, with / without gitleaks | 244 s / 39 s | 257 s / 41 s |

What is left:

- **Clean cases.** N04's public-by-design keys (Supabase anon, Stripe publishable) are still reported, now at LOW with what to check, which is intended. N11's all-`x` fake key is now skipped by the built-in patterns, but gitleaks still reports it, and api-key-leak-check passes that through.
- **openai-cookbook, 16 noisy lines.** 10 are gitleaks generic-rule hits passed through (test data, a JSONL corpus, an `.env.example`). 2 are a placeholder private key in a notebook (file and history). 2 are `logs-env`: a commented-out `print(os.environ["OPENAI_API_KEY"])`, and `print(f"…{bool(ACCESS_TOKEN)}…")`, which logs only whether a token is set. 2 are LOW.
- **chatbot-ui.** The 2 HIGH findings are Supabase's published local-development service-role JWT, which gitleaks reports too. The 8 anon-key findings are now LOW, with a note to check Row Level Security.
- **Key types still missed without gitleaks:** Mistral, Cohere, Azure OpenAI, Together (no fixed prefix) and Supabase service-role JWTs. All are found by 1.2.0 on its own. With gitleaks: Azure OpenAI on 1 of 3 seeds.

Per-case tables: [`results/`](results/) (`*-before-fixes`, `*-after-fixes`).

## Before the fixes (v1.1.0, commit 6d07222)

Everything below describes the first run, on the released code.

### Summary

- **Leak paths are the real difference.** api-key-leak-check caught 29 of 30 AI-app leak paths. The best general secret scanner (gitleaks) caught 18. Nine of the 30 cases have no key in the repo at all (a `VITE_` key used with `dangerouslyAllowBrowser`, a Dockerfile that copies a local `.env`, CI that runs `printenv`, code that logs `process.env`). No secret scanner looks for those, by design.
- **On key detection it is gitleaks plus a little.** With gitleaks installed it found 28 of 28 key types (27 on one of three seeds), the same as gitleaks alone. Without gitleaks it found 17 of 28. It misses 11 AI-provider formats, 5 of which have fixed prefixes that would be easy to add.
- **It is the noisiest of the four on real code.** On openai-cookbook it printed 70 findings. 5 of them were useful. Almost all the noise comes from four patterns, each fixable (see "What to fix before launch").
- **Speed is fine on app-sized repos** (1 to 5 seconds). On a 1 GB history it took 39 s on its own and 244 s with gitleaks. Most of that is gitleaks.
- **The benchmark has a home-team bias.** We wrote the corpus after reading what the tool checks, so the leak-path track tests that it does what it claims, and that the others don't. It does not measure how common each path is in the wild. Run the corpus, add cases, and tell us where it's wrong.

### 1. Seeded corpus

75 small git repos built by [`gen_corpus.py`](gen_corpus.py). Keys are fabricated in each provider's real format. We ran three seeds (1337, 7, 2026); totals moved by at most one case per tool. The table shows seed 1337. The full per-case tables are in [`results/`](results/).

| Track | api-key-leak-check | …without gitleaks | gitleaks | TruffleHog | TruffleHog incl. filtered | detect-secrets |
|---|---|---|---|---|---|---|
| D: key types found (of 28) | 27 (28, 28) | 17 | 27 (28, 28) | 18 | 18 | 28 |
| P: leak paths found (of 30) | **29** | **29** | 18 | 17 (18, 18) | 18 | 9 (10, 9) |
| N: clean cases flagged (of 15, lower is better) | 3 | 3 | 1 | 0 | 1 | 1 |

Numbers in brackets are seeds 7 and 2026, where they differ.

#### D: key detection (28 cases)

One key per case, assigned to an obvious variable in a Python file (`MISTRAL_API_KEY = "..."`). This is the easy context for every tool.

| Missed by | Key types |
|---|---|
| api-key-leak-check, with gitleaks | Azure OpenAI (32 hex characters) on 1 of 3 seeds: it relies on gitleaks' generic rule, which drops some random values |
| api-key-leak-check, without gitleaks | Mistral, Cohere, Azure OpenAI, Together, Perplexity (`pplx-`), Replicate (`r8_`), Fireworks (`fw_`), LangSmith (`lsv2_`), Pinecone (`pcsk_`), ElevenLabs, Supabase service-role JWT |
| gitleaks | Azure OpenAI on 1 of 3 seeds |
| TruffleHog | OpenRouter, Google/Gemini (`AIza`), Mistral, Cohere, Azure OpenAI, Together, Perplexity, Fireworks, Pinecone, Supabase service-role. Its debug log shows no detector even tried these files |
| detect-secrets | none: its keyword plugin flags any `*_KEY = "..."` with a value, which is also why it is the noisiest on real repos |

**About TruffleHog.** We ran it with `--no-verification`, because verifying would send the fake keys to providers. TruffleHog also hides unverified results it thinks are false positives, for example a key that happens to contain an English word ("ring"). That hid the `.env` key in P01 on one seed. A live key would be verified and shown, so the "incl. filtered" column (`--results=…,filtered_unverified`) is TruffleHog's ceiling. Verification is TruffleHog's main strength, and this benchmark can't test it.

#### P: leak paths (30 cases)

| Case | api-key-leak-check | gitleaks | TruffleHog | detect-secrets |
|---|---|---|---|---|
| `.env` committed and tracked (P01) | yes | yes | seed-dependent | yes |
| `.env` committed then deleted, history only (P02) | yes | yes | yes | no (no history scan) |
| Key replaced by an env var, history only (P03) | yes | yes | yes | no |
| Key only on an unmerged branch (P04) | yes | yes | yes | no |
| Key in Vite `dist/` bundle, gitignored (P05) | yes | yes | yes | yes |
| `VITE_` key + `dangerouslyAllowBrowser`, no key on disk (P06) | **yes** | no | no | no |
| `NEXT_PUBLIC_` key in a client component, no key on disk (P07) | **yes** | no | no | no |
| Key in `.next/static` chunk (P08) | yes | yes | yes | no |
| Key only in a source map (P09) | yes | no | yes | no |
| Notebook cell sets the key (P10) | yes | no | yes | yes |
| Notebook output prints the key (P11) | yes | yes | yes | no |
| docker-compose `environment:` literal (P12) | yes | yes | yes | yes |
| Dockerfile `ENV KEY=literal` (P13) | yes | yes | yes | 1 of 3 seeds |
| Dockerfile `ARG`/`ENV` passes key, no literal (P14) | **yes** | no | no | no |
| `COPY . .` with no `.dockerignore`, local `.env` (P15) | **yes** | no | no | no |
| GitLab CI `printenv` (P16) | **yes** | no | no | no |
| GitHub Actions echoes a transformed secret (P17) | **yes** | no | no | no |
| Workflow with a key literal (P18) | yes | yes | yes | yes |
| `console.log(process.env)` (P19) | **yes** | no | no | no |
| `logging.info(os.environ)` (P20) | **yes** | no | no | no |
| `log.debug(f"...{OPENAI_API_KEY}")` (P21) | **no** | no | no | no |
| YAML settings file (P22) | yes | yes | yes | yes |
| Key hardcoded in a React file (P23) | yes | yes | yes | yes |
| `EXPO_PUBLIC_` key, no key on disk (P24) | **yes** | no | no | no |
| Gemini key in a fetch URL (P25) | yes | yes | no | no |
| `.env.production` with `NEXT_PUBLIC_` key committed (P26) | yes | yes | yes | yes |
| Setup script exports the key (P27) | yes | yes | yes | no |
| LangChain `openai_api_key=` argument (P28) | yes | yes | yes | no |
| MCP client config with key (P29) | yes | yes | yes | yes |
| Prefix-less Mistral key in a deleted `.env` (P30) | yes | yes | no | no |

The bold rows are the 10 checks that only api-key-leak-check has. In 9 of them there is no key in the repo to find. P21 was a miss: the logging check only knew `logger.` and `logging.`, not a logger named `log`. It is found after the fixes.

Two notes on fairness. GitHub Actions masks exact secret values in logs, so P17 uses a base64-transformed value, which is not masked. And in P15 we count only a finding on the Dockerfile: a tool that reports the key in the gitignored `.env` has found a local key, not the leak into the image.

#### N: clean cases (15 cases)

| Tool | False alarms |
|---|---|
| api-key-leak-check | N03: `console.error("OPENAI_API_KEY is not set")` and `print("Set ANTHROPIC_API_KEY first")` flagged as logging secrets (MEDIUM). N04: `VITE_SUPABASE_ANON_KEY` and `VITE_STRIPE_PUBLISHABLE_KEY`, which are public by design, flagged **HIGH**. N11: an all-`x` fake key in a test file (MEDIUM, file and history) |
| gitleaks | N11 (file and history) |
| TruffleHog | none (N11 only with filtered results shown) |
| detect-secrets | N08: a base64 plot in a notebook |

Judgment cases, not scored: every tool flags a key in a gitignored `.env.local` (api-key-leak-check rates it LOW). Every tool except TruffleHog flags a Firebase web `apiKey`, which is public by design but can call Gemini if that API is enabled on the same Google Cloud project.

### 2. Real repos: speed and noise

Full clones as of 2026-12-09. Each tool scanned files and full history. Times are medians of 3 runs (1 run for openai-cookbook). We read every finding by hand. "Useful" means a real key or a real leak pattern; we did not test whether any key still works.

| Repo | Size | api-key-leak-check | …without gitleaks | gitleaks | TruffleHog | detect-secrets (files only) |
|---|---|---|---|---|---|---|
| vercel/ai-chatbot @ a8989b5 | 665 commits, 183 files | 4.8 s, 0 findings | 1.5 s, 0 | 2.3 s, 0 | 8.0 s, 0 | 2.0 s, 0 |
| mckaywrigley/chatbot-ui @ 81328b6 | 475 commits, 320 files | 3.8 s, 0 useful of 12 | 1.0 s, 0 of 10 | 1.8 s, 0 of 1 | 7.4 s, 0 | 2.0 s, 0 of 5 |
| openai/openai-cookbook @ b95ea387 | 2,913 commits, 3,827 files, 1 GB `.git` | 244 s, **5 useful of 70** | 39 s | 147 s, 2 of 6 | 90 s, 3 of 20 | 1,118 s, 0 of 201 |

Findings are counted as each tool reports them. For TruffleHog and detect-secrets that is one per file and detector.

**Keys that look real.** openai-cookbook's history holds 3 values that look like real OpenAI keys, in 3 files. They are almost certainly revoked: OpenAI is a GitHub secret-scanning partner. api-key-leak-check and TruffleHog found all 3, gitleaks 2, detect-secrets 0 (it does not scan history).

**api-key-leak-check's 70 findings on openai-cookbook** (its SUMMARY line says 71: it counts one duplicate line that the output itself drops, a small bug):

| Count | What | Verdict |
|---|---|---|
| 4 | The 3 real-looking keys in history | useful |
| 1 | `REACT_APP_OPENAI_API_KEY` in a React demo page | useful: that demo does ship the key to the browser |
| 35 | `logs-env` on `print("OPENAI_API_KEY is ready")` and `"... not found"` | false alarm |
| 15 | `sk-xxxxxxxx…` placeholders matched as OpenAI keys (`sk-xxx…xxxx` in the output) | false alarm |
| 10 | gitleaks generic-rule hits passed through (test data, a JSONL corpus, `.env.example`) | false alarm |
| 3 | "Private key" marker on a placeholder and on code that checks for the marker | false alarm |
| 2 | LOW: `.env.example`, key-sprawl | informational |

**chatbot-ui:** 8 of the 12 are HIGH `public-env-prefix` findings. 7 are on `NEXT_PUBLIC_SUPABASE_ANON_KEY`, which is public by design, and 1 is on `NEXT_PUBLIC_OPENAI_ORGANIZATION_ID`, which is not a secret. Supabase is common in AI apps, so this would be the first thing many users see. 2 are Supabase's published local-development service-role JWT (gitleaks flags it too).

### What we fixed

All six items below are fixed on this branch, with regression tests. The "After the fixes" section above shows the results. In order of impact on what a new user sees:

1. **Skip placeholder keys.** Drop values with very low variety, like `sk-xxxx…`, `sk-…XXXX` and `x` × 93. That removes 15 HIGH findings on openai-cookbook and the N11 false alarm.
2. **Narrow `logs-env`.** Flag a log call only when it passes the env object or the key variable (`print(os.environ)`, `log(f"{OPENAI_API_KEY}")`), not when the key's name is inside a string literal. That removes 35 findings on openai-cookbook and both N03 false alarms. Also accept `log.` and other logger names, which fixes the P21 miss.
3. **Public-by-design names** in `public-env-prefix` (`*_ANON_KEY`, `*_PUBLISHABLE_KEY`, Firebase, PostHog and similar) are now LOW, with what to check. A Supabase `service_role` key behind a public prefix stays HIGH. Names that hold no secret (`*_ORGANIZATION_ID`, `*_BASE_URL`) are skipped.
4. **Built-in patterns for prefixed AI keys:** Perplexity `pplx-`, Replicate `r8_`, Fireworks `fw_`, LangSmith `lsv2_`, Pinecone `pcsk_` and ElevenLabs. Users without gitleaks now find 23 of 28 key types, up from 17. (A Supabase service-role JWT can't be told apart from other JWTs with a simple pattern. Since 1.2.0 the scanner decodes JWTs and reports a `service_role` key itself.)
5. **Private-key marker:** require a key body after the header, so a line that only mentions the header is not a finding.
6. **README accuracy:** "generic keys (Mistral, Azure OpenAI)" via gitleaks is only partly true. Azure's 32-hex keys were missed on 1 of 3 seeds, by gitleaks too. The README now says so.

Also fixed from internal test reports, in the same checks: the SUMMARY count included duplicate lines, `dangerouslyAllowBrowser` was reported in `.json` and `.csv` data files, and logging lower-case `api_key` / `apiKey` was missed.

## What this means for positioning

Lead with leak paths, not key count: "finds the ways AI apps leak keys that secret scanners can't see". Gitleaks, TruffleHog and detect-secrets search for key-shaped strings, and they do it well. api-key-leak-check's unique value is the 10 checks where there is nothing key-shaped to find. Since 1.2.0 it also covers key detection on its own, so it is a standalone tool and needs no other scanner. Even after the fixes it reports more than gitleaks or TruffleHog on real repos (on openai-cookbook, 18 distinct file findings against gitleaks' 6 and TruffleHog's 20, with the same 3 real-looking keys found by all three), so don't claim better precision.

## Limits

- The fixes were written after seeing these results, and re-measured on the same corpus and repos. A fresh corpus or new repos would be a fairer test of them.

- Synthetic keys in simple contexts. Real code has more varied contexts, and some tools use context more than others.
- The corpus is ours. The leak-path track was written knowing the tool's checks. Outside cases are welcome.
- TruffleHog without verification is not TruffleHog at full strength.
- Three real repos is a small sample. The noise numbers show which patterns cause noise, not a general false-positive rate.
- Each tool ran with defaults. Tuning (gitleaks config, detect-secrets baselines and filters) would change the noise numbers.
