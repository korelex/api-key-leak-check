# Benchmark results: api-key-leak-check vs gitleaks, TruffleHog and detect-secrets

Run on 2026-12-09 against api-key-leak-check 1.1.0 (commit 6d07222), gitleaks 8.30.0, TruffleHog 3.92.4 and detect-secrets 1.5.0, on a 4-vCPU Linux container. How to reproduce: [README.md](README.md).

## Summary

- **Leak paths are the real difference.** api-key-leak-check caught 29 of 30 AI-app leak paths. The best general secret scanner (gitleaks) caught 18. Nine of the 30 cases have no key in the repo at all (a `VITE_` key used with `dangerouslyAllowBrowser`, a Dockerfile that copies a local `.env`, CI that runs `printenv`, code that logs `process.env`). No secret scanner looks for those, by design.
- **On key detection it is gitleaks plus a little.** With gitleaks installed it found 28 of 28 key types (27 on one of three seeds), the same as gitleaks alone. Without gitleaks it found 17 of 28. It misses 11 AI-provider formats, 5 of which have fixed prefixes that would be easy to add.
- **It is the noisiest of the four on real code.** On openai-cookbook it printed 70 findings. 5 of them were useful. Almost all the noise comes from four patterns, each fixable (see "What to fix before launch").
- **Speed is fine on app-sized repos** (1 to 5 seconds). On a 1 GB history it took 39 s on its own and 244 s with gitleaks. Most of that is gitleaks.
- **The benchmark has a home-team bias.** We wrote the corpus after reading what the tool checks, so the leak-path track tests that it does what it claims, and that the others don't. It does not measure how common each path is in the wild. Run the corpus, add cases, and tell us where it's wrong.

## 1. Seeded corpus

75 small git repos built by [`gen_corpus.py`](gen_corpus.py). Keys are fabricated in each provider's real format. We ran three seeds (1337, 7, 2026); totals moved by at most one case per tool. The table shows seed 1337. The full per-case tables are in [`results/`](results/).

| Track | api-key-leak-check | …without gitleaks | gitleaks | TruffleHog | TruffleHog incl. filtered | detect-secrets |
|---|---|---|---|---|---|---|
| D: key types found (of 28) | 27 (28, 28) | 17 | 27 (28, 28) | 18 | 18 | 28 |
| P: leak paths found (of 30) | **29** | **29** | 18 | 17 (18, 18) | 18 | 9 (10, 9) |
| N: clean cases flagged (of 15, lower is better) | 3 | 3 | 1 | 0 | 1 | 1 |

Numbers in brackets are seeds 7 and 2026, where they differ.

### D: key detection (28 cases)

One key per case, assigned to an obvious variable in a Python file (`MISTRAL_API_KEY = "..."`). This is the easy context for every tool.

| Missed by | Key types |
|---|---|
| api-key-leak-check, with gitleaks | Azure OpenAI (32 hex characters) on 1 of 3 seeds: it relies on gitleaks' generic rule, which drops some random values |
| api-key-leak-check, without gitleaks | Mistral, Cohere, Azure OpenAI, Together, Perplexity (`pplx-`), Replicate (`r8_`), Fireworks (`fw_`), LangSmith (`lsv2_`), Pinecone (`pcsk_`), ElevenLabs, Supabase service-role JWT |
| gitleaks | Azure OpenAI on 1 of 3 seeds |
| TruffleHog | OpenRouter, Google/Gemini (`AIza`), Mistral, Cohere, Azure OpenAI, Together, Perplexity, Fireworks, Pinecone, Supabase service-role. Its debug log shows no detector even tried these files |
| detect-secrets | none: its keyword plugin flags any `*_KEY = "..."` with a value, which is also why it is the noisiest on real repos |

**About TruffleHog.** We ran it with `--no-verification`, because verifying would send the fake keys to providers. TruffleHog also hides unverified results it thinks are false positives, for example a key that happens to contain an English word ("ring"). That hid the `.env` key in P01 on one seed. A live key would be verified and shown, so the "incl. filtered" column (`--results=…,filtered_unverified`) is TruffleHog's ceiling. Verification is TruffleHog's main strength, and this benchmark can't test it.

### P: leak paths (30 cases)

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

The bold rows are the 10 checks that only api-key-leak-check has. In 9 of them there is no key in the repo to find. P21 is a miss: the logging check only knows `logger.` and `logging.`, not a logger named `log`.

Two notes on fairness. GitHub Actions masks exact secret values in logs, so P17 uses a base64-transformed value, which is not masked. And in P15 we count only a finding on the Dockerfile: a tool that reports the key in the gitignored `.env` has found a local key, not the leak into the image.

### N: clean cases (15 cases)

| Tool | False alarms |
|---|---|
| api-key-leak-check | N03: `console.error("OPENAI_API_KEY is not set")` and `print("Set ANTHROPIC_API_KEY first")` flagged as logging secrets (MEDIUM). N04: `VITE_SUPABASE_ANON_KEY` and `VITE_STRIPE_PUBLISHABLE_KEY`, which are public by design, flagged **HIGH**. N11: an all-`x` fake key in a test file (MEDIUM, file and history) |
| gitleaks | N11 (file and history) |
| TruffleHog | none (N11 only with filtered results shown) |
| detect-secrets | N08: a base64 plot in a notebook |

Judgment cases, not scored: every tool flags a key in a gitignored `.env.local` (api-key-leak-check rates it LOW). Every tool except TruffleHog flags a Firebase web `apiKey`, which is public by design but can call Gemini if that API is enabled on the same Google Cloud project.

## 2. Real repos: speed and noise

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

**chatbot-ui:** 8 of the 12 are HIGH `public-env-prefix` findings on `NEXT_PUBLIC_SUPABASE_ANON_KEY`, which is public by design. Supabase is common in AI apps, so this will be the first thing many users see. 2 are Supabase's published local-development service-role JWT (gitleaks flags it too).

## What to fix before launch

In order of impact on what a new user sees:

1. **Skip placeholder keys.** Drop values with very low variety, like `sk-xxxx…`, `sk-…XXXX` and `x` × 93. That removes 15 HIGH findings on openai-cookbook and the N11 false alarm.
2. **Narrow `logs-env`.** Flag a log call only when it passes the env object or the key variable (`print(os.environ)`, `log(f"{OPENAI_API_KEY}")`), not when the key's name is inside a string literal. That removes 35 findings on openai-cookbook and both N03 false alarms. Also accept `log.` and other logger names, which fixes the P21 miss.
3. **Allowlist public-by-design names** in `public-env-prefix`: `*_ANON_KEY`, `*_PUBLISHABLE_KEY`, `*_PUBLIC_KEY`, `POSTHOG_KEY`, `SENTRY_DSN`, and similar. Or rate them LOW with a note. That removes 8 HIGH findings on chatbot-ui and the N04 false alarm.
4. **Add built-in patterns for prefixed AI keys:** Perplexity `pplx-`, Replicate `r8_`, Fireworks `fw_`, LangSmith `lsv2_`, Pinecone `pcsk_`, Supabase service-role JWT. Then users without gitleaks find 23 of 28 key types, up from 17.
5. **Private-key marker:** require a key body after the header, so a line that only mentions the header is not a finding.
6. **README accuracy:** "generic keys (Mistral, Azure OpenAI)" via gitleaks is only partly true. Azure's 32-hex keys were missed on 1 of 3 seeds, by gitleaks too.

## What this means for positioning

Lead with leak paths, not key count: "finds the ways AI apps leak keys that secret scanners can't see". Gitleaks, TruffleHog and detect-secrets search for key-shaped strings, and they do it well. api-key-leak-check's unique value is the 10 checks where there is nothing key-shaped to find. Present it as a companion to gitleaks (it already uses gitleaks when installed), not a replacement. Don't claim better precision until fixes 1 to 3 ship and the real-repo numbers are re-run.

## Limits

- Synthetic keys in simple contexts. Real code has more varied contexts, and some tools use context more than others.
- The corpus is ours. The leak-path track was written knowing the tool's checks. Outside cases are welcome.
- TruffleHog without verification is not TruffleHog at full strength.
- Three real repos is a small sample. The noise numbers show which patterns cause noise, not a general false-positive rate.
- Each tool ran with defaults. Tuning (gitleaks config, detect-secrets baselines and filters) would change the noise numbers.
