# Changelog

## Unreleased

### Added
- **`tfstate-in-git` / `tfstate-in-git-history` (High):** Terraform state files (`*.tfstate`, `*.tfstate.backup`) that are, or ever were, committed are flagged, like committed `.env` files. State is plain JSON holding provider credentials and resource secrets, so a committed state file is a leak even when no known key pattern matches a value in it.

### Fixed
- **Self-scan failed when gitleaks is installed.** `tests/run_all.sh` scans the repo itself, and gitleaks' private-key rule matched a comment in `scan_code.sh` and two CHANGELOG lines that quote a full PEM header. They now describe the header without writing it out, so the self-scan reports `findings=0` again with gitleaks installed. No scanner behaviour changed.

## 1.2.0 — 2026-12-11

First public release. Includes the 1.1.0 fixes below, which were not released on their own.

### License
- **Apache License 2.0** (was MIT), with a NOTICE file. "Korelex" is a registered trademark; the license does not cover the name (see README, Trademarks).

### Added
- **Standalone key coverage: over 100 key types built in, no other scanner needed.** Written from each provider's published key format, in the same portable POSIX ERE: more AI providers (Langfuse, Helicone, Cerebras, Together AI, NVIDIA, Tavily, Firecrawl, LlamaCloud, E2B, RunPod, Browserbase, Hugging Face org tokens), cloud (AWS secret access keys, Google OAuth, Azure AD and storage keys, DigitalOcean, Alibaba, Heroku, Fly.io, Render, Cloudflare), payments (Stripe webhook secrets, Square, PayPal Braintree, Razorpay, Flutterwave, Plaid, Paddle, Shopify), messaging and email (Slack, Discord and Teams webhooks, Discord and Telegram bots, Twilio, SendGrid, Mailgun, Mailchimp, Resend, Brevo), databases (URLs with a password, Supabase secret keys and access tokens, Neon, PlanetScale, Databricks, Airtable, FCM, Contentful), JWTs (Supabase `service_role` keys named as such), PGP, PuTTY and age keys, and developer platforms (GitLab, Bitbucket, Atlassian, npm, PyPI, Docker Hub, Vercel, Netlify, Linear, Notion, Postman, Figma, Sentry, New Relic, Grafana, Doppler, 1Password, Vault, Terraform Cloud, Pulumi, CircleCI, Buildkite, SonarQube, PostHog, Mapbox, Dropbox). The README lists them all.
- **Keys with no fixed prefix** (Mistral, Cohere, Azure OpenAI, Deepgram, passwords): a secret-like name assigned a value that looks random (letters and digits, entropy of at least 3.5 bits per character, 3.0 for hex), that is not a placeholder, an env reference or a code identifier. High when the name names a provider, Medium otherwise; only in shared code, never in tests, docs or gitignored folders.
- False-alarm guards for the new types: JWTs are decoded, so Supabase anon keys, Supabase's published local-dev keys, expired tokens and the jwt.io sample are skipped; database URLs to local hosts or with `${VAR}` passwords are skipped; Discord bot tokens must start with a base64 user ID; values after a key prefix that read as code identifiers (`hvs.calculateValue`, `npm_packagejson…`) are skipped.

### Changed
- **Faster file and history scan.** Each file, and the history patch, is now searched once for all patterns instead of once per pattern. Without gitleaks, on Windows (Git Bash, grep): the 10-tool test repo 26 s → 11 s, and three real repos 20 s → 8 s, 98 s → 36 s and 173 s → 43 s. The four key-sprawl searches are now one.
- On the 10-tool benchmark test repo, the scanner alone (no gitleaks) now finds 15 of 15 keys (was 14: the Supabase `service_role` JWT), with 0 of 8 false alarms. On `benchmark/`'s corpus (now 111 cases), it finds 60 of 60 key types alone (was 24) with no new false alarm. Three real repos used for noise show no new finding.
- gitleaks is no longer suggested when it is missing. If it is installed it still runs, and its findings on a line or commit the built-in patterns already reported are dropped (previously only for its generic rule).

## 1.1.0 — not released separately (shipped in 1.2.0)

Fixes from internal testing of v1. On Ubuntu/Debian with ripgrep from apt, v1 caught 4 of 7 planted leaks and reported no errors. v1.1 catches 7 of 7 there, and with grep only.

### Fixed
- **Two false alarms on harmless look-alikes** (the practice-project benchmark, Dec 2026; `tests/run_tests.sh`, case 21):
  - A private-key header over a sample body (a `BEGIN PRIVATE KEY` header line, then `abc`, `...` or `<your key here>`) was reported as a private key. A header now counts only when real key data follows it (base64 DER, OpenSSH, an encrypted-key header or a long base64 run), on the next line, on the same line, or after an escaped `\n` / `\r\n`. Checked on disk, in build output and in git history; a real key added later to a file that once held a sample is still reported.
  - With gitleaks installed, a Stripe test-mode key (`sk_test_…`, `rk_test_…`) was reported HIGH through gitleaks' Stripe rule. Test keys cannot move real money, so they are no longer reported. Live keys still are, and the built-in pattern now also knows `sk_prod_` / `rk_prod_`.
- **Review of the benchmark noise fixes** (each case is in `tests/run_tests.sh`, case 19):
  - Real private keys were missed: a JSON key using `\r\n` escapes and a PEM written on one line. Both are reported again; code that only checks for the header still is not.
  - Secrets behind a public prefix were downgraded to LOW as "public by design" when the name matched a public-key service, such as `NEXT_PUBLIC_FIREBASE_PRIVATE_KEY`, `VITE_POSTHOG_PERSONAL_API_KEY` and `NEXT_PUBLIC_MAPBOX_SECRET_TOKEN`. Names with PRIVATE, SECRET, PERSONAL, ADMIN, SERVICE_ACCOUNT or MANAGEMENT stay HIGH.
  - `logs-env` flagged an env lookup of a harmless name when "key" or "token" appeared anywhere on the line (`print(os.getenv("MODEL_NAME"), token_count)`). The looked-up name itself must now be a key.
  - `logs-env` read `{…}` in any string as code, so `print("Set {OPENAI_API_KEY} first")` was flagged. Only interpolated strings count now: Python f-strings, JS and Kotlin `${}`, Ruby `#{}`, C# `$""`.
  - Code identifiers such as `fw_downloadFirmwareImage` were reported as HIGH Fireworks API keys, in files and history. Values shaped like a word or camelCase name are skipped.
- **Noise found by the benchmark** (`benchmark/RESULTS.md`), on real AI repos:
  - Placeholder keys (`sk-xxxx…`, `sk-proj-XXXXXXXX…`, `…EXAMPLE`, counting sequences) were reported as real keys. They are now skipped.
  - `logs-env` flagged messages that only name a key variable, such as `print("OPENAI_API_KEY is not set")` and help text. It now flags a log call only when it logs the env object, a key variable, or an env lookup of a key. It now also knows loggers named `log`, and lower-case `api_key` / `apiKey`.
  - Public-by-design keys behind a public prefix (Supabase anon, Stripe publishable, Firebase web config, PostHog, map and search keys) were HIGH. They are now LOW, with what to check (Row Level Security for Supabase, key restrictions for Firebase). A Supabase `service_role` key behind a public prefix stays HIGH.
  - The private-key marker matched code that only checks for the header (`if header in s`, where the header is the PEM `BEGIN PRIVATE KEY` line). A header must now end its line or be followed by an escaped newline.
  - `dangerouslyAllowBrowser` in saved data (`.json`, `.jsonl`, `.csv`, `.ipynb`, logs) is no longer reported as browser code.
  - The SUMMARY count included duplicate lines that the output itself dropped. It now counts the lines shown.
- **The Claude skill read flagged files, so full keys reached the model.** Step 4 told Claude to open each HIGH finding. Claude now checks findings only through `scan_code.sh --context`, which masks every line, and is told never to open flagged files or commits. The README now says what Claude sees instead of "nothing leaves your machine".
- **OpenRouter keys were labeled as OpenAI keys**, so users would rotate a key at the wrong provider. They now have their own pattern.
- **Results changed from run to run with ripgrep.** ripgrep searches files in parallel, so when `logs-env` had more than 50 LOW matches, which 50 were listed was random, and one regression test failed about 1 run in 20. Matches are now sorted before the cap, and all output is sorted.
- **A full key could be printed.** `ci-may-print-secrets` quoted the CI line as-is, so `run: echo <key>` showed the whole key. Every output line is now masked before it is written, and quoted CI lines also mask any long token that mixes letters and digits.
- **Keys committed in test files were HIGH in history.** History findings in test or example paths are now MEDIUM, as they already were for current files. gitleaks findings now go through the same grading, masking and `.leakcheckignore`.
- **Gitignored folders (third-party code, local tools) raised HIGH alarms** from the frontend, Docker and logging checks. These are now LOW, with a note. `.env` files stay HIGH for public-prefix variables, because the build bundles them even when gitignored. A tracked file that matches `.gitignore` is never treated as ignored.
- **Harmless logging matches could hide real ones.** `logs-env` listed only the first 50 matches, so test or gitignored files could push a real finding off the list. All MEDIUM matches are now listed; only LOW ones are capped.
- **Any folder named `build`, `out` or `dist` was treated as website output.** It now counts as shipped to the browser only if it holds `.js` or `.html` files; other build folders are scanned as ordinary files, so keys there are still reported.
- **`PUBLIC_KEY` in backend code was read as a browser variable.** The bare `PUBLIC_` prefix (SvelteKit, Astro) is now checked only outside backend languages, and `PUBLIC_KEY*` names are skipped.
- gitleaks output is read as UTF-8, so non-ASCII paths no longer break parsing on Windows.
- **Most checks silently did nothing when ripgrep lacked PCRE2** (Ubuntu/Debian apt builds). The scanner no longer uses `-P`; all patterns are POSIX ERE and work with any ripgrep, GNU grep or BSD grep.
- **Key in git history missed when gitleaks was installed.** The built-in history scan now always runs, and gitleaks adds to it. gitleaks findings that duplicate built-in ones are dropped.
- **Snap gitleaks could not write its report to `/tmp`.** The report is now read from stdout.
- **gitleaks failures were invisible.** gitleaks exits 0 even when it cannot read the repo; its stderr is now checked and reported.
- `COPY --chown=… . .`, `COPY ./ /app` and `ADD . .` are now detected by `docker-copies-env`.
- The same repo gave different results with ripgrep and grep (ripgrep skipped gitignored files). Both now scan the same files; keys in gitignored local files are reported as Low.
- The `.gitignore` check now asks git itself, so `*.env`, `.env*`, `**/.env` and global excludes count.
- Keys are no longer passed to `git log -S` as an argument, where `ps` could show them.
- History findings now show the file and commit (`.env@5c2e74b3`).

### Added
- Built-in patterns for Perplexity (`pplx-`), Replicate (`r8_`), Fireworks (`fw_`), LangSmith (`lsv2_`), Pinecone (`pcsk_`) and ElevenLabs (`sk_` + 48 hex), so they are found without gitleaks.
- `benchmark/`: a reproducible benchmark against gitleaks, TruffleHog and detect-secrets, with a seeded corpus of AI-app leaks.
- Patterns for Groq (`gsk_`), xAI (`xai-`), OpenRouter (`sk-or-v1-`), Stripe live keys (`sk_live_`, `rk_live_`) and Slack tokens (`xox…-`, `xapp-`).
- gitleaks now also scans current files (`gitleaks dir`), not only git history, so its ~150 key types (SendGrid, Supabase, generic keys such as Mistral and Azure OpenAI) are found on disk too. Findings the built-in patterns already made are not repeated.
- `--context FILE:LINE` prints the lines around a finding with every key-shaped value masked, and also any token of 32 or more characters.
- MIT license.
- `ERROR` severity for checks that could not run, an `errors=` count in `SUMMARY`, and exit codes (0 clean, 1 findings, 2 errors).
- A startup self-test of the search tool and a check for required tools.
- `--no-gitleaks`, `--help`, `--version`, and `LEAKCHECK_ENGINE` to force a search tool.
- Build output in monorepo sub-apps (`apps/web/dist`) and minified `dangerouslyAllowBrowser:!0`.
- An INFO line when the scanned folder is inside a larger git repo.
- `.leakcheckignore` to hide findings by path glob, with an `ignored=` count in `SUMMARY`.
- Frontend and logging findings in test paths are Low instead of High/Medium.
- GitHub token pattern for fine-grained PATs (`github_pat_`), and OpenAI `sk-admin-` keys.
- Regression tests, `tests/run_all.sh` to run them in every local setup (bash 3.2 and 5, ripgrep and grep, with and without gitleaks), and `tests/run_linux.sh` to run the same on Ubuntu in Docker. There is no hosted CI: tests run on the contributor's machine.

### Changed
- Documentation files (`.md`, `.txt`, `.rst`) are skipped by the frontend checks, which removes noise from READMEs that mention `dangerouslyAllowBrowser`.
- Token patterns match on a token boundary, so strings like `disk-…` are not read as OpenAI keys.
- Findings in root-level `test/` and `tests/` folders are Medium, as in nested ones.

## 1.0.0 — 2026-12-02

First internal release.
