# API Key Leak Check

A Claude skill and a standalone bash scanner that find the common ways LLM and cloud API keys leak from a codebase: git history, frontend builds, Docker images, CI logs and application logs.

The scanner runs locally and only reads. Keys are always masked (`sk-ant…9wip`) and are never passed on a command line. Run on its own, the scanner sends nothing anywhere.

**What Claude sees.** When you use it as a Claude skill, Claude reads the scanner's output and, to check a finding, the lines around it through `scan_code.sh --context`. Both are masked by the scanner, and the skill tells Claude never to open a flagged file or commit directly. What Claude reads is sent to the model, as with any file Claude reads. Masking catches known key formats and any long token, but no masking is perfect. If even masked context must not leave your machine, run the scanner without Claude.

Built by [Korelex](https://korelex.ai/?utm_source=github&utm_medium=readme&utm_campaign=api-key-leak-check) after a founder in our community lost about $700 in Anthropic and Gemini credits to leaked keys.

## What it checks

| Check | Severity | Finds |
|---|---|---|
| `secret-in-file` | High / Medium / Low | Over 100 key types, built in (list below), plus keys with no fixed prefix (Mistral, Cohere, Azure OpenAI, Deepgram, Twitch, passwords) when a secret-like name is assigned a random-looking value. Placeholders such as `sk-xxxx…`, code identifiers, env references and Supabase anon keys are skipped |
| `secret-in-git-history` | High | Keys in any commit, even if the file was deleted later |
| `env-file-in-git`, `env-file-in-git-history` | High | `.env` / `.dev.vars` files that are, or ever were, committed |
| `tfstate-in-git`, `tfstate-in-git-history` | High | Terraform state files (`*.tfstate`, `*.tfstate.backup`) that are, or ever were, committed |
| `public-env-prefix` | High / Low | Secret-looking `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` and similar variables, which are inlined into browser code. Keys that are public by design (Supabase anon, Stripe publishable, Firebase web) are Low, with what to check; a Supabase `service_role` key is High |
| `llm-call-from-browser` | High | `dangerouslyAllowBrowser: true` in source or built bundles |
| `secret-in-build-output` | High | Keys inside `dist/`, `build/`, `.next/` and other build output, including monorepo sub-apps |
| `docker-copies-env` | High | `COPY . .` (with or without flags) and no `.env` / `.dev.vars` in `.dockerignore` |
| `docker-secret-in-layer` | Medium | Secrets passed through `ENV` or `ARG` |
| `ci-may-print-secrets` | Medium | `printenv`, `env`, `set -x` or echoing secrets in CI config |
| `logs-env` | Medium | Logging `process.env`, `os.environ`, a key variable or an env lookup of a key. A message that only names the variable (`"OPENAI_API_KEY is not set"`) is not a finding |
| `gitignore` | Medium | `.env` / `.dev.vars` not ignored by git |
| `key-sprawl` | Low | The same key variable used in many files |
| `secret-in-k8s` | High / Low | A committed Kubernetes `Secret` manifest (`.yaml`/`.yml` only, each document checked separately) with a real, non-empty, non-template `data:`/`stringData:` value — base64-encoded secrets standard key scanners cannot see. Helm templates and empty values are not reported; test or gitignored paths are Low |

Severity for `secret-in-file` and `secret-in-git-history`: High in source, Medium in test or example paths. Keys in gitignored local files are Low. The frontend, Docker and logging checks drop to Low in test paths and gitignored folders, except `.env` / `.dev.vars` files, whose values may still be bundled or used locally. A folder named `build/`, `out/` or `dist/` counts as website output only if it holds `.js` or `.html` files; otherwise it is scanned as ordinary files. Every line the scanner prints is masked, including quoted CI commands.

See [`api-key-leak-check/reference.md`](api-key-leak-check/reference.md) for why each check matters and how to fix it.

### Key types detected

Every type is built in. No other scanner is needed.

| Group | Key types |
|---|---|
| AI providers | Anthropic (API and admin), OpenAI (project, service-account, admin, legacy), OpenRouter, Google / Gemini, Groq, xAI, Hugging Face (user and org), Perplexity, Replicate, Fireworks, Together AI, Cerebras, NVIDIA, Tavily, Firecrawl, LlamaCloud, E2B, RunPod, Browserbase, LangSmith, Langfuse, Helicone, Pinecone, ElevenLabs |
| Cloud | AWS access key ID and secret access key, GCP service-account JSON, Google OAuth client secret and access token, Azure AD client secret, Azure storage account key and shared access key, DigitalOcean, Alibaba Cloud, Heroku, Fly.io, Render, Cloudflare origin CA |
| Payments and commerce | Stripe live secret and restricted keys, Stripe webhook secret, Square, PayPal Braintree, Razorpay, Flutterwave, Plaid, Paddle, Shopify |
| Messaging and email | Slack tokens and webhooks, Discord bot tokens and webhooks, Telegram bot, Microsoft Teams webhook, Twilio, SendGrid, Mailgun, Mailchimp, Resend, Brevo |
| Databases and data | Database URLs with a password (Postgres, MySQL, MongoDB, Redis, AMQP, SQL Server, ClickHouse and others; local hosts and `${VAR}` passwords skipped), Supabase service-role JWT, secret key and access token, Neon, PlanetScale, Databricks, Airtable, Firebase Cloud Messaging, Contentful |
| Tokens and keys | JSON Web Tokens (expired ones, Supabase anon keys and the jwt.io sample skipped), RSA / EC / OpenSSH / PGP / PuTTY private keys, age secret keys |
| Developer platforms | GitHub, GitLab, Bitbucket, Atlassian, npm, PyPI, Docker Hub, Vercel, Netlify, Linear, Notion, Postman, Figma, Sentry, New Relic, Grafana, Doppler, 1Password service accounts, HashiCorp Vault, Terraform Cloud, Pulumi, CircleCI, Buildkite, SonarQube, PostHog personal keys, Mapbox secret tokens, Dropbox |
| No fixed prefix | A secret-like name (`*_KEY`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`) assigned a random-looking value: letters and digits, high entropy, not a placeholder, reference or identifier. High when the name names a provider (`MISTRAL_API_KEY`, `TWITCH_CLIENT_SECRET`), Medium otherwise. Reported only in shared code, not in tests, docs or gitignored folders |

## Install

```bash
git clone https://github.com/korelex/api-key-leak-check.git
cp -r api-key-leak-check/api-key-leak-check ~/.claude/skills/
```

Start a new Claude Code session, open your repo and ask: **"check this repo for API key leaks"**.

### Requirements

- bash 3.2 or later (the macOS default works), git, and the usual Unix tools (`awk`, `sed`, `find`, `sort`, `cut`)
- `ripgrep` (any build) or `grep` (GNU or BSD). No PCRE2 needed.
- Nothing else. The scanner finds every key type above on its own. If gitleaks happens to be installed, the scanner also runs it and adds any finding on a line the built-in patterns did not report (needs `python3`); `--no-gitleaks` turns that off. A snap-packaged gitleaks cannot read repos in hidden folders or outside `$HOME`; the scanner reports an ERROR line if that happens.

### On Windows

Run it from a bash shell — Git Bash or WSL — not directly in PowerShell or cmd.exe. The test suite passes in Git Bash. Git for Windows bundles bash, git and grep, which are enough; ripgrep and gitleaks are optional.

In Git Bash, use forward slashes in paths (Git Bash reads a backslash path as escapes), for example `/c/Users/you/my-repo`:

```bash
git clone https://github.com/korelex/api-key-leak-check.git
cd api-key-leak-check
bash api-key-leak-check/scripts/scan_code.sh /c/Users/you/my-repo
bash tests/run_tests.sh    # optional: run the test suite
```

As an alternative, run the same commands in WSL (`wsl --install` in PowerShell, then open Ubuntu). Keep the clone on the Linux filesystem (`~/...`) rather than under `/mnt/c/...` for a faster scan.

## Use the scanner without Claude

```bash
bash ~/.claude/skills/api-key-leak-check/scripts/scan_code.sh /path/to/repo
```

For frontend projects, run your build first (`npm run build`) so the shipped bundle is scanned.

```
HIGH | secret-in-git-history | .env@5c2e74b3 | Anthropic API key (sk-ant…9wip) — in history even if the file was deleted later
HIGH | public-env-prefix | src/app.ts:3 | VITE_ANTHROPIC_KEY — this prefix ships the value to the browser
MEDIUM | ci-may-print-secrets | .github/workflows/ci.yml:7 | may print secrets into CI logs: - run: printenv
SUMMARY | findings=3 (high=2 medium=1 low=0) | errors=0 | ignored=0 | repo=/path/to/repo | engine=rg | gitleaks=no | version=1.2.0
```

| Option | Effect |
|---|---|
| `--no-gitleaks` | Skip gitleaks even if installed |
| `--context FILE:LINE` | Print the 3 lines either side of a finding, masked, and do nothing else. `FILE` is relative to the repo |
| `LEAKCHECK_ENGINE=grep` or `rg` | Force one search tool |
| `--help`, `--version` | |
| `.leakcheckignore` file in the repo | One glob per line (`tests/*`, `docs/examples/*`). Matching findings are hidden, and counted as `ignored=` in the SUMMARY |

Exit codes: `0` no findings, `1` findings, `2` a check failed to run. You can use the scanner as a CI gate.

**An `ERROR` line means a check did not run.** A result with errors is incomplete, not clean.

## If it finds a real key

1. Revoke and rotate it at the provider now. Rotation comes first, cleanup second.
2. Check the provider's usage page for that key for activity you did not make.
3. Rotate every other secret stored in the same place.
4. Removing the key from git history is optional cleanup. The key is already exposed.

## What it does not cover

Cloud IAM (who can read your secrets), API-key restrictions in Google Cloud, developer laptops, third-party tools that hold your keys, and runtime logs outside the repo. A clean result means none of the common patterns were found, not that no key has leaked.

Before an AI feature goes live, Korelex reviews the parts a repo scan can't see: agent permissions, MCP servers, cloud access and runtime logs. See [AI Launch Check](https://korelex.ai/?utm_source=github&utm_medium=readme&utm_campaign=api-key-leak-check) or write to hello@korelex.ai.

## How it compares

See [`benchmark/RESULTS.md`](benchmark/RESULTS.md) for a reproducible comparison with gitleaks, TruffleHog and detect-secrets. In short, running on its own with no other scanner installed, it finds 60 of 60 key types and 30 of 30 AI-app leak paths in the benchmark corpus. Ten of those leak paths have no key in the file for a secret scanner to find: browser-exposed keys, Docker, CI and logging. In a separate test of 10 open source secret scanners on one repo (15 fake keys, 4 leaks with no key in the file, 8 decoys), it found 15 of 15 keys and 4 of 4 leaks, with 0 false alarms.

We wrote both test sets knowing what the scanner checks, so outside cases are welcome. It does not check whether a key is still live, and on real repos it reports more than the quietest scanners, sorted by severity.

## Contributing

New patterns, new leak paths and false-positive reports are welcome. Issues labeled [`good first issue`](https://github.com/korelex/api-key-leak-check/labels/good%20first%20issue) are a good place to start, and every contributor is credited in the release notes. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem in the scanner itself, see [SECURITY.md](SECURITY.md). Never paste a real key into an issue or pull request.

## Who maintains this

API Key Leak Check is maintained by [Korelex](https://korelex.ai/?utm_source=github&utm_medium=readme&utm_campaign=api-key-leak-check), which does AI security reviews for AI-native companies: launch checks, red teaming of agents, LLM apps and MCP servers, and ongoing monitoring. The scanner grew out of that work, and it stays free and open source.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

## Trademarks

"Korelex" is a registered trademark of Korelex. The license covers the code, not the name: forks and derived tools may not use the Korelex name or logo, except to say truthfully where the code came from.
