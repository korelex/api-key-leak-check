# Checks reference

| Check | Severity | Why it matters | Fix |
|---|---|---|---|
| secret-in-file | High (Medium in test/example paths, Low in gitignored files) | A real key is sitting in source. Anyone with repo access, or any leak of the repo, has it. A gitignored local file is only a risk if it gets copied (images, backups). | Rotate the key. Move it to a secret manager or server-side env var. |
| secret-in-git-history | High (Medium in test/example paths) | Deleting a file doesn't remove the key; it stays in every clone and fork. | Rotate the key (required). Optionally purge history with `git filter-repo`. |
| env-file-in-git / env-file-in-git-history | High | `.env` / `.dev.vars` files usually hold every secret at once — one leak exposes all of them. | Rotate everything that was in it. `git rm --cached <file>`, add `.env*` and `.dev.vars*` to `.gitignore`. |
| public-env-prefix | High (Low in test paths, and in gitignored files other than env files) | `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_` etc. are inlined into browser JS. Values under `expo.extra` in `app.json` / `app.config.*` are bundled into mobile apps too. | Call the LLM/service from your backend; keep the secret in a server-only variable or secret store. |
| tfstate-in-git / tfstate-in-git-history | High | Terraform state files (`*.tfstate`, `*.tfstate.backup`) are plain JSON holding resolved resource attributes — provider credentials, passwords, private keys and other resource secrets. Anyone with the repo has them, and deleting the file does not remove them from history. | Rotate every secret that was in the state. `git rm --cached *.tfstate *.tfstate.backup`, add both patterns to `.gitignore`, and keep state in an encrypted remote backend with restricted access. |
| llm-call-from-browser | High (Low in test or gitignored paths) | `dangerouslyAllowBrowser: true` sends the API key to every visitor. | Proxy requests through your backend with auth and rate limits. |
| secret-in-build-output | High | The key is in the website files you deploy (a `dist/`, `build/`, `out/`, `.next/` … folder holding `.js` or `.html` files; other build folders are scanned as `secret-in-file`). This is exactly what scrapers harvest. | Rotate. Remove from client code, rebuild, redeploy. |
| docker-copies-env | High (Low in gitignored folders) | `COPY . .` without `.dockerignore` bakes `.env` / `.dev.vars` into the image; anyone who pulls it gets the keys. | Add `.env*` and `.dev.vars*` to `.dockerignore`. Inject secrets at runtime. |
| docker-secret-in-layer | Medium (Low in gitignored folders) | `ENV`/`ARG` values are stored in image metadata (`docker history`). | Use runtime env vars or BuildKit secrets (`--mount=type=secret`). |
| ci-may-print-secrets | Medium | `printenv`, `set -x`, or echoing secrets writes them into CI logs that many people can read. | Remove the command; rely on the CI tool's secret masking. |
| logs-env | Medium (Low in test or gitignored paths) | Logging env or key variables puts secrets in log storage and error trackers (Sentry etc.). | Remove the log line; scrub secrets in logger config. |
| gitignore | Medium | `.env` / `.dev.vars` isn't ignored, so the next `git add .` commits it. | Add `.env`, `.env.*`, `.dev.vars`, `.dev.vars.*` (keep `!.env.example`). |
| key-sprawl | Low | One key used everywhere means one leak takes down everything and you can't tell which service leaked. | One key per service and environment, with spend limits on each. |
| secret-in-k8s | High (Low in test or gitignored paths) | A `kind: Secret` manifest with non-empty `data:` or `stringData:` stores API keys and other secrets base64-encoded, invisible to standard key scanners. Each YAML document is checked separately; template-only (e.g. Helm) and empty values are not reported. | Rotate exposed values, remove the manifest from git, and inject secrets at runtime from a secret manager (external-secrets / sealed-secrets); commit only a template with placeholder or env-var references. |

## Provider notes
- **Anthropic:** set spend limits per workspace in the Console; check Usage grouped by API key after any suspected leak.
- **Google (Gemini):** any `AIza…` key in the project may be able to call Gemini if the Generative Language API is enabled — including old Maps or Firebase keys. Restrict every key to the APIs it needs. Budget alerts warn but do not cap spend.
- **OpenAI:** use project-scoped keys and set project budgets.

## Scanner errors

| Check in an ERROR line | What it means | What to do |
|---|---|---|
| setup | A required tool is missing, or no search tool passed the self-test. Nothing was scanned. | Install the tools named in the message (`ripgrep`, or GNU/BSD `grep`). |
| gitleaks | gitleaks ran but could not read the repo. The built-in history scan still ran. | Snap gitleaks: move the repo into a non-hidden folder in `$HOME`, or install the release binary. |
| any other check | A search failed for that check only. | Rerun; if it repeats, open an issue with the message (never with a key). |

Exit codes: 0 = no findings, 1 = findings, 2 = at least one ERROR.

## Ignoring findings

A `.leakcheckignore` file in the scanned repo lists path globs, one per line (`tests/*`). Matching findings are hidden and counted as `ignored=` in the SUMMARY. When reporting, mention how many findings were ignored. Never suggest ignoring a real key: rotate it instead.
