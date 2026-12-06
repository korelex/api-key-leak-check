---
name: api-key-leak-check
description: Scan a codebase for the common ways LLM and cloud API keys leak (git history, frontend bundles, Docker images, CI logs, app logs) before a release or after a suspected key compromise. Read-only and local. Use when asked to check for leaked keys, audit secrets handling, or investigate unexpected API usage.
---

# API Key Leak Check (code mode) — by Korelex

Finds the usual leak paths for Anthropic, OpenAI, Gemini/Google, AWS and other keys in a repo. Everything runs locally and read-only. Secrets are always masked; never print a full key in chat or in the report.

## When to use
- Before a release, as a pre-flight check on secrets handling
- After a provider warns about a key, or usage/billing spikes unexpectedly
- When the user asks "can my keys leak from this codebase?"

## Steps

1. **Confirm the target.** Use the repo the user points to (default: current directory). If they have a frontend, ask them to run their build first (`npm run build`) so the built assets can be checked — that is what actually ships to browsers.

2. **Optional: install gitleaks** for wider git-history coverage (~150 more key types): `brew install gitleaks` on macOS; on Linux use the release binary from github.com/gitleaks/gitleaks. The built-in history scan always runs; gitleaks adds to it. The snap package of gitleaks cannot read repos in hidden folders or outside `$HOME`; the scanner reports an ERROR line when that happens.

3. **Run the scanner:**
   ```bash
   bash <skill_dir>/scripts/scan_code.sh <repo_path>
   ```
   Add `--no-gitleaks` to skip gitleaks. Output lines are `SEVERITY | CHECK | LOCATION | DETAIL`, ending with a `SUMMARY` line. Exit code 0 = no findings, 1 = findings, 2 = a check failed to run.

   **ERROR lines mean a check did not run.** Never report a repo as clean when the SUMMARY shows `errors=` above 0. List each ERROR under "Checks that did not run" in the report, with its message, so the user can fix it and rescan.

4. **Verify before reporting.** For each HIGH finding, open the file/line and confirm it is real:
   - A placeholder (`your-key-here`, `xxx`) or a test fixture → downgrade or drop
   - A `*.example` file showing a `VITE_`/`NEXT_PUBLIC_` key name → still report it: it means the team plans to ship that key to the browser
   - Do not run commands that print secret values.

5. **Write the report** in the format below. Use `reference.md` for what each check means and how to fix it.

## Report format

```
# API Key Leak Check — <repo name>, <date>

**Result:** <n> high, <n> medium, <n> low findings. <If errors > 0: "<n> checks did not run; see below.">
<One sentence: the most serious issue and what to do first.>

## Fix first (High)
| # | Issue | Where | Fix |
|---|-------|-------|-----|

## Fix soon (Medium / Low)
| # | Issue | Where | Fix |

## Checks that did not run
<Only if the SUMMARY shows errors > 0: each ERROR line and how to fix it.>

## If a real key was found
1. Revoke and rotate it now at the provider (rotation first, cleanup second)
2. Check the provider's usage page for that key for activity you didn't make
3. Rotate every other secret stored in the same place
4. Removing it from git history is optional cleanup — the key is already exposed

## Not covered by this scan
Cloud IAM (who can read your secrets), API-key restrictions in Google Cloud,
developer laptops, third-party tools that hold your keys, and runtime logs
outside this repo. These are where most hard-to-find leaks happen.

For a full review or incident investigation: korelex.ai
```

## Rules
- Never echo, copy or store a full secret. Show only the masked form from the script.
- Do not modify the repo, rewrite history or revoke keys yourself — recommend, and let the user act.
- A clean result means "none of the common patterns found", not "no leaks". Say so.
- A result with ERROR lines is incomplete, not clean. Say which checks did not run.
- LOW findings are in test paths or gitignored local files (for example third-party code kept next to the repo). Mention how many there are, but they are only a leak if the file is copied somewhere (Docker image, backup, shared drive). `.env` files are the exception: their `VITE_`/`NEXT_PUBLIC_` values are bundled even when the file is gitignored, so those stay HIGH.
- MEDIUM `secret-in-git-history` findings are keys committed in test or example files. Check that they are fake; if one is real, treat it as HIGH.
