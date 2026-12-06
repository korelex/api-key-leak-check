# Contributing

Thanks for helping. The most useful contributions are new key patterns, new leak paths, and reports of false alarms or misses on real code.

## Ground rules

- **Never commit or paste a real key**, not even a revoked one. Tests build fake keys at runtime (`tests/run_tests.sh`). Do the same: do not write a key-shaped string into any file in this repo, or GitHub push protection will block the push.
- **The scanner only reads.** It must not modify the scanned repo, rewrite history, call the network or revoke keys.
- **Never put a secret in argv.** Values go through files or pipes, never as command arguments (`ps` shows arguments to every user on the machine).
- **Never fail silently.** If a check cannot run, emit an `ERROR` line with `fail`. A broken check that looks like a clean result is the worst bug this tool can have.

## Repo layout

```
api-key-leak-check/          the skill folder users copy to ~/.claude/skills/
  SKILL.md                   instructions Claude follows
  reference.md               what each check means and how to fix it
  scripts/scan_code.sh       the scanner
tests/run_tests.sh           regression tests (fixture repos built at runtime)
tests/run_all.sh             every test, in every setup this machine supports
tests/run_linux.sh           run_all.sh on Ubuntu, in Docker
```

## Portability rules for scan_code.sh

The scanner must run on macOS's default bash 3.2, BSD grep, mawk and Ubuntu's apt ripgrep (built without PCRE2). Each of these has broken it before.

- **Regex:** POSIX ERE only. Use `[[:space:]]`, not `\s`; `[A-Za-z0-9_]`, not `\w`; and no `\b`, `\d` or lookarounds. For a word boundary, use `(^|[^A-Za-z0-9_])` and strip the captured character (see `p_full_rx` and `clean_val`).
- **Never use `rg -P` or `grep -P`.**
- **bash 3.2:** no `mapfile`, no `declare -A`, no `${var,,}`. Do not expand a possibly empty array under `set -u`.
- **awk:** must work in mawk and BSD awk. Do not rely on evaluation order inside an assignment: `h[k] = (k in h) ? … : …` behaves differently in mawk.
- **gitleaks:** it exits `0` even when git fails. Judge success by stderr, not only by exit code.

## Adding a key pattern

1. Add a line to `PATTERNS` in `scan_code.sh`: `"Name|ERE|token"` (a key value, shown masked) or `"Name|ERE|marker"` (a structural match such as a PEM header).
2. If gitleaks has a matching rule, add it to `MAP` in `gitleaks_scan` so findings are not reported twice.
3. Add a fake-key generator and a test case to `tests/run_tests.sh`, including one string that looks similar but must not match.
4. Add a row to the README table if it is a new provider.

## Adding a check

1. Add a section to `scan_code.sh` using `emit SEVERITY check-name location "detail"`.
2. If the check searches files, use `search` (source tree) or `search_raw` (build output), and call `fail` when it returns non-zero.
3. Add a row to `api-key-leak-check/reference.md`: why it matters and how to fix it.
4. Add positive and negative test cases.

## Running tests

This repo has a `.leakcheckignore` with `tests/*`, because the test suite plants fake leaks on purpose. Scanning the repo itself should report `findings=0`.

```bash
bash tests/run_tests.sh                                # auto-selected search tool
LEAKCHECK_ENGINE=grep bash tests/run_tests.sh          # force grep
LEAKCHECK_ENGINE=rg   bash tests/run_tests.sh          # force ripgrep
TEST_TMP=~/leakcheck-tmp bash tests/run_tests.sh       # snap gitleaks: run fixtures in $HOME
```

To run everything this machine supports in one go (each bash, grep and ripgrep, with and without gitleaks, shellcheck, and a scan of the repo itself), use:

```bash
bash tests/run_all.sh
```

It ends with `ALL PASSED` or a list of failures, and lists any optional tool it skipped. On a Mac, `brew install ripgrep gitleaks shellcheck` first for full coverage, and `brew install bash` to test bash 5 as well as the built-in 3.2.

To test Linux from a Mac (or anywhere with Docker), run:

```bash
bash tests/run_linux.sh
```

It runs `run_all.sh` in an Ubuntu container with Ubuntu's own ripgrep (no PCRE2), GNU grep and mawk, the setup that broke v1.

There is no hosted CI, so tests run on your machine. Before opening a pull request, run both `tests/run_all.sh` and `tests/run_linux.sh`, and paste their `Summary` sections into the pull request description.

## Reporting a false alarm or a miss

Open an issue with the check name, a minimal file that reproduces it (fake values only), what you expected, and your OS, bash, grep/ripgrep and gitleaks versions. The scanner's `SUMMARY` line shows most of these.
