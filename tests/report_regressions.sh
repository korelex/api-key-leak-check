#!/usr/bin/env bash
# Regression tests for the two internal v1 test reports (Dec 2026):
#   R1 = "API Key Leak Check v1 - Test Report" (Pop!_OS, apt ripgrep, snap gitleaks)
#   R2 = "API Key Leak Check: what I tested and what I found" (Windows, Git Bash)
# Each case names the report item it reproduces. gitleaks is simulated with
# small stub scripts, so these run without gitleaks installed.
#
# Usage: bash tests/report_regressions.sh      (LEAKCHECK_ENGINE=grep|rg optional)
# Exit: 0 if every case passed.

set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCAN="$ROOT/api-key-leak-check/scripts/scan_code.sh"
BASE=$(mktemp -d "${TMPDIR:-/tmp}/leakcheck-report.XXXXXX")
trap 'rm -rf "$BASE"' EXIT

PASS=0; FAILED=0; FAILS=""
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAILED=$((FAILED+1)); FAILS="$FAILS  $1
"; printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && [ -n "${VERBOSE:-}" ] && printf '%s\n' "$2" | sed 's/^/         /'; }

rand() { LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c "$1"; }
anthropic_key() { echo "sk-ant-api03-$(rand 93)AA"; }
short_key()     { echo "sk-ant-api03-$(rand 40)"; }
openai_key()    { echo "sk-proj-$(rand 48)"; }

new_repo() { local d="$BASE/$1"; mkdir -p "$d"; git -C "$d" init -q; git -C "$d" config user.email t@example.com; git -C "$d" config user.name test; echo "$d"; }
commit()   { git -C "$1" add -A && git -C "$1" commit -qm "${2:-c}"; }
# scan DIR [args] -> OUTPUT, RC. SCAN_PATH overrides PATH for stub tools.
scan() { local d="$1"; shift; OUTPUT=$(PATH="${SCAN_PATH:-$PATH}" bash "$SCAN" "$@" "$d" 2>&1); RC=$?; }

has()     { grep -qE -- "$1" <<< "$OUTPUT"; }
expect()  { if has "^${3:-[A-Z]+} \| $1 \| [^|]*${2:-}"; then ok "$CASE: $1 ${2:-} ${3:-}"; else bad "$CASE: expected $1 ${2:-} ${3:-}" "$OUTPUT"; fi; }
expect_not() { if has "^${3:-[A-Z]+} \| $1 \| [^|]*${2:-}"; then bad "$CASE: unexpected ${3:-} $1 ${2:-}" "$OUTPUT"; else ok "$CASE: no ${3:-} $1 ${2:-}"; fi; }
expect_masked() { if grep -qF -- "$1" <<< "$OUTPUT"; then bad "$CASE: full key printed"; else ok "$CASE: key masked"; fi; }
expect_rc() { if [ "$RC" -eq "$1" ]; then ok "$CASE: exit $1"; else bad "$CASE: expected exit $1, got $RC" "$OUTPUT"; fi; }
# R2 #7: SUMMARY findings= must equal the finding lines actually printed.
expect_count_matches() {
  local shown total
  shown=$(grep -cE '^(HIGH|MEDIUM|LOW) \|' <<< "$OUTPUT")
  total=$(sed -n 's/^SUMMARY | findings=\([0-9]*\).*/\1/p' <<< "$OUTPUT")
  if [ "$shown" = "$total" ]; then ok "$CASE: SUMMARY count = lines shown ($shown)"; else bad "$CASE: SUMMARY says $total, $shown lines shown" "$OUTPUT"; fi
}

STUBS="$BASE/stubs"; mkdir -p "$STUBS"
REAL_RG=$(command -v rg || true)

echo "scanner: $SCAN"; echo "engine:  ${LEAKCHECK_ENGINE:-auto}"; echo

# The planted-leaks repo from both reports' Test 1 (with the short 40-char key).
planted() {
  local R; R=$(new_repo "$1")
  echo "ANTHROPIC_API_KEY=$K" > "$R/.env"; commit "$R" add >/dev/null
  git -C "$R" rm -q .env; commit "$R" remove >/dev/null
  mkdir -p "$R/src" "$R/.github/workflows"
  printf 'const c = new Anthropic({\n  apiKey: import.meta.env.VITE_ANTHROPIC_KEY,\n  dangerouslyAllowBrowser: true,\n});\n' > "$R/src/app.ts"
  printf 'FROM node:20\nCOPY . .\n' > "$R/Dockerfile"
  printf 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: printenv\n' > "$R/.github/workflows/ci.yml"
  commit "$R" app; echo "$R"
}
expect_planted_7() {
  expect secret-in-git-history ".env@" HIGH
  expect env-file-in-git-history ".env" HIGH
  expect public-env-prefix "src/app.ts:2" HIGH
  expect llm-call-from-browser "src/app.ts:3" HIGH
  expect docker-copies-env "Dockerfile" HIGH
  expect ci-may-print-secrets "ci.yml:6" MEDIUM
  expect gitignore "" MEDIUM
  expect_masked "$K"
}

# --- R1 Bug 1: apt ripgrep without PCRE2 silently disabled 6 checks ---
CASE="R1-bug1 no -P in scanner"
if grep -nE '(^|[ (])(rg|grep)( [^|;]*)? -[a-zA-Z]*P[a-zA-Z]*( |$)|--pcre2' "$SCAN" | grep -v '^\s*#' | grep -vq 'never -P'; then bad "$CASE: scanner still uses -P/--pcre2"; else ok "$CASE"; fi
if [ -n "$REAL_RG" ]; then
  # A ripgrep that behaves like the Ubuntu/Debian apt build: -P is an error.
  printf '#!/usr/bin/env bash\nfor a in "$@"; do case "$a" in -P|--pcre2|-*P*) case "$a" in --*) ;; *) echo "PCRE2 is not available in this build of ripgrep" >&2; exit 2;; esac;; esac; done\nexec %s "$@"\n' "$REAL_RG" > "$STUBS/rg-nopcre"
  mkdir -p "$STUBS/nopcre"; mv "$STUBS/rg-nopcre" "$STUBS/nopcre/rg"; chmod +x "$STUBS/nopcre/rg"
  CASE="R1-bug1 planted, ripgrep without PCRE2"; K=$(short_key); R=$(planted p1)
  SCAN_PATH="$STUBS/nopcre:$PATH" LEAKCHECK_ENGINE=rg scan "$R" --no-gitleaks
  has 'engine=rg' && ok "$CASE: rg used" || bad "$CASE: rg not used" "$OUTPUT"
  expect_planted_7; expect_count_matches
fi
CASE="R1-bug1 planted, grep only"; K=$(short_key); R=$(planted p2)
LEAKCHECK_ENGINE=grep scan "$R" --no-gitleaks; expect_planted_7

# --- R1 'errors hidden everywhere': a broken search tool must not look clean ---
mkdir -p "$STUBS/brokenrg"; printf '#!/usr/bin/env bash\necho "rg: broken" >&2; exit 2\n' > "$STUBS/brokenrg/rg"; chmod +x "$STUBS/brokenrg/rg"
CASE="R1 broken ripgrep falls back, never silent"; K=$(short_key); R=$(planted p3)
SCAN_PATH="$STUBS/brokenrg:$PATH" scan "$R" --no-gitleaks
if has 'engine=grep' && has '^INFO \| engine'; then ok "$CASE: fell back to grep with a notice"; else bad "$CASE" "$OUTPUT"; fi
expect public-env-prefix "src/app.ts:2" HIGH
CASE="R1 no working search tool -> ERROR, exit 2"; K=$(short_key); R=$(planted p4)
SCAN_PATH="$STUBS/brokenrg:$PATH" LEAKCHECK_ENGINE=rg scan "$R" --no-gitleaks
expect_rc 2; has '^ERROR' && ok "$CASE: ERROR line" || bad "$CASE: no ERROR line" "$OUTPUT"

# --- R1 Bug 2 / R2 #1-2: gitleaks problems (simulated with stubs) ---
# Stub: gitleaks that finds nothing (like the real one with the short test key).
mkdir -p "$STUBS/gl-empty"; printf '#!/usr/bin/env bash\ncase "$1" in version) echo 8.30.1;; esac\nfor a in "$@"; do [ "$a" = --help ] && exit 0; done\necho "[]"; exit 0\n' > "$STUBS/gl-empty/gitleaks"
# Stub: snap gitleaks that cannot write a report file (R1 cause A) unless it goes to stdout.
mkdir -p "$STUBS/gl-snap"; printf '#!/usr/bin/env bash\nfor a in "$@"; do [ "$a" = --help ] && exit 0; done\nprev=""; for a in "$@"; do if [ "$prev" = --report-path ] && [ "$a" != - ]; then echo "FTL Report path is not writable: $a" >&2; exit 1; fi; prev="$a"; done\necho "[]"; exit 0\n' > "$STUBS/gl-snap/gitleaks"
# Stub: gitleaks that fails but exits 0 (real behavior when it cannot read git).
mkdir -p "$STUBS/gl-err"; printf '#!/usr/bin/env bash\nfor a in "$@"; do [ "$a" = --help ] && exit 0; done\necho "ERR failed to scan git repo" >&2; exit 0\n' > "$STUBS/gl-err/gitleaks"
chmod +x "$STUBS"/gl-*/gitleaks

CASE="R1-bug2C/R2#1 gitleaks finds nothing, built-in history still runs"; K=$(short_key); R=$(planted g1)
SCAN_PATH="$STUBS/gl-empty:$PATH" scan "$R"
has 'gitleaks=yes' && ok "$CASE: gitleaks used" || bad "$CASE: gitleaks not used" "$OUTPUT"
expect secret-in-git-history ".env@" HIGH
CASE="R1-bug2A snap gitleaks: report goes to stdout"; K=$(short_key); R=$(planted g2)
SCAN_PATH="$STUBS/gl-snap:$PATH" scan "$R"
if has 'gitleaks=yes' && ! has '^ERROR'; then ok "$CASE"; else bad "$CASE" "$OUTPUT"; fi
CASE="R1 gitleaks failure is reported"; K=$(short_key); R=$(planted g3)
SCAN_PATH="$STUBS/gl-err:$PATH" scan "$R"
expect gitleaks "" ERROR; expect_rc 2; expect secret-in-git-history ".env@" HIGH
# R2 #2: no python3 -> gitleaks results must not be silently dropped.
mkdir -p "$STUBS/nopy"
for d in /usr/local/bin /usr/bin /bin; do for f in "$d"/*; do n=${f##*/}; case "$n" in python3*|python) continue;; esac; [ -e "$STUBS/nopy/$n" ] || ln -s "$f" "$STUBS/nopy/$n" 2>/dev/null; done; done
ln -sf "$STUBS/gl-empty/gitleaks" "$STUBS/nopy/gitleaks"
CASE="R2#2 gitleaks without python3 -> ERROR, not 'gitleaks=yes'"; K=$(short_key); R=$(planted g4)
SCAN_PATH="$STUBS/nopy" scan "$R"
if has '^ERROR \| gitleaks \|.*python3'; then ok "$CASE: ERROR names python3"; else bad "$CASE: no python3 ERROR" "$OUTPUT"; fi
has 'gitleaks=yes' && bad "$CASE: still claims gitleaks=yes" "$OUTPUT" || ok "$CASE: state not 'yes'"
expect secret-in-git-history ".env@" HIGH

# --- R1: COPY with flags (also R2 'missed') ---
CASE="R1/R2 COPY --chown"; R=$(new_repo docker)
printf 'FROM node:20\nCOPY --chown=node:node . .\n' > "$R/Dockerfile"; printf 'FROM node\nCOPY --chown=node . .\n' > "$R/Dockerfile.web"; commit "$R"
scan "$R" --no-gitleaks; expect docker-copies-env "Dockerfile " HIGH; expect docker-copies-env "Dockerfile.web" HIGH

# --- R1: gitignored .env gives the same result with ripgrep and grep ---
if [ -n "$REAL_RG" ]; then
  CASE="R1 rg and grep agree on gitignored files"; R=$(new_repo ign)
  printf '.env\n' > "$R/.gitignore"; echo "ANTHROPIC_API_KEY=$(anthropic_key)" > "$R/.env"; commit "$R"
  LEAKCHECK_ENGINE=rg scan "$R" --no-gitleaks; A=$(grep -v '^SUMMARY' <<< "$OUTPUT")
  LEAKCHECK_ENGINE=grep scan "$R" --no-gitleaks; B=$(grep -v '^SUMMARY' <<< "$OUTPUT")
  [ "$A" = "$B" ] && ok "$CASE: identical findings" || bad "$CASE: differ" "$A
---
$B"
  expect secret-in-file ".env:1" LOW
fi

# --- R1: key never passed on a command line (git log -S) ---
CASE="R1 no git log -S with a key"
if grep -nE 'git[^#]*log[^#]*-S' "$SCAN" >/dev/null; then bad "$CASE: git log -S still used"; else ok "$CASE"; fi
CASE="R1 no full key on any process command line"; R=$(new_repo ps); K=$(anthropic_key)
echo "k='$K'" > "$R/a.py"; commit "$R"; git -C "$R" rm -q a.py; commit "$R"
( bash "$SCAN" --no-gitleaks "$R" >/dev/null 2>&1 ) & SP=$!; seen=0
while kill -0 $SP 2>/dev/null; do ps -eo args 2>/dev/null | grep -v grep | grep -qF -- "${K:20:40}" && seen=1; done; wait $SP
[ $seen -eq 0 ] && ok "$CASE" || bad "$CASE: key seen in ps"

# --- R2 #3 / missed: private key files ---
CASE="R2#3 private key files"; R=$(new_repo pk)
printf -- '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n' > "$R/server.pem"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n' > "$R/id_ed25519"
printf -- '-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\n' > "$R/tls.key"
printf -- '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIE\\n-----END PRIVATE KEY-----\\n"}\n' > "$R/sa.json"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-file "server.pem:1" HIGH; expect secret-in-file "id_ed25519:1" HIGH
expect secret-in-file "tls.key:1" HIGH; expect secret-in-file "sa.json:1" HIGH
expect secret-in-git-history "server.pem@" HIGH

# --- R2 #4: full key in a CI/build command ---
CASE="R2#4 key in build command is masked"; R=$(new_repo ci); K=$(anthropic_key); mkdir -p "$R/.github/workflows"
printf 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo %s | tee build.log\n      - run: curl -H "x-api-key: %s" https://x\n' "$K" "$K" > "$R/.github/workflows/ci.yml"
printf 'build:\n\techo %s >> build.log\n' "$K" > "$R/Makefile"; printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks; expect_masked "$K"; expect_masked "${K:0:30}"; expect_count_matches

# --- R2 #5: files the project never shares are LOW, and big local folders stay fast ---
CASE="R2#5 gitignored third-party code is LOW"; R=$(new_repo vendor); mkdir -p "$R/corpus/proj/src" "$R/src"
printf '.env\ncorpus/\n' > "$R/.gitignore"
echo "k = '$(openai_key)'" > "$R/corpus/proj/src/conf.py"
for i in $(seq 1 3000); do printf 'def f%s():\n    return %s\n' "$i" "$i" > "$R/corpus/proj/src/m$i.py"; done
echo 'print("ok")' > "$R/src/main.py"; git -C "$R" add .gitignore src; git -C "$R" commit -qm c
t0=$(date +%s); scan "$R" --no-gitleaks; t1=$(date +%s)
expect secret-in-file "corpus/proj/src/conf.py:1" LOW; expect_not "[a-z-]+" "" HIGH
echo "         (3,000 gitignored files scanned in $((t1-t0)) s)"

# --- R2 #6: binary/cache files must not produce garbled lines ---
CASE="R2#6 binary files"; R=$(new_repo bin); mkdir -p "$R/src/__pycache__" "$R/cache"
{ printf '\x00\x01\xff\xfe'; printf 'print(OPENAI_API_KEY) dangerouslyAllowBrowser: true VITE_OPENAI_KEY '; printf '\x00\x9c\xa0'; } > "$R/cache/blob.bin"
cp "$R/cache/blob.bin" "$R/src/__pycache__/m.cpython-312.pyc"; printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
if LC_ALL=C grep -q '[^[:print:][:space:]…—]' <<< "$OUTPUT" || has 'blob.bin|\.pyc'; then bad "$CASE: binary file reported or garbled output" "$OUTPUT"; else ok "$CASE: no binary findings"; fi

# --- R2 #7: SUMMARY count equals the lines shown (checked on a busy repo) ---
CASE="R2#7 count after dedup"; K=$(short_key); R=$(planted cnt); mkdir -p "$R/web/dist" "$R/src2"; K2=$(anthropic_key)
printf 'var k="%s";new X({dangerouslyAllowBrowser:!0});var j="%s";\n' "$K2" "$K2" > "$R/web/dist/a.js"
for i in 1 2 3; do echo "console.log(process.env); console.log(process.env)" > "$R/src2/l$i.js"; echo "k='$K2'" >> "$R/src2/l$i.js"; done
commit "$R"; scan "$R" --no-gitleaks; expect_count_matches

# --- R2 #8: ordinary words containing "sk-" are not keys ---
CASE="R2#8 sk- inside words"; R=$(new_repo words); mkdir -p "$R/src"
printf 'a = "task-%s"\nb = "/mnt/disk-%s"\nc = "risk-%s"\nd = "desk-%s"\n' "$(rand 40)" "$(rand 40)" "$(rand 48)" "$(rand 48)" > "$R/src/w.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks; expect_not secret-in-file "src/w.py"

# --- R2 false alarms ---
CASE="R2-FP venv is not printenv"; R=$(new_repo venv); mkdir -p "$R/.github/workflows"
printf 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m venv .venv\n      - run: python3 -m venv venv\n      - run: uv venv\n' > "$R/.github/workflows/ci.yml"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks; expect_not ci-may-print-secrets ""
CASE="R2-FP Supabase/Firebase public keys are not HIGH"; R=$(new_repo supa); mkdir -p "$R/src"
printf 'const url = import.meta.env.VITE_SUPABASE_ANON_KEY\nconst fb = process.env.NEXT_PUBLIC_FIREBASE_API_KEY\n' > "$R/src/client.ts"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks
expect_not public-env-prefix "src/client.ts:1" HIGH; expect_not public-env-prefix "src/client.ts:2" HIGH
CASE="R2-FP message naming a key variable is not logging it"; R=$(new_repo msg); mkdir -p "$R/src"
printf 'print("Please set ANTHROPIC_API_KEY first")\nconsole.error("OPENAI_API_KEY is missing")\n' > "$R/src/cli.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks; expect_not logs-env "src/cli.py"
CASE="R2-FP saved data file is not browser code"; R=$(new_repo data); mkdir -p "$R/data"
printf '{"snippet": "new OpenAI({ dangerouslyAllowBrowser: true })"}\n' > "$R/data/results.json"
printf 'snippet\nnew OpenAI({ dangerouslyAllowBrowser: true })\n' > "$R/data/samples.csv"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks; expect_not llm-call-from-browser "data/" HIGH

# --- R2 missed ---
CASE="R2-miss lower-case key variable logged"; R=$(new_repo lower); mkdir -p "$R/src"
printf 'console.log(apiKey)\n' > "$R/src/a.js"; printf 'logger.info(f"key={api_key}")\nprint(openai_api_key)\n' > "$R/src/b.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks
expect logs-env "src/a.js:1"; expect logs-env "src/b.py:1"; expect logs-env "src/b.py:2"
CASE="R2-miss folder named latest/contest is not a test path"; R=$(new_repo latest); mkdir -p "$R/latest" "$R/contest"
echo "k = '$(anthropic_key)'" > "$R/latest/c.py"; echo "k = '$(anthropic_key)'" > "$R/contest/c.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"; scan "$R" --no-gitleaks
expect secret-in-file "latest/c.py:1" HIGH; expect secret-in-file "contest/c.py:1" HIGH
CASE="R2-miss build folder one level deeper"; R=$(new_repo deep); mkdir -p "$R/apps/web/dist"
printf 'var k="%s";\n' "$(anthropic_key)" > "$R/apps/web/dist/main.js"; printf 'dist\n.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks; expect secret-in-build-output "apps/web/dist/main.js" HIGH

echo
echo "passed: $PASS   failed: $FAILED"
[ -n "$FAILS" ] && printf 'failed cases:\n%s' "$FAILS"
[ "$FAILED" -eq 0 ]
