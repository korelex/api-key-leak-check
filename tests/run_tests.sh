#!/usr/bin/env bash
# Regression tests for scan_code.sh.
#
# Usage: bash tests/run_tests.sh
#   LEAKCHECK_ENGINE=grep|rg   test one search tool (default: whatever the scanner picks)
#   BASH_BIN=/bin/bash         run the scanner with a specific bash (macOS 3.2 check)
#   TEST_TMP=<dir>             where fixture repos are built (default: a temp dir).
#                              With snap gitleaks, use a non-hidden folder in $HOME.
#
# Fake keys are generated at runtime. Never commit a key-shaped string to this
# repo: GitHub push protection and provider secret scanning will flag it.

set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCAN="$ROOT/api-key-leak-check/scripts/scan_code.sh"
BASE=$(mktemp -d "${TEST_TMP:-${TMPDIR:-/tmp}}/leakcheck-tests.XXXXXX")
trap 'rm -rf "$BASE"' EXIT

PASS=0; FAILED=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAILED=$((FAILED+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/         /'; }

rand() { LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c "$1"; }
anthropic_key() { echo "sk-ant-api03-$(rand 93)AA"; }   # real length, matches gitleaks too
short_key()     { echo "sk-ant-api03-$(rand 40)"; }      # the v1 test-instructions key
openai_key()    { echo "sk-proj-$(rand 48)"; }
google_key()    { echo "AIza$(rand 35)"; }

new_repo() { local d="$BASE/$1"; mkdir -p "$d"; git -C "$d" init -q; git -C "$d" config user.email t@example.com; git -C "$d" config user.name test; echo "$d"; }
commit()   { git -C "$1" add -A && git -C "$1" commit -qm "${2:-c}"; }

# scan DIR [args] -> sets OUTPUT and RC
scan() { local d="$1"; shift; OUTPUT=$("${BASH_BIN:-bash}" "$SCAN" "$@" "$d" 2>&1); RC=$?; }

expect()    { # check-name [location-substring] [severity]
  local line; line=$(printf '%s\n' "$OUTPUT" | grep -E "^${3:-[A-Z]+} \| $1 \|" | grep -F -- "${2:-}" | head -1)
  if [ -n "$line" ]; then ok "$CASE: $1 ${2:-}"; else bad "$CASE: expected $1 ${2:-} ${3:-}" "$OUTPUT"; fi
}
expect_not() { # check-name [location-substring]
  # No pipe into grep -q: with pipefail, an early exit can flip the result.
  local m; m=$(grep -E "^[A-Z]+ \| $1 \|" <<< "$OUTPUT")
  if [ -n "$m" ] && grep -qF -- "${2:-}" <<< "$m"; then bad "$CASE: unexpected $1 ${2:-}" "$OUTPUT"; else ok "$CASE: no $1 ${2:-}"; fi
}
expect_count() { # check-name n
  local n; n=$(printf '%s\n' "$OUTPUT" | grep -cE "^[A-Z]+ \| $1 \|")
  if [ "$n" -eq "$2" ]; then ok "$CASE: $1 x$2"; else bad "$CASE: expected $1 x$2, got $n" "$OUTPUT"; fi
}
expect_masked() { # full-key
  if grep -qF -- "$1" <<< "$OUTPUT"; then bad "$CASE: full key printed"; else ok "$CASE: key masked"; fi
}
expect_rc() { if [ "$RC" -eq "$1" ]; then ok "$CASE: exit $1"; else bad "$CASE: expected exit $1, got $RC" "$OUTPUT"; fi; }

echo "scanner: $SCAN"
echo "engine:  ${LEAKCHECK_ENGINE:-auto}   gitleaks: $(command -v gitleaks >/dev/null && gitleaks version 2>/dev/null || echo none)"
echo

# --- 1. The v1 planted-leaks test (Test 1 from the internal test plan) ---
CASE="planted"; R=$(new_repo planted); K=$(short_key)
echo "ANTHROPIC_API_KEY=$K" > "$R/.env"; commit "$R" add
git -C "$R" rm -q .env; commit "$R" remove
mkdir -p "$R/src" "$R/.github/workflows"
cat > "$R/src/app.ts" <<'EOF'
import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic({
  apiKey: import.meta.env.VITE_ANTHROPIC_KEY,
  dangerouslyAllowBrowser: true,
});
EOF
printf 'FROM node:20\nWORKDIR /app\nCOPY . .\n' > "$R/Dockerfile"
printf 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: printenv\n' > "$R/.github/workflows/ci.yml"
commit "$R" app
scan "$R" --no-gitleaks
expect secret-in-git-history ".env@" HIGH
expect_count secret-in-git-history 1
expect env-file-in-git-history ".env" HIGH
expect public-env-prefix "src/app.ts:3" HIGH
expect llm-call-from-browser "src/app.ts:4" HIGH
expect docker-copies-env "Dockerfile" HIGH
expect ci-may-print-secrets "ci.yml:6" MEDIUM
expect gitignore "" MEDIUM
expect_not "OpenAI" ""
expect_masked "$K"
expect_rc 1

# --- 2. gitleaks adds to the built-in scan, never replaces it ---
if command -v gitleaks >/dev/null 2>&1; then
  CASE="gitleaks"; R=$(new_repo gitleaks); K=$(anthropic_key)
  echo "ANTHROPIC_API_KEY=$K" > "$R/.env"; commit "$R" add
  git -C "$R" rm -q .env; commit "$R" remove
  scan "$R"
  if grep -q 'gitleaks=yes' <<< "$OUTPUT"; then
    expect secret-in-git-history ".env@" HIGH
    expect_count secret-in-git-history 1      # gitleaks finding de-duplicated
  else
    expect gitleaks "" ERROR                  # gitleaks could not read the repo: must say so
  fi
  expect_masked "$K"
  # short key: gitleaks misses it, built-in scan must still report it
  CASE="gitleaks-short-key"; R=$(new_repo gitleaks-short); K=$(short_key)
  echo "K=$K" > "$R/.env"; commit "$R" add; git -C "$R" rm -q .env; commit "$R" remove
  scan "$R"; expect secret-in-git-history ".env@" HIGH
else
  echo "  skip gitleaks cases (gitleaks not installed)"
fi

# --- 3. Current files: severity by location ---
CASE="current-files"; R=$(new_repo current)
printf '.env\n' > "$R/.gitignore"
echo "ANTHROPIC_API_KEY=$(anthropic_key)" > "$R/.env"               # gitignored: LOW
mkdir -p "$R/src" "$R/tests"
echo "k = \"$(openai_key)\"" > "$R/src/config.py"                   # source: HIGH
echo "k = \"$(google_key)\"" > "$R/tests/test_api.py"               # test path: MEDIUM
echo "path = \"/mnt/disk-$(rand 40)\"" > "$R/src/paths.py"          # not a key (boundary)
git -C "$R" add .gitignore src tests; git -C "$R" commit -qm c
scan "$R" --no-gitleaks
expect secret-in-file "src/config.py:1" HIGH
expect secret-in-file "tests/test_api.py:1" MEDIUM
expect secret-in-file ".env:1" LOW
expect_not secret-in-file "src/paths.py"
expect_not gitignore ""

# --- 4. Docker variants ---
CASE="docker"; R=$(new_repo docker); mkdir -p "$R/api" "$R/web" "$R/ok"
printf 'FROM node:20\nCOPY --chown=node:node . .\n' > "$R/api/Dockerfile"
printf 'FROM node:20\nCOPY ./ /app\nARG NPM_TOKEN\n' > "$R/web/Dockerfile"
printf 'FROM node:20\nCOPY . .\n' > "$R/ok/Dockerfile"; printf '.env*\n' > "$R/ok/.dockerignore"
commit "$R"
scan "$R" --no-gitleaks
expect docker-copies-env "api/Dockerfile" HIGH
expect docker-copies-env "web/Dockerfile" HIGH
expect_not docker-copies-env "ok/Dockerfile"
expect docker-secret-in-layer "web/Dockerfile:3" MEDIUM

# --- 5. Build output, including a monorepo sub-app and a minified bundle ---
CASE="build"; R=$(new_repo build); mkdir -p "$R/apps/web/dist/assets"
K=$(anthropic_key)
printf 'const c=new X({apiKey:"%s",dangerouslyAllowBrowser:!0});\n' "$K" > "$R/apps/web/dist/assets/index-abc.js"
printf 'dist\n.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-build-output "apps/web/dist/assets/index-abc.js" HIGH
expect llm-call-from-browser "apps/web/dist" HIGH
expect_not secret-in-file "dist"             # build dirs are reported once, as build output
expect_masked "$K"

# --- 6. Docs are not code ---
CASE="docs"; R=$(new_repo docs)
printf 'Never set `dangerouslyAllowBrowser: true` or use VITE_OPENAI_KEY.\n' > "$R/README.md"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect_not llm-call-from-browser ""
expect_not public-env-prefix ""
expect_rc 0

# --- 7. Logging and key sprawl ---
CASE="logs"; R=$(new_repo logs); mkdir -p "$R/src"
printf 'console.log(process.env)\n' > "$R/src/a.js"
printf 'def f():\n    print("key", OPENAI_API_KEY)\n    blueprint(SECRET)\n' > "$R/src/b.py"
for i in 1 2 3 4; do echo "k = os.environ['ANTHROPIC_API_KEY']" > "$R/src/m$i.py"; done
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect logs-env "src/a.js:1" MEDIUM
expect logs-env "src/b.py:2" MEDIUM
expect_not logs-env "src/b.py:3"
expect key-sprawl "4 files" LOW

# --- 8. Test paths and .leakcheckignore ---
CASE="test-paths"; R=$(new_repo testpaths); mkdir -p "$R/src/__tests__" "$R/examples"
printf 'new Anthropic({ dangerouslyAllowBrowser: true })\n' > "$R/src/__tests__/client.test.ts"
printf 'const k = import.meta.env.VITE_OPENAI_KEY\n' > "$R/examples/demo.ts"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect llm-call-from-browser "src/__tests__/client.test.ts" LOW
expect public-env-prefix "examples/demo.ts" HIGH
printf '# demo code\nexamples/*\n' > "$R/.leakcheckignore"
scan "$R" --no-gitleaks
expect_not public-env-prefix "examples/demo.ts"
if grep -q 'ignored=1 ' <<< "$OUTPUT"; then ok "$CASE: ignored count"; else bad "$CASE: ignored count" "$OUTPUT"; fi

# --- 10. No output line may ever show a full key ---
CASE="masking"; R=$(new_repo masking); mkdir -p "$R/.github/workflows"
K=$(anthropic_key); G="tok$(rand 37)9"          # G: a secret no provider pattern knows
printf 'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo %s $API_KEY\n      - run: echo %s $DEPLOY_TOKEN\n' "$K" "$G" > "$R/.github/workflows/ci.yml"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect ci-may-print-secrets "ci.yml:6" MEDIUM
expect ci-may-print-secrets "ci.yml:7" MEDIUM
expect_masked "$K"
expect_masked "$G"
expect_masked "${K:0:40}"                        # not even a long fragment of it

# --- 11. History: test files are MEDIUM, real code stays HIGH ---
CASE="history-tests"; R=$(new_repo histtests); mkdir -p "$R/tests" "$R/src"
KT=$(anthropic_key); KS=$(openai_key)
echo "FAKE = \"$KT\"" > "$R/tests/test_redact.py"
echo "KEY = \"$KS\"" > "$R/src/settings.py"
printf '.env\n' > "$R/.gitignore"; commit "$R" add
git -C "$R" rm -q src/settings.py; commit "$R" remove
scan "$R"
expect secret-in-git-history "tests/test_redact.py@" MEDIUM
expect secret-in-git-history "src/settings.py@" HIGH
if grep -qE '^HIGH \| secret-in-git-history \| tests/' <<< "$OUTPUT"; then bad "$CASE: test-path history hit still HIGH" "$OUTPUT"; else ok "$CASE: no HIGH history hit in tests/"; fi
expect_masked "$KT"; expect_masked "$KS"

# --- 12. Gitignored folders: every check is LOW, except what really leaks ---
CASE="ignored"; R=$(new_repo ignored); V="$R/third_party/demo"; mkdir -p "$V/src" "$R/web"
printf '.env\n.env.*\nthird_party/\n' > "$R/.gitignore"
printf 'const c = new X({ apiKey: import.meta.env.VITE_OPENAI_KEY, dangerouslyAllowBrowser: true });\n' > "$V/src/app.ts"
printf 'FROM node:20\nCOPY . .\nARG NPM_TOKEN\n' > "$V/Dockerfile"
printf 'console.log(process.env)\n' > "$V/src/log.js"
for i in 1 2 3 4; do echo "k = process.env.OPENAI_API_KEY" > "$V/src/m$i.js"; done
printf 'const t = import.meta.env.VITE_SHARED_KEY\n' > "$V/src/tracked.ts"
echo "VITE_OPENAI_KEY=$(openai_key)" > "$R/web/.env.local"     # gitignored, but Vite still bundles it
for i in $(seq 1 60); do echo "console.log(process.env)" > "$V/src/noise$i.js"; done
printf 'console.log(process.env)\n' > "$R/web/real.js"
mkdir -p "$V/tests"; echo "k = \"$(google_key)\"" > "$V/tests/test_keys.py"   # test file inside ignored folder: LOW
git -C "$R" add .gitignore web/real.js; git -C "$R" add -f third_party/demo/src/tracked.ts; git -C "$R" commit -qm c
scan "$R" --no-gitleaks
expect public-env-prefix "third_party/demo/src/app.ts:1" LOW
expect llm-call-from-browser "third_party/demo/src/app.ts:1" LOW
expect docker-copies-env "third_party/demo/Dockerfile" LOW
expect docker-secret-in-layer "third_party/demo/Dockerfile:3" LOW
expect logs-env "third_party/demo/src/log.js:1" LOW
expect_not key-sprawl ""
expect public-env-prefix "third_party/demo/src/tracked.ts:1" HIGH   # committed with -f: shared, so HIGH
expect public-env-prefix "web/.env.local:1" HIGH                     # .env feeds the build
expect logs-env "web/real.js:1" MEDIUM                               # never pushed off by LOW noise
expect secret-in-file "web/.env.local:1" LOW
expect secret-in-file "third_party/demo/tests/test_keys.py:1" LOW

# --- 13. Only folders with web files count as shipped build output ---
CASE="build-kinds"; R=$(new_repo buildkinds); mkdir -p "$R/tool/build" "$R/site/dist"
printf -- '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n' > "$R/tool/build/results.json"
K=$(anthropic_key); printf 'var k="%s";\n' "$K" > "$R/site/dist/main.js"
printf 'build/\ndist/\n.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-build-output "tool/build"
expect secret-in-file "tool/build/results.json:1" LOW               # still reported, never dropped
expect secret-in-build-output "site/dist/main.js" HIGH
expect_masked "$K"

# --- 14. PUBLIC_ prefix: frontend only, and never PUBLIC_KEY ---
CASE="public-prefix"; R=$(new_repo publicprefix); mkdir -p "$R/crypto" "$R/src"
printf 'PUBLIC_KEY = load()\nPUBLIC_KEY_PEM = b""\nPUBLIC_OPENAI_KEY = 1\n' > "$R/crypto/keys.py"
printf 'import { PUBLIC_OPENAI_KEY } from "$env/static/public";\nconst k = PUBLIC_KEY;\n' > "$R/src/page.ts"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect_not public-env-prefix "crypto/keys.py"
expect public-env-prefix "src/page.ts:1" HIGH
expect_not public-env-prefix "src/page.ts:2"

# --- 9. Clean repo and non-git folder ---
CASE="clean"; R=$(new_repo clean); printf '.env\n' > "$R/.gitignore"; echo 'print("hi")' > "$R/main.py"; commit "$R"
scan "$R" --no-gitleaks; expect_rc 0
CASE="not-git"; mkdir -p "$BASE/plain"; echo "x" > "$BASE/plain/a.txt"
OUTPUT=$(cd "$BASE/plain" && GIT_CEILING_DIRECTORIES="$BASE" "${BASH_BIN:-bash}" "$SCAN" . 2>&1); RC=$?
expect git "" INFO; expect_rc 0
CASE="bad-path"; scan "$BASE/does-not-exist"; expect_rc 2

echo
echo "passed: $PASS   failed: $FAILED"
[ "$FAILED" -eq 0 ]
