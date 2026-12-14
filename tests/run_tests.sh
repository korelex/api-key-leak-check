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
digits() { LC_ALL=C tr -dc '0-9' < /dev/urandom | head -c "$1"; }
hexs()   { LC_ALL=C tr -dc 'a-f0-9' < /dev/urandom | head -c "$1"; }
letters() { LC_ALL=C tr -dc 'A-Za-z' < /dev/urandom | head -c "$1"; }
groq_key()       { echo "gsk_$(rand 52)"; }
xai_key()        { echo "xai-$(rand 80)"; }
stripe_key()     { echo "sk_""live_$(rand 99)"; }
slack_key()      { echo "xoxb-$(digits 13)-$(digits 13)-$(rand 24)"; }
openrouter_key() { echo "sk-or-v1-$(hexs 64)"; }
sendgrid_key()   { echo "SG.$(rand 22).$(rand 43)"; }
# A 32-character key with no prefix (Mistral, Azure OpenAI). Letters and digits
# alternate: gitleaks' generic rule drops values that contain an English word,
# and a fully random value does so about 1 time in 150, which made tests flaky.
plain_key() { local L D i s=""
  L=$(letters 16); D=$(digits 16)
  for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do s="$s${L:$i:1}${D:$i:1}"; done
  echo "$s"; }
upd()  { LC_ALL=C tr -dc 'A-Z0-9' < /dev/urandom | head -c "$1"; }
lan()  { LC_ALL=C tr -dc 'a-z0-9' < /dev/urandom | head -c "$1"; }
b64s() { LC_ALL=C tr -dc 'A-Za-z0-9+/' < /dev/urandom | head -c "$1"; }
b64u() { base64 | tr '+/' '-_' | tr -d '=\n'; }
# jwt PAYLOAD_JSON -> a JWT with that payload (random signature)
jwt() { echo "$(printf '{"alg":"HS256","typ":"JWT"}' | b64u).$(printf '%s' "$1" | b64u).$(rand 43)"; }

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
expect_has() { # literal text that some output line must contain
  if grep -qF -- "$1" <<< "$OUTPUT"; then ok "$CASE: has '$1'"; else bad "$CASE: expected a line with '$1'" "$OUTPUT"; fi
}
expect_lines() { # literal text, n: exactly n output lines contain it
  local n; n=$(grep -cF -- "$1" <<< "$OUTPUT")
  if [ "$n" -eq "$2" ]; then ok "$CASE: '$1' x$2"; else bad "$CASE: expected '$1' x$2, got $n" "$OUTPUT"; fi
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
expect_not logs-env "third_party/demo/src/noise9.js"                 # the cap keeps the first 50 in path order
expect_not key-sprawl ""
expect public-env-prefix "third_party/demo/src/tracked.ts:1" HIGH   # committed with -f: shared, so HIGH
expect public-env-prefix "web/.env.local:1" HIGH                     # .env feeds the build
expect logs-env "web/real.js:1" MEDIUM                               # never pushed off by LOW noise
expect secret-in-file "web/.env.local:1" LOW
expect secret-in-file "third_party/demo/tests/test_keys.py:1" LOW
# ripgrep searches in parallel, so its file order changes between runs; the output must not.
FIRST="$OUTPUT"; same=1
for i in 1 2 3; do scan "$R" --no-gitleaks; [ "$OUTPUT" = "$FIRST" ] || same=0; done
if [ $same -eq 1 ]; then ok "$CASE: same output on every run"; else bad "$CASE: output changed between runs" "$OUTPUT"; fi

# --- 13. Only folders with web files count as shipped build output ---
CASE="build-kinds"; R=$(new_repo buildkinds); mkdir -p "$R/tool/build" "$R/site/dist"
printf -- '-----BEGIN PRIVATE KEY-----\nMIIEv%s\n-----END PRIVATE KEY-----\n' "$(rand 59)" > "$R/tool/build/results.json"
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

# --- 15. More providers, each named correctly ---
CASE="providers"; R=$(new_repo providers); mkdir -p "$R/src"
KG=$(groq_key); KX=$(xai_key); KS=$(stripe_key); KR="rk_""live_$(rand 99)"; KL=$(slack_key); KO=$(openrouter_key)
printf 'a = "%s"\nb = "%s"\nc = "%s"\nd = "%s"\ne = "%s"\nf = "%s"\n' "$KG" "$KX" "$KS" "$KR" "$KL" "$KO" > "$R/src/keys.py"
# Look-alikes that must not match: Stripe test key, short xai-/gsk_ ids, a word ending in "sk_live_".
printf 'g = "%s"\nh = "xai-%s"\ni = "gsk_%s"\nj = "task_live_%s"\n' "sk_""test_$(rand 99)" "$(rand 20)" "$(rand 20)" "$(rand 30)" > "$R/src/near.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect_has "HIGH | secret-in-file | src/keys.py:1 | Groq API key"
expect_has "HIGH | secret-in-file | src/keys.py:2 | xAI API key"
expect_has "HIGH | secret-in-file | src/keys.py:3 | Stripe live secret key"
expect_has "HIGH | secret-in-file | src/keys.py:4 | Stripe live secret key"
expect_has "HIGH | secret-in-file | src/keys.py:5 | Slack token"
expect_has "HIGH | secret-in-file | src/keys.py:6 | OpenRouter API key"
expect_not secret-in-file "src/near.py"
expect_not secret-in-file "OpenAI"                   # an OpenRouter key is not an OpenAI key
expect_not secret-in-git-history "OpenAI"
expect_lines "secret-in-git-history | src/keys.py@" 6
for k in "$KG" "$KX" "$KS" "$KR" "$KL" "$KO"; do expect_masked "$k"; done

# --- 16. gitleaks also scans current files, without repeating built-in finds ---
if command -v gitleaks >/dev/null 2>&1; then
  CASE="gitleaks-dir"; R=$(new_repo gldir); mkdir -p "$R/src" "$R/tests" "$R/local"
  KSG=$(sendgrid_key); KG=$(groq_key); KA=$(anthropic_key); KM=$(plain_key)
  printf 'sg = "%s"\ngroq_api_key = "%s"\nmistral_api_key = "%s"\nanthropic_api_key = "%s"\n' "$KSG" "$KG" "$KM" "$KA" > "$R/src/app.py"
  KO=$(openai_key); printf 'openai_api_key = "%s"\n' "$KO" > "$R/src/only.py"   # generic rule fires here too
  K2=$(sendgrid_key); printf 'sg = "%s"\n' "$K2" > "$R/tests/test_x.py"
  K3=$(sendgrid_key); printf 'sg = "%s"\n' "$K3" > "$R/local/k.py"
  printf 'local/\n.env\n' > "$R/.gitignore"; commit "$R"
  scan "$R"
  if grep -q 'gitleaks=yes' <<< "$OUTPUT"; then
    expect secret-in-file "src/app.py:1" HIGH                       # SendGrid: now built in
    expect_has "src/app.py:1 | SendGrid API key"
    expect_lines "secret-in-file | src/app.py:1 |" 1                # gitleaks' sendgrid rule not repeated
    expect secret-in-file "src/app.py:3" HIGH                       # plain key: built in, named by its variable
    expect_lines "secret-in-file | src/app.py:3 |" 1
    expect secret-in-file "tests/test_x.py:1" MEDIUM
    expect secret-in-file "local/k.py:1" LOW
    expect_lines "secret-in-file | src/app.py:4 |" 1                # built-in and gitleaks: listed once
    expect_lines "secret-in-file | src/app.py:2 |" 1                # gitleaks' generic rule does not repeat a built-in find
    expect_lines "secret-in-file | src/only.py:1 |" 1
    expect_lines "secret-in-git-history | src/only.py@" 1
  else
    expect gitleaks "" ERROR
  fi
  for k in "$KSG" "$KG" "$KM" "$KA" "$K2" "$K3" "$KO"; do expect_masked "$k"; done
else
  echo "  skip gitleaks-dir case (gitleaks not installed)"
fi

# --- 17. --context shows the lines around a finding, masked ---
CASE="context"; R=$(new_repo context); mkdir -p "$R/src"
K=$(anthropic_key); KL=$(letters 40)                 # KL: letters only, no provider shape
printf 'line1\nline2\nline3\nline4\nkey = "%s"\nother = "%s"\nline7\nline8\nline9\n' "$K" "$KL" > "$R/src/c.py"
OUTPUT=$("${BASH_BIN:-bash}" "$SCAN" --context src/c.py:5 "$R" 2>&1); RC=$?
expect_rc 0
expect_has ">     5 | key = \"sk-ant"
expect_has "      2 | line2"
expect_has "      8 | line8"
expect_lines "line1" 0; expect_lines "line9" 0
expect_masked "$K"; expect_masked "$KL"
OUTPUT=$("${BASH_BIN:-bash}" "$SCAN" --context src/c.py "$R" 2>&1); RC=$?; expect_rc 2
OUTPUT=$("${BASH_BIN:-bash}" "$SCAN" --context nope.py:1 "$R" 2>&1); RC=$?; expect_rc 2
OUTPUT=$("${BASH_BIN:-bash}" "$SCAN" --context "src/c.py@1234abcd" "$R" 2>&1); RC=$?; expect_rc 2

# --- 20. Every built-in key type, with no other scanner ---
# One key per type, built at runtime in the provider's published format.
# Each must be found under its own name, in files and in history, and masked.
CASE="coverage"; R=$(new_repo coverage); mkdir -p "$R/src" "$R/keys"
NAMES=(); VALS=()
add() { NAMES+=("$1"); VALS+=("$2"); }
add "Langfuse secret key"        "sk-lf-$(hexs 8)-$(hexs 4)-$(hexs 4)-$(hexs 4)-$(hexs 12)"
add "Helicone API key"           "sk-helicone-$(lan 7)-$(lan 7)-$(lan 7)-$(lan 7)"
add "Cerebras API key"           "csk-$(lan 48)"
add "Together AI API key"        "tgp_v1_$(rand 43)"
add "NVIDIA API key"             "nvapi-$(rand 64)"
add "Tavily API key"             "tvly-dev-$(rand 32)"
add "Firecrawl API key"          "fc-$(hexs 32)"
add "LlamaCloud API key"         "llx-$(rand 48)"
add "E2B API key"                "e2b_$(hexs 40)"
add "RunPod API key"             "rpa_$(upd 48)"
add "Browserbase API key"        "bb_""live_$(rand 27)"
add "Hugging Face token"         "api_org_$(rand 34)"
add "Google OAuth client secret" "GOCSPX-$(rand 28)"
add "Google OAuth access token"  "ya29.$(rand 60)"
add "Azure AD client secret"     "$(rand 3)$(digits 1)Q~$(rand 34)"
add "Azure storage account key"  "AccountKey=$(b64s 86)=="
add "Azure shared access key"    "SharedAccessKey=$(b64s 43)="
add "DigitalOcean token"         "dop_v1_$(hexs 64)"
add "Alibaba Cloud access key"   "LTAI$(rand 20)"
add "Heroku API key"             "HRKU-AA$(rand 58)"
add "Fly.io token"               "fo1_$(rand 43)"
add "Render API key"             "rnd_$(rand 32)"
add "Cloudflare origin CA key"   "v1.0-$(hexs 24)-$(hexs 146)"
add "Stripe webhook secret"      "whsec_$(rand 32)"
add "Square access token"        "sq0atp-$(rand 22)"
add "Square access token"        "EAAA$(rand 60)"
add "PayPal Braintree access token" "access_token\$production\$$(lan 16)\$$(hexs 32)"
add "Razorpay live key"          "rzp_""live_$(rand 14)"
add "Flutterwave secret key"     "FLWSECK-$(hexs 32)-X"
add "Plaid access token"         "access-production-$(hexs 8)-$(hexs 4)-$(hexs 4)-$(hexs 4)-$(hexs 12)"
add "Paddle API key"             "pdl_""live_apikey_$(rand 30)"
add "Shopify access token"       "shpat_$(hexs 32)"
add "Slack webhook URL"          "https://hooks.slack.com/services/T$(upd 8)/B$(upd 8)/$(rand 24)"
add "Discord webhook URL"        "https://discord.com/api/webhooks/$(digits 18)/$(rand 68)"
add "Discord bot token"          "$(printf '%s' "$(digits 18)" | b64u).$(rand 6).$(rand 38)"
add "Telegram bot token"         "$(digits 10):AA$(rand 33)"
add "Twilio API key"             "SK$(hexs 32)"
add "SendGrid API key"           "$(sendgrid_key)"
add "Mailgun API key"            "key-$(hexs 32)"
add "Mailchimp API key"          "$(hexs 32)-us$(digits 1)"
add "Resend API key"             "re_$(rand 8)_$(rand 24)"
add "Brevo API key"              "xkeysib-$(hexs 64)-$(rand 16)"
add "Microsoft Teams webhook URL" "https://acme.webhook.office.com/webhookb2/$(rand 70)"
add "Database URL with password" "postgres://app:$(rand 20)@db.$(lan 10).supabase.co:5432/postgres"
add "PlanetScale token"          "pscale_tkn_$(rand 43)"
add "Neon API key"               "napi_$(lan 64)"
add "Supabase secret key"        "sb_secret_$(rand 31)"
add "Supabase access token"      "sbp_$(hexs 40)"
add "Databricks token"           "dapi$(hexs 32)"
add "Airtable token"             "pat$(rand 14).$(hexs 64)"
add "Firebase Cloud Messaging server key" "AAAA$(rand 7):APA91b$(rand 134)"
add "Contentful token"           "CFPAT-$(rand 43)"
add "JSON Web Token"             "$(jwt '{"sub":"u_'"$(rand 8)"'","exp":4102444800}')"
add "Supabase service_role key"  "$(jwt '{"iss":"supabase","ref":"'"$(lan 20)"'","role":"service_role","exp":4102444800}')"
add "GitLab token"               "glpat-$(rand 20)"
add "Bitbucket app password"     "ATBB$(rand 32)"
add "Atlassian API token"        "ATATT3$(rand 180)"
add "npm access token"           "npm_$(rand 36)"
add "PyPI upload token"          "pypi-AgE$(rand 80)"
add "Docker Hub token"           "dckr_pat_$(rand 27)"
add "Vercel token"               "vcp_$(rand 56)"
add "Netlify token"              "nfp_$(rand 36)"
add "Linear API key"             "lin_api_$(rand 40)"
add "Notion token"               "ntn_$(rand 46)"
add "Postman API key"            "PMAK-$(hexs 24)-$(hexs 34)"
add "Figma token"                "figd_$(rand 40)"
add "Sentry token"               "sntryu_$(hexs 64)"
add "New Relic key"              "NRAK-$(upd 27)"
add "Grafana token"              "glsa_$(rand 32)_$(hexs 8)"
add "Doppler token"              "dp.pt.$(rand 43)"
add "1Password service account token" "ops_eyJ$(rand 200)"
add "HashiCorp Vault token"      "hvs.$(rand 90)"
add "Terraform Cloud token"      "$(rand 14).atlasv1.$(rand 67)"
add "Pulumi access token"        "pul-$(hexs 40)"
add "CircleCI token"             "CCIPAT_$(rand 22)_$(hexs 40)"
add "Buildkite token"            "bkua_$(hexs 40)"
add "SonarQube token"            "squ_$(hexs 40)"
add "PostHog personal API key"   "phx_$(rand 43)"
add "Mapbox secret token"        "sk.eyJ$(rand 60).$(rand 22)"
add "Dropbox access token"       "sl.$(rand 140)"
add "Age secret key"             "AGE-SECRET-KEY-1$(upd 58)"
n=0; for v in "${VALS[@]}"; do n=$((n+1)); printf 'k%d = "%s"\n' "$n" "$v"; done > "$R/src/all.py"
KAWS=$(b64s 40); KMI=$(plain_key); KPW=$(plain_key); KAZ=$(hexs 32)
KTCS=$(lan 30); KTAT=$(lan 30)   # Twitch client secret and OAuth access token: 30 alphanumeric chars, no prefix
printf 'aws_secret_access_key = "%s"\nMISTRAL_API_KEY = "%s"\ndb_password = "%s"\nAZURE_OPENAI_API_KEY = "%s"\nTWITCH_CLIENT_SECRET = "%s"\nTWITCH_OAUTH_TOKEN = "%s"\n' "$KAWS" "$KMI" "$KPW" "$KAZ" "$KTCS" "$KTAT" > "$R/src/named.py"
printf -- '-----BEGIN PGP PRIVATE KEY BLOCK-----\n%s\n' "$(b64s 64)" > "$R/keys/team.asc"
printf 'PuTTY-User-Key-File-3: ssh-ed25519\n' > "$R/keys/id.ppk"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
i=0; for nm in "${NAMES[@]}"; do i=$((i+1)); expect_has "HIGH | secret-in-file | src/all.py:$i | $nm"; done
expect_lines "secret-in-file | src/all.py:" ${#VALS[@]}             # one finding per line, no duplicates
expect_has "HIGH | secret-in-file | src/named.py:1 | AWS secret access key"
expect_has "HIGH | secret-in-file | src/named.py:2 | Mistral key"
expect_has "MEDIUM | secret-in-file | src/named.py:3 | Possible secret in db_password"
expect_has "HIGH | secret-in-file | src/named.py:4 | Azure key"
expect_has "HIGH | secret-in-file | src/named.py:5 | Twitch key"
expect_has "HIGH | secret-in-file | src/named.py:6 | Twitch key"
expect secret-in-file "keys/team.asc:1" HIGH
expect secret-in-file "keys/id.ppk:1" HIGH
expect_lines "secret-in-git-history | src/all.py@" ${#VALS[@]}
expect_has "HIGH | secret-in-git-history | src/named.py@"
for v in "${VALS[@]}" "$KAWS" "$KMI" "$KPW" "$KAZ" "$KTCS" "$KTAT"; do expect_masked "$v"; done
if grep -qE '^ERROR ' <<< "$OUTPUT"; then bad "$CASE: no errors" "$OUTPUT"; else ok "$CASE: no errors"; fi

# Look-alikes: the same shapes in code, tests, docs and references stay quiet.
CASE="look-alikes"; R=$(new_repo lookalikes); mkdir -p "$R/src" "$R/tests"
{
  echo 'x1 = re.compile(re_validate_emailaddressespatternsnowok)'
  echo 'x2 = npm_packagejsonversionnumberforbuildxx'
  echo 'x3 = hvs.calculateTheAverageValueForAll'
  echo "x4 = \"$(jwt '{"iss":"supabase","ref":"'"$(lan 20)"'","role":"anon","exp":4102444800}')\""   # anon: public by design
  echo "x5 = \"$(jwt '{"sub":"u_'"$(rand 8)"'","exp":1500000000}')\""                               # expired
  echo "x6 = \"$(jwt '{"sub":"1234567890","name":"John Doe","iat":1516239022}')\""                  # the jwt.io sample
  echo "x6b = \"$(jwt '{"iss":"supabase-demo","role":"service_role","exp":1983812996}')\""                  # Supabase local-dev key, published
  echo 'x7 = "postgres://postgres:postgres@localhost:5432/app"'
  echo 'x8 = "postgres://app:${DB_PASSWORD}@db.acme.io:5432/app"'
  echo "x9 = \"mysql://root:$(rand 16)@db:3306/app\""                                               # docker-compose service
  echo "x10 = \"MyApplicationServerNameHere.$(rand 6).$(rand 30)\""                                  # Discord shape, not an ID
  echo 'api_key = os.environ["API_KEY"]'
  echo 'token = settings.GITHUB_TOKEN_V2'
  echo 'password = "your-password-here-1234"'
  echo "cache_key = \"$(plain_key)\""
  echo "nonce = \"$(plain_key)\""
  echo 'model_token = "gpt-4o-mini-2024-07-18-preview"'
  echo 'SECRET_KEY_NAME = "OPENAI_API_KEY_FOR_PROD_2"'
  echo "x11 = \"SKU$(hexs 31)\""
  echo "EAAA$(rand 72)"                                                                             # start of a base64 run, not a token
  echo "x12 = \"$(hexs 40)\""                                                                       # a git SHA, no keyword
  echo "x13 = \"$(lan 30)\""                                                                        # a Twitch-shaped token with no secret-like name: no prefix, not reported
} > "$R/src/near.py"
echo "MISTRAL_API_KEY = \"$(plain_key)\"" > "$R/tests/test_cfg.py"   # unprefixed value in a test: not reported
printf 'Set `MISTRAL_API_KEY=%s` in .env\n' "$(plain_key)" > "$R/README.md"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-file ""
expect_not secret-in-git-history ""
expect_rc 0

# --- 18. Benchmark-driven fixes: placeholders, AI key prefixes, logging, Supabase ---
CASE="placeholders"; R=$(new_repo placeholders); mkdir -p "$R/src"
X=$(printf 'x%.0s' $(seq 1 48))
printf 'a = "sk-proj-%s"\nb = "sk-%s"\nc = "AKIAIOSFODNN7EXAMPLE"\nd = "sk-ant-api03-%sAA"\n' "$X" "$X" "$X$X" > "$R/src/p.py"
printf 'if "-----BEGIN PRIVATE KEY-----" in text:\n    pass\n' > "$R/src/check.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks; expect_not secret-in-file "src/p.py"; expect_not secret-in-file "src/check.py"; expect_not secret-in-git-history ""
CASE="ai-prefixes"; R=$(new_repo aiprefix); mkdir -p "$R/src"
{ echo "a = \"pplx-$(rand 48)\""; echo "b = \"r8_$(rand 37)\""; echo "c = \"fw_$(rand 24)\""
  echo "d = \"lsv2_pt_$(hexs 32)_$(hexs 10)\""; echo "e = \"pcsk_$(rand 5)_$(rand 64)\""; echo "f = \"sk_$(hexs 48)\""; } > "$R/src/k.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
for n in 1 2 3 4 5 6; do expect secret-in-file "src/k.py:$n" HIGH; done
expect_has "Perplexity API key"; expect_has "Replicate API token"; expect_has "LangSmith API key"; expect_has "ElevenLabs API key"
CASE="logging-v2"; R=$(new_repo logging2); mkdir -p "$R/app"
cat > "$R/app/l.py" <<'PY'
log.debug(f"calling OpenAI with {OPENAI_API_KEY}")
print(os.environ["OPENAI_API_KEY"])
print("OPENAI_API_KEY is ready")
print(os.environ.get("MODEL_NAME"))
logging.info("env: %s", os.environ)
PY
printf 'console.log(`key: ${process.env.ANTHROPIC_API_KEY}`)\nconsole.error("Set ANTHROPIC_API_KEY in .env")\n' > "$R/app/l.js"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect logs-env "app/l.py:1"; expect logs-env "app/l.py:2"; expect_not logs-env "app/l.py:3"; expect_not logs-env "app/l.py:4"
expect logs-env "app/l.py:5"; expect logs-env "app/l.js:1"; expect_not logs-env "app/l.js:2"
CASE="supabase"; R=$(new_repo supabase2); mkdir -p "$R/src"
printf 'const a = import.meta.env.VITE_SUPABASE_ANON_KEY\nconst s = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY\nconst p = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY\n' > "$R/src/db.ts"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect public-env-prefix "src/db.ts:1" LOW; expect public-env-prefix "src/db.ts:2" HIGH; expect public-env-prefix "src/db.ts:3" LOW
expect_has "Row Level Security"
CASE="public-non-secret"; R=$(new_repo pubid); mkdir -p "$R/src"
printf 'const o = process.env.NEXT_PUBLIC_OPENAI_ORGANIZATION_ID\nconst u = import.meta.env.VITE_OPENAI_BASE_URL\nconst k = import.meta.env.VITE_OPENAI_API_KEY\n' > "$R/src/cfg.ts"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect_not public-env-prefix "src/cfg.ts:1"; expect_not public-env-prefix "src/cfg.ts:2"; expect public-env-prefix "src/cfg.ts:3" HIGH

# --- 19. Review of the benchmark noise fixes: real secrets must not be hidden, harmless lines not flagged ---
CASE="private-key-forms"; R=$(new_repo pkforms); mkdir -p "$R/cfg" "$R/src"
B64=$(rand 64)
printf '{"private_key": "-----BEGIN PRIVATE KEY-----\\r\\n%s\\r\\n-----END PRIVATE KEY-----\\r\\n"}\n' "$B64" > "$R/cfg/crlf.json"
printf '{"private_key": "-----BEGIN PRIVATE KEY-----\\n%s\\n-----END PRIVATE KEY-----\\n"}\n' "$B64" > "$R/cfg/lf.json"
printf 'KEY=-----BEGIN PRIVATE KEY-----%s-----END PRIVATE KEY-----\n' "$B64" > "$R/cfg/oneline.env"
printf 'KEY="-----BEGIN RSA PRIVATE KEY----- %s"\n' "$B64" > "$R/cfg/spaced.txt"
printf -- '-----BEGIN PRIVATE KEY-----\r\n%s\r\n-----END PRIVATE KEY-----\r\n' "$B64" > "$R/cfg/windows.pem"
printf 'if "-----BEGIN PRIVATE KEY-----" in text:\n    pass\nok = s.startswith(%s)\n' "'-----BEGIN PRIVATE KEY-----'" > "$R/src/check.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
for f in crlf.json lf.json oneline.env spaced.txt windows.pem; do expect secret-in-file "cfg/$f:1" HIGH; done
expect secret-in-git-history "cfg/crlf.json@" HIGH
expect_not secret-in-file "src/check.py"
expect_masked "$B64"

CASE="public-secret-names"; R=$(new_repo pubsecret); mkdir -p "$R/src"
cat > "$R/src/env.ts" <<'TS'
const a = process.env.NEXT_PUBLIC_FIREBASE_PRIVATE_KEY
const b = import.meta.env.VITE_POSTHOG_PERSONAL_API_KEY
const c = process.env.NEXT_PUBLIC_MAPBOX_SECRET_TOKEN
const d = import.meta.env.VITE_FIREBASE_ADMIN_KEY
const e = process.env.NEXT_PUBLIC_FIREBASE_API_KEY
const f = import.meta.env.VITE_POSTHOG_KEY
const g = process.env.NEXT_PUBLIC_MAPBOX_TOKEN
const h = import.meta.env.VITE_SUPABASE_ANON_KEY
TS
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
for n in 1 2 3 4; do expect public-env-prefix "src/env.ts:$n" HIGH; done
for n in 5 6 7 8; do expect public-env-prefix "src/env.ts:$n" LOW; done

CASE="logging-v3"; R=$(new_repo logging3); mkdir -p "$R/app"
cat > "$R/app/l.py" <<'PY'
print(os.getenv("MODEL_NAME"), token_count)
print(os.environ.get("HOME"), "press any key")
print("Set {OPENAI_API_KEY} before running")
print("use os.getenv('API_KEY') to read it")
print(os.getenv("OPENAI_API_KEY"))
logger.info(os.environ.get('SECRET_TOKEN'))
print(f"key={OPENAI_API_KEY}")
PY
cat > "$R/app/l.js" <<'JS'
console.log("see {apiKey} in the docs")
console.log(`using ${apiKey}`)
console.log(process.env["STRIPE_SECRET"])
JS
printf 'puts("key #{API_KEY}")\nputs("set API_KEY first")\n' > "$R/app/l.rb"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
for n in 1 2 3 4; do expect_not logs-env "app/l.py:$n"; done
for n in 5 6 7; do expect logs-env "app/l.py:$n" MEDIUM; done
expect_not logs-env "app/l.js:1"; expect logs-env "app/l.js:2" MEDIUM; expect logs-env "app/l.js:3" MEDIUM
expect logs-env "app/l.rb:1" MEDIUM; expect_not logs-env "app/l.rb:2"

CASE="fireworks-identifiers"; R=$(new_repo fwid); mkdir -p "$R/src"
KF="fw_$(rand 24)"
printf 'def f():\n    return fw_downloadFirmwareImageNow()\nx = fw_DOWNLOADFIRMWAREIMAGES\ny = fw_downloadfirmwareimagenow\nk = "%s"\n' "$KF" > "$R/src/fw.py"
printf '.env\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
for n in 2 3 4; do expect_not secret-in-file "src/fw.py:$n"; done
expect secret-in-file "src/fw.py:5" HIGH
expect_lines "secret-in-git-history | src/fw.py@" 1
expect_masked "$KF"

# --- 21. Look-alikes from the practice project: neither is a key ---
# The two false alarms in the Dec 2026 benchmark: a private-key header over a
# sample body, and a Stripe test-mode key (reported through gitleaks' rule).
CASE="sample-private-key"; R=$(new_repo samplepk); mkdir -p "$R/docs" "$R/config" "$R/keys" "$R/src"
printf -- '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n' > "$R/docs/setup.txt"
printf -- '-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n' > "$R/docs/rsa.txt"
printf -- '{"private_key": "-----BEGIN PRIVATE KEY-----\\n<your key here>\\n-----END PRIVATE KEY-----\\n"}\n' > "$R/config/sample.json"
printf -- '-----BEGIN PRIVATE KEY-----\n<paste key>\n-----END PRIVATE KEY-----\n' > "$R/docs/old.txt"
printf '.env\n' > "$R/.gitignore"; commit "$R" samples
git -C "$R" rm -q docs/old.txt; commit "$R" remove
# Real-shaped keys next to them must still be found, on disk and in history.
printf -- '-----BEGIN PRIVATE KEY-----\nMIIEv%s\n-----END PRIVATE KEY-----\n' "$(rand 59)" > "$R/keys/server.key"
printf -- '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEv%s\\n-----END PRIVATE KEY-----\\n"}\n' "$(rand 59)" > "$R/config/sa.json"
printf -- '-----BEGIN PRIVATE KEY-----\nMIIEv%s\n-----END PRIVATE KEY-----\n' "$(rand 59)" > "$R/docs/old.txt"
printf 'const k = "-----BEGIN PRIVATE KEY-----\\n" +\n  "MIIEv%s\\n" +\n  "-----END PRIVATE KEY-----\\n";\n' "$(rand 59)" > "$R/src/key.js"
commit "$R" real
scan "$R" --no-gitleaks
expect_not secret-in-file "docs/setup.txt"; expect_not secret-in-file "docs/rsa.txt"; expect_not secret-in-file "config/sample.json"
expect_not secret-in-git-history "docs/setup.txt"; expect_not secret-in-git-history "docs/rsa.txt"; expect_not secret-in-git-history "config/sample.json"
expect secret-in-file "keys/server.key:1" HIGH; expect secret-in-file "config/sa.json:1" HIGH; expect secret-in-file "docs/old.txt:1" HIGH
expect secret-in-file "src/key.js:1" HIGH
expect secret-in-git-history "keys/server.key@" HIGH; expect secret-in-git-history "config/sa.json@" HIGH
expect secret-in-git-history "src/key.js@" HIGH
expect secret-in-git-history "docs/old.txt@" HIGH          # the real key added after a sample in the same file
expect_lines "secret-in-git-history | docs/old.txt@" 1
if command -v gitleaks >/dev/null 2>&1; then
  CASE="stripe-test-key"; R=$(new_repo stripetest); mkdir -p "$R/src"
  KS=$(stripe_key); KT="sk_""test_$(rand 99)"; KRT="rk_""test_$(rand 99)"
  printf 'const live = "%s";\n' "$KS" > "$R/src/pay.js"
  printf 'const stripe = require("stripe")("%s");\nconst r = "%s";\n' "$KT" "$KRT" > "$R/src/checkout.test-mode.js"
  printf '.env\n' > "$R/.gitignore"; commit "$R"
  scan "$R"
  if grep -q 'gitleaks=yes' <<< "$OUTPUT"; then
    expect_not secret-in-file "src/checkout.test-mode.js"; expect_not secret-in-git-history "src/checkout.test-mode.js"
    expect secret-in-file "src/pay.js:1" HIGH; expect secret-in-git-history "src/pay.js@" HIGH
    expect_lines "secret-in-file | src/pay.js:1 |" 1
  else
    expect gitleaks "" ERROR
  fi
  expect_masked "$KS"; expect_masked "$KT"
else
  echo "  skip stripe-test-key case (gitleaks not installed)"
fi

# --- 9. .dev.vars treated like .env ---
CASE="dev-vars"; R=$(new_repo devvars)
printf 'OPENAI_API_KEY=%s\n' "$(openai_key)" > "$R/.dev.vars"
commit "$R" add
git -C "$R" rm -q .dev.vars; commit "$R" remove
scan "$R" --no-gitleaks
expect env-file-in-git-history ".dev.vars" HIGH
expect_not env-file-in-git ".dev.vars"
expect_rc 1

CASE="dev-vars-tracked"; R=$(new_repo devvars-tracked)
printf 'OPENAI_API_KEY=%s\n' "$(openai_key)" > "$R/.dev.vars"
commit "$R" add
scan "$R" --no-gitleaks
expect env-file-in-git ".dev.vars" HIGH
expect_rc 1

CASE="dev-vars-gitignore"; R=$(new_repo devvars-ignore)
printf '.env\n' > "$R/.gitignore"
printf 'OPENAI_API_KEY=%s\n' "$(openai_key)" > "$R/.dev.vars"
commit "$R" add-ignore
scan "$R" --no-gitleaks
expect gitignore ".gitignore" MEDIUM
# only warning when present; check message mentions dev.vars
if grep -qF '.dev.vars is not ignored by git' <<< "$OUTPUT"; then ok "$CASE: dev.vars gitignore warning"; else bad "$CASE: dev.vars gitignore warning" "$OUTPUT"; fi

# --- 9b. Expo app config extra secrets ---
CASE="expo-extra"; R=$(new_repo expoextra); mkdir -p "$R"
K=$(openai_key); G=$(google_key)
cat > "$R/app.json" <<JSON
{
  "expo": {
    "name": "demo",
    "extra": {
      "apiUrl": "https://example.com",
      "OPENAI_API_KEY": "$K",
      "firebaseApiKey": "$G",
      "publicName": "ok"
    }
  }
}
JSON
printf '.env\n.dev.vars\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect public-env-prefix "app.json" HIGH
if grep -q 'OPENAI_API_KEY' <<< "$OUTPUT"; then ok "$CASE: OPENAI_API_KEY flagged"; else bad "$CASE: OPENAI_API_KEY flagged" "$OUTPUT"; fi
if grep -q 'firebaseApiKey' <<< "$OUTPUT"; then ok "$CASE: firebaseApiKey flagged"; else bad "$CASE: firebaseApiKey flagged" "$OUTPUT"; fi
expect_not public-env-prefix "publicName"

CASE="expo-config-js"; R=$(new_repo expoconfig); 
cat > "$R/app.config.js" <<'JS'
export default {
  expo: {
    extra: {
      MY_SECRET_TOKEN: "abc123",
      SERVICE_URL: "https://example.com"
    }
  }
};
JS
printf '.env\n.dev.vars\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect public-env-prefix "app.config.js" HIGH
if grep -q 'MY_SECRET_TOKEN' <<< "$OUTPUT"; then ok "$CASE: MY_SECRET_TOKEN flagged"; else bad "$CASE: MY_SECRET_TOKEN flagged" "$OUTPUT"; fi
expect_not public-env-prefix "SERVICE_URL"

# Review round: placeholders, public-by-design keys, single-line blocks, dedup, path prefix
CASE="expo-review"; R=$(new_repo exporeview)
K=$(openai_key); G=$(google_key)
cat > "$R/app.json" <<JSON
{
  "expo": {
    "extra": {
      "OPENAI_API_KEY": "$K",
      "firebaseApiKey": "$G",
      "placeholderKey": "YOUR_API_KEY_HERE"
    },
    "plugins": ["expo-camera"]
  }
}
JSON
printf 'export default { expo: { extra: { singleLineToken: "%s" } } };\n' "$G" > "$R/app.config.js"
printf '.env\n.dev.vars\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect public-env-prefix "app.json:4" HIGH
expect public-env-prefix "firebaseApiKey" LOW
expect_not public-env-prefix "placeholderKey"
expect public-env-prefix "app.config.js:1" HIGH
expect_has "singleLineToken"
expect_lines "app.json:4" 1                                # Expo finding, not also the generic rule
if grep -q '| \./' <<< "$OUTPUT"; then bad "$CASE: leading ./ in location" "$OUTPUT"; else ok "$CASE: no leading ./ in location"; fi
if grep -q 'singleLineToken.*bundled into the app' <<< "$OUTPUT"; then ok "$CASE: single-line block notes app bundling"; else bad "$CASE: single-line block notes app bundling" "$OUTPUT"; fi

# Review round: .dev.vars gets its own docker check; .env check is unchanged
CASE="docker-dev-vars"; R=$(new_repo dockervars)
printf 'FROM node:20\nCOPY . .\n' > "$R/Dockerfile"
printf 'A=1\n' > "$R/.env"; printf 'B=2\n' > "$R/.dev.vars"
printf '.dev.vars\n' > "$R/.dockerignore"
printf '.env\n.dev.vars\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
if grep -qF 'without .env in .dockerignore' <<< "$OUTPUT"; then ok "$CASE: .env still checked"; else bad "$CASE: .env still checked" "$OUTPUT"; fi
if grep -qF 'without .dev.vars in .dockerignore' <<< "$OUTPUT"; then bad "$CASE: .dev.vars already ignored" "$OUTPUT"; else ok "$CASE: .dev.vars already ignored"; fi
printf '.env\n' > "$R/.dockerignore"; commit "$R" ignore-env
scan "$R" --no-gitleaks
if grep -qF 'without .dev.vars in .dockerignore' <<< "$OUTPUT"; then ok "$CASE: .dev.vars checked"; else bad "$CASE: .dev.vars checked" "$OUTPUT"; fi
if grep -qF 'without .env in .dockerignore' <<< "$OUTPUT"; then bad "$CASE: .env warning despite .dockerignore" "$OUTPUT"; else ok "$CASE: .env warning despite .dockerignore"; fi
rm -f "$R/.dev.vars"; printf 'nothing\n' > "$R/.dockerignore"; commit "$R" no-dev-vars
scan "$R" --no-gitleaks
if grep -qF 'without .dev.vars in .dockerignore' <<< "$OUTPUT"; then bad "$CASE: .dev.vars warning without a .dev.vars file" "$OUTPUT"; else ok "$CASE: no .dev.vars warning without a .dev.vars file"; fi
# Review round 2: private keys of public services stay HIGH, other public-by-design
# keys are LOW, and non-secret values (test keys, word-like strings) are not reported.
CASE="expo-review-2"; R=$(new_repo exporeview2)
K=$(openai_key); G=$(google_key); T="sk_""test_$(rand 24)"
cat > "$R/app.json" <<JSON
{
  "expo": {
    "extra": {
      "FIREBASE_PRIVATE_KEY": "$K",
      "SUPABASE_ANON_KEY": "$G",
      "posthogKey": "$G",
      "skTestKey": "$T",
      "snakeKey": "my_value_1234abcd",
      "camelKey": "correctHorseBatteryStaple123"
    }
  }
}
JSON
printf 'export default { expo: { extra: { EXPO_PUBLIC_OPENAI_API_KEY: "%s" } } };\n' "$K" > "$R/app.config.js"
printf '.env\n.dev.vars\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect public-env-prefix "FIREBASE_PRIVATE_KEY" HIGH
expect public-env-prefix "SUPABASE_ANON_KEY" LOW
expect public-env-prefix "posthogKey" LOW
expect_not public-env-prefix "skTestKey"
expect_not public-env-prefix "snakeKey"
expect_not public-env-prefix "camelKey"
expect_lines "app.config.js:1" 1                                # Expo finding, not also the public-prefix check

# Review round 3: a Supabase anon JWT (a known format the secret checks reject
# as public) is LOW under a public-by-design name, backtick values are scanned,
# pwd/credential names count, and PUBLICKEY in any case is not a secret name.
CASE="expo-review-3"; R=$(new_repo exporeview3)
K=$(openai_key); P=$(plain_key)
A=$(jwt '{"iss":"supabase","ref":"exampleref12345678","role":"anon","exp":4102444800}')
cat > "$R/app.json" <<JSON
{
  "expo": {
    "extra": {
      "SUPABASE_ANON_KEY": "$A",
      "dbCredential": "$P",
      "PUBLICKEY": "$P"
    }
  }
}
JSON
printf 'export default { expo: { extra: { backtickToken: `%s` } } };\n' "$K" > "$R/app.config.js"
printf '.env\n.dev.vars\n' > "$R/.gitignore"; commit "$R"
scan "$R" --no-gitleaks
expect public-env-prefix "app.json:4" LOW
expect_lines "app.json:4" 1
expect public-env-prefix "dbCredential" HIGH
expect_not public-env-prefix "PUBLICKEY"
expect public-env-prefix "app.config.js:1" HIGH
expect_lines "app.config.js:1" 1

# --- 9. Kubernetes Secret manifests ---
CASE="k8s-secret-positive"; R=$(new_repo k8ssecretpos); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: my-secret\ntype: Opaque\ndata:\n  username: cGFzc3dvcmQ=\n' > "$R/cfg/my-secret.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/my-secret.yaml:2" HIGH
expect_masked "cGFzc3dvcmQ="

CASE="k8s-secret-negative"; R=$(new_repo k8ssecretneg); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: empty-secret\ntype: Opaque\ndata: \n' > "$R/cfg/empty-secret.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-test-path"; R=$(new_repo k8ssectestpath); mkdir -p "$R/tests"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: test-secret\ntype: Opaque\nstringData:\n  username: admin\n' > "$R/tests/test-secret.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "tests/test-secret.yaml:2" LOW

CASE="k8s-secret-helm-template"; R=$(new_repo k8shelm); mkdir -p "$R/templates"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ntype: Opaque\nstringData:\n  api-key: {{ .Values.apiKey | b64enc }}\n' > "$R/templates/secret.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-markdown-doc"; R=$(new_repo k8sdoc); mkdir -p "$R/docs"
printf '# Example\n\n```yaml\napiVersion: v1\nkind: Secret\nmetadata:\n  name: example\ndata: {}\n  password: cGFzc3dvcmQ=\n```\n' > "$R/docs/guide.md"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-empty-values"; R=$(new_repo k8sempty); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: flow\ntype: Opaque\ndata: {}\nstringData:\n' > "$R/cfg/flow-empty.yaml"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: quoted\ntype: Opaque\ndata:\n  password: ""\n' > "$R/cfg/quoted-empty.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-configmap-plus-empty"; R=$(new_repo k8smixedneg); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\ndata:\n  config: value\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: empty\ntype: Opaque\ndata:\n' > "$R/cfg/mixed.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-configmap-plus-real"; R=$(new_repo k8smixedpos); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\ndata:\n  config: value\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: real\ntype: Opaque\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/mixed.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/mixed.yaml:9" HIGH; expect_count secret-in-k8s 1

CASE="k8s-secret-gitignored"; R=$(new_repo k8signored); mkdir -p "$R/ignored" "$R/src"
printf 'ignored/\n' > "$R/.gitignore"; echo 'print(1)' > "$R/src/main.py"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: local\ntype: Opaque\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/ignored/secret.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "ignored/secret.yaml:2" LOW

CASE="k8s-secret-store-kinds"; R=$(new_repo k8sstore); mkdir -p "$R/cfg"
printf 'apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: store\ndata:\n  token: cGFzc3dvcmQ=\n' > "$R/cfg/store.yaml"
printf 'apiVersion: external-secrets.io/v1beta1\nkind: ClusterSecretStore\nmetadata:\n  name: cluster\ndata:\n  token: cGFzc3dvcmQ=\n' > "$R/cfg/cluster-store.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-non-yaml"; R=$(new_repo k8stxt); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: notes\ntype: Opaque\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/notes.txt"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-yml-and-flow"; R=$(new_repo k8symlflow); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: yml\ntype: Opaque\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/secret.yml"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: flow\ntype: Opaque\nstringData: {password: cGFzc3dvcmQ=}\n' > "$R/cfg/flow.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/secret.yml:2" HIGH; expect secret-in-k8s "cfg/flow.yaml:2" HIGH; expect_count secret-in-k8s 2

CASE="k8s-secret-two-documents"; R=$(new_repo k8stwo); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: one\ndata:\n  password: cGFzc3dvcmQ=\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: two\nstringData:\n  password: hunter2\n' > "$R/cfg/two.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/two.yaml:2" HIGH; expect secret-in-k8s "cfg/two.yaml:9" HIGH; expect_count secret-in-k8s 2

CASE="k8s-secret-quoted-kind"; R=$(new_repo k8squoted); mkdir -p "$R/cfg"
printf 'apiVersion: v1\n"kind": Secret\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/quoted.yaml"
printf "apiVersion: v1\n'kind' : 'Secret'\ndata:\n  password: cGFzc3dvcmQ=\n" > "$R/cfg/spaced.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/quoted.yaml:2" HIGH; expect secret-in-k8s "cfg/spaced.yaml:2" HIGH; expect_count secret-in-k8s 2

CASE="k8s-secret-crlf"; R=$(new_repo k8scrlf); mkdir -p "$R/cfg"
printf 'apiVersion: v1\r\nkind: Secret\r\ndata:\r\n  password: cGFzc3dvcmQ=\r\n' > "$R/cfg/crlf.yaml"
printf 'apiVersion: v1\r\nkind: Secret\r\nstringData:\r\n  api-key: {{ .Values.apiKey | b64enc }}\r\n' > "$R/cfg/crlf-helm.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/crlf.yaml:2" HIGH; expect_count secret-in-k8s 1

CASE="k8s-secret-bom-and-flow-doc"; R=$(new_repo k8sbomflow); mkdir -p "$R/cfg"
printf '\357\273\277kind: Secret\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/bom.yaml"
printf '{kind: Secret, data: {password: cGFzc3dvcmQ=}}\n' > "$R/cfg/flow.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/bom.yaml:1" HIGH; expect secret-in-k8s "cfg/flow.yaml:1" HIGH; expect_count secret-in-k8s 2

CASE="k8s-secret-flow-template-plus-real"; R=$(new_repo k8sflowtmpl); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nstringData: {a: {{ .Values.a }}, password: cGFzc3dvcmQ=}\n' > "$R/cfg/mixed.yaml"
printf 'apiVersion: v1\nkind: Secret\nstringData: {a: {{ .Values.a }}}\n' > "$R/cfg/template-only.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/mixed.yaml:2" HIGH; expect_count secret-in-k8s 1

CASE="k8s-secret-env-ref"; R=$(new_repo k8senvref); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\nstringData:\n  password: $DB_PASSWORD\n' > "$R/cfg/env.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-empty-flow-and-anchors"; R=$(new_repo k8semptyflow); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\ndata: {\n}\n' > "$R/cfg/multiline-flow.yaml"
printf 'apiVersion: v1\nkind: Secret\ndata:\n  {\n  }\n' > "$R/cfg/multiline-flow2.yaml"
printf 'apiVersion: v1\nkind: Secret\ndata: {\n  password: {{ .Values.password }}\n}\n' > "$R/cfg/multiline-template.yaml"
printf 'apiVersion: v1\nkind: Secret\ndata: &empty\n' > "$R/cfg/anchor.yaml"
printf 'apiVersion: v1\nkind: Secret\ndata: *shared\n' > "$R/cfg/alias.yaml"
printf 'apiVersion: v1\nkind: Secret\ndata: !!map {}\n' > "$R/cfg/tag.yaml"
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  annotations:\n    data: not-a-secret\n' > "$R/cfg/nested.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-multiline-flow-real"; R=$(new_repo k8sflowreal); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: Secret\ndata: {\n  password: cGFzc3dvcmQ=\n}\n' > "$R/cfg/multiline.yaml"
printf 'apiVersion: v1\nkind: Secret\ndata:\n  password: &pw cGFzc3dvcmQ=\n' > "$R/cfg/anchor-real.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/multiline.yaml:2" HIGH; expect secret-in-k8s "cfg/anchor-real.yaml:2" HIGH; expect_count secret-in-k8s 2

CASE="k8s-secret-list-items"; R=$(new_repo k8slist); mkdir -p "$R/cfg"
printf 'apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Secret\n  data:\n    password: cGFzc3dvcmQ=\n- apiVersion: v1\n  kind: ConfigMap\n  data:\n    config: value\n' > "$R/cfg/list.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/list.yaml:5" HIGH; expect_count secret-in-k8s 1

CASE="k8s-secret-list-empty-then-real"; R=$(new_repo k8slistempty); mkdir -p "$R/cfg"
printf 'kind: List\nitems:\n- apiVersion: v1\n  kind: Secret\n  data:\n- apiVersion: v1\n  kind: ConfigMap\n  data:\n    config: value\n- apiVersion: v1\n  kind: Secret\n  stringData:\n    password: hunter2\n' > "$R/cfg/list.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/list.yaml:11" HIGH; expect_count secret-in-k8s 1

CASE="k8s-secret-placeholders"; R=$(new_repo k8splaceholders); mkdir -p "$R/cfg"
printf 'kind: Secret\nstringData:\n  password: changeme\n' > "$R/cfg/changeme.yaml"
printf 'kind: Secret\nstringData:\n  password: your-password-here\n' > "$R/cfg/yourhere.yaml"
printf 'kind: Secret\nstringData:\n  password: "********"\n' > "$R/cfg/stars.yaml"
printf 'kind: Secret\nstringData:\n  password: .Values.password\n' > "$R/cfg/dotted.yaml"
printf 'kind: Secret\nstringData:\n  password: values.password\n' > "$R/cfg/dotted2.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect_not secret-in-k8s ""

CASE="k8s-secret-weak-real"; R=$(new_repo k8sweakreal); mkdir -p "$R/cfg"
printf 'kind: Secret\nstringData:\n  password: password123\n' > "$R/cfg/weak.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/weak.yaml:1" HIGH; expect_count secret-in-k8s 1

CASE="k8s-secret-anchored-kind"; R=$(new_repo k8sanchorkind); mkdir -p "$R/cfg"
printf 'kind: &k Secret\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/anchor.yaml"
printf 'kind: !!str Secret\ndata:\n  password: cGFzc3dvcmQ=\n' > "$R/cfg/tagged.yaml"; commit "$R"
scan "$R" --no-gitleaks
expect secret-in-k8s "cfg/anchor.yaml:1" HIGH; expect secret-in-k8s "cfg/tagged.yaml:1" HIGH; expect_count secret-in-k8s 2

# --- 22. Terraform state files committed to git ---
# State is plain JSON with resolved secrets, so it is flagged by name alone,
# like a committed .env file: tracked now, or present only in history.
CASE="tfstate"; R=$(new_repo tfstate); mkdir -p "$R/infra" "$R/tests/fixtures"
printf '{"version":4,"resources":[]}\n' > "$R/infra/terraform.tfstate"
printf '{"version":4,"resources":[]}\n' > "$R/infra/terraform.tfstate.backup"
printf '{"version":4,"resources":[]}\n' > "$R/infra/old.tfstate"
printf '{"version":4,"resources":[]}\n' > "$R/tests/fixtures/sample.tfstate"
printf '{"version":4,"resources":[]}\n' > "$R/tests/fixtures/old-sample.tfstate"
printf '{}\n' > "$R/infra/example.tfstate.example"
printf '# not a state file\n' > "$R/infra/main.tf"
printf '.env\n' > "$R/.gitignore"
commit "$R" tfstate
git -C "$R" rm -q infra/old.tfstate tests/fixtures/old-sample.tfstate; commit "$R" remove-old
# A local, untracked state file is normal Terraform working state: not flagged.
printf '{"version":4,"resources":[]}\n' > "$R/infra/local.tfstate"
scan "$R" --no-gitleaks
expect tfstate-in-git "infra/terraform.tfstate" HIGH
expect tfstate-in-git "infra/terraform.tfstate.backup" HIGH
expect_count tfstate-in-git 2
expect tfstate-in-git-history "infra/old.tfstate" HIGH
expect_count tfstate-in-git-history 1
expect_not tfstate-in-git-history "infra/terraform.tfstate"
expect_not tfstate-in-git "infra/local.tfstate"
expect_not tfstate-in-git "tests/fixtures/sample.tfstate"
expect_not tfstate-in-git-history "tests/fixtures/old-sample.tfstate"
expect_not tfstate-in-git "example.tfstate.example"
expect_rc 1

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
