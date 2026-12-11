#!/usr/bin/env bash
# api-key-leak-check: code-mode scanner (read-only, local)
#
# Usage: scan_code.sh [--no-gitleaks] [repo_path]
#        scan_code.sh --context FILE:LINE [repo_path]   (lines around a finding, masked)
#        LEAKCHECK_ENGINE=grep scan_code.sh ...   (force grep or rg)
#
# Output: one line per finding:  SEVERITY | CHECK | LOCATION | DETAIL
#   SEVERITY is HIGH, MEDIUM, LOW, ERROR (a check could not run) or INFO.
#   The last line is SUMMARY.
# Exit:   0 = no findings, 1 = findings, 2 = one or more checks failed to run.
#
# Secrets are always masked and never passed on a command line.
# Nothing leaves this machine.
#
# Portability: bash 3.2+ (macOS default), GNU or BSD grep, optional ripgrep
# (any build) and optional gitleaks. Patterns are POSIX ERE, so no PCRE2 is
# needed. A self-test at startup stops the scan if no search tool works.

set -uo pipefail
VERSION="1.1.0"

USE_GITLEAKS=1
REPO="."
CONTEXT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-gitleaks) USE_GITLEAKS=0 ;;
    --context) [ $# -ge 2 ] || { echo "ERROR | setup | --context | needs FILE:LINE"; exit 2; }
      CONTEXT="$2"; shift ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --version) echo "$VERSION"; exit 0 ;;
    -*) echo "ERROR | setup | $1 | unknown option"; exit 2 ;;
    *) REPO="$1" ;;
  esac
  shift
done

missing=""
for t in awk sed sort cut find mktemp head; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
[ -n "$missing" ] && { echo "ERROR | setup | - | required tools not found:$missing"; exit 2; }

cd "$REPO" 2>/dev/null || { echo "ERROR | setup | $REPO | path not found"; exit 2; }

WORK=$(mktemp -d 2>/dev/null || mktemp -d -t leakcheck)
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/findings"; : > "$OUT"

# .leakcheckignore in the scanned repo: one glob per line, matched against the
# finding's path (e.g. tests/*, docs/examples/*). Hidden findings are counted.
IGNORES=()
emit() {
  case "$1" in HIGH|MEDIUM|LOW)
    local path="${3%%:*}"; path="${path%%@*}"; local g
    for g in ${IGNORES[@]+"${IGNORES[@]}"}; do
      # shellcheck disable=SC2254
      case "$path" in $g) echo x >> "$WORK/ignored"; return;; esac
    done;;
  esac
  # Last line of defence: no output field may ever carry a full key.
  # (mask_set works in place: a $(...) per finding is slow where fork is, e.g. Git Bash.)
  local loc det
  mask_set "$3"; loc="$MASKED"
  mask_set "$4"; det="$MASKED"
  printf '%s | %s | %s | %s\n' "$1" "$2" "$loc" "$det" >> "$OUT"
}
info()  { emit "INFO"  "$1" "-" "$2"; }
fail()  { emit "ERROR" "$1" "-" "$2"; }

# Show the first 6 and last 4 characters only.
mask() {
  local s="$1" n=${#1}
  if [ "$n" -le 12 ]; then echo "****"; else echo "${s:0:6}…${s:$((n-4))}"; fi
}

# Replace every provider-key-shaped token in a string with its masked form.
# Cheap prefix check first, so ordinary lines cost no extra processes.
# Same as mask, but sets $MASK_ONE instead of printing (no subshell).
mask_one() {
  local n=${#1}
  if [ "$n" -le 12 ]; then MASK_ONE="****"; else MASK_ONE="${1:0:6}…${1:$((n-4))}"; fi
}
TOKEN_RX=""   # all token patterns as one ERE, built on first use
# mask_set STRING: sets $MASKED to STRING with every provider-key-shaped token
# masked. Uses bash's own regex match, so ordinary text costs no process.
mask_set() {
  local p v
  MASKED="$1"
  if [ -z "$TOKEN_RX" ]; then
    for p in "${PATTERNS[@]}"; do
      [ "${p##*|}" = "token" ] || continue
      v="${p#*|}"; v="${v%|*}"
      TOKEN_RX="${TOKEN_RX:+$TOKEN_RX|}($v)"
    done
  fi
  [[ $MASKED =~ $TOKEN_RX ]] || return 0
  while IFS= read -r v; do
    [ -n "$v" ] || continue
    mask_one "$v"; MASKED="${MASKED//"$v"/$MASK_ONE}"
  done < <(printf '%s\n' "$MASKED" | grep -oE -e "$TOKEN_RX" 2>/dev/null)
}
mask_text() { mask_set "$1"; printf '%s' "$MASKED"; }
# For free text quoted from files (CI lines, --context): also mask any token of
# 20+ characters that mixes letters and digits, and any token of 32+ characters,
# since a secret need not match a known provider.
mask_quote() {
  local s v
  s=$(mask_text "$1")
  while IFS= read -r v; do
    [ -n "$v" ] && s="${s//"$v"/$(mask "$v")}"
  done < <(printf '%s\n' "$s" | grep -oE '[A-Za-z0-9_+/=-]{20,}' | awk 'length($0) >= 32 || (/[0-9]/ && /[A-Za-z]/)')
  printf '%s' "$s"
}

# ---------------------------------------------------------------------------
# Patterns:  name | POSIX ERE | kind
#   kind=token  : a key value; shown masked, matched on a token boundary
#   kind=marker : a structural marker (no secret value to show)
# Keep these portable: no \b \s \w \d, no lookarounds. See CONTRIBUTING.md.
# ---------------------------------------------------------------------------
PATTERNS=(
  "Anthropic API key|sk-ant-[A-Za-z0-9_-]{20,}|token"
  "OpenRouter API key|sk-or-v1-[A-Za-z0-9]{32,}|token"
  "OpenAI API key|sk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}|token"
  "Google API key (Gemini/Maps/Firebase)|AIza[0-9A-Za-z_-]{35}|token"
  "Groq API key|gsk_[A-Za-z0-9]{40,}|token"
  "xAI API key|xai-[A-Za-z0-9]{60,}|token"
  "AWS access key|(AKIA|ASIA)[0-9A-Z]{16}|token"
  "Hugging Face token|hf_[A-Za-z0-9]{30,}|token"
  "GitHub token|(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})|token"
  "Perplexity API key|pplx-[A-Za-z0-9]{40,}|token"
  "Replicate API token|r8_[A-Za-z0-9]{30,}|token"
  "Fireworks AI API key|fw_[A-Za-z0-9]{20,}|token"
  "LangSmith API key|lsv2_(pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}|token"
  "Pinecone API key|pcsk_[A-Za-z0-9]{4,}_[A-Za-z0-9]{40,}|token"
  "ElevenLabs API key|sk_[a-f0-9]{48}|token"
  "Stripe live secret key|(sk|rk)_(live|prod)_[A-Za-z0-9]{20,}|token"
  "Slack token|(xox[abposr]-|xapp-)[A-Za-z0-9-]{20,}|token"
  "GCP service-account JSON|\"type\"[[:space:]]*:[[:space:]]*\"service_account\"|marker"
  "Private key|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----([[:space:]]*$|(\\\\)+[nr]|[[:space:]]*[A-Za-z0-9+/]{20})|marker"
)
# The private-key marker must end its line, be followed by an escaped newline
# (\n or \r\n: a key inside JSON), or be followed by the key itself (a PEM on
# one line). So code that only checks for the header
# (if "-----BEGIN PRIVATE KEY-----" in s) is not a finding.
p_name() { echo "${1%%|*}"; }
p_rx()   { local r="${1#*|}"; echo "${r%|*}"; }
p_kind() { echo "${1##*|}"; }
# Token patterns must not start mid-word ("disk-..." is not an OpenAI key).
p_full_rx() {
  if [ "$(p_kind "$1")" = "token" ]; then echo "(^|[^A-Za-z0-9_-])($(p_rx "$1"))"; else p_rx "$1"; fi
}
# Strip the one boundary character the token regex may have captured.
clean_val() { local v="$1"; case "$v" in [!A-Za-z0-9_-]*) v="${v#?}";; esac; echo "$v"; }
# OpenAI's pattern also matches Anthropic and OpenRouter keys; drop those (no lookahead in ERE).
# Placeholders (sk-xxxx…, sk-proj-XXXXXXXX…, …EXAMPLE) are not keys: a run of
# 8 identical characters, a counting sequence or a placeholder word. A random
# key almost never has these. The value goes through a pipe, never argv.
is_placeholder() {
  case "$1" in *[Ee][Xx][Aa][Mm][Pp][Ll][Ee]*|*[Pp][Ll][Aa][Cc][Ee][Hh][Oo][Ll][Dd][Ee][Rr]*|*[Yy][Oo][Uu][Rr][_-][Kk][Ee][Yy]*|*0123456789*|*1234567890*|*abcdefghij*|*ABCDEFGHIJ*) return 0;; esac
  printf '%s\n' "$1" | grep -qE '(.)\1{7}'
}
# A code identifier (fw_downloadFirmwareImage, fw_DOWNLOADS…) is all lower case,
# all upper case or camelCase words. A random key almost never has that shape.
is_identifier() {
  [[ "$1" =~ ^([a-z]+|[A-Z]+|[A-Za-z][a-z]+([A-Z][a-z]+)+[0-9]?)$ ]]
}
skip_val() {
  [ "$1" = "OpenAI API key" ] && case "$2" in sk-ant-*|sk-or-*) return 0;; esac
  [ "$1" = "Fireworks AI API key" ] && is_identifier "${2#fw_}" && return 0
  case "$2" in -----BEGIN*|*'"service_account"'*|*"'service_account'"*) return 1;; esac
  is_placeholder "$2"
}
# A private-key header is only a key if real key data follows it. Real PEM
# bodies are base64 DER (starts with M: MII…, MHc…, MC4…), OpenSSH (b3Bl…),
# or an encrypted key's Proc-Type header. A sample like "abc", "..." or
# "<your key>" under the header is documentation, not a key.
pem_body_ok() {
  case "$1" in M*|b3Bl*|Proc-Type*) return 0;; esac
  [[ $1 =~ ^[A-Za-z0-9+/=]{40,} ]]
}
# pem_body_of_line LINE NEXT_LINE -> sets $PEM_BODY to the first piece of key
# data: after an escaped \n on the same line (a key inside JSON) or the next line.
pem_body_of_line() {
  local l="$1" b
  case "$l" in
    *'PRIVATE KEY-----\'*) b="${l#*PRIVATE KEY-----}"; b="${b#"${b%%[!\\]*}"}"; b="${b#n}";;
    *) b="$2";;
  esac
  b="${b#"${b%%[![:space:]\"\'\`]*}"}"
  PEM_BODY="$b"
}
# skip_file_hit NAME KIND VALUE FILE LINE: true if a hit in a file on disk is not a key.
skip_file_hit() {
  skip_val "$1" "$3" && return 0
  [ "$2" = "marker" ] || return 1
  case "$3" in -----BEGIN*) ;; *) return 1;; esac
  local l n
  l=$(sed -n "${5}p" "$4" 2>/dev/null); n=$(sed -n "$(($5 + 1))p" "$4" 2>/dev/null)
  pem_body_of_line "$l" "$n"
  ! pem_body_ok "$PEM_BODY"
}
describe() { # name kind value
  if [ "$2" = "token" ]; then echo "$1 ($(mask "$3"))"; else echo "$1"; fi
}

# --context FILE:LINE prints the lines around a finding, every one masked, so a
# finding can be checked without the key itself ever being read. FILE is
# relative to the repo. Nothing else runs.
if [ -n "$CONTEXT" ]; then
  cf="${CONTEXT%:*}"; cl="${CONTEXT##*:}"
  case "$CONTEXT" in *:*) ;; *) cl="";; esac
  case "$cl" in ''|*[!0-9]*)
    echo "ERROR | setup | $CONTEXT | --context needs FILE:LINE (findings in git history have no file on disk; judge them from the scan output)"; exit 2;; esac
  [ -f "$cf" ] || { echo "ERROR | setup | $cf | file not found"; exit 2; }
  from=$((cl > 3 ? cl - 3 : 1)); to=$((cl + 3)); n=0
  while IFS= read -r l || [ -n "$l" ]; do
    n=$((n + 1)); [ $n -lt $from ] && continue; [ $n -gt $to ] && break
    # Mask before cutting, so a key split by the cut is never half-shown.
    q=$(mask_quote "$l"); [ ${#q} -gt 200 ] && q="${q:0:200}…"
    if [ $n -eq "$cl" ]; then m=">"; else m=" "; fi
    printf '%s %5d | %s\n' "$m" "$n" "$q"
  done < "$cf"
  exit 0
fi

# Directories never scanned as source. Build output is scanned on its own (check 3).
EXCLUDE_DIRS=(.git node_modules .venv venv __pycache__ vendor .next .nuxt .output .vercel .svelte-kit dist build out coverage)
BUILD_NAMES=(dist build out .next .output .vercel .svelte-kit)
in_excluded_dir() { local d; for d in "${EXCLUDE_DIRS[@]}"; do case "/$1" in */"$d"/*) return 0;; esac; done; return 1; }

# ---------------------------------------------------------------------------
# Search engine. ripgrep (default Rust regex, never -P) or grep -E.
# Every engine gets the same exclusions and ignores .gitignore, so results
# do not depend on which tool is installed.
# ---------------------------------------------------------------------------
ENGINE=""
rg_args() { local a=(--no-heading --with-filename -n -o --hidden --no-ignore) d
  for d in "${EXCLUDE_DIRS[@]}"; do a+=(-g "!$d/"); done; printf '%s\n' "${a[@]}"; }
gr_args() { local a=(-rHnoEI) d
  for d in "${EXCLUDE_DIRS[@]}"; do a+=("--exclude-dir=$d"); done; printf '%s\n' "${a[@]}"; }

# Exit 0/1 = ok. Exit 2+ is an error unless every message is about a single
# unreadable path (permission denied, broken symlink), which must not fail a check.
_finish() { local rc=$1
  [ $rc -le 1 ] && return 0
  if [ -s "$WORK/err" ] && ! grep -qviE 'permission denied|no such file|not a directory|operation not permitted' "$WORK/err"; then return 0; fi
  return $rc
}
# search REGEX PATH...  -> file:line:match   (source tree, exclusions applied)
search() {
  local rx="$1"; shift; local args=() l
  if [ "$ENGINE" = "rg" ]; then
    while IFS= read -r l; do args+=("$l"); done < <(rg_args)
    rg "${args[@]}" -e "$rx" -- "$@" 2> "$WORK/err"
  else
    while IFS= read -r l; do args+=("$l"); done < <(gr_args)
    grep "${args[@]}" -e "$rx" -- "$@" 2> "$WORK/err"
  fi
  _finish $?
}
# search_raw REGEX PATH...  -> file:line:match   (no exclusions; for build dirs)
search_raw() {
  local rx="$1"; shift
  if [ "$ENGINE" = "rg" ]; then rg --no-heading --with-filename -n -o --hidden --no-ignore -e "$rx" -- "$@" 2> "$WORK/err"
  else grep -rHnoEI -e "$rx" -- "$@" 2> "$WORK/err"; fi
  _finish $?
}
# search_file REGEX FILE  -> line:match
search_file() {
  if [ "$ENGINE" = "rg" ]; then rg --no-heading --no-filename -n -o -e "$1" -- "$2" 2> "$WORK/err"
  else grep -hnoE -e "$1" -- "$2" 2> "$WORK/err"; fi
  _finish $?
}

# Self-test: the engine must find known strings, built at runtime so this
# script never contains a key-shaped string itself.
self_test() {
  local d="$WORK/selftest"; mkdir -p "$d"
  printf 'x = "%s%s"\nconst k = import.meta.env.VITE_%s_KEY\n' "sk-ant-" "SELFTEST0123456789abcdefghij" "OPENAI" > "$d/t.ts"
  local a b
  a=$(search "$(p_full_rx "${PATTERNS[0]}")" "$d" 2>/dev/null) || return 1
  b=$(search "(^|[^A-Za-z0-9_])VITE_[A-Z0-9_]*KEY" "$d" 2>/dev/null) || return 1
  case "$a" in *SELFTEST*) ;; *) return 1;; esac
  case "$b" in *VITE_"OPENAI"_KEY*) ;; *) return 1;; esac
  return 0
}
# LEAKCHECK_ENGINE=rg|grep forces one search tool (used by the test suite).
for cand in ${LEAKCHECK_ENGINE:-rg grep}; do
  command -v "$cand" >/dev/null 2>&1 || continue
  ENGINE="$cand"
  if self_test; then break; fi
  info "engine" "$cand failed the self-test; trying the next search tool"
  ENGINE=""
done
if [ -z "$ENGINE" ]; then
  echo "ERROR | setup | - | no working search tool: need ripgrep or a grep that supports -E -o -r (GNU or BSD)"
  exit 2
fi

if [ -f .leakcheckignore ]; then
  while IFS= read -r g || [ -n "$g" ]; do
    g="${g%%#*}"; g=$(echo "$g" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'); g="${g#./}"
    [ -n "$g" ] && IGNORES+=("$g")
  done < .leakcheckignore
  [ ${#IGNORES[@]} -gt 0 ] && info "ignore" "${#IGNORES[@]} pattern(s) from .leakcheckignore applied"
fi

IS_GIT=0; git rev-parse --is-inside-work-tree >/dev/null 2>&1 && IS_GIT=1
[ $IS_GIT -eq 0 ] && info "git" "not a git repo; git-history checks skipped"
if [ $IS_GIT -eq 1 ]; then
  TOP=$(git rev-parse --show-toplevel 2>/dev/null)
  [ -n "$TOP" ] && [ "$TOP" != "$(pwd -P)" ] && info "git" "this folder is inside the git repo at $TOP; history checks cover that whole repo"
fi

# Paths ignored by git (to grade findings in local-only files). Without
# --no-index, a tracked file is never "ignored", even if a pattern matches it:
# a committed file is shared, whatever .gitignore says now.
# Answers are cached: prime_hits asks git once for every file in a search
# result, instead of starting git once per finding. (bash 3.2: no assoc arrays,
# so the cache is a newline-delimited string.)
NL='
'
IGN_YES="$NL"; IGN_CHECKED="$NL"
prime_hits() { # search output (file:line:match) -> cache ignore status of each file
  [ $IS_GIT -eq 1 ] && [ -n "$1" ] || return 0
  local all yes f
  all=$(printf '%s\n' "$1" | cut -d: -f1 | sed 's#^\./##' | grep -v '^$' | sort -u)
  [ -n "$all" ] || return 0
  yes=$(printf '%s\n' "$all" | git check-ignore --stdin 2>/dev/null)
  while IFS= read -r f; do [ -n "$f" ] && IGN_YES="$IGN_YES$f$NL"; done <<< "$yes"
  while IFS= read -r f; do IGN_CHECKED="$IGN_CHECKED$f$NL"; done <<< "$all"
}
is_ignored() {
  [ $IS_GIT -eq 1 ] || return 1
  case "$IGN_YES" in *"$NL$1$NL"*) return 0;; esac
  case "$IGN_CHECKED" in *"$NL$1$NL"*) return 1;; esac
  git check-ignore -q -- "$1" 2>/dev/null
}
IGNORED_NOTE="gitignored local file; only a risk if it is copied, built or deployed from this machine"
# .env files feed the build: Vite/Next inline their public-prefix values even when the file is gitignored.
is_env_file() { case "${1##*/}" in .env|.env.*) return 0;; esac; return 1; }

is_doc() { case "$1" in *.md|*.mdx|*.txt|*.rst|*.adoc) return 0;; esac; return 1; }
# Saved data, not code that runs in a browser (eval results, scraped snippets).
is_data() { case "$1" in *.json|*.jsonl|*.ndjson|*.csv|*.tsv|*.log|*.ipynb|*.parquet) return 0;; esac; return 1; }
path_is_test() {
  case "$1" in
    *.example|*.sample|*.template|*.dist) return 0;;
    test/*|tests/*|__tests__/*|spec/*|*/test/*|*/tests/*|*/__tests__/*|*/spec/*|*_test.*|*.test.*|*.spec.*|*mock*|*fixture*) return 0;;
  esac; return 1
}

# ---------- gitleaks: optional, adds ~150 key types to checks 1 and 2 ----------
GITLEAKS_STATE="no"; GL_READY=0
if [ $USE_GITLEAKS -eq 0 ]; then
  GITLEAKS_STATE="off"
elif ! command -v gitleaks >/dev/null 2>&1; then
  info "gitleaks" "gitleaks not installed; built-in patterns only (install gitleaks for ~150 more key types in files and history)"
elif ! command -v python3 >/dev/null 2>&1; then
  GITLEAKS_STATE="failed"; fail "gitleaks" "python3 is needed to read gitleaks output; gitleaks skipped"
else
  GL_READY=1
fi
# gitleaks_scan dir|git SEEN -> $WORK/gl.tsv: path<TAB>line (dir) or commit (git)<TAB>description.
# SEEN lists name<TAB>path<TAB>line-or-commit already found by the built-in
# patterns, so the same leak is not reported twice.
gitleaks_scan() {
  local mode="$1" seen="$2" rc msg what="history"
  local -a GL
  # Report to stdout: snap-packaged gitleaks cannot write to /tmp or to
  # hidden folders. --exit-code 3 separates "leaks found" (3) from errors (1).
  if [ "$mode" = "dir" ]; then
    what="files"
    if gitleaks dir --help >/dev/null 2>&1; then GL=(gitleaks dir .); else GL=(gitleaks detect --no-git --source .); fi
  else
    if gitleaks git --help >/dev/null 2>&1; then GL=(gitleaks git .); else GL=(gitleaks detect --source .); fi
  fi
  "${GL[@]}" --redact --no-banner --log-level error --report-format json --report-path - --exit-code 3 \
    > "$WORK/gl.json" 2> "$WORK/gl.err"
  rc=$?
  # gitleaks exits 0 even when git fails, so any ERR/FTL on stderr is a failure.
  if { [ $rc -ne 0 ] && [ $rc -ne 3 ]; } || grep -qE '(ERR|FTL)' "$WORK/gl.err"; then
    GITLEAKS_STATE="failed"
    msg=$(sed "s/$(printf '\033')\[[0-9;]*m//g" "$WORK/gl.err" | grep -E 'ERR|FTL' | head -1 | cut -c1-140)
    fail "gitleaks" "gitleaks could not scan this repo's $what (exit $rc): ${msg:-no message}. If gitleaks is a snap, it cannot read repos in hidden folders or outside \$HOME"
    rm -f "$WORK/gl.json" "$WORK/gl.err"; return 1
  fi
  # Python only parses JSON into path<TAB>where<TAB>description lines;
  # severity, masking and .leakcheckignore are applied by emit like any finding.
  python3 -I - "$mode" "$WORK/gl.json" "$seen" > "$WORK/gl.tsv" <<'PY'
import json, sys
sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # no CRLF or code-page errors on Windows
mode, report, seen_file = sys.argv[1:4]
# Map gitleaks rules to built-in pattern names so the same leak is not reported twice.
MAP = {
  "anthropic-api-key": "Anthropic API key", "anthropic-admin-api-key": "Anthropic API key",
  "openai-api-key": "OpenAI API key", "gcp-api-key": "Google API key (Gemini/Maps/Firebase)",
  "aws-access-token": "AWS access key", "huggingface-access-token": "Hugging Face token",
  "github-pat": "GitHub token", "github-fine-grained-pat": "GitHub token", "github-oauth": "GitHub token",
  "github-app-token": "GitHub token", "github-refresh-token": "GitHub token", "private-key": "Private key",
  "stripe-access-token": "Stripe live secret key", "slack-bot-token": "Slack token",
  "slack-user-token": "Slack token", "slack-app-token": "Slack token",
  "slack-legacy-bot-token": "Slack token", "slack-legacy-workspace-token": "Slack token",
}
seen, seen_at = set(), set()
for line in open(seen_file, encoding="utf-8", errors="replace"):
    parts = line.rstrip("\n").split("\t")
    if len(parts) == 3:
        seen.add(tuple(parts))
        seen_at.add((parts[1], parts[2]))
data = json.load(open(report, encoding="utf-8")) or []
out = set()
for f in data:
    rule, path = f.get("RuleID", ""), f.get("File", "")
    if path.startswith("./"):
        path = path[2:]
    where = str(f.get("StartLine", "")) if mode == "dir" else f.get("Commit", "")
    if (MAP.get(rule), path, where) in seen:
        continue
    # gitleaks' Stripe rule also matches test-mode keys (sk_test_, rk_test_),
    # which cannot touch real money. The built-in pattern already reports every
    # live key, so a Stripe hit it did not report is a test key: not a finding.
    if rule == "stripe-access-token":
        continue
    # The generic rule also fires on keys a built-in pattern already named
    # (OPENAI_API_KEY = "sk-…"). Drop it where a built-in finding exists.
    if rule == "generic-api-key" and (path, where) in seen_at:
        continue
    desc = " ".join(str(f.get("Description") or rule).split())
    out.add((path.replace("\t", " "), where, f"{desc} (gitleaks rule {rule}; value redacted)"))
for p, w, d in sorted(out):
    print(f"{p}\t{w}\t{d}")
PY
  rc=$?
  rm -f "$WORK/gl.json" "$WORK/gl.err"
  if [ $rc -ne 0 ]; then GITLEAKS_STATE="failed"; fail "gitleaks" "could not parse gitleaks output"; return 1; fi
  [ "$GITLEAKS_STATE" = "failed" ] || GITLEAKS_STATE="yes"
}

# ---------- 1. Secrets in current files ----------
grade_file() { # file -> sets $sev and $note
  if is_ignored "$1"; then sev="LOW"; note=" ($IGNORED_NOTE)"
  elif path_is_test "$1"; then sev="MEDIUM"; note=" (test/example path; confirm it is fake)"
  else sev="HIGH"; note=""; fi
}
FILE_SEEN="$WORK/files.keys"; : > "$FILE_SEEN"
for p in "${PATTERNS[@]}"; do
  name=$(p_name "$p"); kind=$(p_kind "$p")
  hits=$(search "$(p_full_rx "$p")" .) || { fail "secret-in-file" "search failed for $name"; continue; }
  prime_hits "$hits"
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    file="${hit%%:*}"; rest="${hit#*:}"; line="${rest%%:*}"; val=$(clean_val "${rest#*:}")
    skip_file_hit "$name" "$kind" "$val" "$file" "$line" && continue
    file="${file#./}"
    printf '%s\t%s\t%s\n' "$name" "$file" "$line" >> "$FILE_SEEN"
    grade_file "$file"
    emit "$sev" "secret-in-file" "$file:$line" "$(describe "$name" "$kind" "$val")$note"
  done <<< "$hits"
done
# gitleaks on the files as they are now. Same folders as the built-in scan:
# dependency and build folders are skipped (build output is check 3).
if [ $GL_READY -eq 1 ] && gitleaks_scan dir "$FILE_SEEN"; then
  while IFS="$(printf '\t')" read -r f l d; do
    [ -n "$f" ] || continue
    in_excluded_dir "$f" && continue
    grade_file "$f"
    emit "$sev" "secret-in-file" "$f:$l" "$d$note"
  done < "$WORK/gl.tsv"
  rm -f "$WORK/gl.tsv"
fi

# ---------- 2. Secrets in git history ----------
if [ $IS_GIT -eq 1 ]; then
  # Built-in scan: always runs. One pass of the full history into a private
  # temp file, then each pattern is matched against it. The commit and file
  # of each hit are recovered with awk, so no key is ever put in argv.
  LOG="$WORK/history.patch"; SEEN="$WORK/history.keys"; : > "$SEEN"; PK_SEEN=""
  # A key committed in a test or example file is still in history, so it is
  # reported, but as MEDIUM: those files usually hold fake keys on purpose.
  emit_history() { # file commit what
    if path_is_test "$1"; then
      emit "MEDIUM" "secret-in-git-history" "$1@${2:0:8}" "$3 — in history; test/example path, confirm it is fake"
    else
      emit "HIGH" "secret-in-git-history" "$1@${2:0:8}" "$3 — in history even if the file was deleted later"
    fi
  }
  if git log --all -p --reverse --no-color --no-ext-diff --format='commit %H' > "$LOG" 2>/dev/null; then
    for p in "${PATTERNS[@]}"; do
      name=$(p_name "$p"); kind=$(p_kind "$p")
      search_file "$(p_full_rx "$p")" "$LOG" > "$WORK/hits" || { fail "secret-in-git-history" "search failed for $name"; continue; }
      [ -s "$WORK/hits" ] || continue
      # Output: commit<TAB>file<TAB>value for the oldest added line holding each value.
      # Markers also get the hit line and the line after it, to check a
      # private-key header has key data under it (never printed).
      awk -v OFS='\t' -v kind="$kind" '
        NR==FNR { i=index($0,":"); ln=substr($0,1,i-1); v=substr($0,i+1); if (ln in h) h[ln]=h[ln] SUBSEP v; else h[ln]=v; next }
        pend != "" { nx=$0; sub(/^[+ ]/, "", nx); gsub(/\t/, " ", nx); print pend, nx; pend="" }
        /^commit [0-9a-f]+$/ { c=$2; next }
        /^\+\+\+ b\// { f=substr($0,7); next }
        (FNR in h) && /^\+/ && !/^\+\+\+/ {
          n=split(h[FNR], vs, SUBSEP)
          for (k=1;k<=n;k++) {
            # Markers: every hit, de-duplicated per file after the body check below.
            if (kind=="marker") { cur=substr($0,2); gsub(/\t/, " ", cur); pend=c OFS f OFS vs[k] OFS cur; continue }
            if (!(vs[k] in seen)) { seen[vs[k]]=1; print c, f, vs[k] } }
        }
        END { if (pend != "") print pend, "" }' "$WORK/hits" "$LOG" > "$WORK/hist"
      while IFS="$(printf '\t')" read -r c f val cur nx; do
        val=$(clean_val "$val"); [ -z "$val" ] && continue; skip_val "$name" "$val" && continue
        if [ "$kind" = "marker" ]; then
          case "$val" in -----BEGIN*) pem_body_of_line "$cur" "$nx"; pem_body_ok "$PEM_BODY" || continue;; esac
          case "$PK_SEEN" in *"|$f|$val|"*) continue;; esac
          PK_SEEN="$PK_SEEN|$f|$val|"
        fi
        printf '%s\t%s\t%s\n' "$name" "$f" "$c" >> "$SEEN"
        emit_history "$f" "$c" "$(describe "$name" "$kind" "$val")"
      done < "$WORK/hist"
    done
  else
    fail "secret-in-git-history" "git log failed; history not scanned"
  fi
  rm -f "$LOG" "$WORK/hits" "$WORK/hist"

  # gitleaks adds its rules on top of the built-in history scan.
  if [ $GL_READY -eq 1 ] && gitleaks_scan git "$SEEN"; then
    while IFS="$(printf '\t')" read -r f c d; do
      [ -n "$f" ] && emit_history "$f" "$c" "$d"
    done < "$WORK/gl.tsv"
    rm -f "$WORK/gl.tsv"
  fi

  # .env files tracked by git now, or added at any point in history
  ENV_RX='(^|/)\.env(\..*)?$'
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    path_is_test "$f" && continue
    emit "HIGH" "env-file-in-git" "$f" "env file is tracked by git"
  done < <(git ls-files 2>/dev/null | grep -E "$ENV_RX")
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    case "$f" in *.example|*.sample|*.template|*.dist) continue;; esac
    git ls-files --error-unmatch -- "$f" >/dev/null 2>&1 && continue
    emit "HIGH" "env-file-in-git-history" "$f" "env file was committed in the past (deleted, but still in history)"
  done < <(git log --all --diff-filter=A --name-only --format= 2>/dev/null | grep -E "$ENV_RX" | sort -u)

  # Ask git itself whether .env would be ignored (covers *.env, .env*, **/.env, global excludes).
  if ! git check-ignore -q --no-index -- .env 2>/dev/null; then
    emit "MEDIUM" "gitignore" ".gitignore" ".env is not ignored by git; the next 'git add .' would commit it"
  fi
fi

# ---------- 3. Frontend exposure ----------
# Secret-looking env vars with public prefixes (inlined into client JS at build time)
PUB_RX='(^|[^A-Za-z0-9_])(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY)_[A-Z0-9_]*(KEY|SECRET|TOKEN|ANTHROPIC|OPENAI|GEMINI|CLAUDE)[A-Z0-9_]*'
if hits=$(search "$PUB_RX" .); then
  prime_hits "$hits"
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    file="${hit%%:*}"; rest="${hit#*:}"; line="${rest%%:*}"; var="${rest#*:}"; var="${var#[!A-Z]}"
    is_doc "$file" && continue; file="${file#./}"
    # The bare PUBLIC_ prefix (SvelteKit, Astro) only reaches a browser from
    # frontend code. PUBLIC_KEY* is a public key, which is meant to be public,
    # and backend languages use PUBLIC_ for ordinary constants.
    case "$var" in
      PUBLIC_KEY|PUBLIC_KEY_*) continue;;
      PUBLIC_*) case "$file" in *.py|*.go|*.java|*.kt|*.rb|*.rs|*.php|*.cs|*.swift|*.c|*.h|*.cc|*.cpp|*.hpp|*.scala) continue;; esac;;
    esac
    # Names like NEXT_PUBLIC_OPENAI_ORGANIZATION_ID or VITE_OPENAI_BASE_URL hold no secret.
    case "$var" in *KEY*|*SECRET*|*TOKEN*) ;;
      *_ID|*_IDS|*_URL|*_URI|*_ORG|*_ORGANIZATION*|*_MODEL*|*_ENDPOINT|*_REGION|*_VERSION|*_BASE*|*_HOST|*_ENABLED|*_DEPLOYMENT*) continue;; esac
    pub_note=""
    case "$var" in
      *SERVICE_ROLE*|*SERVICE_KEY*)
        emit "HIGH" "public-env-prefix" "$file:$line" "$var — a service-role key in browser code bypasses Row Level Security; use it only on the server"; continue;;
      # A private, secret, personal or admin key of a public-key service is still a secret.
      *PRIVATE*|*SECRET*|*PERSONAL*|*ADMIN*|*SERVICE_ACCOUNT*|*MANAGEMENT*) ;;
      *SUPABASE*ANON*|*ANON_KEY*) pub_note="Supabase anon keys are public by design; safe only if Row Level Security is on for every table";;
      *FIREBASE*) pub_note="Firebase web keys are public by design; restrict the key in Google Cloud, and note it can call Gemini if that API is enabled on the project";;
      *PUBLISHABLE*|*SITE_KEY*|*POSTHOG*|*SEARCH_ONLY*|*SEARCH_KEY*|*MAPBOX*|*MAPS*) pub_note="meant to be public; check it is the public variant of the key";;
    esac
    if [ -n "$pub_note" ]; then emit "LOW" "public-env-prefix" "$file:$line" "$var ($pub_note)"
    elif path_is_test "$file"; then emit "LOW" "public-env-prefix" "$file:$line" "$var (test/example path)"
    elif ! is_env_file "$file" && is_ignored "$file"; then emit "LOW" "public-env-prefix" "$file:$line" "$var ($IGNORED_NOTE)"
    else emit "HIGH" "public-env-prefix" "$file:$line" "$var — this prefix ships the value to the browser"; fi
  done < <(printf '%s\n' "$hits" | sort -u)
else fail "public-env-prefix" "search failed"; fi

# LLM SDKs in browser mode (source: true, minified bundles: !0)
BROWSER_RX='dangerouslyAllowBrowser"?[[:space:]]*:[[:space:]]*(true|!0)'
if hits=$(search "$BROWSER_RX" .); then
  prime_hits "$hits"
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    file="${hit%%:*}"; rest="${hit#*:}"
    is_doc "$file" && continue; is_data "$file" && continue; file="${file#./}"
    if path_is_test "$file"; then emit "LOW" "llm-call-from-browser" "$file:${rest%%:*}" "dangerouslyAllowBrowser in a test/example path"
    elif is_ignored "$file"; then emit "LOW" "llm-call-from-browser" "$file:${rest%%:*}" "dangerouslyAllowBrowser ($IGNORED_NOTE)"
    else emit "HIGH" "llm-call-from-browser" "$file:${rest%%:*}" "dangerouslyAllowBrowser enabled — the API key is exposed to every user"; fi
  done <<< "$hits"
else fail "llm-call-from-browser" "search failed"; fi

# Built output, including monorepo sub-apps (apps/web/dist). Often gitignored, so scanned regardless.
BUILD_DIRS=()
find_args=(. -maxdepth 4 \( -name node_modules -o -name .git \) -prune -o -type d \()
first=1; for b in "${BUILD_NAMES[@]}"; do
  [ $first -eq 1 ] && first=0 || find_args+=(-o); find_args+=(-name "$b")
done; find_args+=(\) -print -prune)
OTHER_BUILD_DIRS=()
# A folder named build/out/dist is only website output if it holds web files.
# Others (Python build/, Java out/, tool output) are still scanned, as ordinary
# files, so a key there is reported but not called "shipped to the browser".
while IFS= read -r d; do
  [ -n "$d" ] || continue
  if [ -n "$(find "$d" -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.html' -o -name '*.htm' \) -print 2>/dev/null | head -1)" ]; then
    BUILD_DIRS+=("$d")
  else
    OTHER_BUILD_DIRS+=("$d")
  fi
done < <(find "${find_args[@]}" 2>/dev/null)
if [ ${#OTHER_BUILD_DIRS[@]} -gt 0 ]; then
  for p in "${PATTERNS[@]}"; do
    name=$(p_name "$p"); kind=$(p_kind "$p")
    hits=$(search_raw "$(p_full_rx "$p")" "${OTHER_BUILD_DIRS[@]}") || { fail "secret-in-file" "search failed for $name in build folders"; continue; }
    prime_hits "$hits"
    while IFS= read -r hit; do
      [ -z "$hit" ] && continue
      file="${hit%%:*}"; rest="${hit#*:}"; line="${rest%%:*}"; val=$(clean_val "${rest#*:}")
      skip_file_hit "$name" "$kind" "$val" "$file" "$line" && continue
      file="${file#./}"
      if is_ignored "$file"; then sev="LOW"; note=" (build output, not website files; $IGNORED_NOTE)"
      elif path_is_test "$file"; then sev="MEDIUM"; note=" (test/example path; confirm it is fake)"
      else sev="HIGH"; note=" (build output, not website files)"; fi
      emit "$sev" "secret-in-file" "$file:$line" "$(describe "$name" "$kind" "$val")$note"
    done <<< "$hits"
  done
fi
if [ ${#BUILD_DIRS[@]} -gt 0 ]; then
  for p in "${PATTERNS[@]}"; do
    name=$(p_name "$p"); kind=$(p_kind "$p")
    hits=$(search_raw "$(p_full_rx "$p")" "${BUILD_DIRS[@]}") || { fail "secret-in-build-output" "search failed for $name"; continue; }
    while IFS= read -r hit; do
      [ -z "$hit" ] && continue
      file="${hit%%:*}"; rest="${hit#*:}"; val=$(clean_val "${rest#*:}")
      skip_file_hit "$name" "$kind" "$val" "$file" "${rest%%:*}" && continue
      emit "HIGH" "secret-in-build-output" "${file#./}" "$(describe "$name" "$kind" "$val") — shipped in built assets"
    done <<< "$hits"
  done
  if hits=$(search_raw "$BROWSER_RX" "${BUILD_DIRS[@]}"); then
    while IFS= read -r hit; do
      [ -z "$hit" ] && continue
      emit "HIGH" "llm-call-from-browser" "$(echo "${hit%%:*}" | sed 's#^\./##')" "browser-mode LLM client found in built assets"
    done < <(printf '%s\n' "$hits" | cut -d: -f1 | sort -u)
  fi
else
  info "build-output" "no website build folder found (dist/, build/, .next/ … with .js or .html files); run your build first to check what ships to the browser"
fi

# ---------- 4. Containers ----------
COPY_ALL_RX='^[[:space:]]*(COPY|ADD)([[:space:]]+--[^[:space:]]+)*[[:space:]]+\./?[[:space:]]'
while IFS= read -r df; do
  [ -z "$df" ] && continue
  df="${df#./}"
  if is_ignored "$df"; then dsev_copy="LOW"; dsev_layer="LOW"; dnote=" ($IGNORED_NOTE)"
  else dsev_copy="HIGH"; dsev_layer="MEDIUM"; dnote=""; fi
  if grep -qiE "$COPY_ALL_RX" "$df"; then
    dir=$(dirname "$df")
    if [ ! -f "$dir/.dockerignore" ] || ! grep -qE '\.env' "$dir/.dockerignore"; then
      emit "$dsev_copy" "docker-copies-env" "$df" "copies the whole folder without .env in .dockerignore — env files get baked into the image$dnote"
    fi
  fi
  grep -niE '^[[:space:]]*(ENV|ARG)[[:space:]]+[A-Za-z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Za-z0-9_]*' "$df" 2>/dev/null | while IFS= read -r l; do
    emit "$dsev_layer" "docker-secret-in-layer" "$df:${l%%:*}" "secret passed via ENV/ARG is visible in image history (docker history)$dnote"
  done
done < <(find . \( -name node_modules -o -name .git \) -prune -o -type f \( -name 'Dockerfile*' -o -name '*.dockerfile' -o -name 'Containerfile' \) -print 2>/dev/null)

# ---------- 5. CI/CD ----------
CI_RX='(printenv|(^|[[:space:]:;&|])env[[:space:]]*$|set[[:space:]]+-[a-z]*x|echo[[:space:]].*\$\{?\{?[[:space:]]*(secrets\.|[A-Z_]*(KEY|SECRET|TOKEN)))'
for f in .github/workflows/*.yml .github/workflows/*.yaml .gitlab-ci.yml bitbucket-pipelines.yml cloudbuild.yml cloudbuild.yaml .circleci/config.yml Jenkinsfile azure-pipelines.yml; do
  [ -f "$f" ] || continue
  grep -nE "$CI_RX" "$f" 2>/dev/null | while IFS= read -r l; do
    # Mask before cutting, so a key split by the cut is never half-shown.
    q=$(mask_quote "$(printf '%s' "${l#*:}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')")
    [ ${#q} -gt 80 ] && q="${q:0:80}…"
    emit "MEDIUM" "ci-may-print-secrets" "$f:${l%%:*}" "may print secrets into CI logs: $q"
  done
done

# ---------- 6. Logging of secrets / env ----------
# Stage 1 (search): a log call, then anything env- or key-like on the same line.
# Stage 2 (log_filter): read the line from the log call on, blank out string
# literals (keeping f-string and template ${} parts), and keep the hit only if
# the call logs the env object, a key variable, or an env lookup of a key.
# So a message that only names a key variable is not a finding; logging the variable is.
LOG_CALL='(console\.[a-z]+|(^|[^A-Za-z0-9_.])(print|println|printf|pprint|puts)|(^|[^A-Za-z0-9_])(logger|logging|log|LOGGER|LOG)\.[A-Za-z]+|fmt\.Print[a-z]*)[[:space:]]*\('
LOG_RX="$LOG_CALL.*(process\.env|os\.environ|getenv|[Aa][Pp][Ii]_?[Kk][Ee][Yy]|SECRET|[Ss]ecret[A-Z_]|_TOKEN|ANTHROPIC|OPENAI_API|GEMINI_API)"
log_filter() { # file:line:match lines on stdin -> the ones that really log a secret
  awk '
    # Only interpolated parts survive: f"{x}" and $"{x}" (Python, C#), ${x} (JS
    # templates, Kotlin) and #{x} (Ruby). Braces in a plain string are text.
    function strip(s,   o, i, n, c, q, d, fs, pc) {
      o = ""; q = ""; d = 0; n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1); pc = (i > 1) ? substr(s, i - 1, 1) : ""
        if (q == "") { if (c == "\"" || c == "\047" || c == "`") { q = c; fs = (pc ~ /[fF$]/); o = o " " } else o = o c; continue }
        if (c == "\\") { i++; continue }
        if (d > 0) { if (c == "}") { d--; o = o " " } else o = o c; continue }
        if (c == "{" && (fs || pc == "$" || pc == "#")) { d++; o = o " "; continue }
        if (c == q) { q = ""; o = o " " }
      }
      return o
    }
    # Read all hits first, then each file once, keeping only the lines asked for.
    {
      n++; hit[n] = $0
      i = index($0, ":"); f = substr($0, 1, i - 1); r = substr($0, i + 1)
      hf[n] = f; hl[n] = substr(r, 1, index(r, ":") - 1) + 0; want[f, hl[n]] = 1; files[f] = 1
    }
    END {
      for (f in files) { k = 0; while ((getline l < f) > 0) { k++; if ((f, k) in want) line[f, k] = l } close(f) }
      for (h = 1; h <= n; h++) if (logs_secret(line[hf[h], hl[h]])) print hit[h]
    }
    function logs_secret(t,   raw, s) {
      if (!match(t, /(console\.[a-z]+|print|println|printf|pprint|puts|logger\.[A-Za-z]+|logging\.[A-Za-z]+|log\.[A-Za-z]+|LOGGER\.[A-Za-z]+|LOG\.[A-Za-z]+|fmt\.Print[a-z]*)[ \t]*\(/)) return 0
      raw = substr(t, RSTART); s = strip(raw)
      if (s ~ /[Aa][Pp][Ii]_?[Kk][Ee][Yy]|SECRET|[Ss]ecret[A-Z_]|_TOKEN|ANTHROPIC|OPENAI_API|GEMINI_API/) return 1
      if (s ~ /(process\.env|os\.environ)[ \t]*([),}]|$)/) return 1
      # An env lookup counts when the name it looks up is a key: getenv("API_KEY"),
      # not getenv("MODEL"), even if "token" appears elsewhere on the line.
      if (s ~ /getenv|environ(\[|\.get)|process\.env\[/ && raw ~ /(getenv[ \t]*\(|environ[ \t]*\[|environ\.get[ \t]*\(|process\.env\[)[^])]*(KEY|SECRET|TOKEN|[Kk]ey|[Ss]ecret|[Tt]oken)/) return 1
      return 0
    }'
}
if hits=$(search "$LOG_RX" .); then
  hits=$(printf '%s\n' "$hits" | grep -v '^$' | log_filter)
  prime_hits "$hits"
  # Sorted by path and line: ripgrep's file order changes between runs, and the
  # cap below must keep the same 50 every time.
  hits=$(printf '%s\n' "$hits" | grep -vE '^[^:]*\.(md|txt|rst)(:|$)' | LC_ALL=C sort -t: -k1,1 -k2,2n)
  # Every MEDIUM (shared code) is listed. Only LOW ones (tests, gitignored) are
  # capped at 50, so local noise can never push a real finding off the list.
  low=0
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    file="${hit%%:*}"; rest="${hit#*:}"; file="${file#./}"
    if path_is_test "$file"; then lsev="LOW"; lnote=" (test path)"
    elif is_ignored "$file"; then lsev="LOW"; lnote=" ($IGNORED_NOTE)"
    else lsev="MEDIUM"; lnote=""; fi
    if [ "$lsev" = "LOW" ]; then low=$((low+1)); [ $low -gt 50 ] && continue; fi
    emit "$lsev" "logs-env" "$file:${rest%%:*}" "logs environment or key variables$lnote"
  done <<< "$hits"
  [ $low -gt 50 ] && info "logs-env" "$low low-severity matches in test or gitignored files; only the first 50 (by path) are listed"
else fail "logs-env" "search failed"; fi

# ---------- 7. Key-sharing hygiene ----------
for v in ANTHROPIC_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY; do
  hits=$(search "(^|[^A-Za-z0-9_])$v([^A-Za-z0-9_]|$)" .) || { fail "key-sprawl" "search failed"; break; }
  prime_hits "$hits"
  n=0
  while IFS= read -r f; do
    [ -z "$f" ] && continue; f="${f#./}"
    is_doc "$f" || path_is_test "$f" || is_ignored "$f" || n=$((n+1))
  done < <(printf '%s\n' "$hits" | cut -d: -f1 | sort -u)
  [ "$n" -ge 4 ] && emit "LOW" "key-sprawl" "$n files" "$v referenced in $n files — consider one key per service so a leak has a smaller blast radius"
done

# ---------- Output ----------
# By severity, then by text, so the same repo always gives the same output.
# Duplicates are dropped first, and the SUMMARY counts the lines actually shown.
awk -F' [|] ' '!seen[$0]++ { o=($1=="ERROR")?0:($1=="HIGH")?1:($1=="MEDIUM")?2:($1=="LOW")?3:4; print o "\t" $0 }' "$OUT" \
  | LC_ALL=C sort -t"$(printf '\t')" -k1,1n -k2 | cut -f2- > "$WORK/shown"
cat "$WORK/shown"; OUT="$WORK/shown"
H=$(grep -c '^HIGH ' "$OUT"); M=$(grep -c '^MEDIUM ' "$OUT"); L=$(grep -c '^LOW ' "$OUT"); E=$(grep -c '^ERROR ' "$OUT")
FOUND=$((H + M + L))
IGN=0; [ -f "$WORK/ignored" ] && IGN=$(grep -c . "$WORK/ignored")
echo "SUMMARY | findings=$FOUND (high=$H medium=$M low=$L) | errors=$E | ignored=$IGN | repo=$(pwd) | engine=$ENGINE | gitleaks=$GITLEAKS_STATE | version=$VERSION"
[ "$E" -gt 0 ] && exit 2
[ "$FOUND" -gt 0 ] && exit 1
exit 0
