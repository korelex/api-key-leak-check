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
VERSION="1.2.0"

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
  "AWS access key|(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|token"
  "Hugging Face token|hf_[A-Za-z0-9]{30,}|token"
  "GitHub token|(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})|token"
  "Perplexity API key|pplx-[A-Za-z0-9]{40,}|token"
  "Replicate API token|r8_[A-Za-z0-9]{30,}|token"
  "Fireworks AI API key|fw_[A-Za-z0-9]{20,}|token"
  "LangSmith API key|lsv2_(pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}|token"
  "Pinecone API key|pcsk_[A-Za-z0-9]{4,}_[A-Za-z0-9]{40,}|token"
  # Written from each provider's published key format. Where two patterns match
  # the same value, the one with the longest literal prefix names it.
  # --- AI providers ---
  "Langfuse secret key|sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|token"
  "Helicone API key|sk-helicone-[A-Za-z0-9-]{20,}|token"
  "Cerebras API key|csk-[A-Za-z0-9]{40,}|token"
  "Together AI API key|tgp_v1_[A-Za-z0-9_-]{40,}|token"
  "NVIDIA API key|nvapi-[A-Za-z0-9_-]{60,}|token"
  "Tavily API key|tvly-(dev-|prod-)?[A-Za-z0-9]{30,}|token"
  "Firecrawl API key|fc-[0-9a-f]{32}|token"
  "LlamaCloud API key|llx-[A-Za-z0-9]{40,}|token"
  "E2B API key|e2b_[a-f0-9]{40}|token"
  "RunPod API key|rpa_[A-Za-z0-9]{40,}|token"
  "Browserbase API key|bb_live_[A-Za-z0-9_-]{20,}|token"
  "Hugging Face token|api_org_[A-Za-z0-9]{30,}|token"
  # --- Cloud ---
  "AWS secret access key|[Aa][Ww][Ss][A-Za-z0-9_.-]{0,20}[Ss][Ee][Cc][Rr][Ee][Tt][A-Za-z0-9_.-]{0,20}[\"']?[[:space:]]*[:=>]{1,2}[[:space:]]*[\"']?[A-Za-z0-9/+]{40}|token"
  "Google OAuth client secret|GOCSPX-[A-Za-z0-9_-]{28}|token"
  "Google OAuth access token|ya29\.[A-Za-z0-9_-]{30,}|token"
  "Azure AD client secret|[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}|token"
  "Azure storage account key|AccountKey=[A-Za-z0-9+/]{86}==|token"
  "Azure shared access key|SharedAccessKey=[A-Za-z0-9+/]{42,43}=|token"
  "DigitalOcean token|do[por]_v1_[a-f0-9]{64}|token"
  "Alibaba Cloud access key ID|LTAI[A-Za-z0-9]{16,20}|token"
  "Heroku API key|HRKU-AA[A-Za-z0-9_-]{58}|token"
  "Fly.io token|(fo1_[A-Za-z0-9_-]{43}|fm[12][ar]?_[A-Za-z0-9+/]{100,}={0,3})|token"
  "Render API key|rnd_[A-Za-z0-9]{32,}|token"
  "Cloudflare origin CA key|v1\.0-[a-f0-9]{24}-[a-f0-9]{146}|token"
  # --- Payments and commerce ---
  "Stripe webhook secret|whsec_[A-Za-z0-9+/=]{32,}|token"
  "Square access token|(EAAA[A-Za-z0-9_-]{60}([^A-Za-z0-9_+/=-]|$)|sq0(atp|csp)-[A-Za-z0-9_-]{22,})|token"
  'PayPal Braintree access token|access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}|token'
  "Razorpay live key|rzp_live_[A-Za-z0-9]{14,}|token"
  "Flutterwave secret key|FLWSECK-[a-f0-9]{32}-X|token"
  "Plaid access token|access-(production|development)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|token"
  "Paddle API key|pdl_(live|sdbx)_apikey_[A-Za-z0-9_]{20,}|token"
  "Shopify access token|shp(at|ca|pa|ss)_[a-fA-F0-9]{32}|token"
  # --- Messaging and email ---
  "Slack webhook URL|hooks\.slack\.com/(services|workflows|triggers)/[A-Za-z0-9+/_-]{30,}|token"
  "Discord webhook URL|discord(app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}|token"
  "Discord bot token|[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}|token"
  "Telegram bot token|[0-9]{8,10}:AA[A-Za-z0-9_-]{33}|token"
  "Twilio API key|SK[0-9a-f]{32}|token"
  "SendGrid API key|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|token"
  "Mailgun API key|(key-[0-9a-f]{32}|[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8})|token"
  "Mailchimp API key|[0-9a-f]{32}-us[0-9]{1,2}|token"
  "Resend API key|re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}|token"
  "Brevo API key|x(keysib|smtpsib)-[a-f0-9]{64}-[A-Za-z0-9]{16}|token"
  "Microsoft Teams webhook URL|webhook\.office\.com/webhookb2/[A-Za-z0-9@/-]{60,}|token"
  # --- Databases and data platforms ---
  "Database URL with password|(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb|neo4j(\+s)?)://[^:@/[:space:]\"'\`]+:[^@/[:space:]\"'\`]{3,}@[^/:?#[:space:]\"'\`]+|token"
  "PlanetScale token|pscale_(tkn|pw|oauth)_[A-Za-z0-9_.=-]{32,}|token"
  "Neon API key|napi_[A-Za-z0-9]{60,}|token"
  "Supabase secret key|sb_secret_[A-Za-z0-9_-]{20,}|token"
  "Supabase access token|sbp_(oauth_)?[a-f0-9]{40}|token"
  "Databricks token|dapi[a-f0-9]{32}(-[0-9]+)?|token"
  "Airtable token|pat[A-Za-z0-9]{14}\.[a-f0-9]{64}|token"
  "Firebase Cloud Messaging server key|AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{100,}|token"
  "Contentful token|CFPAT-[A-Za-z0-9_-]{43}|token"
  "JSON Web Token|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}|token"
  # --- Developer platforms ---
  "GitLab token|gl(pat|dt|rt|ptt|cbt|soat|oas|imt|ft|agent|wt|ffct)-[A-Za-z0-9_.-]{20,}|token"
  "Bitbucket app password|ATBB[A-Za-z0-9]{32}|token"
  "Atlassian API token|AT(AT|CT)T3[A-Za-z0-9_=-]{100,}|token"
  "npm access token|npm_[A-Za-z0-9]{36}|token"
  "PyPI upload token|pypi-AgE[A-Za-z0-9_-]{50,}|token"
  "Docker Hub token|dckr_(pat|oat)_[A-Za-z0-9_-]{27,}|token"
  "Vercel token|vc[pikar]_[A-Za-z0-9]{24,}|token"
  "Netlify token|nf[pcou]_[A-Za-z0-9]{36,}|token"
  "Linear API key|lin_(api|oauth)_[A-Za-z0-9]{40,}|token"
  "Notion token|ntn_[A-Za-z0-9]{40,}|token"
  "Postman API key|PMAK-[a-f0-9]{24}-[a-f0-9]{34}|token"
  "Figma token|figd_[A-Za-z0-9_-]{38,}|token"
  "Sentry token|sntr(ys|yu)_[A-Za-z0-9+/=_-]{60,}|token"
  "New Relic key|(NRAK-[A-Z0-9]{27}|NRII-[A-Za-z0-9_-]{32})|token"
  "Grafana token|(glc_[A-Za-z0-9+/]{32,}={0,2}|glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})|token"
  "Doppler token|dp\.(pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}|token"
  "1Password service account token|ops_eyJ[A-Za-z0-9+/=_-]{100,}|token"
  "HashiCorp Vault token|hv[sbr]\.[A-Za-z0-9_-]{24,}|token"
  "Terraform Cloud token|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}|token"
  "Pulumi access token|pul-[a-f0-9]{40}|token"
  "CircleCI token|CCIPAT_[A-Za-z0-9]{22}_[a-f0-9]{40}|token"
  "Buildkite token|bkua_[a-f0-9]{40}|token"
  "SonarQube token|sq[pua]_[a-f0-9]{40}|token"
  "PostHog personal API key|phx_[A-Za-z0-9]{40,}|token"
  "Mapbox secret token|sk\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,}|token"
  "Dropbox access token|sl\.(u\.)?[A-Za-z0-9_-]{130,}|token"
  "Age secret key|AGE-SECRET-KEY-1[0-9A-Z]{58}|token"
  "PGP private key|-----BEGIN PGP PRIVATE KEY BLOCK-{5}[[:space:]]*$|marker"
  "PuTTY private key|PuTTY-User-Key-File-[0-9]:|marker"
  "ElevenLabs API key|sk_[a-f0-9]{48}|token"
  "Stripe live secret key|(sk|rk)_(live|prod)_[A-Za-z0-9]{20,}|token"
  "Slack token|(xox[abposr]-|xapp-)[A-Za-z0-9-]{20,}|token"
  "GCP service-account JSON|\"type\"[[:space:]]*:[[:space:]]*\"service_account\"|marker"
  "Private key|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----([[:space:]]*$|(\\\\)+[nr]|[[:space:]]*[A-Za-z0-9+/]{20})|marker"
)
# The private-key marker must end its line, be followed by an escaped newline
# (\n or \r\n: a key inside JSON), or be followed by the key itself (a PEM on
# one line). So code that only checks for the header
# (if "-----BEGIN " + "PRIVATE KEY-----" in s) is not a finding.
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
# an encrypted key's Proc-Type header, or a long base64 run. A sample like
# "abc", "..." or "<your key here>" under the header is documentation.
pem_body_ok() {
  case "$1" in M*|b3Bl*|Proc-Type*) return 0;; esac
  [[ $1 =~ ^[A-Za-z0-9+/=]{40,} ]]
}
# pem_body_of_line LINE NEXT_LINE -> sets $PEM_BODY to the first piece of key
# data: on the same line (a one-line PEM, or after escaped \n / \r\n inside
# JSON or an env string), else the next line. Never printed.
pem_body_of_line() {
  local b="${1#*PRIVATE KEY-----}"
  while :; do
    case "$b" in
      '\'*) b="${b#"${b%%[!\\]*}"}"; case "$b" in [nr]*) b="${b#?}";; esac;;
      *) break;;
    esac
  done
  # Nothing but quotes or punctuation left ("-----\n" +): the data is on the next line.
  case "$b" in *[A-Za-z0-9]*) ;; *) b="$2";; esac
  b="${b#"${b%%[![:space:]\"\'\`]*}"}"
  PEM_BODY="$b"
}
# pk_sample_in_file FILE LINE: true if the private-key header found there
# (H_NAME is "Private key") has no key data under it.
pk_sample_in_file() {
  [ "$H_NAME" = "Private key" ] || return 1
  local l n
  l=$(sed -n "${2}p" "$1" 2>/dev/null); n=$(sed -n "$(($2 + 1))p" "$1" 2>/dev/null)
  pem_body_of_line "$l" "$n"
  ! pem_body_ok "$PEM_BODY"
}
describe() { # name kind value
  if [ "$2" = "token" ]; then echo "$1 ($(mask "$3"))"; else echo "$1"; fi
}

# ---------------------------------------------------------------------------
# One pass for all patterns. Each file (and the history patch) is searched once
# with every pattern; each match is then named by classify, which tries the
# patterns in order of their literal prefix, longest first, so sk-ant-… is an
# Anthropic key and sk-lf-… a Langfuse key, not an OpenAI one.
# ---------------------------------------------------------------------------
TAB=$(printf '\t')
NL='
'
P_NAME=(); P_KIND=(); P_RX=(); P_ARX=(); P_PFX=()
for p in "${PATTERNS[@]}"; do
  r="${p#*|}"; r="${r%|*}"; k="${p##*|}"
  P_NAME+=("${p%%|*}"); P_KIND+=("$k"); P_RX+=("$r")
  if [ "$k" = "token" ]; then P_ARX+=("^($r)\$"); else P_ARX+=("$r"); fi
  pf=""; q="$r"   # literal prefix: up to the first regex metacharacter
  while [ -n "$q" ]; do case "${q:0:1}" in [A-Za-z0-9_-]) pf="$pf${q:0:1}"; q="${q:1}";; *) break;; esac; done
  P_PFX+=("$pf")
done
P_ORDER=()
while IFS= read -r i; do P_ORDER+=("$i"); done < <(
  i=0; for pf in "${P_PFX[@]}"; do echo "${#pf} $i"; i=$((i+1)); done | sort -k1,1nr -k2,2n | cut -d' ' -f2)
# SCAN_RX: all token patterns as one alternation on a token boundary, then
# each marker on its own line (search takes several regexes, one per line).
TOKEN_RX=""; SCAN_RX=""; marks=""
for i in "${P_ORDER[@]}"; do
  if [ "${P_KIND[i]}" = "token" ]; then TOKEN_RX="${TOKEN_RX:+$TOKEN_RX|}(${P_RX[i]})"
  else marks="$marks$NL${P_RX[i]}"; fi
done
SCAN_RX="(^|[^A-Za-z0-9_-])($TOKEN_RX)$marks"

classify() { # value -> sets C_I to the matching pattern's index; 1 if none
  local i v="$1"
  for i in "${P_ORDER[@]}"; do
    case "$v" in "${P_PFX[i]}"*) ;; *) continue;; esac
    if [[ $v =~ ${P_ARX[i]} ]]; then C_I=$i; return 0; fi
  done
  return 1
}
# Base64url text (a JWT part) -> decoded bytes. awk, so no base64 tool is needed.
b64_decode() {
  printf '%s\n' "$1" | LC_ALL=C awk 'BEGIN { a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
      for (i = 1; i <= 62; i++) d[substr(a, i, 1)] = i - 1; d["-"] = d["+"] = 62; d["_"] = d["/"] = 63 }
    { b = 0; n = 0; o = ""
      for (i = 1; i <= length($0); i++) { c = substr($0, i, 1); if (!(c in d)) break
        b = b * 64 + d[c]; n += 6
        if (n >= 8) { n -= 8; v = int(b / 2 ^ n); b -= v * 2 ^ n; o = o sprintf("%c", v) } }
      print o }'
}
NOW=$(date +%s 2>/dev/null); case "$NOW" in ''|*[!0-9]*) NOW=0;; esac
# A code identifier after the prefix (fw_downloadFirmwareImage, hvs.get_values) is not a key.
WORDLIKE_RX='^([a-z]+(_[a-z]+)*|[a-z]+([A-Z][a-z]+)+[0-9]?|[A-Z][a-z]+([A-Z][a-z]+)+)$'
ROLE_SR_RX='"role"[[:space:]]*:[[:space:]]*"service_role"'
SB_DEMO_RX='"iss"[[:space:]]*:[[:space:]]*"supabase-demo"'
ROLE_ANON_RX='"role"[[:space:]]*:[[:space:]]*"anon"'
EXP_RX='"exp"[[:space:]]*:[[:space:]]*([0-9]{1,12})[^0-9]'
# post_check NAME VALUE: checks a pattern cannot express. Sets C_NAME (it may
# rename the finding); returns 1 if the value is not a secret after all.
post_check() {
  C_NAME="$1"; local v="$2" j pw host rest
  case "$1" in
    "JSON Web Token")
      rest="${v#*.}"; j=$(b64_decode "${rest%%.*}")
      [[ $j =~ $SB_DEMO_RX ]] && return 1                   # Supabase's published local-dev keys
      if [[ $j =~ $ROLE_SR_RX ]]; then C_NAME="Supabase service_role key (JWT)"; return 0; fi
      [[ $j =~ $ROLE_ANON_RX ]] && return 1                 # Supabase anon key: public by design
      if [[ "$j " =~ $EXP_RX ]] && [ "${BASH_REMATCH[1]}" -lt "$NOW" ]; then return 1; fi   # expired
      is_placeholder "$j" && return 1;;                      # jwt.io sample and the like
    "Database URL with password")
      rest="${v#*://}"; pw="${rest%%@*}"; pw="${pw#*:}"; host="${rest#*@}"; host="${host%%[/:?#]*}"
      case "$pw" in *'$'*|*'{'*|*'<'*|*'*'*|*'%s'*) return 1;; esac   # template or env reference
      case "$(printf '%s' "$pw" | tr 'A-Z' 'a-z')" in
        pass|passwd|password|postgres|root|secret|changeme|admin|test|user|example|mysql|redis|guest|mongo|pwd|dbpass) return 1;; esac
      # Local services (localhost, docker-compose names like "db") are not a leak.
      case "$host" in *.*) ;; *) return 1;; esac
      case "$host" in 127.*|0.0.0.0|*.local|*.localhost|*.internal|*example.*|*.test|*.invalid) return 1;; esac;;
    "AWS secret access key")   # a random 40-character value has a digit; a flag name does not
      case "${v: -40}" in *[0-9]*) ;; *) return 1;; esac;;
    "Discord bot token")   # its first part is a base64 user ID: digits only
      j=$(b64_decode "${v%%.*}"); case "$j" in ''|*[!0-9]*) return 1;; esac;;
  esac
  # The part after the prefix: after its first . _ or - (hvs.x, fw_x, npm_x), else after the literal prefix.
  rest="${v#"${P_PFX[C_I]}"}"
  [[ $rest =~ $WORDLIKE_RX ]] && return 1
  rest="${v#*[._-]}"
  [ $(( ${#v} - ${#rest} )) -le 12 ] && [[ $rest =~ $WORDLIKE_RX ]] && return 1
  return 0
}
# classify_hit MATCH -> sets H_NAME, H_KIND, H_VAL; 1 if the match is not a finding.
# MATCH may start with the one boundary character the token regex captured.
classify_hit() {
  local raw="$1" v="$1"
  case "$v" in [!A-Za-z0-9_-]*) v="${v#?}";; esac
  if classify "$v"; then :; elif classify "$raw"; then v="$raw"; else return 1; fi
  H_KIND="${P_KIND[C_I]}"
  skip_val "${P_NAME[C_I]}" "$v" && return 1
  if [ "$H_KIND" = "token" ]; then post_check "${P_NAME[C_I]}" "$v" || return 1; else C_NAME="${P_NAME[C_I]}"; fi
  # A pattern may end on the character after the key (so it cannot match the
  # start of a longer base64 run); that character is not part of the key.
  case "$v" in *[!A-Za-z0-9_+/=.~:-]) v="${v%?}";; esac
  H_NAME="$C_NAME"; H_VAL="$v"
}

# Keys with no fixed prefix (Mistral, Cohere, Azure, Deepgram, Twitch, passwords…):
# a secret-like name, then an assignment, then a long value. gen_filter keeps a
# value only if it looks random (letters and digits, Shannon entropy >= 3.5, or 3.0 for hex)
# and is not a placeholder, a reference (process.env.X, settings.KEY) or an
# identifier. A provider word in the name (MISTRAL_API_KEY) names the finding.
GEN_RX="(^|[^A-Za-z0-9])[A-Za-z0-9_.-]*([Kk][Ee][Yy]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww]([Oo][Rr])?[Dd]|[Pp][Ww][Dd]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll])[A-Za-z0-9_.-]*[\"']?[[:space:]]*(:=|=>|=|:)[[:space:]]*[\"'\`]?[A-Za-z0-9_+/=.~-]{20,}"
gen_filter() { # files: file:line:match | hist: commit<TAB>file<TAB>match  ->  file<TAB>where<TAB>strong<TAB>label<TAB>name<TAB>value
  LC_ALL=C awk -v mode="$1" '
    BEGIN {
      np = split("mistral=Mistral;cohere=Cohere;deepgram=Deepgram;assemblyai=AssemblyAI;assembly_ai=AssemblyAI;azure=Azure;wandb=Weights & Biases;twilio=Twilio;datadog=Datadog;dd_api=Datadog;dd_app=Datadog;cloudflare=Cloudflare;algolia=Algolia;postmark=Postmark;mailjet=Mailjet;pinecone=Pinecone;voyage=Voyage AI;jina=Jina AI;serpapi=SerpApi;serper=Serper;openweather=OpenWeather;heroku=Heroku;okta=Okta;auth0=Auth0;mixpanel=Mixpanel;amplitude=Amplitude;launchdarkly=LaunchDarkly;rollbar=Rollbar;bugsnag=Bugsnag;honeycomb=Honeycomb;upstash=Upstash;qdrant=Qdrant;weaviate=Weaviate;deepinfra=DeepInfra;deepseek=DeepSeek;ai21=AI21;elevenlabs=ElevenLabs;gemini=Gemini;openai=OpenAI;anthropic=Anthropic;claude=Anthropic;groq=Groq;replicate=Replicate;huggingface=Hugging Face;hf_token=Hugging Face;together=Together AI;fireworks=Fireworks AI;perplexity=Perplexity;openrouter=OpenRouter;langsmith=LangSmith;langchain=LangSmith;supabase=Supabase;firebase=Firebase;stripe=Stripe;paypal=PayPal;braintree=Braintree;sendgrid=SendGrid;mailgun=Mailgun;slack=Slack;discord=Discord;telegram=Telegram;github=GitHub;gitlab=GitLab;vercel=Vercel;netlify=Netlify;sentry=Sentry;newrelic=New Relic;new_relic=New Relic;aws=AWS;digitalocean=DigitalOcean;notion=Notion;airtable=Airtable;shopify=Shopify;resend=Resend;brevo=Brevo;clerk=Clerk;pusher=Pusher;mapbox=Mapbox;tavily=Tavily;firecrawl=Firecrawl;stability=Stability AI;cerebras=Cerebras;nvidia=NVIDIA;twitch=Twitch", P, ";")
      for (i = 1; i <= np; i++) { k = index(P[i], "="); pw[i] = substr(P[i], 1, k - 1); pn[i] = substr(P[i], k + 1) }
      Q = "[\"\047`]"
    }
    function entropy(s,   n, i, c, cnt, h, k, p) {
      n = length(s); split("", cnt)
      for (i = 1; i <= n; i++) cnt[substr(s, i, 1)]++
      h = 0; for (k in cnt) { p = cnt[k] / n; h -= p * log(p) / log(2) }
      return h
    }
    function placeholder(s,   i, run) {
      if (s ~ /0123456789|1234567890|abcdefghij|ABCDEFGHIJ/) return 1
      run = 1; for (i = 2; i <= length(s); i++) { if (substr(s, i, 1) == substr(s, i - 1, 1)) { if (++run >= 6) return 1 } else run = 1 }
      return 0
    }
    {
      if (mode == "files") { i = index($0, ":"); f = substr($0, 1, i - 1); r = substr($0, i + 1)
                             i = index(r, ":"); w = substr(r, 1, i - 1); m = substr(r, i + 1) }
      else { split($0, t, "\t"); w = t[1]; f = t[2]; m = substr($0, length(t[1]) + length(t[2]) + 3) }
      if (m ~ /^[^A-Za-z0-9]/) m = substr(m, 2)
      i = match(m, /[:=]/); if (!i) next
      name = substr(m, 1, i - 1); gsub("[\"\047` \t]", "", name)
      v = substr(m, i); sub("^(:=|=>|=|:)[ \t]*" Q "?", "", v)
      ln = tolower(name); lv = tolower(v)
      if (ln ~ /public|publishable|pubkey|pub_key|_id$|id$|ids$|name|type|url|uri|path|file|dir$|prefix|suffix|(^|[_.-])len|size|count|(^|[_.-])(max|min)([_.-]|$)|limit|cache|sort|partition|primary|foreign|idempot|hash|header|field|column|ref$|tokeniz|anon|site_?key|format|version|mode$|expir|ttl|timeout|kind|label|placeholder|example|sample|default|policy|_at$|keyboard|keyword|monkey|turkey|hotkey|donkey|keychain|keystore|keyspace|keyframe|keypair|key_pair|csrf|nonce|salt|test|mock|fake|dummy|lookup|bucket|region|endpoint/) next
      if (v !~ /[0-9]/ || v !~ /[A-Za-z]/) next
      if (lv ~ /example|placeholder|your|xxxx|changeme|dummy|sample|redacted|test|fake|todo|replace|insert|enter|secret|password|token|undefined|null/) next
      if (v ~ /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/) next     # settings.API_KEY
      if (v ~ /^[A-Z0-9_]+$/ && v ~ /_/) next                                 # ENV_VAR_NAME
      if (lv ~ /^[a-z]+([_-][a-z0-9]+)+$/) next                               # snake or kebab words
      if (v ~ /^[a-z]+([A-Z][a-z]+)+[0-9]*$/) next                            # camelCase
      if (v ~ /\// && v ~ /\./) next                                          # a path
      if (lv ~ /\.(js|ts|py|json|png|jpe?g|gif|svg|html|css|md|txt|ya?ml|pem|key|crt|cer|p12|pfx|env|sh|exe|dll|so|zip|gz)$/) next
      # Hex has only 16 symbols, so a random 32-hex key (Azure OpenAI) often scores under 3.5.
      if (placeholder(v) || entropy(v) < ((v ~ /^[0-9a-fA-F]+$/) ? 3.0 : 3.5)) next
      if ((f SUBSEP w) in done) next; done[f, w] = 1
      strong = 0; label = "Possible secret in " name " (no known key format; confirm it is real)"
      for (i = 1; i <= np; i++) if (index(ln, pw[i])) { strong = 1; label = pn[i] " key (no fixed prefix; named by its variable " name ")"; break }
      print f "\t" w "\t" strong "\t" label "\t" name "\t" v
    }'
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
# search, search_raw and search_file take one regex, or several on separate
# lines: each file is then read once for all of them.
_rx_args() { RXA=(); local r; while IFS= read -r r; do [ -n "$r" ] && RXA+=(-e "$r"); done <<< "$1"; }
# search REGEX PATH...  -> file:line:match   (source tree, exclusions applied)
search() {
  local rx="$1"; shift; local args=() l
  _rx_args "$rx"
  if [ "$ENGINE" = "rg" ]; then
    while IFS= read -r l; do args+=("$l"); done < <(rg_args)
    rg "${args[@]}" "${RXA[@]}" -- "$@" 2> "$WORK/err"
  else
    while IFS= read -r l; do args+=("$l"); done < <(gr_args)
    grep "${args[@]}" "${RXA[@]}" -- "$@" 2> "$WORK/err"
  fi
  _finish $?
}
# search_raw REGEX PATH...  -> file:line:match   (no exclusions; for build dirs)
search_raw() {
  local rx="$1"; shift
  _rx_args "$rx"
  if [ "$ENGINE" = "rg" ]; then rg --no-heading --with-filename -n -o --hidden --no-ignore "${RXA[@]}" -- "$@" 2> "$WORK/err"
  else grep -rHnoEI "${RXA[@]}" -- "$@" 2> "$WORK/err"; fi
  _finish $?
}
# search_file REGEX FILE  -> line:match
search_file() {
  _rx_args "$1"
  if [ "$ENGINE" = "rg" ]; then rg --no-heading --no-filename -n -o "${RXA[@]}" -- "$2" 2> "$WORK/err"
  else grep -hnoE "${RXA[@]}" -- "$2" 2> "$WORK/err"; fi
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
# .env/.dev.vars files feed builds or local runtimes: treat as env files (bundled/secret-bearing).
is_env_file() { case "${1##*/}" in .env|.env.*|.dev.vars|.dev.vars.*) return 0;; esac; return 1; }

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
  :   # not installed: the built-in patterns cover the key types on their own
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
    # Where a built-in pattern already reported a key (same line, or same file
    # and commit), gitleaks adds nothing: drop its finding there.
    if (path, where) in seen_at:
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

FILE_SEEN="$WORK/files.keys"; : > "$FILE_SEEN"; SEEN_AT="$NL"; EXPO_AT="$NL"

# ---------- Expo app config extras ----------
# Values under `extra` in app.json / app.config.* are bundled into the mobile
# app. They are reported here, and the line is marked as seen, so the named
# and generic rules do not report the same value again.
is_expo_config() {
  case "${1##*/}" in app.json|app.config.js|app.config.ts|app.config.mjs|app.config.cjs) return 0;; esac
  return 1
}
# Placeholder words, as in the generic rule's value filter (YOUR_API_KEY_HERE…).
is_placeholder_word() {
  case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
    *example*|*placeholder*|*your*|*xxxx*|*changeme*|*dummy*|*sample*|*redacted*|*test*|*fake*|*todo*|*replace*|*insert*|*enter*|*secret*|*password*|*token*|*undefined*|*null*) return 0;;
  esac
  return 1
}
# An unclassified extra value still has to look like a value, as in the generic
# rule: a random key mixes letters and digits and is not a word-like identifier,
# a dotted reference or a path. (A classified key passed through classify_hit
# is not put through this, and no length or entropy bar is applied here: a
# short secret under an explicit extra key, e.g. "abc123", is still reported.)
expo_value_plausible() {
  local v="$1" snake_rx='^[a-z]+([_-][a-z0-9]+)+$' camel_rx='^[a-z]+([A-Z][a-z]+)+[0-9]*$' ref_rx='^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$' envname_rx='^[A-Z0-9_]+$'
  case "$v" in *[0-9]*) ;; *) return 1;; esac
  case "$v" in *[A-Za-z]*) ;; *) return 1;; esac
  case "$v" in */*.*) return 1;; esac
  is_identifier "$v" && return 1
  [[ $v =~ $camel_rx ]] && return 1
  [[ $v =~ $snake_rx ]] && return 1
  [[ $v =~ $ref_rx ]] && return 1
  if [[ $v =~ $envname_rx ]] && case "$v" in *_*) true;; *) false;; esac; then return 1; fi
  return 0
}
scan_expo_extra() {
  local f="$1" sev note ln key val name kl rejected
  [ -f "$f" ] || return 0
  is_expo_config "$f" || return 0
  is_doc "$f" && return 0
  f="${f#./}"
  while IFS="$TAB" read -r ln key val; do
    [ -n "$ln" ] || continue
    case "$val" in
      ""|'${'*|'$'*|*process.env*|*import.meta.env*|*Constants.expoConfig*|*extra.*) continue;;
    esac
    kl=$(printf '%s' "$key" | tr 'A-Z' 'a-z')
    case "$kl" in
      *publickey*|*public_key*|*pubkey*|*pub_key*|*publishable*|*clientid*|*client_id*) continue;;
    esac
    is_placeholder "$val" && continue
    is_placeholder_word "$val" && continue
    name=""; rejected=0
    if classify_hit "$val"; then name=" ($H_NAME)"
    elif [[ $val =~ $TOKEN_RX ]]; then rejected=1   # a known key format the secret checks rejected (e.g. a Supabase anon JWT): reported below only as LOW when the name is public by design
    elif ! expo_value_plausible "$val"; then continue; fi
    sev="HIGH"; note=" — expo app config extra values are bundled into the app; keep secrets on the server"
    # Public by design, as in the public-env-prefix check below, but matched
    # case-insensitively for camelCase extra keys. A private/secret/personal/
    # admin/service key of such a service is still a secret and stays HIGH.
    case "$kl" in
      *private*|*secret*|*personal*|*admin*|*management*|*serviceaccount*|*service_account*|*servicerole*|*service_role*) ;;
      *firebase*) sev="LOW"; note=" (Firebase web keys are public by design; restrict the key in Google Cloud)";;
      *anonkey*|*anon_key*|*supabase*anon*) sev="LOW"; note=" (Supabase anon keys are public by design; safe only if Row Level Security is on for every table)";;
      *sitekey*|*site_key*|*posthog*|*mapbox*|*maps*|*searchonly*|*search_only*|*searchkey*|*search_key*) sev="LOW"; note=" (meant to be public; check it is the public variant of the key)";;
    esac
    [ "$rejected" -eq 1 ] && [ "$sev" != "LOW" ] && continue
    if path_is_test "$f"; then sev="LOW"; note=" (test/example path)"
    elif ! is_env_file "$f" && is_ignored "$f"; then sev="LOW"; note=" ($IGNORED_NOTE)"; fi
    printf 'expo\t%s\t%s\n' "$f" "$ln" >> "$FILE_SEEN"; SEEN_AT="$SEEN_AT$f:$ln$NL"; EXPO_AT="$EXPO_AT$f:$ln$NL"
    emit "$sev" "public-env-prefix" "$f:$ln" "$key$name$note"
  done < <(awk '
    # block_end(s, start, depth): index of the } that closes the object opened
    # at start (or the carried depth), 0 if it continues on another line; sets
    # BD to the depth left at the end of the line.
    function block_end(s, start, d,   i, n, q, c) {
      q = ""
      for (i = start; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (q != "") {
          if (c == "\\") { i++; continue }
          if (c == q) q = ""
          continue
        }
        if (c == "\"" || c == "\047" || c == "\140") { q = c; continue }
        if (c == "{") d++
        else if (c == "}") { d--; if (d == 0) { BD = 0; return i } }
      }
      BD = d
      return 0
    }
    # pairs(seg): print every key: "value" pair whose key names a secret.
    function pairs(seg,   low, pos, rest, abs, raw, k, tail, i, j, b, v) {
      low = tolower(seg); pos = 1
      while (pos <= length(seg)) {
        rest = substr(low, pos)
        if (!match(rest, /["\047\140]?[a-z0-9_.-]*(key|secret|token|password|passwd|passphrase|credential|pwd|private)[a-z0-9_.-]*["\047\140]?[[:space:]]*:[[:space:]]*["\047\140]/)) break
        abs = pos + RSTART - 1
        raw = substr(seg, abs, RLENGTH)
        k = raw
        sub(/^[[:space:]]*["\047\140]?/, "", k)
        sub(/["\047\140]?[[:space:]]*:[[:space:]]*["\047\140]$/, "", k)
        tail = substr(seg, abs + RLENGTH)
        i = index(tail, "\""); j = index(tail, "\047"); b = index(tail, "\140")
        v = ""
        if (i > 0 && (j == 0 || i < j) && (b == 0 || i < b)) { v = substr(tail, 1, i - 1); pos = abs + RLENGTH + i }
        else if (j > 0 && (b == 0 || j < b)) { v = substr(tail, 1, j - 1); pos = abs + RLENGTH + j }
        else if (b > 0) { v = substr(tail, 1, b - 1); pos = abs + RLENGTH + b }
        else pos = abs + RLENGTH
        if (k != "" && v != "") print NR "\t" k "\t" v
      }
    }
    {
      line = $0
      start = 0
      if (in_extra == 0 && pending_extra == 0 && match(line, /(^|[^A-Za-z0-9_"\047])(extra|["\047]extra["\047])[[:space:]]*:/)) {
        off = RSTART + RLENGTH
        if (match(substr(line, off), /\{/)) { in_extra = 1; start = off + RSTART - 1; depth = 0 }
        else pending_extra = 1
      } else if (pending_extra == 1) {
        if (match(line, /\{/)) { in_extra = 1; start = RSTART; depth = 0; pending_extra = 0 }
        else if (line ~ /[^[:space:]]/) pending_extra = 0
      }
      if (in_extra == 1) {
        if (start == 0) start = 1
        e = block_end(line, start, depth)
        if (e > 0) { pairs(substr(line, start, e - start)); in_extra = 0; depth = 0 }
        else { pairs(substr(line, start)); depth = BD }
      }
    }
  ' "$f")
}

while IFS= read -r f; do
  [ -n "$f" ] || continue
  scan_expo_extra "$f"
done < <(find . \( -name node_modules -o -name .git \) -prune -o -type f \( -name 'app.json' -o -name 'app.config.js' -o -name 'app.config.ts' -o -name 'app.config.mjs' -o -name 'app.config.cjs' \) -print 2>/dev/null)

# ---------- 1. Secrets in current files ----------
grade_file() { # file -> sets $sev and $note
  if is_ignored "$1"; then sev="LOW"; note=" ($IGNORED_NOTE)"
  elif path_is_test "$1"; then sev="MEDIUM"; note=" (test/example path; confirm it is fake)"
  else sev="HIGH"; note=""; fi
}
if hits=$(search "$SCAN_RX" .); then
  prime_hits "$hits"
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    file="${hit%%:*}"; rest="${hit#*:}"; line="${rest%%:*}"
    classify_hit "${rest#*:}" || continue
    pk_sample_in_file "$file" "$line" && continue
    file="${file#./}"
    case "$SEEN_AT" in *"$NL$file:$line$NL"*) continue;; esac
    printf '%s\t%s\t%s\n' "$H_NAME" "$file" "$line" >> "$FILE_SEEN"; SEEN_AT="$SEEN_AT$file:$line$NL"
    grade_file "$file"
    emit "$sev" "secret-in-file" "$file:$line" "$(describe "$H_NAME" "$H_KIND" "$H_VAL")$note"
  done <<< "$hits"
else fail "secret-in-file" "search failed"; fi
# Keys with no fixed prefix. Only in shared code: in test files and gitignored
# folders an unprefixed value is almost always fake or someone else's.
skip_generic_path() {
  is_doc "$1" || path_is_test "$1" && return 0
  case "$1" in *.lock|*-lock.json|*.lock.json|*.min.js|*.map|*.svg) return 0;; esac
  return 1
}
if hits=$(search "$GEN_RX" .); then
  hits=$(printf '%s\n' "$hits" | grep -v '^$' | gen_filter files)
  prime_hits "$(printf '%s\n' "$hits" | cut -f1)"
  while IFS="$TAB" read -r file line strong label gname val; do
    [ -n "$file" ] || continue; file="${file#./}"
    skip_generic_path "$file" && continue
    is_ignored "$file" && continue
    case "$SEEN_AT" in *"$NL$file:$line$NL"*) continue;; esac   # a named key is already reported here
    [[ $val =~ $TOKEN_RX ]] && continue                          # a known format: its own pattern decides
    is_placeholder "$val" && continue
    printf '%s\t%s\t%s\n' "generic" "$file" "$line" >> "$FILE_SEEN"; SEEN_AT="$SEEN_AT$file:$line$NL"
    if [ "$strong" = 1 ]; then sev="HIGH"; else sev="MEDIUM"; fi
    emit "$sev" "secret-in-file" "$file:$line" "$label ($(mask "$val"))"
  done <<< "$hits"
else fail "secret-in-file" "search failed for keys with no fixed prefix"; fi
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
  LOG="$WORK/history.patch"; SEEN="$WORK/history.keys"; : > "$SEEN"
  # A key committed in a test or example file is still in history, so it is
  # reported, but as MEDIUM: those files usually hold fake keys on purpose.
  emit_history() { # file commit what
    if path_is_test "$1"; then
      emit "MEDIUM" "secret-in-git-history" "$1@${2:0:8}" "$3 — in history; test/example path, confirm it is fake"
    else
      emit "HIGH" "secret-in-git-history" "$1@${2:0:8}" "$3 — in history even if the file was deleted later"
    fi
  }
  # hist_map HITS: commit<TAB>file<TAB>match for the oldest added line holding each value.
  # A private-key header is printed for every commit that adds it, with its line
  # and the line after it (to check key data follows; never printed), and is
  # de-duplicated per file only after that check. So a real key added to a file
  # that once held a sample is still found.
  hist_map() {
    awk -v OFS='\t' '
      NR==FNR { i=index($0,":"); ln=substr($0,1,i-1); v=substr($0,i+1); if (ln in h) h[ln]=h[ln] SUBSEP v; else h[ln]=v; next }
      pend != "" { nx=$0; sub(/^[+ ]/, "", nx); gsub(/\t/, " ", nx); print pend, nx; pend="" }
      /^commit [0-9a-f]+$/ { c=$2; next }
      /^\+\+\+ b\// { f=substr($0,7); next }
      (FNR in h) && /^\+/ && !/^\+\+\+/ {
        n=split(h[FNR], vs, SUBSEP)
        for (k=1;k<=n;k++) { v=vs[k]; if (v ~ /^[^A-Za-z0-9_-]/) v=substr(v,2)
          if (v ~ /^-----BEGIN ([A-Z]+ )?PRIVATE KEY-----/) { cur=substr($0,2); gsub(/\t/, " ", cur); pend=c OFS f OFS vs[k] OFS cur; continue }
          key=(v ~ /-----BEGIN|service_account|PuTTY-User-Key/)? f SUBSEP v : v
          if (!(key in seen)) { seen[key]=1; print c, f, vs[k] } }
      }
      END { if (pend != "") print pend, "" }' "$1" "$LOG"
  }
  if git log --all -p --reverse --no-color --no-ext-diff --format='commit %H' > "$LOG" 2>/dev/null; then
    if search_file "$SCAN_RX" "$LOG" > "$WORK/hits"; then
      [ -s "$WORK/hits" ] && hist_map "$WORK/hits" > "$WORK/hist"
      PK_SEEN=""
      [ -f "$WORK/hist" ] && while IFS="$TAB" read -r c f val cur nx; do
        [ -n "$val" ] || continue
        classify_hit "$val" || continue
        if [ "$H_NAME" = "Private key" ]; then
          pem_body_of_line "$cur" "$nx"; pem_body_ok "$PEM_BODY" || continue
          case "$PK_SEEN" in *"|$f|$H_VAL|"*) continue;; esac
          PK_SEEN="$PK_SEEN|$f|$H_VAL|"
        fi
        printf '%s\t%s\t%s\n' "$H_NAME" "$f" "$c" >> "$SEEN"
        emit_history "$f" "$c" "$(describe "$H_NAME" "$H_KIND" "$H_VAL")"
      done < "$WORK/hist"
    else fail "secret-in-git-history" "search failed"; fi
    # Keys with no fixed prefix, as in the files check: shared code only.
    if search_file "$GEN_RX" "$LOG" > "$WORK/hits"; then
      rm -f "$WORK/hist"
      [ -s "$WORK/hits" ] && hist_map "$WORK/hits" | gen_filter hist > "$WORK/hist"
      [ -f "$WORK/hist" ] && while IFS="$TAB" read -r f c strong label gname val; do
        [ -n "$f" ] || continue
        skip_generic_path "$f" && continue
        grep -qF "$TAB$f$TAB$c" "$SEEN" && continue
        [[ $val =~ $TOKEN_RX ]] && continue
        is_placeholder "$val" && continue
        printf '%s\t%s\t%s\n' "generic" "$f" "$c" >> "$SEEN"
        if [ "$strong" = 1 ]; then emit "HIGH" "secret-in-git-history" "$f@${c:0:8}" "$label ($(mask "$val")) — in history even if the file was deleted later"
        else emit "MEDIUM" "secret-in-git-history" "$f@${c:0:8}" "$label ($(mask "$val")) — in history"; fi
      done < "$WORK/hist"
    else fail "secret-in-git-history" "search failed for keys with no fixed prefix"; fi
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

  # .env/.dev.vars files tracked by git now, or added at any point in history
  ENV_RX='(^|/)(\.env(\..*)?|\.dev\.vars(\..*)?)$'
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

  # Terraform state files tracked by git now, or added at any point in history.
  # State is plain JSON holding resolved resource attributes, including
  # provider credentials and resource secrets, so a committed state file
  # exposes them even when no known key pattern matches a value in it.
  TFSTATE_RX='(^|/)[^/]*\.tfstate(\.backup)?$'
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    path_is_test "$f" && continue
    emit "HIGH" "tfstate-in-git" "$f" "Terraform state file is tracked by git"
  done < <(git ls-files 2>/dev/null | grep -E "$TFSTATE_RX")
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    path_is_test "$f" && continue
    git ls-files --error-unmatch -- "$f" >/dev/null 2>&1 && continue
    emit "HIGH" "tfstate-in-git-history" "$f" "Terraform state file was committed in the past (deleted, but still in history)"
  done < <(git log --all --diff-filter=A --name-only --format= 2>/dev/null | grep -E "$TFSTATE_RX" | sort -u)

  # Ask git itself whether .env/.dev.vars would be ignored (covers global excludes).
  if ! git check-ignore -q --no-index -- .env 2>/dev/null; then
    emit "MEDIUM" "gitignore" ".gitignore" ".env is not ignored by git; the next 'git add .' would commit it"
  fi
  if [ -f .dev.vars ] || git ls-files --error-unmatch -- .dev.vars >/dev/null 2>&1 || git log --all --diff-filter=A --name-only --format= 2>/dev/null | grep -qE '(^|/)\.dev\.vars(\..*)?$'; then
    if ! git check-ignore -q --no-index -- .dev.vars 2>/dev/null; then
      emit "MEDIUM" "gitignore" ".gitignore" ".dev.vars is not ignored by git; the next 'git add .' would commit it"
    fi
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
    case "$EXPO_AT" in *"$NL$file:$line$NL"*) continue;; esac   # already reported as an Expo extra value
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
  if hits=$(search_raw "$SCAN_RX" "${OTHER_BUILD_DIRS[@]}"); then
    prime_hits "$hits"
    while IFS= read -r hit; do
      [ -z "$hit" ] && continue
      file="${hit%%:*}"; rest="${hit#*:}"; line="${rest%%:*}"
      classify_hit "${rest#*:}" || continue
      pk_sample_in_file "$file" "$line" && continue
      file="${file#./}"
      if is_ignored "$file"; then sev="LOW"; note=" (build output, not website files; $IGNORED_NOTE)"
      elif path_is_test "$file"; then sev="MEDIUM"; note=" (test/example path; confirm it is fake)"
      else sev="HIGH"; note=" (build output, not website files)"; fi
      emit "$sev" "secret-in-file" "$file:$line" "$(describe "$H_NAME" "$H_KIND" "$H_VAL")$note"
    done <<< "$hits"
  else fail "secret-in-file" "search failed in build folders"; fi
fi
if [ ${#BUILD_DIRS[@]} -gt 0 ]; then
  if hits=$(search_raw "$SCAN_RX" "${BUILD_DIRS[@]}"); then
    while IFS= read -r hit; do
      [ -z "$hit" ] && continue
      file="${hit%%:*}"; rest="${hit#*:}"
      classify_hit "${rest#*:}" || continue
      pk_sample_in_file "$file" "${rest%%:*}" && continue
      emit "HIGH" "secret-in-build-output" "${file#./}" "$(describe "$H_NAME" "$H_KIND" "$H_VAL") — shipped in built assets"
    done <<< "$hits"
  else fail "secret-in-build-output" "search failed"; fi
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
    # Only warn about .dev.vars when one is actually in the copied folder.
    if [ -n "$(find "$dir" \( -name node_modules -o -name .git \) -prune -o -type f -name '.dev.vars*' -print 2>/dev/null | head -n 1)" ] \
       && { [ ! -f "$dir/.dockerignore" ] || ! grep -qE '\.dev\.vars' "$dir/.dockerignore"; }; then
      emit "$dsev_copy" "docker-copies-env" "$df" "copies the whole folder without .dev.vars in .dockerignore — env files get baked into the image$dnote"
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
# One search for all four names; each match line is then counted per name.
# (A function, not an inline loop: bash 3.2 cannot parse "case" inside <(...).)
sprawl_files() { local hit; while IFS= read -r hit; do case "${hit#*:*:}" in *"$1"*) echo "${hit%%:*}";; esac; done <<< "$sprawl"; }
if sprawl=$(search "(^|[^A-Za-z0-9_])(ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY)([^A-Za-z0-9_]|$)" .); then
  prime_hits "$sprawl"
  for v in ANTHROPIC_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY; do
    n=0
    while IFS= read -r f; do
      [ -z "$f" ] && continue; f="${f#./}"
      is_doc "$f" || path_is_test "$f" || is_ignored "$f" || n=$((n+1))
    done < <(sprawl_files "$v" | sort -u)
    [ "$n" -ge 4 ] && emit "LOW" "key-sprawl" "$n files" "$v referenced in $n files — consider one key per service so a leak has a smaller blast radius"
  done
else fail "key-sprawl" "search failed"; fi

# ---------- 8. Kubernetes Secret manifests ----------
# A kind: Secret manifest stores values base64-encoded under data: or stringData,
# so key patterns cannot see them. Only .yaml/.yml files are considered (never
# documentation), and each YAML document is judged on its own: a document is
# reported only when its kind value is exactly "Secret" (so SecretStore and
# similar kinds do not match) and it holds a real, non-empty, non-template
# data/stringData value. Items of a kind: List are judged per item. Helm/
# go-template values such as
# {{ .Values.apiKey | b64enc }}, empty blocks (data:, data: {}) and values in
# other documents sharing the file (e.g. a ConfigMap) are not findings.
# HIGH in source, LOW in test or gitignored paths, like the other checks.
# k8s_secret_kind_lines FILE prints the kind: line number of every qualifying
# Secret document in FILE, one per line. Portable awk (POSIX, mawk-safe): no
# intervals, no lookarounds; CRLF is stripped so Windows files parse too.
k8s_secret_kind_lines() {
  LC_ALL=C awk '
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function strip_cr(s) { if (length(s) > 0 && substr(s, length(s), 1) == "\r") s = substr(s, 1, length(s) - 1); return s }
function indent_of(s,    i, c) { for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); if (c != " " && c != "\t") return i - 1 } return length(s) }
function strip_comment(s,    i, c, sq, dq) {
  sq = 0; dq = 0
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "\047" && !dq) sq = !sq
    else if (c == "\"" && !sq) dq = !dq
    else if (c == "#" && !sq && !dq && i > 1 && (substr(s, i - 1, 1) == " " || substr(s, i - 1, 1) == "\t")) return substr(s, 1, i - 1)
  }
  return s
}
function unquote(s,    a, b) {
  if (length(s) >= 2) { a = substr(s, 1, 1); b = substr(s, length(s), 1); if ((a == "\"" && b == "\"") || (a == "\047" && b == "\047")) return substr(s, 2, length(s) - 2) }
  return s
}
function plain_value(s,    t) {
  t = trim(strip_comment(s))
  while (substr(t, 1, 1) == "&" || substr(t, 1, 1) == "!") sub(/^[^ \t]+[ \t]*/, "", t)
  t = trim(unquote(t))
  while (substr(t, 1, 1) == "&" || substr(t, 1, 1) == "!") sub(/^[^ \t]+[ \t]*/, "", t)
  return trim(unquote(t))
}
function is_template(s) { return (index(s, "{{") > 0 || index(s, "{%") > 0 || index(s, "<%") > 0 || index(s, "${") > 0 || index(s, "$(") > 0) }
function is_block_scalar(s,    t, i, c) {
  t = trim(strip_comment(s))
  while (substr(t, 1, 1) == "&" || substr(t, 1, 1) == "!") sub(/^[^ \t]+[ \t]*/, "", t)
  if (t == "") return 0
  c = substr(t, 1, 1); if (c != "|" && c != ">") return 0
  if (length(t) > 3) return 0
  for (i = 2; i <= length(t); i++) { c = substr(t, i, 1); if (c != "+" && c != "-" && (c < "0" || c > "9")) return 0 }
  return 1
}
function parse_map(s,    i, c, n) {
  PK_OK = 0; PK_KEY = ""; PK_VAL = ""
  n = length(s)
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "#" && i > 1 && (substr(s, i - 1, 1) == " " || substr(s, i - 1, 1) == "\t")) return
    if (c == ":" && (i == n || substr(s, i + 1, 1) == " " || substr(s, i + 1, 1) == "\t")) { PK_KEY = substr(s, 1, i - 1); PK_VAL = substr(s, i + 1); PK_OK = 1; return }
  }
}
function value_is_real(v,    t, u, low, inner, i, c, depth, sq, dq, start, entry, is_map, is_flow) {
  t = trim(strip_comment(v))
  if (t == "") return 0
  # Anchors and tags (&name, !!map) are not the value; an alias (*name) is a
  # reference we cannot resolve, so it is not reported as a secret.
  while (substr(t, 1, 1) == "&" || substr(t, 1, 1) == "!") sub(/^[^ \t]+[ \t]*/, "", t)
  if (substr(t, 1, 1) == "*") return 0
  u = trim(unquote(t))
  # A bare bracket is the start or end of a multi-line flow collection, whose
  # entries are judged on their own lines; it is never a value itself.
  if (u == "" || u == "{}" || u == "{ }" || u == "{  }" || u == "[]" || u == "{" || u == "[" || u == "}" || u == "]" || u == "null" || u == "Null" || u == "NULL" || u == "~") return 0
  if (u ~ /^\$[A-Za-z_][A-Za-z0-9_]*$/ || u ~ /^%[A-Za-z_][A-Za-z0-9_]*%$/) return 0
  if (substr(u, 1, 1) == "<" && substr(u, length(u), 1) == ">") return 0
  low = tolower(u)
  # Obvious placeholders, repeated-character fillers and dotted references
  # (.Values.x, env.X) are not values either.
  if (low ~ /(^|[-_])(changeme|change[-_]me|placeholder|example|sample|dummy|fake|redacted|replace[-_]me|test)([-_]|$)/) return 0
  if (low ~ /^(insert|enter|replace)[-_]/) return 0
  if ((low ~ /^your[-_]/) && (low ~ /[-_]here$/)) return 0
  if (low ~ /^x+$/ || low ~ /^\*+$/ || low ~ /^\.+$/ ) return 0
  if (u ~ /^\.[A-Za-z_]/) return 0
  if (low ~ /^(values|value|env|settings|config|secrets?)\./) return 0
  is_flow = (substr(u, 1, 1) == "{" && substr(u, length(u), 1) == "}" && substr(u, 1, 2) != "{{" && substr(u, 1, 2) != "{%") || (substr(u, 1, 1) == "[" && substr(u, length(u), 1) == "]")
  if (!is_flow && is_template(t)) return 0
  if (is_flow) {
    is_map = (substr(u, 1, 1) == "{")
    inner = substr(u, 2, length(u) - 2)
    if (trim(inner) == "") return 0
    depth = 0; sq = 0; dq = 0; start = 1
    for (i = 1; i <= length(inner); i++) {
      c = substr(inner, i, 1)
      if (c == "\047" && !dq) sq = !sq
      else if (c == "\"" && !sq) dq = !dq
      else if (!sq && !dq) {
        if (c == "{" || c == "[") depth++
        else if (c == "}" || c == "]") { if (depth > 0) depth-- }
        else if (c == "," && depth == 0) {
          entry = substr(inner, start, i - start); start = i + 1
          if (is_map) { parse_map(entry); if (PK_OK) { if (value_is_real(PK_VAL)) return 1 } else if (value_is_real(entry)) return 1 }
          else if (value_is_real(entry)) return 1
        }
      }
    }
    entry = substr(inner, start)
    if (is_map) { parse_map(entry); if (PK_OK) { if (value_is_real(PK_VAL)) return 1 } else if (value_is_real(entry)) return 1 }
    else if (value_is_real(entry)) return 1
    return 0
  }
  return 1
}
function flow_entry_top(entry,    k, v, vk) {
  parse_map(entry)
  if (!PK_OK) return
  k = unquote(trim(PK_KEY)); v = PK_VAL
  if (k == "kind") {
    if (kind_seen && !flow_data_seen) flush_doc()
    kind_seen = 1
    vk = plain_value(v)
    if (vk == "Secret") { is_secret = 1; kind_line = NR } else is_secret = 0
    return
  }
  if ((k == "data" || k == "stringData") && value_is_real(v)) { has_real = 1; flow_data_seen = 1 }
}
function handle_flow_map(s,    t, inner, i, c, depth, sq, dq, start) {
  t = trim(strip_comment(s))
  if (length(t) < 2 || substr(t, 1, 1) != "{" || substr(t, length(t), 1) != "}") return
  inner = substr(t, 2, length(t) - 2)
  if (trim(inner) == "") return
  flow_data_seen = 0
  depth = 0; sq = 0; dq = 0; start = 1
  for (i = 1; i <= length(inner); i++) {
    c = substr(inner, i, 1)
    if (c == "\047" && !dq) sq = !sq
    else if (c == "\"" && !sq) dq = !dq
    else if (!sq && !dq) {
      if (c == "{" || c == "[") depth++
      else if (c == "}" || c == "]") { if (depth > 0) depth-- }
      else if (c == "," && depth == 0) { flow_entry_top(substr(inner, start, i - start)); start = i + 1 }
    }
  }
  flow_entry_top(substr(inner, start))
}
function flush_doc() { if (is_secret && has_real) print kind_line; is_secret = 0; kind_seen = 0; kind_line = 0; kind_ind = -1; has_real = 0; in_data = 0; data_indent = -1; in_scalar = 0; scalar_indent = -1; item_ind = -1; item_dash_ind = -1; item_kind_seen = 0; flow_data_seen = 0 }
function handle(line,    ind, content, eff, eff_ind, was_dash, i, v, k) {
  ind = indent_of(line)
  if (ind >= length(line)) return
  if (in_scalar) {
    if (ind > scalar_indent) { if (value_is_real(substr(line, ind + 1))) has_real = 1; return }
    in_scalar = 0
  }
  content = substr(line, ind + 1)
  if (substr(content, 1, 1) == "#") return
  if (substr(content, 1, 2) == "{{" || substr(content, 1, 2) == "{%") return
  eff = content; eff_ind = ind; was_dash = 0
  if (substr(eff, 1, 1) == "-" && (length(eff) == 1 || substr(eff, 2, 1) == " " || substr(eff, 2, 1) == "\t")) {
    was_dash = 1; i = 2; while (i <= length(eff) && (substr(eff, i, 1) == " " || substr(eff, i, 1) == "\t")) i++
    eff_ind = ind + i - 1; eff = substr(eff, i)
    if (eff == "") return
  }
  if (in_data) {
    if (eff_ind > data_indent) {
      parse_map(eff)
      if (PK_OK) {
        v = PK_VAL
        if (is_block_scalar(v)) { in_scalar = 1; scalar_indent = eff_ind }
        else if (value_is_real(v)) has_real = 1
      } else if (value_is_real(eff)) has_real = 1
      return
    }
    in_data = 0
  }
  # Track the current list item: sibling keys align with item_ind, so a kind:
  # or data: after a "- apiVersion:" line still belonging to that item (as in
  # a kind: List manifest) is top-level for the item. A dash at the same
  # indent as the previous item starts a new item and closes the old one.
  if (was_dash) {
    if (item_dash_ind == ind && (item_kind_seen || has_real)) flush_doc()
    else if (item_dash_ind != ind) item_kind_seen = 0
    item_ind = eff_ind; item_dash_ind = ind
  } else if (eff_ind == 0) { item_ind = -1; item_dash_ind = -1; item_kind_seen = 0 }
  if ((eff_ind == 0 || was_dash || eff_ind == item_ind) && substr(trim(strip_comment(eff)), 1, 1) == "{") { handle_flow_map(eff); return }
  parse_map(eff)
  if (!PK_OK) return
  k = unquote(trim(PK_KEY))
  if (k == "kind") {
    if (eff_ind == 0 || was_dash) {
      if (kind_seen) flush_doc()
      kind_seen = 1; is_secret = 0; item_kind_seen = (was_dash ? 1 : 0)
      v = plain_value(PK_VAL)
      if (v == "Secret") { is_secret = 1; kind_line = NR; kind_ind = eff_ind }
    } else if (eff_ind == item_ind) {
      # Sibling kind: in the current list item. The dash that started the
      # item already closed the previous item, so keep any data: seen
      # earlier in this item (data: before kind:).
      kind_seen = 1; is_secret = 0; item_kind_seen = 1
      v = plain_value(PK_VAL)
      if (v == "Secret") { is_secret = 1; kind_line = NR; kind_ind = eff_ind }
    }
    return
  }
  if (k == "data" || k == "stringData") {
    # data: is a top-level field of the Secret document (or list item): not a
    # nested key such as metadata.annotations.data.
    if (is_secret) { if (kind_ind >= 0 && eff_ind != kind_ind) return }
    else if (eff_ind != 0 && eff_ind != item_ind) return
    in_data = 1; data_indent = eff_ind
    v = PK_VAL
    if (is_block_scalar(v)) { in_scalar = 1; scalar_indent = eff_ind }
    else if (value_is_real(v)) has_real = 1
    return
  }
}
BEGIN { flush_doc() }
{
  line = strip_cr($0)
  if (NR == 1 && substr(line, 1, 3) == "\357\273\277") line = substr(line, 4)
  sep = substr(line, 1, 3)
  if ((sep == "---" || sep == "...") && (length(line) == 3 || substr(line, 4, 1) == " " || substr(line, 4, 1) == "\t")) {
    flush_doc()
    rest = trim(substr(line, 4))
    if (rest != "") handle(rest)
    next
  }
  handle(line)
}
END { flush_doc() }
' "$1"
}
K8S_SECRETS_RX='["'\'']?kind["'\'']?[[:space:]]*:[[:space:]]*([&!][^[:space:]]+[[:space:]]+)?["'\'']?Secret["'\'']?([^A-Za-z0-9_-]|$)'
if hits=$(search "$K8S_SECRETS_RX" .); then
  prime_hits "$hits"
  k8s_files=$(printf '%s\n' "$hits" | cut -d: -f1 | sed 's#^\./##' | sort -u)
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    file="${file#./}"
    # Only YAML manifests; documentation (.md/.txt/...) is never a manifest.
    k8s_lower=$(printf '%s' "$file" | tr 'A-Z' 'a-z')
    case "$k8s_lower" in *.yaml|*.yml) ;; *) continue;; esac
    is_doc "$file" && continue
    [ -f "$file" ] || continue
    if ! k8s_lines=$(k8s_secret_kind_lines "$file" 2>/dev/null); then
      fail "secret-in-k8s" "could not parse $file as YAML documents"; continue
    fi
    [ -n "$k8s_lines" ] || continue
    if is_ignored "$file"; then sev="LOW"; note=" ($IGNORED_NOTE)"
    elif path_is_test "$file"; then sev="LOW"; note=" (test/example path; confirm it is fake)"
    else sev="HIGH"; note=""; fi
    while IFS= read -r k8s_line; do
      [ -n "$k8s_line" ] || continue
      emit "$sev" "secret-in-k8s" "$file:$k8s_line" "Kubernetes Secret manifest with non-empty data: or stringData:$note"
    done <<< "$k8s_lines"
  done <<< "$k8s_files"
else fail "secret-in-k8s" "search failed"; fi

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
