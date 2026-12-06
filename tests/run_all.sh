#!/usr/bin/env bash
# Run every test in this repo, in every setup this machine can run.
#
# Usage: bash tests/run_all.sh
#
# This and tests/run_linux.sh (the same run, on Ubuntu in Docker) are how
# changes are tested; there is no hosted CI. Works on any machine with
# bash 3.2+. It runs:
#   1. tests/run_tests.sh for each combination of
#        bash:      /bin/bash (3.2 on macOS) and the bash on PATH, if different
#        engine:    grep, and ripgrep if installed
#        gitleaks:  installed (if it is) and hidden from PATH
#   2. shellcheck -S error (if shellcheck is installed)
#   3. a scan of this repo itself, which must report no findings
#
# Optional tools widen the matrix (macOS: brew install ripgrep gitleaks shellcheck).
# Nothing is installed or changed; fixture repos are built in a temp folder.
# Exit: 0 if everything that ran passed, 1 otherwise.

set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCAN="$ROOT/api-key-leak-check/scripts/scan_code.sh"
TESTS="$ROOT/tests/run_tests.sh"
LOGS=$(mktemp -d "${TMPDIR:-/tmp}/leakcheck-all.XXXXXX") || { echo "cannot create a temp folder"; exit 1; }

FAILED=0
SUMMARY=""
add_row() { SUMMARY="$SUMMARY$1
"; }

ver() { "$@" 2>&1 | head -1; }

# --- What this machine has -------------------------------------------------
echo "API Key Leak Check: full test run"
echo "repo:      $ROOT ($(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null) @ $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null))"
os="$(uname -sr)"; command -v sw_vers >/dev/null 2>&1 && os="macOS $(sw_vers -productVersion) ($(uname -m))"
echo "system:    $os"
echo "grep:      $(ver grep --version)"
echo "ripgrep:   $(command -v rg >/dev/null 2>&1 && ver rg --version || echo 'not installed')"
echo "gitleaks:  $(command -v gitleaks >/dev/null 2>&1 && ver gitleaks version || echo 'not installed')"
echo "python3:   $(command -v python3 >/dev/null 2>&1 && ver python3 --version || echo 'not installed (needed only with gitleaks)')"
echo "git:       $(ver git --version)"
echo "logs:      $LOGS"
echo

# bash versions to test the scanner with: /bin/bash (macOS 3.2) and the one on PATH.
BASHES=()
seen=""
for b in /bin/bash "$(command -v bash 2>/dev/null)"; do
  [ -n "$b" ] && [ -x "$b" ] || continue
  v=$("$b" -c 'echo "$BASH_VERSION"' 2>/dev/null) || continue
  case " $seen " in *" $v "*) continue;; esac
  seen="$seen $v"; BASHES+=("$b")
done

ENGINES=(grep)
command -v rg >/dev/null 2>&1 && ENGINES+=(rg)

GL_MODES=(no)
command -v gitleaks >/dev/null 2>&1 && GL_MODES=(yes no)

# PATH with gitleaks hidden: each PATH folder holding gitleaks is replaced by a
# folder of links to everything else in it (so ripgrep in the same folder stays).
NOGL_PATH=""
make_nogl_path() {
  local d f n=0 out="" old_ifs="$IFS"
  IFS=:
  for d in $PATH; do
    IFS="$old_ifs"
    if [ -n "$d" ] && { [ -e "$d/gitleaks" ] || [ -e "$d/gitleaks.exe" ]; }; then
      n=$((n+1)); mkdir -p "$LOGS/nogl.$n"
      for f in "$d"/*; do
        case "${f##*/}" in gitleaks|gitleaks.exe) continue;; esac
        ln -s "$f" "$LOGS/nogl.$n/" 2>/dev/null
      done
      d="$LOGS/nogl.$n"
    fi
    out="${out:+$out:}$d"
    IFS=:
  done
  IFS="$old_ifs"
  NOGL_PATH="$out"
}
make_nogl_path

# --- 1. Regression tests in every setup --------------------------------------
echo "1. Regression tests"
run=0
for b in "${BASHES[@]}"; do
  bv=$("$b" -c 'echo "${BASH_VERSION%%(*}"')
  for e in "${ENGINES[@]}"; do
    for g in "${GL_MODES[@]}"; do
      run=$((run+1))
      log="$LOGS/tests-$run-bash$bv-$e-gitleaks-$g.log"
      label=$(printf 'bash %-8s %-4s gitleaks=%-3s' "$bv" "$e" "$g")
      printf '   %s ... ' "$label"
      p="$PATH"; [ "$g" = "no" ] && p="$NOGL_PATH"
      start=$SECONDS
      # The harness runs under the same bash as the scanner, as a Mac user's would.
      PATH="$p" LEAKCHECK_ENGINE="$e" BASH_BIN="$b" "$b" "$TESTS" > "$log" 2>&1
      rc=$?
      secs=$((SECONDS - start))
      line=$(grep -E '^passed: [0-9]+ +failed: [0-9]+' "$log" | tail -1)
      pass=$(echo "$line" | sed -E 's/^passed: ([0-9]+).*/\1/')
      fail=$(echo "$line" | sed -E 's/.*failed: ([0-9]+).*/\1/')
      if [ $rc -eq 0 ] && [ -n "$line" ] && [ "$fail" = "0" ]; then
        echo "ok ($pass passed, ${secs}s)"
        add_row "PASS  $label  $pass passed"
      else
        FAILED=$((FAILED+1))
        echo "FAILED (${fail:-?} failed, exit $rc, ${secs}s)"
        grep -E '^  FAIL' "$log" | head -10 | sed 's/^/        /'
        add_row "FAIL  $label  ${fail:-?} failed, ${pass:-?} passed; see $log"
      fi
    done
  done
done
echo

# --- 2. shellcheck ------------------------------------------------------------
echo "2. shellcheck"
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S error "$SCAN" "$TESTS" "$ROOT/tests/run_all.sh" "$ROOT/tests/run_linux.sh" > "$LOGS/shellcheck.log" 2>&1; then
    echo "   ok"; add_row "PASS  shellcheck -S error"
  else
    FAILED=$((FAILED+1)); echo "   FAILED"; sed 's/^/        /' "$LOGS/shellcheck.log" | head -20
    add_row "FAIL  shellcheck -S error; see $LOGS/shellcheck.log"
  fi
else
  echo "   skipped: shellcheck not installed"; add_row "SKIP  shellcheck (not installed)"
fi
echo

# --- 3. The repo scans itself clean ----------------------------------------
echo "3. Scan of this repo"
for b in "${BASHES[@]}"; do
  bv=$("$b" -c 'echo "${BASH_VERSION%%(*}"')
  "$b" "$SCAN" "$ROOT" > "$LOGS/self-scan-bash$bv.log" 2>&1; rc=$?
  sum=$(grep '^SUMMARY' "$LOGS/self-scan-bash$bv.log" | sed -E 's/ \| repo=[^|]*//')
  if [ $rc -eq 0 ]; then
    echo "   bash $bv: ok (no findings)"; add_row "PASS  self-scan, bash $bv"
  else
    FAILED=$((FAILED+1)); echo "   bash $bv: FAILED (exit $rc)"
    grep -E '^(HIGH|MEDIUM|LOW|ERROR) ' "$LOGS/self-scan-bash$bv.log" | head -10 | sed 's/^/        /'
    echo "        ${sum:-no SUMMARY line}"
    add_row "FAIL  self-scan, bash $bv (exit $rc); see $LOGS/self-scan-bash$bv.log"
  fi
done
echo

# --- Summary ---------------------------------------------------------------------
echo "Summary"
printf '%s' "$SUMMARY" | sed 's/^/   /'
missing=""
command -v rg >/dev/null 2>&1 || missing="$missing ripgrep"
command -v gitleaks >/dev/null 2>&1 || missing="$missing gitleaks"
command -v shellcheck >/dev/null 2>&1 || missing="$missing shellcheck"
if [ -n "$missing" ]; then
  echo
  echo "   Not covered on this machine (not installed):$missing"
  command -v brew >/dev/null 2>&1 && echo "   To cover them: brew install$missing"
fi
echo
if [ $FAILED -eq 0 ]; then
  echo "ALL PASSED"
  exit 0
fi
echo "FAILED: $FAILED check(s). Logs: $LOGS"
exit 1
