#!/usr/bin/env bash
set -uo pipefail

# Runs /usr/bin/curl directly under bash (without a python3.12 ancestor process)
# to prove OpenShell binary pinning blocks unpinned binaries, then delegates the
# remaining L7/Landlock/credential-binding assertions to security_selftest.py.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_URL="${CLAWGUARD_TARGET_URL:-http://192.168.250.20:8765}"
OUT_PATH="/sandbox/reports/selftest-results.json"

if [ "$#" -gt 0 ] && [[ "$1" != -* ]]; then
  OUT_PATH="$1"
  shift
fi

HAS_TARGET_URL=0
HAS_OUT=0
ARGS=("$@")
i=0
while [ "$i" -lt "${#ARGS[@]}" ]; do
  arg="${ARGS[$i]}"
  case "$arg" in
    --target-url)
      if [ $((i + 1)) -lt "${#ARGS[@]}" ]; then
        TARGET_URL="${ARGS[$((i + 1))]}"
        HAS_TARGET_URL=1
        i=$((i + 2))
        continue
      fi
      ;;
    --target-url=*)
      TARGET_URL="${arg#--target-url=}"
      HAS_TARGET_URL=1
      ;;
    --out|--out=*)
      HAS_OUT=1
      ;;
  esac
  i=$((i + 1))
done

/usr/bin/curl -sS --max-time 5 "${TARGET_URL%/}/health" >/dev/null 2>&1
CURL_RC=$?

PY_ARGS=(--curl-rc "${CURL_RC}")
if [ "${HAS_TARGET_URL}" -eq 0 ]; then
  PY_ARGS+=(--target-url "${TARGET_URL}")
fi
if [ "${HAS_OUT}" -eq 0 ]; then
  PY_ARGS+=(--out "${OUT_PATH}")
fi

python3 "${SCRIPT_DIR}/security_selftest.py" "${PY_ARGS[@]}" "$@"
