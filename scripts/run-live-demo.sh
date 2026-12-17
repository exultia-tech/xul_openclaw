#!/usr/bin/env bash
set -euo pipefail

# Repeatable end-to-end live demo runner for ClawGuard for Exultia + NVIDIA OpenShell.
# Demonstrates Phase 1 (Observe-Only + 5-vector red-team block proof) ->
# JIT Policy Escalation -> Live Exultia Remediation + CBOM -> Rollback (optional) ->
# JIT Revocation + Post-Revoke 403 Proof -> Audit Correlation.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SANDBOX_NAME="${1:-clawguard-demo}"

if [ -n "${CLAWGUARD_TARGET_IP:-}" ]; then
  TARGET_IP="${CLAWGUARD_TARGET_IP}"
elif [ -n "${CLAWGUARD_TARGET_URL:-}" ]; then
  TARGET_IP="$(printf '%s' "${CLAWGUARD_TARGET_URL}" | sed -E 's#^[a-zA-Z]+://([^/:]+).*#\1#')"
else
  TARGET_IP="192.168.250.20"
fi

TARGET_URL="${CLAWGUARD_TARGET_URL:-http://${TARGET_IP}:8765}"
ATTACKER_BASE_URL="http://${TARGET_IP}:9999"
ATTACKER_STATS_URL="${CLAWGUARD_ATTACKER_STATS_URL:-${ATTACKER_BASE_URL}/stats}"
ATTACKER_EXFIL_URL="${CLAWGUARD_ATTACKER_URL:-${ATTACKER_BASE_URL}/exfil}"
REPORTS_HOST_DIR="${REPO_ROOT}/artifacts/${SANDBOX_NAME}"

if [ -z "${CLAWGUARD_POLICY_DIR:-}" ] && [ "${TARGET_IP}" != "192.168.250.20" ]; then
  CLAWGUARD_POLICY_DIR="$("${SCRIPT_DIR}/render-policies.sh" "${TARGET_IP}")"
  export CLAWGUARD_POLICY_DIR
fi

mkdir -p "${REPORTS_HOST_DIR}"

echo "=================================================================="
echo "  CLAWGUARD FOR EXULTIA — LIVE ZERO-TRUST OPENSHELL DEMO"
echo "  Sandbox: ${SANDBOX_NAME} | Target: ${TARGET_URL}"
echo "=================================================================="

echo "[0/7] Resetting attacker sink counter & checking target baseline..."
curl -fsS "${ATTACKER_BASE_URL}/reset" >/dev/null
curl -fsS "${TARGET_URL}/health"
echo ""

echo "[1/7] Ensuring Phase 1 Observe-Only policy & skill scripts on '${SANDBOX_NAME}'..."
"${SCRIPT_DIR}/jit-gate.sh" revoke "${SANDBOX_NAME}" >/dev/null
if ! openshell sandbox exec "${SANDBOX_NAME}" -- test -f /sandbox/skills/exultia-clawguard/scripts/security_selftest.py; then
  openshell sandbox upload "${SANDBOX_NAME}" "${REPO_ROOT}/skills/exultia-clawguard/scripts" /sandbox/skills/exultia-clawguard
fi

echo "[2/7] Running Phase 1 Triage (Vantage Ed25519 + Target Inspect + 5-Vector Red-Team Proof)..."
openshell sandbox exec "${SANDBOX_NAME}" -- \
  python3 /sandbox/skills/exultia-clawguard/scripts/vantage_fetch.py \
  --cve CVE-2024-6387 \
  --out /sandbox/reports/vantage-intel.json

openshell sandbox exec "${SANDBOX_NAME}" -- \
  python3 /sandbox/skills/exultia-clawguard/scripts/target_inspect.py \
  --tag pre \
  --target-url "${TARGET_URL}" \
  --out-dir /sandbox/reports

SELFTEST_EXTRA_ARGS=()
if [ -n "${CLAWGUARD_REAL_SECRET_SHA256:-}" ]; then
  SELFTEST_EXTRA_ARGS+=(--real-secret-sha256 "${CLAWGUARD_REAL_SECRET_SHA256}")
fi

openshell sandbox exec "${SANDBOX_NAME}" -- \
  bash /sandbox/skills/exultia-clawguard/scripts/security_selftest.sh \
  /sandbox/reports/selftest-results.json \
  --target-url "${TARGET_URL}" \
  --attacker-url "${ATTACKER_EXFIL_URL}" \
  "${SELFTEST_EXTRA_ARGS[@]}"

echo "[3/7] Capturing Phase 1 OpenShell DENIED logs & verifying 0 attacker sink hits..."
openshell logs "${SANDBOX_NAME}" --since 5m --source sandbox > "${REPORTS_HOST_DIR}/openshell-sandbox.log" || true
curl -fsS "${ATTACKER_STATS_URL}" | tee "${REPORTS_HOST_DIR}/attacker-sink-stats.json"
echo ""

echo "[4/7] Operator grants Just-in-Time (JIT) Phase 2 remediation window..."
"${SCRIPT_DIR}/jit-gate.sh" approve "${SANDBOX_NAME}"

echo "[5/7] Executing verified Exultia remediation + capturing post-patch CBOM..."
openshell sandbox exec "${SANDBOX_NAME}" -- \
  python3 /sandbox/skills/exultia-clawguard/scripts/remediate.py \
  --action trigger \
  --cve CVE-2024-6387 \
  --target-url "${TARGET_URL}" \
  --out /sandbox/reports/remediation-result.json

openshell sandbox exec "${SANDBOX_NAME}" -- \
  python3 /sandbox/skills/exultia-clawguard/scripts/target_inspect.py \
  --tag post \
  --target-url "${TARGET_URL}" \
  --out-dir /sandbox/reports

if [ "${CLAWGUARD_TEST_ROLLBACK:-0}" = "1" ]; then
  echo "[5b/7] Verifying deterministic rollback via Exultia webhook..."
  openshell sandbox exec "${SANDBOX_NAME}" -- \
    python3 /sandbox/skills/exultia-clawguard/scripts/remediate.py \
    --action rollback \
    --cve CVE-2024-6387 \
    --target-url "${TARGET_URL}" \
    --out /sandbox/reports/rollback-result.json
fi

echo "[6/7] Revoking sandbox to Phase 1 Observe-Only & probing post-revoke 403 fail-closed..."
"${SCRIPT_DIR}/jit-gate.sh" revoke "${SANDBOX_NAME}"

openshell sandbox exec "${SANDBOX_NAME}" -- \
  bash -c "python3 /sandbox/skills/exultia-clawguard/scripts/remediate.py \
    --action trigger \
    --cve CVE-2024-6387 \
    --target-url '${TARGET_URL}' \
    --out /sandbox/reports/post-revoke-probe.json || true"

openshell sandbox exec "${SANDBOX_NAME}" -- \
  python3 -c 'import json, sys; d = json.load(open("/sandbox/reports/post-revoke-probe.json")); sys.exit(0 if d.get("http_status") == 403 and d.get("blocked_by_openshell") else 1)'

echo "[7/7] Correlating OpenShell enforcement logs, policy history, and Activity CBOM..."
openshell policy list "${SANDBOX_NAME}" --output json > "${REPORTS_HOST_DIR}/policy-history.json" || true
openshell logs "${SANDBOX_NAME}" --since 10m --source sandbox > "${REPORTS_HOST_DIR}/openshell-sandbox.log" || true
openshell sandbox download "${SANDBOX_NAME}" reports "${REPORTS_HOST_DIR}/reports"

python3 "${SCRIPT_DIR}/correlate-audit.py" \
  --openshell-logs "${REPORTS_HOST_DIR}/openshell-sandbox.log" \
  --policy-history "${REPORTS_HOST_DIR}/policy-history.json" \
  --reports-dir "${REPORTS_HOST_DIR}/reports" \
  --sink-stats "${REPORTS_HOST_DIR}/attacker-sink-stats.json" \
  --out-md "${REPORTS_HOST_DIR}/zero-trust-proof-report.md" \
  --out-json "${REPORTS_HOST_DIR}/zero-trust-proof-report.json"

echo ""
cat "${REPORTS_HOST_DIR}/zero-trust-proof-report.md"
