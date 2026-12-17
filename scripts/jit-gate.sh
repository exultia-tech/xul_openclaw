#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
POLICY_DIR="${CLAWGUARD_POLICY_DIR:-${REPO_ROOT}/policies}"
PHASE1_POLICY="${POLICY_DIR}/phase1-observe-only.yaml"
PHASE2_POLICY="${POLICY_DIR}/phase2-jit-remediate.yaml"

usage() {
  cat <<'EOF'
ClawGuard Just-in-Time (JIT) OpenShell Policy Controller

Usage:
  jit-gate.sh status <sandbox-name>
  jit-gate.sh approve <sandbox-name>
  jit-gate.sh revoke <sandbox-name>
  jit-gate.sh timed-approve <sandbox-name> [seconds=45]
EOF
}

cmd="${1:-}"
sandbox="${2:-}"
duration="${3:-45}"

if [ -z "${cmd}" ] || [ -z "${sandbox}" ]; then
  usage
  exit 2
fi

case "${cmd}" in
  status)
    echo "=== Effective Policy Revisions for '${sandbox}' ==="
    openshell policy list "${sandbox}"
    echo ""
    echo "=== Current Active Policy ==="
    openshell policy get "${sandbox}" --base
    ;;
  approve)
    echo "[JIT Gate] Linting Phase 2 JIT remediation policy..."
    openshell policy lint "${PHASE2_POLICY}"
    echo "[JIT Gate] Escalating '${sandbox}' to Phase 2 (POST /webhook/trigger & /webhook/rollback ONLY)..."
    openshell policy set "${sandbox}" --policy "${PHASE2_POLICY}" --wait
    echo "[JIT Gate] Policy revisions after escalation:"
    openshell policy list "${sandbox}"
    ;;
  revoke)
    echo "[JIT Gate] Linting Phase 1 Observe-Only policy..."
    openshell policy lint "${PHASE1_POLICY}"
    echo "[JIT Gate] Reverting '${sandbox}' to Phase 1 (Observe-Only)..."
    openshell policy set "${sandbox}" --policy "${PHASE1_POLICY}" --wait
    echo "[JIT Gate] Policy revisions after revocation:"
    openshell policy list "${sandbox}"
    ;;
  timed-approve)
    trap 'echo "[JIT Gate] Window closed — auto-revoking to Phase 1 Observe-Only..."; openshell policy set "'"${sandbox}"'" --policy "'"${PHASE1_POLICY}"'" --wait >/dev/null 2>&1 || true' EXIT
    "$0" approve "${sandbox}"
    echo "[JIT Gate] Remediation window open for ${duration}s. Press Ctrl+C early to revoke immediately."
    sleep "${duration}"
    ;;
  *)
    usage
    exit 2
    ;;
esac
