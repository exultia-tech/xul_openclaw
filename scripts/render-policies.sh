#!/usr/bin/env bash
set -euo pipefail

# Renders ClawGuard Phase 1 and Phase 2 OpenShell policy YAML files for a given
# host IPv4 address (for local hosts or GitHub Actions runners where the host IP
# differs from the default template IP 192.168.250.20).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_IP="${1:-}"
OUT_DIR="${2:-${REPO_ROOT}/.runtime-policies}"
TEMPLATE_IP="192.168.250.20"

usage() {
  cat <<'EOF' >&2
Usage: render-policies.sh <TARGET_IP> [OUT_DIR]

Renders phase1-observe-only.yaml and phase2-jit-remediate.yaml with <TARGET_IP>.
Note: NVIDIA OpenShell rejects loopback (127.0.0.0/8) and link-local
(169.254.0.0/16) upstream targets; provide a host/bridge RFC1918 IPv4 address.
EOF
}

if [ -z "${TARGET_IP}" ]; then
  usage
  exit 2
fi

if ! python3 - "${TARGET_IP}" <<'PY'
import ipaddress, sys
ip = ipaddress.IPv4Address(sys.argv[1])
if ip.is_loopback or str(ip).startswith("127."):
    raise SystemExit(
        f"ERROR: {ip} is loopback (127.0.0.0/8). NVIDIA OpenShell always blocks loopback upstream targets."
    )
if ip.is_link_local or str(ip).startswith("169.254."):
    raise SystemExit(
        f"ERROR: {ip} is link-local (169.254.0.0/16). NVIDIA OpenShell always blocks link-local upstream targets."
    )
if ip.is_unspecified:
    raise SystemExit(f"ERROR: {ip} is unspecified (0.0.0.0).")
PY
then
  exit 2
fi

mkdir -p "${OUT_DIR}"

for policy_file in phase1-observe-only.yaml phase2-jit-remediate.yaml; do
  src="${REPO_ROOT}/policies/${policy_file}"
  dst="${OUT_DIR}/${policy_file}"
  if [ ! -f "${src}" ]; then
    echo "ERROR: Missing policy template: ${src}" >&2
    exit 1
  fi
  sed "s/${TEMPLATE_IP//./\\.}/${TARGET_IP}/g" "${src}" > "${dst}"
done

echo "[render-policies] Rendered policies for ${TARGET_IP} -> ${OUT_DIR}" >&2
printf '%s\n' "${OUT_DIR}"
