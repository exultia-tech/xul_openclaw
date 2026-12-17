#!/usr/bin/env bash
set -euo pipefail

# Ensure sshd privilege separation directory and host keys exist
mkdir -p /run/sshd /var/lib/exultia /var/log/exultia
ssh-keygen -A >/dev/null 2>&1 || true

# Reset demo baseline if CLAWGUARD_RESET_BASELINE=1
if [ "${CLAWGUARD_RESET_BASELINE:-0}" = "1" ]; then
  rm -f /etc/ssh/sshd_config.d/00-exultia-cve-2024-6387.conf
  printf '# ClawGuard Demo Vulnerable Baseline (CVE-2024-6387)\nLoginGraceTime 120\nPermitRootLogin yes\nPasswordAuthentication yes\n' \
    > /etc/ssh/sshd_config.d/99-vulnerable-demo.conf
  chmod 0644 /etc/ssh/sshd_config.d/99-vulnerable-demo.conf
fi

# Start real sshd so `sshd -t` / `sshd -T` and reload behave like production Ubuntu
/usr/sbin/sshd

# Require an explicit webhook secret (or generate one ephemerally inside container)
if [ -z "${EXULTIA_WEBHOOK_SECRET:-}" ]; then
  EXULTIA_WEBHOOK_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  export EXULTIA_WEBHOOK_SECRET
  echo "[clawguard-target] Generated ephemeral EXULTIA_WEBHOOK_SECRET inside container."
fi

# Fetch real Ed25519-signed CVE-2024-6387 advisory from official mirror.exultia.tech
FEED_ARGS=()
if python3 /opt/exultia/prep_feed.py /var/lib/exultia/demo-signed-feed.json; then
  FEED_ARGS=(--secondary-feed /var/lib/exultia/demo-signed-feed.json)
  if [ "${CLAWGUARD_FULL_MIRROR:-0}" = "1" ]; then
    export EXULTIA_MIRROR_MODE="prefer"
  else
    export EXULTIA_MIRROR_MODE="off"
  fi
else
  echo "[clawguard-target] Warning: could not pre-cache signed mirror feed; falling back to live mirror mode."
  export EXULTIA_MIRROR_MODE="${EXULTIA_MIRROR_MODE:-prefer}"
fi

# Start container-external TCP forwarder 0.0.0.0:8765 -> 127.0.0.1:8766
python3 /opt/exultia/tcp-bridge.py &

# Launch genuine Exultia Kinetic Webhook listener bound to loopback (real host remediation active)
exec /usr/local/bin/exultia webhook \
  --host 127.0.0.1 \
  --port 8766 \
  --os ubuntu \
  --secret "${EXULTIA_WEBHOOK_SECRET}" \
  "${FEED_ARGS[@]}"
