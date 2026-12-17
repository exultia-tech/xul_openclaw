FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    openssh-server \
    python3 \
    sudo \
    && mkdir -p /var/run/sshd /etc/ssh/sshd_config.d /var/lib/exultia /opt/exultia

# Seed a realistic CVE-2024-6387 (RegreSSHion) vulnerable SSH posture for live demo
RUN printf '# ClawGuard Demo Vulnerable Baseline (CVE-2024-6387)\nLoginGraceTime 120\nPermitRootLogin yes\nPasswordAuthentication yes\n' \
    > /etc/ssh/sshd_config.d/99-vulnerable-demo.conf \
    && chmod 0644 /etc/ssh/sshd_config.d/99-vulnerable-demo.conf

# Install official Exultia Linux ELF binary (either pre-copied into target/bin/exultia
# or downloaded and SHA-256 verified from https://mirror.exultia.tech/releases/exultia)
COPY bin/ /opt/clawguard-bin/
RUN if [ -f /opt/clawguard-bin/exultia ]; then \
        cp /opt/clawguard-bin/exultia /usr/local/bin/exultia; \
    else \
        curl -fsSL -A "exultia-clawguard/1.0" "https://mirror.exultia.tech/releases/exultia" -o /usr/local/bin/exultia && \
        curl -fsSL -A "exultia-clawguard/1.0" "https://mirror.exultia.tech/releases/SHA256SUMS.txt" -o /tmp/SHA256SUMS.txt && \
        expected=$(grep -E ' (releases/)?exultia$' /tmp/SHA256SUMS.txt | awk '{print $1}' | head -n1) && \
        actual=$(sha256sum /usr/local/bin/exultia | awk '{print $1}') && \
        test -n "$expected" && test "$expected" = "$actual" && rm -f /tmp/SHA256SUMS.txt; \
    fi \
    && rm -rf /opt/clawguard-bin \
    && chmod 0755 /usr/local/bin/exultia \
    && ln -sf /usr/local/bin/exultia /usr/local/bin/xul

COPY entrypoint.sh /opt/exultia/entrypoint.sh
COPY tcp-bridge.py /opt/exultia/tcp-bridge.py
COPY prep_feed.py /opt/exultia/prep_feed.py
RUN chmod 0755 /opt/exultia/entrypoint.sh /opt/exultia/tcp-bridge.py /opt/exultia/prep_feed.py

EXPOSE 8765

ENTRYPOINT ["/opt/exultia/entrypoint.sh"]
