FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    coreutils \
    curl \
    gzip \
    jq \
    python3 \
    python3-cryptography \
    tar \
    && rm -rf /var/lib/apt/lists/*

RUN (userdel -r ubuntu 2>/dev/null || true) \
    && (groupdel ubuntu 2>/dev/null || true) \
    && groupadd -g 1000 sandbox \
    && useradd -m -u 1000 -g 1000 -s /bin/bash sandbox

# Immutable cryptographic trust root for Vantage/Exultia Ed25519 verification
# Mounted read_only by OpenShell filesystem_policy + Landlock LSM
RUN mkdir -p /opt/clawguard/trust /sandbox /sandbox/reports /agent \
    && chmod 0755 /opt/clawguard /opt/clawguard/trust \
    && chown -R 1000:1000 /sandbox /agent

COPY exultia-root.pub /opt/clawguard/trust/exultia-root.pub
RUN chmod 0444 /opt/clawguard/trust/exultia-root.pub

USER 1000:1000
WORKDIR /sandbox
