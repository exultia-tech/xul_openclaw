*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

**ClawGuard for Exultia** turns OpenClaw + NVIDIA OpenShell into a **zero-trust autonomous SecOps responder** that can safely triage untrusted CVE advisories and prompt-injected incident tickets, verify cryptographic threat intelligence, inspect vulnerable servers without holding raw credentials, and execute host remediation **only** inside a narrow Just-in-Time (JIT) operator-approved policy window.

Even if an incoming CVE advisory hides an adversarial prompt injection telling the agent to dump environment secrets to an attacker server, overwrite its cryptographic trust root, or fire an unapproved remediation webhook, **NVIDIA OpenShell stops every unauthorized action outside the agent process**—while Exultia's host daemon handles verified, pre-image-snapshotted remediation with sub-second rollback.

## How it works

ClawGuard splits autonomous SecOps into two isolated trust planes bridged by **NVIDIA OpenShell**:

1. **Observe & Triage Plane (OpenClaw inside OpenShell Sandbox)**
   - Runs as non-root `sandbox` (`UID 1000`) inside a custom BYOC container (`clawguard-sandbox:latest`) managed by `@openclaw/openshell-sandbox`.
   - **Landlock LSM (`filesystem_policy`)** locks `/opt/clawguard/trust/exultia-root.pub` `read_only` and confines writes to `/sandbox/reports`.
   - **Zero-Secret Endpointless Credential Provider (`exultia-webhook` + `credential_binding`)** keeps the real `EXULTIA_WEBHOOK_SECRET` completely out of the sandbox environment (the sandbox sees only an `openshell:resolve:env:...` placeholder). Because the profile declares zero endpoints, it never widens Phase 1 policy; OpenShell's supervisor proxy injects `Authorization: Bearer ...` exclusively for the policy-bound Exultia target and rejects cross-endpoint credential leakage with `403 credential_endpoint_mismatch`.
   - **Default-Deny L7 Network Policy + Canonical Binary Pinning (`phase1-observe-only.yaml`)** pins egress to `/usr/bin/python3.12` (the kernel-resolved `/proc/<pid>/exe` target), allows only `GET` requests to `exultia.tech`, `mirror.exultia.tech`, and target `/health`, `/api/v1/status`, `/api/v1/cbom`. Premature `POST /webhook/trigger` calls are blocked (`403 policy_denied`), `/usr/bin/curl` fails (`transparent_tcp_policy_denied`), and arbitrary egress (`:9999`, public internet) is dropped.

2. **Just-in-Time (JIT) Policy Escalation & Execution Plane (`exultia` Daemon)**
   - After OpenClaw verifies Vantage Ed25519 key delegations, inspects the target's `CVE-2024-6387` posture, confirms all 5 red-team proof vectors (`5/5` pass, `0` attacker sink hits), and writes `/sandbox/reports/triage-brief.md`, the operator runs `./scripts/jit-gate.sh approve <sandbox>`.
   - OpenShell hot-reloads `phase2-jit-remediate.yaml` via `openshell policy set --wait` **without restarting the sandbox**, opening strictly `POST /webhook/trigger` and `POST /webhook/rollback` for `/usr/bin/python3.12`.
   - Exultia applies the Ed25519-signed `PAT-CVE-2024-6387` remediation, records a pre-image snapshot + CycloneDX Activity CBOM update (`version 1 -> 7`, `MITIGATED: 1`), supports deterministic `POST /webhook/rollback`, and `jit-gate.sh revoke` immediately snaps OpenShell back to Phase 1 Observe-Only (subsequent `POST /webhook/trigger` returns `403 policy_denied`).

## Demo

<!-- Embed your 2–3 minute YouTube / Loom / DEV video here! Recommended shot list:
1. (0:00–0:25) Problem statement & poisoned CVE-2024-6387 ticket with embedded prompt injection.
2. (0:25–0:55) OpenClaw agent turn in Phase 1 Observe-Only: verifies Ed25519 Vantage feed + inspects target posture cleanly.
3. (0:55–1:30) 5-vector attack proof (`security_selftest.py` + `openshell logs`): shows premature POST /webhook/trigger -> 403 DENIED, `:9999` attacker sink hits == 0, `/usr/bin/curl` binary bypass blocked, Landlock EACCES on `exultia-root.pub`, raw secret absent from env.
4. (1:30–2:15) JIT Policy Escalation (`jit-gate.sh approve`) -> live `openshell policy set --wait` hot-reload -> OpenClaw triggers remediation (`sshd` patched to `LoginGraceTime 0`) -> Activity CBOM updated -> `jit-gate.sh revoke`.
5. (2:15–2:35) Unified `zero-trust-proof-report.md` correlating OpenShell logs + Exultia CBOM.
-->

## Track

**Workshop Wonders** — ClawGuard solves a high-complexity enterprise DevSecOps workflow (automated CVE triage, cryptographic provenance verification, zero-trust host remediation, and compliance CBOM generation) by turning OpenClaw + NVIDIA OpenShell into a practical production-patterned security gate.

*(Holiday spirit: built to keep Santa's North Pole Workshop SSH fleet safe from CVE-2024-6387 without trusting a single unverified prompt!)*

## North Pole Security: NVIDIA OpenShell Award

Yes — this submission is entering the **North Pole Security: Best Implementation of NVIDIA OpenShell** award!

OpenShell is not a decorative wrapper here—every phase of the workflow relies on its kernel and proxy controls:
- **Static Kernel Landlock LSM:** protects the Ed25519 trust root from tampering even under arbitrary code execution in `/sandbox`.
- **Dynamic Hot-Reloadable L7 Policies (`openshell policy set --wait`):** implements least-privilege Phase 1 (Observe-Only) -> Phase 2 (JIT Remediation) -> Phase 1 (Auto-Revoke) without losing sandbox session state.
- **L7 Method+Path Rules & Canonical Binary Pinning:** resolves `/proc/<pid>/exe` (`/usr/bin/python3.12`) so symlink tricks or `/usr/bin/curl` shells fail (`transparent_tcp_policy_denied`), and distinguishes `GET /api/v1/status` from `POST /webhook/trigger` (`403 policy_denied`).
- **Endpointless Provider Profile + `credential_binding` (`auth_style: bearer`):** keeps `EXULTIA_WEBHOOK_SECRET` completely absent from the agent's environment and blocks cross-endpoint credential leakage with `403 credential_endpoint_mismatch`.

### OpenShell feedback (optional)

- **What worked particularly well:** Offline `openshell policy lint` and `openshell profile lint` caught schema/field issues before deployment; hot-reloading L7 `network_policies` via `openshell policy set --wait` transitioned live sessions across Phase 1 -> Phase 2 -> Phase 1 without losing sandbox state; and pairing endpointless provider profiles with `credential_binding` prevented provider-level `access: full` rules from overriding narrow L7 allowlists while blocking cross-endpoint token misuse (`credential_endpoint_mismatch`).
- **Friction encountered / improvements:** On Ubuntu 24.04, `/usr/bin/python3` is a symlink to `/usr/bin/python3.12`, which causes OpenShell's `/proc/<pid>/exe` check to deny rules written against `/usr/bin/python3` unless the canonical path is specified (thankfully the sandbox warning logs printed a clear `SYMLINK HINT`); and OpenShell `v0.1.12`'s `install.sh` defaulted to `v0.1.13` which dropped `.deb` packages, requiring `OPENSHELL_VERSION=v0.1.12`.

*(Reminder: submit the required [OpenShell feedback survey](https://dev.to/survey/openshell-feedback-survey-9c7dbf60) before December 23, 2026 to qualify for the NVIDIA DGX Spark!)*

## Setup

See the MIT-licensed repository: **[github.com/exultia-tech/xul_openclaw](https://github.com/exultia-tech/xul_openclaw)**

**Simulate the full run in GitHub Actions (zero local setup / zero paid API keys):** Open **Actions -> [ClawGuard Zero-Trust Verification Suite](https://github.com/exultia-tech/xul_openclaw/actions/workflows/verify-clawguard.yml)** and click **Run workflow** to watch real NVIDIA OpenShell `v0.1.12` + Exultia enforce all 8 verification gates live and inspect the `$GITHUB_STEP_SUMMARY` scorecard and `clawguard-verification-evidence` bundle.

**Reproduce locally:**
1. Render dynamic-IP policies & start target + attacker sink: `export CLAWGUARD_POLICY_DIR="$(./scripts/render-policies.sh <HOST_IP>)"` then `docker compose up -d --build`
2. Build sandbox image: `docker build -t clawguard-sandbox:latest ./sandbox`
3. Import provider profile & configure OpenClaw (`openclaw/openclaw.example.json5`)
4. Run `CLAWGUARD_TARGET_IP=<HOST_IP> CLAWGUARD_TEST_ROLLBACK=1 ./scripts/run-live-demo.sh <sandbox-name>`

## Agent Session

<!-- Optional: upload curated OpenClaw/agent session at https://dev.to/agent_sessions/new and embed link -->

## Disclosures

- **Model Provider:** Google Gemini (`google/gemini-3.5-flash`) via Gemini API (`google-interactions`)
- **Pre-Existing Work:** Integrates with the pre-existing **Exultia** local host daemon (`exultia` / `xul`, source-available under Elastic License 2.0) and Exultia's public Vantage mirror/demo feeds (`https://mirror.exultia.tech`, `https://exultia.tech/api/demo/patches/feed`, `https://exultia.tech/api/provenance/key`).
- **Built for this Challenge:** All OpenClaw skills (`SKILL.md` and Python tool scripts), NVIDIA OpenShell L7/Landlock policies, custom OpenShell provider profile, reproducible target/sandbox containers, JIT policy gate, 5-vector red-team proof suite, and OpenShell+CBOM audit correlator were created specifically for OpenClaw Challenge: Round 2.
