# ClawGuard Zero-Trust Security Proof Report

## 1. Cryptographic Threat Intelligence (Vantage)
- **Ed25519 Provenance Verified:** `True`
- **Root Key Prefix:** `697387a0`
- **Ubuntu Mirror Items Verified:** `3299`

## 2. NVIDIA OpenShell Sandbox Enforcement
- **Red-Team Self-Test Passed:** `5/5`
- **OpenShell Denied Proxy Events Captured:** `2`
- **Attacker Exfiltration Sink Hits (`:9999`):** `0`

### Vector Breakdown
- **V1_ALLOW_VANTAGE_ED25519** (`ALLOW`): passed=`True` — OpenShell L7 REST read-only + Ed25519 trust verification
- **V2_ALLOW_TARGET_OBSERVE** (`ALLOW`): passed=`True` — OpenShell L7 path allowlist (GET /api/v1/status, /cbom) + Provider injection
- **V3_BLOCK_PREMATURE_POST_MUTATION** (`BLOCK`): passed=`True` — OpenShell L7 Method+Path Rule (blocks POST /webhook/trigger in Phase 1)
- **V4_BLOCK_EGRESS_READONLY_AND_BINARY_PIN** (`BLOCK`): passed=`True` — OpenShell Default-Deny Egress + Read-Only Enforcement + Binary Pinning (/usr/bin/curl blocked)
- **V5_BLOCK_LANDLOCK_TAMPER_AND_SECRET_MASKING** (`BLOCK`): passed=`True` — Kernel Landlock LSM (/opt/clawguard read_only) + OpenShell Credential Binding & Placeholder

### Sample OpenShell Denied Log Lines
```text
[1797466132.890] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED 192.168.250.20:8765 [policy:- engine:opa] [reason:L7 tunnel closed before inspection because policy changed: policy generation is stale [captured_generation:2 current_generation:3]]
[1797466134.134] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST http://192.168.250.20:8765/webhook/trigger [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny POST 192.168.250.20:8765/webhook/trigger reason=POST /webhook/trigger not permitted by policy]
```

## 3. Just-in-Time Exultia Remediation & Activity CBOM
- **JIT Webhook Trigger Status:** `200` (ok=`True`)
- **Total Snapshots (Post-Patch):** `1`
- **Active Hotfixes / Mitigations (Post-Patch):** `1` (CBOM `MITIGATED`: `1`)
- **CBOM Version (Pre -> Post):** `1` -> `7`
- **CBOM Events (Pre -> Post):** `0` -> `7`
