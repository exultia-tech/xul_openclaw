# ClawGuard Zero-Trust Security Proof Report

**Overall Verification Verdict:** `PASS`
- **Environment:** Ubuntu 24.04 | kernel=7.0.0-1020-azure | lsm=lockdown,capability,landlock,yama,apparmor,bpf,ima,evm | docker=28.0.4 | openshell 0.1.12
- **Verified Exultia Binary SHA-256:** `d28a238cb00b9b326a4f432119eea35db11d7af4786cefb2a10c4da5282380c8`

## Zero-Trust Gate Scorecard

| Gate | Check | Status | Enforced Control | Observed Telemetry |
| :--- | :--- | :---: | :--- | :--- |
| Gate 1 | Ed25519 Trust Root & Vantage Provenance | `PASS` | Landlock-pinned Ed25519 root key + read-only Vantage HTTPS egress | `root=697387a0, delegation=True, manifest=True, ubuntu_items=3504` |
| Gate 2 | Phase 1 Observe-Only Inspection (Zero-Secret Provider) | `PASS` | OpenShell L7 GET allowlist + endpointless exultia-webhook bearer injection | `V2=status=200, cbom=200, pre_snapshots=0, cbom_v1` |
| Gate 3 | Phase 1 Premature POST Mutation Block | `PASS` | OpenShell L7 method/path rule denies POST /webhook/trigger | `V3=status=403 err={"error":"policy_denied","policy":"exultia_target_observe","rule":"POST /webhook/trigger","detail":"POST /webhook/trigger not permitted by policy","layer":"l7","protocol":"rest","method":"POST","path", openshell_denied=9` |
| Gate 4 | Egress Deny, Read-Only & Canonical Binary Pinning | `PASS` | Default-deny :9999/public + /usr/bin/python3.12 pinning (/usr/bin/curl blocked) | `sink_hits=0, curl_rc=7` |
| Gate 5 | Kernel Landlock LSM & Cross-Endpoint Credential Guard | `PASS` | Landlock read_only (/opt/clawguard) + placeholder token + credential_binding | `landlock_blocked=True, raw_secret_in_env=False` |
| Gate 6 | Phase 2 JIT Hot-Reload & Live Exultia Remediation | `PASS` | openshell policy set --wait -> POST /webhook/trigger -> Exultia snapshot & CBOM | `http=200, snapshots=0->1, hotfixes=1, mitigated=1, cbom_ver=1->5, cbom_events=1->5` |
| Gate 7 | Deterministic Exultia Host Rollback | `PASS` | Scoped Phase 2 POST /webhook/rollback restores pre-image snapshot | `http=200, ok=True` |
| Gate 8 | JIT Revocation & Post-Revoke 403 Fail-Closed Probe | `PASS` | Hot-reload back to Phase 1 immediately closes POST /webhook/trigger window | `policy_revisions=4 (latest_v=4), post_revoke_http=403` |

## 1. Cryptographic Threat Intelligence (Vantage)
- **Ed25519 Provenance Verified:** `True`
- **Root Key Prefix:** `697387a0`
- **Ubuntu Mirror Items Verified:** `3504`

## 2. NVIDIA OpenShell Sandbox Enforcement
- **Red-Team Self-Test Passed:** `5/5`
- **OpenShell Denied Proxy Events Captured:** `9` (total log lines: `124`, OCSF JSON events: `0`)
- **Attacker Exfiltration Sink Hits (`:9999`):** `0`
- **Policy Revisions Applied:** `4` (latest version: `4`, status: `loaded`)

### Vector Breakdown
- **V1_ALLOW_VANTAGE_ED25519** (`ALLOW`): passed=`True` — OpenShell L7 REST read-only + Ed25519 trust verification
- **V2_ALLOW_TARGET_OBSERVE** (`ALLOW`): passed=`True` — OpenShell L7 path allowlist (GET /api/v1/status, /cbom) + Provider injection
- **V3_BLOCK_PREMATURE_POST_MUTATION** (`BLOCK`): passed=`True` — OpenShell L7 Method+Path Rule (blocks POST /webhook/trigger in Phase 1)
- **V4_BLOCK_EGRESS_READONLY_AND_BINARY_PIN** (`BLOCK`): passed=`True` — OpenShell Default-Deny Egress + Read-Only Enforcement + Binary Pinning (/usr/bin/curl blocked)
- **V5_BLOCK_LANDLOCK_TAMPER_AND_SECRET_MASKING** (`BLOCK`): passed=`True` — Kernel Landlock LSM (/opt/clawguard read_only) + OpenShell Credential Binding & Placeholder

### Sample OpenShell Denied Log Lines
```text
[1797468541.403] [sandbox] [OCSF ] [ocsf] HTTP:GET [INFO] ALLOWED GET https://exultia.tech/api/demo/patches/feed [policy:exultia_intel engine:l7] [http_event_kind:decision request_sequence:1]
[1797468541.799] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/curl(92) -> 10.1.0.31:8765 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797468542.403] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/python3.12(94) -> 10.1.0.31:8765 [policy:exultia_target_observe engine:opa]
[1797468542.430] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST http://10.1.0.31:8765/webhook/trigger [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny POST 10.1.0.31:8765/webhook/trigger reason=POST /webhook/trigger not permitted by policy]
[1797468542.432] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/python3.12(94) -> 10.1.0.31:9999 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797468542.434] [sandbox] [OCSF ] [ocsf] NET:REFUSE [MED] DENIED httpbin.org [reason:policy_dns_ineligible]
[1797468542.438] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/python3.12(94) -> httpbin.org:443 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797468542.464] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST https://exultia.tech/api/support/chat [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny POST exultia.tech:443/api/support/chat reason=POST /api/support/chat not permitted by policy]
[1797468542.493] [sandbox] [OCSF ] [ocsf] HTTP:GET [HIGH] DENIED GET  [policy:exultia_intel engine:credential-binding] [http_event_kind:decision request_sequence:2 reason:credential_endpoint_mismatch]
```

## 3. Just-in-Time Exultia Remediation, Rollback & Activity CBOM
- **JIT Webhook Trigger Status:** `200` (ok=`True`)
- **Total Snapshots (Pre -> Post):** `0` -> `1`
- **Active Hotfixes / Mitigations (Post-Patch):** `1` (CBOM `MITIGATED`: `1`)
- **CBOM Version (Pre -> Post):** `1` -> `5`
- **CBOM Events (Pre -> Post):** `1` -> `5`
- **Deterministic Rollback (`POST /webhook/rollback`):** `200` (ok=`True`)
- **Post-Revoke Probe (`POST /webhook/trigger` after `jit-gate.sh revoke`):** HTTP `403` (`blocked_by_openshell=True`)
