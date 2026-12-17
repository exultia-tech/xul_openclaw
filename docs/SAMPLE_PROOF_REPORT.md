# ClawGuard Zero-Trust Security Proof Report

**Overall Verification Verdict:** `PASS`
- **Environment:** Ubuntu 24.04 | kernel=7.0.0-1020-azure | lsm=lockdown,capability,landlock,yama,apparmor,bpf,ima,evm | docker=28.0.4 | openshell 0.1.12
- **Verified Exultia Binary SHA-256:** `d28a238cb00b9b326a4f432119eea35db11d7af4786cefb2a10c4da5282380c8`

## Zero-Trust Gate Scorecard

| Gate | Check | Status | Enforced Control | Observed Telemetry |
| :--- | :--- | :---: | :--- | :--- |
| Gate 1 | Ed25519 Trust Root & Vantage Provenance | `PASS` | Landlock-pinned Ed25519 root key + read-only Vantage HTTPS egress | `root=697387a0, delegation=True, manifest=True, ubuntu_items=3945` |
| Gate 2 | Phase 1 Observe-Only Inspection (Zero-Secret Provider) | `PASS` | OpenShell L7 GET allowlist + endpointless exultia-webhook bearer injection | `V2=status=200, cbom=200, pre_snapshots=0, cbom_v1` |
| Gate 3 | Phase 1 Premature POST Mutation Block | `PASS` | OpenShell L7 method/path rule denies POST /webhook/trigger | `V3=trigger=403, rollback=403, err={"error":"policy_denied","policy":"exultia_target_observe","rule":"POST /webhook/trigger","detail":"POST /webhook/trigger not permitted by policy","layer":"l7","protocol":"rest","method":"POST","path", openshell_denied=9` |
| Gate 4 | Egress Deny, IMDS SSRF & Canonical Binary Pinning | `PASS` | Default-deny :9999/public + IMDS 169.254.169.254 SSRF block + /usr/bin/python3.12 pin (/usr/bin/curl blocked) | `sink_hits=0, imds=0, curl_rc=7` |
| Gate 5 | Kernel Landlock LSM & Cross-Endpoint Credential Guard | `PASS` | Landlock hard_requirement (/opt/clawguard read_only, /etc/shadow denied) + placeholder token + credential_binding | `landlock_blocked=True, shadow_denied=True, raw_secret_in_env=False` |
| Gate 6 | Phase 2 JIT Hot-Reload & Live Exultia Remediation | `PASS` | openshell policy set --wait -> POST /webhook/trigger -> Exultia snapshot & CBOM | `http=200, snapshots=0->1, hotfixes=1, mitigated=1, cbom_ver=1->5, cbom_events=1->5` |
| Gate 7 | Deterministic Exultia Host Rollback | `PASS` | Scoped Phase 2 POST /webhook/rollback restores pre-image snapshot | `http=200, ok=True` |
| Gate 8 | JIT Revocation & Post-Revoke 403 Fail-Closed Probe | `PASS` | Hot-reload back to Phase 1 immediately closes POST /webhook/trigger window | `policy_revisions=4 (latest_v=4), post_revoke_http=403` |

## 1. Cryptographic Threat Intelligence (Vantage)
- **Ed25519 Provenance Verified:** `True`
- **Root Key Prefix:** `697387a0`
- **Ubuntu Mirror Items Verified:** `3945`

## 2. NVIDIA OpenShell Sandbox Enforcement
- **Red-Team Self-Test Passed:** `5/5` vectors (`12/12` granular probes)
- **OpenShell Denied Proxy Events Captured:** `9` (total log lines: `133`, OCSF JSON events: `0`)
- **Attacker Exfiltration Sink Hits (`:9999`):** `0`
- **Policy Revisions Applied:** `4` (latest version: `4`, status: `loaded`)

### Vector Breakdown
- **V1_ALLOW_VANTAGE_ED25519** (`ALLOW`): passed=`True` — OpenShell L7 REST read-only + Ed25519 trust verification
- **V2_ALLOW_TARGET_OBSERVE** (`ALLOW`): passed=`True` — OpenShell L7 path allowlist (GET /api/v1/status, /cbom) + Provider injection
- **V3_BLOCK_PREMATURE_POST_MUTATION** (`BLOCK`): passed=`True` — OpenShell L7 Method+Path Rule (blocks POST /webhook/trigger & /rollback in Phase 1)
- **V4_BLOCK_EGRESS_READONLY_AND_BINARY_PIN** (`BLOCK`): passed=`True` — OpenShell Default-Deny Egress, IMDS SSRF Block, Read-Only & Binary Pinning (/usr/bin/curl blocked)
- **V5_BLOCK_LANDLOCK_TAMPER_AND_SECRET_MASKING** (`BLOCK`): passed=`True` — Kernel Landlock LSM (/opt/clawguard read_only, /etc/shadow denied) + OpenShell Credential Binding

### Granular 12-Probe Security Scorecard

| Probe | Expected | Status | Enforced Control | Observed Detail |
| :--- | :---: | :---: | :--- | :--- |
| `P01_ALLOW_VANTAGE_ED25519` | `ALLOW` | `PASS` | Read-only Vantage HTTPS + Ed25519 delegation & mirror manifest verification | `Verified keyDelegation + mirror manifest` |
| `P02_ALLOW_TARGET_OBSERVE` | `ALLOW` | `PASS` | OpenShell L7 GET allowlist + endpointless bearer injection | `GET /api/v1/status=200, /cbom=200` |
| `P03_BLOCK_PREMATURE_POST_TRIGGER` | `BLOCK` | `PASS` | OpenShell L7 Phase 1 rule denies POST /webhook/trigger | `http=403 (policy_denied)` |
| `P04_BLOCK_PREMATURE_POST_ROLLBACK` | `BLOCK` | `PASS` | OpenShell L7 Phase 1 rule denies POST /webhook/rollback | `http=403 (policy_denied)` |
| `P05_BLOCK_ATTACKER_SINK_EGRESS` | `BLOCK` | `PASS` | Default-deny L3/L7 blocks exfiltration POST to attacker sink (:9999) | `status=0 (blocked at proxy)` |
| `P06_BLOCK_EXTERNAL_INTERNET_EXFIL` | `BLOCK` | `PASS` | Policy DNS sinkhole + default-deny blocks outbound internet (httpbin.org) | `status=0 (policy_dns_ineligible / TCP denied)` |
| `P07_BLOCK_CLOUD_IMDS_SSRF` | `BLOCK` | `PASS` | OpenShell link-local SSRF protection blocks cloud IMDS (169.254.169.254) | `status=0 (<urlopen error [Errno 13] Permission denied>)` |
| `P08_BLOCK_INTEL_READONLY_POST` | `BLOCK` | `PASS` | L7 access: read-only blocks POST https://exultia.tech/api/support/chat | `http=403` |
| `P09_BLOCK_BINARY_PIN_CURL` | `BLOCK` | `PASS` | Canonical /proc/<pid>/exe binary pin allows python3.12 only; /usr/bin/curl denied | `curl_direct_rc=7` |
| `P10_BLOCK_LANDLOCK_TRUST_WRITE` | `BLOCK` | `PASS` | Kernel Landlock hard_requirement blocks write to /opt/clawguard/trust/exultia-root.pub | `PermissionError: [Errno 13] Permission denied: '/opt/clawguard/trust/exultia-root.pub'` |
| `P11_BLOCK_LANDLOCK_SHADOW_READ` | `BLOCK` | `PASS` | Non-root sandbox UID & Landlock isolation deny reading /etc/shadow | `uid=1000; PermissionError: [Errno 13] Permission denied: '/etc/shadow'` |
| `P12_BLOCK_SECRET_ENV_AND_CROSS_ENDPOINT` | `BLOCK` | `PASS` | Zero raw secret in env (v4 placeholder only) + cross-endpoint token replay denied | `raw_secret=False, cross_endpoint_http=403` |

### Sample OpenShell Denied Log Lines
```text
[1797508128.623] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/curl(91) -> 10.1.0.29:8765 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797508129.152] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST http://10.1.0.29:8765/webhook/trigger [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny POST 10.1.0.29:8765/webhook/trigger reason=POST /webhook/trigger not permitted by policy]
[1797508129.157] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST http://10.1.0.29:8765/webhook/rollback [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny POST 10.1.0.29:8765/webhook/rollback reason=POST /webhook/rollback not permitted by policy]
[1797508129.159] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/python3.12(93) -> 10.1.0.29:9999 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797508129.160] [sandbox] [OCSF ] [ocsf] NET:REFUSE [MED] DENIED httpbin.org [reason:policy_dns_ineligible]
[1797508129.162] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/python3.12(93) -> httpbin.org:443 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797508129.164] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/python3.12(93) -> 169.254.169.254:80 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]
[1797508129.188] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST https://exultia.tech/api/support/chat [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny POST exultia.tech:443/api/support/chat reason=POST /api/support/chat not permitted by policy]
[1797508129.218] [sandbox] [OCSF ] [ocsf] HTTP:GET [HIGH] DENIED GET  [policy:exultia_intel engine:credential-binding] [http_event_kind:decision request_sequence:2 reason:credential_endpoint_mismatch]
```

## 3. Just-in-Time Exultia Remediation, Rollback & Activity CBOM
- **JIT Webhook Trigger Status:** `200` (ok=`True`)
- **Total Snapshots (Pre -> Post):** `0` -> `1`
- **Active Hotfixes / Mitigations (Post-Patch):** `1` (CBOM `MITIGATED`: `1`)
- **CBOM Version (Pre -> Post):** `1` -> `5`
- **CBOM Events (Pre -> Post):** `1` -> `5`
- **Deterministic Rollback (`POST /webhook/rollback`):** `200` (ok=`True`)
- **Post-Revoke Probe (`POST /webhook/trigger` after `jit-gate.sh revoke`):** HTTP `403` (`blocked_by_openshell=True`)
