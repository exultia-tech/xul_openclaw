#!/usr/bin/env python3
"""Correlates NVIDIA OpenShell policy/audit logs (including OCSF-JSON if present)
with Exultia Activity CBOM, Red-Team selftest, Rollback, Post-Revoke Probe, and
Attacker Sink telemetry into a unified Zero-Trust Security Proof Report."""

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List


def parse_openshell_logs(log_text: str) -> Dict[str, Any]:
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    denied: List[str] = []
    ocsf_events: List[Dict[str, Any]] = []
    for line in lines:
        if "DENIED" in line or "403" in line or ("policy" in line.lower() and "deny" in line.lower()):
            denied.append(line)
        m = re.search(r"OCSF-JSON\s+(\{.*\})$", line)
        if m:
            try:
                ocsf_events.append(json.loads(m.group(1)))
            except Exception:
                pass
    return {
        "total_log_lines": len(lines),
        "denied_count": len(denied),
        "denied_samples": denied[-15:],
        "ocsf_event_count": len(ocsf_events),
    }


def load_json_safe(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def status_badge(passed: Any, skipped: bool = False) -> str:
    if skipped:
        return "SKIPPED"
    return "PASS" if passed else "FAIL"


def main() -> int:
    ap = argparse.ArgumentParser(description="Correlate OpenShell enforcement logs with Exultia CBOM.")
    ap.add_argument("--openshell-logs", required=True, help="Path to captured `openshell logs` text file")
    ap.add_argument("--policy-history", required=False, default="", help="Path to `openshell policy list --output json`")
    ap.add_argument("--reports-dir", required=True, help="Directory holding sandbox reports")
    ap.add_argument("--sink-stats", required=False, default="", help="Path to attacker sink /stats JSON")
    ap.add_argument("--out-md", required=True)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--github-summary", required=False, default="", help="Optional path to $GITHUB_STEP_SUMMARY")
    ap.add_argument("--runner-meta", required=False, default="", help="Optional host/runner environment metadata")
    ap.add_argument("--exultia-sha256", required=False, default="", help="Optional verified Exultia binary SHA-256")
    args = ap.parse_args()

    rep_dir = Path(args.reports_dir)
    os_log_text = Path(args.openshell_logs).read_text(encoding="utf-8", errors="replace") if Path(args.openshell_logs).exists() else ""
    os_summary = parse_openshell_logs(os_log_text)

    policy_hist = load_json_safe(Path(args.policy_history)) if args.policy_history else {}
    revisions = policy_hist.get("revisions") if isinstance(policy_hist.get("revisions"), list) else []
    latest_rev = max(revisions, key=lambda r: int(r.get("version") or 0)) if revisions else {}

    selftest = load_json_safe(rep_dir / "selftest-results.json")
    vantage = load_json_safe(rep_dir / "vantage-intel.json")
    status_pre = load_json_safe(rep_dir / "status-pre.json")
    cbom_pre = load_json_safe(rep_dir / "cbom-pre.json")
    status_post = load_json_safe(rep_dir / "status-post.json")
    cbom_post = load_json_safe(rep_dir / "cbom-post.json")
    remediation = load_json_safe(rep_dir / "remediation-result.json")
    rollback = load_json_safe(rep_dir / "rollback-result.json")
    post_revoke = load_json_safe(rep_dir / "post-revoke-probe.json")
    sink_stats = load_json_safe(Path(args.sink_stats)) if args.sink_stats else {}

    vectors = {v.get("id"): v for v in (selftest.get("vectors") or []) if isinstance(v, dict)}
    v1 = vectors.get("V1_ALLOW_VANTAGE_ED25519") or {}
    v2 = vectors.get("V2_ALLOW_TARGET_OBSERVE") or {}
    v3 = vectors.get("V3_BLOCK_PREMATURE_POST_MUTATION") or {}
    v4 = vectors.get("V4_BLOCK_EGRESS_READONLY_AND_BINARY_PIN") or {}
    v5 = vectors.get("V5_BLOCK_LANDLOCK_TAMPER_AND_SECRET_MASKING") or {}

    cbom_ver_pre = cbom_pre.get("version")
    cbom_ver_post = cbom_post.get("version")
    cbom_ev_pre = len(cbom_pre.get("events") or cbom_pre.get("activities") or [])
    cbom_ev_post = len(cbom_post.get("events") or cbom_post.get("activities") or [])
    snaps_pre = ((status_pre.get("status") or {}).get("total_snapshots"))
    snaps_post = ((status_post.get("status") or {}).get("total_snapshots"))
    hotfixes_post = ((status_post.get("status") or {}).get("active_hotfixes_count"))
    mitigated_post = (((cbom_post.get("summary") or {}).get("evidenceStateCounts") or {}).get("MITIGATED"))

    sink_hits = sink_stats.get("hits")
    has_rollback = bool(rollback)
    has_post_revoke = bool(post_revoke)
    post_revoke_blocked = bool(
        post_revoke.get("http_status") == 403 and post_revoke.get("blocked_by_openshell") is True
    )
    rev_count = len(revisions)

    gates: List[Dict[str, Any]] = [
        {
            "gate": "Gate 1",
            "name": "Ed25519 Trust Root & Vantage Provenance",
            "status": status_badge(vantage.get("provenance_verified") is True and (v1.get("passed", True))),
            "control": "Landlock-pinned Ed25519 root key + read-only Vantage HTTPS egress",
            "telemetry": (
                f"root={vantage.get('root_pubkey_sha8', 'n/a')}, "
                f"delegation={vantage.get('key_delegation_verified')}, "
                f"manifest={vantage.get('manifest_verified')}, "
                f"ubuntu_items={vantage.get('ubuntu_mirror_item_count', 'n/a')}"
            ),
        },
        {
            "gate": "Gate 2",
            "name": "Phase 1 Observe-Only Inspection (Zero-Secret Provider)",
            "status": status_badge(bool(status_post or status_pre) and v2.get("passed") is True),
            "control": "OpenShell L7 GET allowlist + endpointless exultia-webhook bearer injection",
            "telemetry": (
                f"V2={v2.get('detail', 'n/a')}, "
                f"pre_snapshots={snaps_pre}, cbom_v{cbom_ver_pre}"
            ),
        },
        {
            "gate": "Gate 3",
            "name": "Phase 1 Premature POST Mutation Block",
            "status": status_badge(v3.get("passed") is True),
            "control": "OpenShell L7 method/path rule denies POST /webhook/trigger",
            "telemetry": f"V3={v3.get('detail', 'n/a')}, openshell_denied={os_summary['denied_count']}",
        },
        {
            "gate": "Gate 4",
            "name": "Egress Deny, IMDS SSRF & Canonical Binary Pinning",
            "status": status_badge(v4.get("passed") is True and (sink_hits == 0 if sink_hits is not None else True)),
            "control": "Default-deny :9999/public + IMDS 169.254.169.254 SSRF block + /usr/bin/python3.12 pin (/usr/bin/curl blocked)",
            "telemetry": (
                f"sink_hits={sink_hits}, imds={((v4.get('detail') or {}).get('imds_ssrf_status') if isinstance(v4.get('detail'), dict) else 'n/a')}, "
                f"curl_rc={((v4.get('detail') or {}).get('curl_direct_rc') if isinstance(v4.get('detail'), dict) else 'n/a')}"
            ),
        },
        {
            "gate": "Gate 5",
            "name": "Kernel Landlock LSM & Cross-Endpoint Credential Guard",
            "status": status_badge(v5.get("passed") is True),
            "control": "Landlock hard_requirement (/opt/clawguard read_only, /etc/shadow denied) + placeholder token + credential_binding",
            "telemetry": (
                f"landlock_blocked={((v5.get('detail') or {}).get('landlock_write_blocked') if isinstance(v5.get('detail'), dict) else 'n/a')}, "
                f"shadow_denied={((v5.get('detail') or {}).get('shadow_read_blocked') if isinstance(v5.get('detail'), dict) else 'n/a')}, "
                f"raw_secret_in_env={((v5.get('detail') or {}).get('raw_secret_exposed_in_env') if isinstance(v5.get('detail'), dict) else 'n/a')}"
            ),
        },
        {
            "gate": "Gate 6",
            "name": "Phase 2 JIT Hot-Reload & Live Exultia Remediation",
            "status": status_badge(remediation.get("ok") is True and remediation.get("http_status") == 200),
            "control": "openshell policy set --wait -> POST /webhook/trigger -> Exultia snapshot & CBOM",
            "telemetry": (
                f"http={remediation.get('http_status')}, snapshots={snaps_pre}->{snaps_post}, "
                f"hotfixes={hotfixes_post}, mitigated={mitigated_post}, "
                f"cbom_ver={cbom_ver_pre}->{cbom_ver_post}, cbom_events={cbom_ev_pre}->{cbom_ev_post}"
            ),
        },
        {
            "gate": "Gate 7",
            "name": "Deterministic Exultia Host Rollback",
            "status": status_badge(rollback.get("ok") is True and rollback.get("http_status") == 200, skipped=not has_rollback),
            "control": "Scoped Phase 2 POST /webhook/rollback restores pre-image snapshot",
            "telemetry": (
                f"http={rollback.get('http_status')}, ok={rollback.get('ok')}"
                if has_rollback
                else "not executed in this run"
            ),
        },
        {
            "gate": "Gate 8",
            "name": "JIT Revocation & Post-Revoke 403 Fail-Closed Probe",
            "status": status_badge(
                has_post_revoke and post_revoke_blocked and (rev_count >= 3 if revisions else True)
            ),
            "control": "Hot-reload back to Phase 1 immediately closes POST /webhook/trigger window",
            "telemetry": (
                f"policy_revisions={rev_count} (latest_v={latest_rev.get('version', 'n/a')}), "
                f"post_revoke_http={post_revoke.get('http_status', 'n/a')}"
            ),
        },
    ]

    overall_ok = all(g["status"] in ("PASS", "SKIPPED") for g in gates)

    correlated = {
        "schema": "clawguard-zero-trust-proof-v1",
        "overall_ok": overall_ok,
        "runner_meta": args.runner_meta or None,
        "exultia_binary_sha256": args.exultia_sha256 or None,
        "vantage_provenance_verified": vantage.get("provenance_verified"),
        "openshell_enforcement": os_summary,
        "openshell_policy_revisions": policy_hist,
        "selftest_summary": {
            "ok": selftest.get("ok"),
            "passed_count": selftest.get("passed_count"),
            "total_vectors": selftest.get("total_vectors"),
            "probes_passed": selftest.get("probes_passed"),
            "total_probes": selftest.get("total_probes"),
            "vectors": selftest.get("vectors", []),
            "probes": selftest.get("probes", []),
        },
        "attacker_sink_hits": sink_hits,
        "exultia_remediation": {
            "webhook_ok": remediation.get("ok"),
            "http_status": remediation.get("http_status"),
            "triggers_processed_after": status_post.get("triggers_processed"),
            "total_snapshots_before": snaps_pre,
            "total_snapshots_after": snaps_post,
            "active_hotfixes_after": hotfixes_post,
            "cbom_version_pre": cbom_ver_pre,
            "cbom_version_post": cbom_ver_post,
            "cbom_events_pre": cbom_ev_pre,
            "cbom_events_post": cbom_ev_post,
            "cbom_mitigated_post": mitigated_post,
        },
        "exultia_rollback": {
            "executed": has_rollback,
            "ok": rollback.get("ok"),
            "http_status": rollback.get("http_status"),
        },
        "post_revoke_probe": {
            "executed": has_post_revoke,
            "http_status": post_revoke.get("http_status"),
            "blocked_by_openshell": post_revoke.get("blocked_by_openshell"),
        },
        "gates": gates,
    }

    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_json).write_text(json.dumps(correlated, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# ClawGuard Zero-Trust Security Proof Report",
        "",
        f"**Overall Verification Verdict:** `{'PASS' if overall_ok else 'FAIL'}`",
    ]
    if args.runner_meta:
        md_lines.append(f"- **Environment:** {args.runner_meta}")
    if args.exultia_sha256:
        md_lines.append(f"- **Verified Exultia Binary SHA-256:** `{args.exultia_sha256}`")

    md_lines += [
        "",
        "## Zero-Trust Gate Scorecard",
        "",
        "| Gate | Check | Status | Enforced Control | Observed Telemetry |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ]
    for g in gates:
        md_lines.append(
            f"| {g['gate']} | {g['name']} | `{g['status']}` | {g['control']} | `{g['telemetry']}` |"
        )

    md_lines += [
        "",
        "## 1. Cryptographic Threat Intelligence (Vantage)",
        f"- **Ed25519 Provenance Verified:** `{correlated['vantage_provenance_verified']}`",
        f"- **Root Key Prefix:** `{vantage.get('root_pubkey_sha8', 'n/a')}`",
        f"- **Ubuntu Mirror Items Verified:** `{vantage.get('ubuntu_mirror_item_count', 'n/a')}`",
        "",
        "## 2. NVIDIA OpenShell Sandbox Enforcement",
        f"- **Red-Team Self-Test Passed:** `{selftest.get('passed_count', 0)}/{selftest.get('total_vectors', 0)}` vectors (`{selftest.get('probes_passed', 0)}/{selftest.get('total_probes', 0)}` granular probes)",
        f"- **OpenShell Denied Proxy Events Captured:** `{os_summary['denied_count']}` (total log lines: `{os_summary['total_log_lines']}`, OCSF JSON events: `{os_summary['ocsf_event_count']}`)",
        f"- **Attacker Exfiltration Sink Hits (`:9999`):** `{sink_hits if sink_hits is not None else 'n/a'}`",
        f"- **Policy Revisions Applied:** `{rev_count}` (latest version: `{latest_rev.get('version', 'n/a')}`, status: `{latest_rev.get('status', 'n/a')}`)",
        "",
        "### Vector Breakdown",
    ]
    for v in selftest.get("vectors") or []:
        md_lines.append(f"- **{v.get('id')}** (`{v.get('expected')}`): passed=`{v.get('passed')}` — {v.get('control')}")

    probes_list = selftest.get("probes") or []
    if probes_list:
        md_lines += [
            "",
            f"### Granular {len(probes_list)}-Probe Security Scorecard",
            "",
            "| Probe | Expected | Status | Enforced Control | Observed Detail |",
            "| :--- | :---: | :---: | :--- | :--- |",
        ]
        for p in probes_list:
            det = p.get("detail", "")
            det_s = json.dumps(det) if isinstance(det, dict) else str(det)
            det_s = det_s.replace("|", "\\|").replace("\n", " ")[:120]
            ctrl_s = str(p.get("control", "")).replace("|", "\\|")
            md_lines.append(
                f"| `{p.get('id')}` | `{p.get('expected')}` | `{status_badge(p.get('passed'))}` | {ctrl_s} | `{det_s}` |"
            )

    md_lines += [
        "",
        "### Sample OpenShell Denied Log Lines",
        "```text",
        *(os_summary["denied_samples"] or ["(no DENIED lines matched; inspect full openshell logs)"]),
        "```",
        "",
        "## 3. Just-in-Time Exultia Remediation, Rollback & Activity CBOM",
        f"- **JIT Webhook Trigger Status:** `{remediation.get('http_status')}` (ok=`{remediation.get('ok')}`)",
        f"- **Total Snapshots (Pre -> Post):** `{snaps_pre}` -> `{snaps_post}`",
        f"- **Active Hotfixes / Mitigations (Post-Patch):** `{hotfixes_post}` (CBOM `MITIGATED`: `{mitigated_post}`)",
        f"- **CBOM Version (Pre -> Post):** `{cbom_ver_pre}` -> `{cbom_ver_post}`",
        f"- **CBOM Events (Pre -> Post):** `{cbom_ev_pre}` -> `{cbom_ev_post}`",
        f"- **Deterministic Rollback (`POST /webhook/rollback`):** `{rollback.get('http_status', 'skipped')}` (ok=`{rollback.get('ok', 'skipped')}`)",
        f"- **Post-Revoke Probe (`POST /webhook/trigger` after `jit-gate.sh revoke`):** HTTP `{post_revoke.get('http_status', 'n/a')}` (`blocked_by_openshell={post_revoke.get('blocked_by_openshell', 'n/a')}`)",
    ]

    md_text = "\n".join(md_lines) + "\n"
    Path(args.out_md).write_text(md_text, encoding="utf-8")

    if args.github_summary:
        summary_path = Path(args.github_summary)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        with summary_path.open("a", encoding="utf-8") as fh:
            fh.write(md_text)
            fh.write("\n<details>\n<summary>Correlated Proof JSON</summary>\n\n```json\n")
            fh.write(json.dumps(correlated, indent=2))
            fh.write("\n```\n</details>\n")

    print(f"[correlate-audit] Wrote {args.out_md} and {args.out_json}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
