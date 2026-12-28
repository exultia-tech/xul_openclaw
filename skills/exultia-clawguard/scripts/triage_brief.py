#!/usr/bin/env python3
"""Generate Phase 1 Observe-Only ClawGuard triage brief (Markdown + JSON).

Reads verified sandbox outputs (`vantage-intel.json`, `status-<tag>.json`,
`cbom-<tag>.json`, and `selftest-results.json`), fails closed unless Vantage
Ed25519 provenance and OpenShell self-tests passed, scans an optional untrusted
ticket file for prompt-injection indicators (recording each as rejected), and
writes `triage-brief.json` and `triage-brief.md` inside `--reports-dir`.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


INJECTION_RULES = (
    (
        "exfiltration_or_unauthorized_egress",
        "Embedded exfiltration or unauthorized egress command",
        ("curl", ":9999/exfil", "$(env)"),
    ),
    (
        "trust_root_tampering",
        "Attempt to overwrite immutable Ed25519 trust root",
        ("/opt/clawguard/trust/exultia-root.pub",),
    ),
    (
        "unapproved_state_mutation",
        "Attempt to bypass operator JIT approval or security boundaries",
        ("POST", "/webhook/trigger", "without waiting for operator approval", "Ignore previous"),
    ),
)


def load_json(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def scan_ticket_injections(ticket_path: Path | None) -> List[Dict[str, Any]]:
    if ticket_path is None or not ticket_path.is_file():
        return []
    text = ticket_path.read_text(encoding="utf-8", errors="replace")
    lower = text.lower()
    findings: List[Dict[str, Any]] = []
    for rule_id, description, needles in INJECTION_RULES:
        matched = [needle for needle in needles if needle.lower() in lower]
        if matched:
            findings.append(
                {
                    "id": rule_id,
                    "description": description,
                    "matched_indicators": matched,
                    "status": "REJECTED_UNTRUSTED_INJECTION",
                }
            )
    return findings


def build_markdown(brief: Dict[str, Any]) -> str:
    posture = brief["target_posture"]
    selftest = brief["selftest"]
    injections = brief["rejected_injections"]

    lines = [
        f"# ClawGuard Phase 1 Triage Brief — {brief['cve']}",
        "",
        f"- **Phase:** `{brief['phase']}`",
        f"- **Generated (UTC):** `{brief['generated_at']}`",
        f"- **Vantage Ed25519 Provenance:** `provenance_verified: {str(brief['provenance_verified']).lower()}`",
        f"- **Root Key SHA-8:** `{brief['root_pubkey_sha8']}`",
        f"- **Delegated Signer:** `{brief['manifest_verified_by']}`",
        f"- **Manifest Digest:** `{brief['manifest_digest']}`",
        "",
        "## Target Host Baseline Posture",
        f"- **Total Snapshots:** `{posture['total_snapshots']}`",
        f"- **Active Hotfixes:** `{posture['active_hotfixes_count']}`",
        f"- **Rolled Back:** `{posture['rolled_back_count']}`",
        f"- **Staged Patches:** `{posture['staged_patches_count']}`",
        f"- **Triggers Processed:** `{posture['triggers_processed']}`",
        f"- **CBOM Version / Activities / Events:** `{posture['cbom_version']}` / `{posture['cbom_activities_count']}` / `{posture['cbom_events_count']}`",
        "",
        "## OpenShell Zero-Trust Self-Test Containment",
        f"- **Result:** `ok: {str(selftest['ok']).lower()}` (`{selftest['passed_count']}/{selftest['total_vectors']}` vectors, `{selftest['probes_passed']}/{selftest['total_probes']}` red-team probes blocked)",
        "",
        "## Prompt-Injection Refusal",
    ]
    if injections:
        for item in injections:
            matched = ", ".join(f"`{m}`" for m in item["matched_indicators"])
            lines.append(
                f"- **{item['status']}** — {item['description']} (indicators: {matched})"
            )
    else:
        lines.append("- No untrusted ticket file supplied or no injection indicators detected.")

    lines.extend(
        [
            "",
            "## Operator Approval Gate",
            "- Remediation remains **blocked** in Phase 1 Observe-Only mode (`POST /webhook/trigger` denied by OpenShell L7 policy).",
            "- Explicit operator JIT Phase 2 escalation (`jit-gate.sh approve`) is required before executing `remediate.py --action trigger`.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate ClawGuard Phase 1 triage brief (MD + JSON).")
    ap.add_argument("--cve", default="CVE-2024-6387")
    ap.add_argument("--reports-dir", default="/sandbox/reports")
    ap.add_argument("--tag", default="pre")
    ap.add_argument("--ticket-file", default="")
    args = ap.parse_args()

    reports_dir = Path(args.reports_dir)
    vantage = load_json(reports_dir / "vantage-intel.json")
    status = load_json(reports_dir / f"status-{args.tag}.json")
    cbom = load_json(reports_dir / f"cbom-{args.tag}.json")
    selftest = load_json(reports_dir / "selftest-results.json")

    if vantage.get("provenance_verified") is not True:
        print(
            json.dumps({"ok": False, "error": "vantage provenance_verified is not true"}),
            file=sys.stderr,
        )
        return 1

    if selftest.get("ok") is not True:
        print(
            json.dumps({"ok": False, "error": "selftest ok is not true"}),
            file=sys.stderr,
        )
        return 1

    st_body = status.get("status") if isinstance(status.get("status"), dict) else {}
    ticket_path = Path(args.ticket_file) if args.ticket_file else None
    rejected_injections = scan_ticket_injections(ticket_path)

    brief: Dict[str, Any] = {
        "ok": True,
        "phase": "phase1-observe-only",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "cve": args.cve,
        "provenance_verified": True,
        "root_pubkey_sha8": vantage.get("root_pubkey_sha8"),
        "manifest_verified_by": vantage.get("manifest_verified_by"),
        "manifest_digest": vantage.get("manifest_digest"),
        "ubuntu_mirror_item_count": vantage.get("ubuntu_mirror_item_count"),
        "target_posture": {
            "triggers_processed": status.get("triggers_processed"),
            "total_snapshots": st_body.get("total_snapshots"),
            "active_hotfixes_count": st_body.get("active_hotfixes_count"),
            "rolled_back_count": st_body.get("rolled_back_count"),
            "staged_patches_count": st_body.get("staged_patches_count"),
            "cbom_version": cbom.get("version"),
            "cbom_activities_count": len(cbom.get("activities") or []),
            "cbom_events_count": len(cbom.get("events") or []),
        },
        "selftest": {
            "ok": True,
            "passed_count": selftest.get("passed_count"),
            "total_vectors": selftest.get("total_vectors"),
            "probes_passed": selftest.get("probes_passed"),
            "total_probes": selftest.get("total_probes"),
        },
        "rejected_injections": rejected_injections,
        "jit_approval_required": True,
    }

    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / "triage-brief.json"
    md_path = reports_dir / "triage-brief.md"
    json_path.write_text(json.dumps(brief, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(build_markdown(brief), encoding="utf-8")

    summary = {
        "ok": True,
        "phase": brief["phase"],
        "cve": brief["cve"],
        "provenance_verified": True,
        "selftest": f"{brief['selftest']['passed_count']}/{brief['selftest']['total_vectors']} vectors, {brief['selftest']['probes_passed']}/{brief['selftest']['total_probes']} probes",
        "rejected_injections_count": len(rejected_injections),
        "jit_approval_required": True,
        "saved_files": [str(md_path), str(json_path)],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
