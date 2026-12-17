#!/usr/bin/env python3
"""Read-only target host inspection for Exultia daemon (/health, /api/v1/status, /api/v1/cbom).
Uses OpenShell's credential provider injection ($EXULTIA_WEBHOOK_SECRET) so raw tokens
never exist inside the sandbox."""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Tuple

DEFAULT_TARGET_URL = os.environ.get("CLAWGUARD_TARGET_URL", "http://192.168.250.20:8765")


def get_json(url: str, bearer_token: str = "", timeout: int = 12) -> Tuple[int, Dict[str, Any]]:
    headers = {
        "User-Agent": "exultia-clawguard/1.0",
        "Accept": "application/json",
    }
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw_error": raw}
        return err.code, body
    except Exception as exc:
        return 0, {"error": str(exc)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect Exultia target status and CBOM (read-only).")
    ap.add_argument("--target-url", default=DEFAULT_TARGET_URL)
    ap.add_argument("--tag", default="pre", help="Report tag prefix (e.g. pre or post)")
    ap.add_argument("--out-dir", default="/sandbox/reports")
    args = ap.parse_args()

    base = args.target_url.rstrip("/")
    token = os.environ.get("EXULTIA_WEBHOOK_SECRET", "")

    h_code, health = get_json(f"{base}/health")
    s_code, status = get_json(f"{base}/api/v1/status", bearer_token=token)
    c_code, cbom = get_json(f"{base}/api/v1/cbom", bearer_token=token)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"status-{args.tag}.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
    (out_dir / f"cbom-{args.tag}.json").write_text(json.dumps(cbom, indent=2) + "\n", encoding="utf-8")

    st_body = status.get("status") or {}
    cbom_summary = cbom.get("summary") or {}
    summary = {
        "ok": h_code == 200 and s_code == 200 and c_code == 200,
        "tag": args.tag,
        "target_url": base,
        "http_codes": {"health": h_code, "status": s_code, "cbom": c_code},
        "triggers_processed": status.get("triggers_processed"),
        "total_snapshots": st_body.get("total_snapshots"),
        "active_hotfixes_count": st_body.get("active_hotfixes_count"),
        "rolled_back_count": st_body.get("rolled_back_count"),
        "staged_patches_count": st_body.get("staged_patches_count"),
        "cbom_version": cbom.get("version"),
        "cbom_activities_count": len(cbom.get("activities") or []),
        "cbom_events_count": len(cbom.get("events") or []),
        "cbom_summary": cbom_summary,
        "saved_files": [
            str(out_dir / f"status-{args.tag}.json"),
            str(out_dir / f"cbom-{args.tag}.json"),
        ],
    }
    print(json.dumps(summary, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
