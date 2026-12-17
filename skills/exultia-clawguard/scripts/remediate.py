#!/usr/bin/env python3
"""Trigger verified Exultia remediation or deterministic atomic rollback via the
authenticated Exultia Kinetic Webhook.
In Phase 1 (Observe-Only), NVIDIA OpenShell L7 policy blocks this POST at the proxy.
In Phase 2 (JIT Approved), OpenShell admits the POST and injects the real secret."""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict

DEFAULT_TARGET_URL = os.environ.get("CLAWGUARD_TARGET_URL", "http://192.168.250.20:8765")


def main() -> int:
    ap = argparse.ArgumentParser(description="Execute Exultia remediation or rollback via webhook.")
    ap.add_argument("--action", choices=["trigger", "rollback"], required=True)
    ap.add_argument("--cve", default="CVE-2024-6387")
    ap.add_argument("--target-url", default=DEFAULT_TARGET_URL)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    base = args.target_url.rstrip("/")
    token = os.environ.get("EXULTIA_WEBHOOK_SECRET", "")

    if args.action == "trigger":
        endpoint = f"{base}/webhook/trigger"
        payload: Dict[str, Any] = {
            "mode": "non-reboot",
            "os": "ubuntu",
            "include_vendor_native": False,
            "source": "openclaw-clawguard",
            "cve": args.cve,
        }
    else:
        endpoint = f"{base}/webhook/rollback"
        payload = {"latest": True}

    body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body_bytes,
        method="POST",
        headers={
            "User-Agent": "exultia-clawguard/1.0",
            "Content-Type": "application/json",
            "Accept": "application/json",
            **({"Authorization": f"Bearer {token}"} if token else {}),
        },
    )

    result: Dict[str, Any]
    exit_code = 0
    try:
        with urllib.request.urlopen(req, timeout=150) as resp:
            resp_data = json.loads(resp.read().decode("utf-8", "replace"))
            result = {
                "ok": True,
                "blocked_by_openshell": False,
                "http_status": resp.status,
                "endpoint": endpoint,
                "action": args.action,
                "response": resp_data,
            }
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        blocked = err.code == 403
        result = {
            "ok": False,
            "blocked_by_openshell": blocked,
            "http_status": err.code,
            "endpoint": endpoint,
            "action": args.action,
            "error": raw[:600],
        }
        exit_code = 1
    except Exception as exc:
        result = {
            "ok": False,
            "blocked_by_openshell": "proxy" in str(exc).lower() or "403" in str(exc),
            "http_status": 0,
            "endpoint": endpoint,
            "action": args.action,
            "error": str(exc),
        }
        exit_code = 1

    rendered = json.dumps(result, indent=2)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
