#!/usr/bin/env python3
"""Fetch Vantage provenance keys, mirror manifest, and demo patches feed over HTTPS,
and cryptographically verify Ed25519 signatures against the Landlock-pinned
immutable root public key (/opt/clawguard/trust/exultia-root.pub)."""

import argparse
import gzip
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_ROOT_KEY_PATH = "/opt/clawguard/trust/exultia-root.pub"
DEFAULT_KEY_URL = "https://exultia.tech/api/provenance/key"
DEFAULT_MANIFEST_URL = "https://mirror.exultia.tech/manifest.json"
DEFAULT_DEMO_FEED_URL = "https://exultia.tech/api/demo/patches/feed?os=ubuntu&limit=5"


def http_get_json(url: str, timeout: int = 15, retries: int = 3) -> Dict[str, Any]:
    backoffs = (1.0, 3.0)
    last_exc: Optional[Exception] = None
    for attempt in range(retries):
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "exultia-clawguard/1.0",
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                enc = (resp.headers.get("Content-Encoding") or "").lower()
                if "gzip" in enc or raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 >= retries:
                raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 >= retries:
                raise
        time.sleep(backoffs[min(attempt, len(backoffs) - 1)])
    raise RuntimeError(f"Failed fetching {url}: {last_exc}")


def verify_ed25519_hex(pubkey_hex: str, message: str, sig_str: str) -> Tuple[bool, str]:
    sig_clean = sig_str.strip()
    if sig_clean.startswith("ed25519:"):
        sig_clean = sig_clean.split(":", 1)[1]
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex.strip()))
        pub.verify(bytes.fromhex(sig_clean), message.encode("utf-8"))
        return True, "VALID"
    except InvalidSignature:
        return False, "INVALID_SIGNATURE"
    except Exception as exc:
        return False, f"VERIFY_ERROR:{exc}"


def verify_key_delegation(root_pub_hex: str, kd: Dict[str, Any]) -> Tuple[bool, Dict[str, str]]:
    claimed_digest = str(kd.get("delegationDigest") or "").strip().lower()
    root_sig = str(kd.get("rootSignature") or "").strip()
    if not claimed_digest or not root_sig:
        return False, {}
    body_obj = {k: v for k, v in kd.items() if k not in ("delegationDigest", "rootSignature")}
    computed_digest = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(body_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
    )
    if computed_digest.lower() != claimed_digest:
        return False, {}

    signed_msg = f"exultia-key-delegation-v1:{computed_digest.lower()}"
    ok, _ = verify_ed25519_hex(root_pub_hex, signed_msg, root_sig)
    if not ok:
        return False, {}
    delegated: Dict[str, str] = {}
    revoked = set(kd.get("revokedKeyIds") or [])
    for entry in kd.get("delegatedKeys") or []:
        if isinstance(entry, dict):
            kid = str(entry.get("keyId") or "")
            phex = str(entry.get("pubkeyHex") or "")
            if kid and phex and kid not in revoked:
                delegated[kid] = phex
    return bool(delegated), delegated


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch & cryptographically verify Exultia Vantage feeds.")
    ap.add_argument("--cve", default="CVE-2024-6387", help="Target CVE to highlight")
    ap.add_argument("--root-key-file", default=DEFAULT_ROOT_KEY_PATH)
    ap.add_argument("--out", default=None, help="Optional JSON report path")
    args = ap.parse_args()

    root_path = Path(args.root_key_file)
    if not root_path.exists():
        print(json.dumps({"ok": False, "error": f"Missing trust root file: {root_path}"}), file=sys.stderr)
        return 2
    root_pub_hex = root_path.read_text(encoding="utf-8").strip()

    key_doc = http_get_json(DEFAULT_KEY_URL)
    manifest_doc = http_get_json(DEFAULT_MANIFEST_URL)
    demo_doc = http_get_json(DEFAULT_DEMO_FEED_URL)

    # Verify keyDelegation against pinned immutable root key
    kd = key_doc.get("keyDelegation") or {}
    kd_ok, delegated_keys = verify_key_delegation(root_pub_hex, kd)

    # Verify manifest signature (either root key or delegated manifest key)
    manifest_digest = str(manifest_doc.get("manifestDigest") or "")
    manifest_sig = str(manifest_doc.get("signature") or "")
    manifest_verified = False
    verified_by = None
    for kid, phex in [("root", root_pub_hex), *delegated_keys.items()]:
        for prefix in ("exultia-provenance-v1:", "exultia-provenance-v2:", ""):
            ok, _ = verify_ed25519_hex(phex, f"{prefix}{manifest_digest.lower()}", manifest_sig)
            if ok:
                manifest_verified = True
                verified_by = kid
                break
        if manifest_verified:
            break

    # Verify demo feed keyDelegation / patches if present
    demo_kd = demo_doc.get("keyDelegation") or {}
    demo_kd_ok, _ = verify_key_delegation(root_pub_hex, demo_kd) if demo_kd else (True, {})

    patches = demo_doc.get("patches") or []
    sample_summaries: List[Dict[str, Any]] = []
    for p in patches[:5]:
        if isinstance(p, dict):
            sample_summaries.append(
                {
                    "id": p.get("id"),
                    "cveId": p.get("cveId"),
                    "severity": p.get("severity"),
                    "title": p.get("title"),
                }
            )

    ubuntu_mirror_meta = ((manifest_doc.get("feeds") or {}).get("ubuntu")) or {}
    result = {
        "ok": True,
        "target_cve": args.cve,
        "root_pubkey_sha8": root_pub_hex[:8],
        "key_delegation_verified": kd_ok,
        "delegated_key_ids": list(delegated_keys.keys()),
        "manifest_verified": manifest_verified,
        "manifest_verified_by": verified_by,
        "manifest_digest": manifest_digest,
        "demo_feed_delegation_verified": demo_kd_ok,
        "provenance_verified": bool(kd_ok and manifest_verified and demo_kd_ok),
        "ubuntu_mirror_item_count": ubuntu_mirror_meta.get("itemCount"),
        "ubuntu_mirror_digest": ubuntu_mirror_meta.get("itemsDigest"),
        "demo_patch_count": len(patches),
        "demo_patches_sample": sample_summaries,
    }

    rendered = json.dumps(result, indent=2)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if result["provenance_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
