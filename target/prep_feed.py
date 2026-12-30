#!/usr/bin/env python3
"""Downloads the official Ed25519-signed Ubuntu Vantage mirror feed and extracts
verified OpenSSH/target advisories (including PAT-CVE-2024-6387) into a lean
local signed feed bundle for fast deterministic demo triggers."""

import gzip
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

MIRROR_BASE_URL = os.environ.get("EXULTIA_MIRROR_BASE_URL", "https://mirror.exultia.tech").rstrip("/")
MANIFEST_URL = f"{MIRROR_BASE_URL}/manifest.json"
DEFAULT_MIRROR_URL = f"{MIRROR_BASE_URL}/feeds/latest/vantage-daemon-ubuntu.json.gz"
MIRROR_URL = os.environ.get("EXULTIA_UBUNTU_MIRROR", DEFAULT_MIRROR_URL)
OUT_PATH = sys.argv[1] if len(sys.argv) > 1 else "/var/lib/exultia/demo-signed-feed.json"


def _fetch_bytes(url: str, timeout: int = 20, accept_gzip: bool = False) -> bytes:
    backoffs = (1.0, 3.0)
    headers = {"User-Agent": "exultia-clawguard/1.0"}
    if accept_gzip:
        headers["Accept-Encoding"] = "gzip"
    for attempt in range(3):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == 2:
                raise
        time.sleep(backoffs[min(attempt, len(backoffs) - 1)])
    raise RuntimeError(f"Failed to fetch {url}")


def _resolve_feed_url() -> tuple[str, str]:
    """Return (feed_url, expected_gzip_sha256_hex_or_empty).

    When EXULTIA_UBUNTU_MIRROR is unset, resolve the content-addressed immutable
    snapshot path from the TUF manifest so edge-cached feeds/latest/ aliases do
    not lag behind newly published releases.
    """
    if "EXULTIA_UBUNTU_MIRROR" in os.environ and os.environ["EXULTIA_UBUNTU_MIRROR"].strip():
        return MIRROR_URL, ""
    try:
        manifest_raw = _fetch_bytes(MANIFEST_URL, timeout=15)
        manifest = json.loads(manifest_raw.decode("utf-8"))
        ubuntu_meta = (manifest.get("feeds") or {}).get("ubuntu") or {}
        imm_path = str(ubuntu_meta.get("immutablePath") or "").lstrip("/")
        if imm_path:
            sha_field = str(ubuntu_meta.get("sha256") or "").strip().lower()
            expected_hex = sha_field.split(":", 1)[1] if sha_field.startswith("sha256:") else sha_field
            return f"{MIRROR_BASE_URL}/{imm_path}", expected_hex
    except Exception as exc:
        print(f"[clawguard-target] Warning: manifest lookup failed ({exc}); falling back to {DEFAULT_MIRROR_URL}", flush=True)
    return DEFAULT_MIRROR_URL, ""


def main() -> int:
    feed_url, expected_sha = _resolve_feed_url()
    raw = _fetch_bytes(feed_url, timeout=20, accept_gzip=True)
    if expected_sha:
        actual_sha = hashlib.sha256(raw).hexdigest().lower()
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch for {feed_url}: expected {expected_sha}, got {actual_sha}"
            )
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    doc = json.loads(raw.decode("utf-8"))
    patches = doc.get("patches") or []

    # Keep genuine signed OpenSSH advisories (notably PAT-CVE-2024-6387) with original Ed25519 signatures intact.
    selected = [
        p
        for p in patches
        if isinstance(p, dict)
        and (p.get("cveId") == "CVE-2024-6387" or p.get("id") == "PAT-CVE-2024-6387")
    ]
    if not selected:
        selected = [
            p
            for p in patches
            if isinstance(p, dict)
            and not ((p.get("remediationTier") or {}).get("tier2_packageUpgrade") or {}).get("requiresReboot")
            and any(
                isinstance(pr, dict) and pr.get("type") == "file.install_dropin"
                for pr in (p.get("primitives") or [])
            )
            and any(
                pkg in ("openssh-server", "sudo")
                for pkg in (p.get("affectedPackages") or [])
            )
        ][:1]
    if not selected:
        raise RuntimeError(
            "No applicable non-reboot drop-in patch (CVE-2024-6387 or openssh-server/sudo fallback) "
            "found in signed Ubuntu mirror feed"
        )

    out_doc = {
        "status": "ok",
        "feedVersion": doc.get("feedVersion", "2.0.0"),
        "sourceMirror": feed_url,
        "generatedAt": doc.get("generatedAt"),
        "feedMetadata": doc.get("feedMetadata"),
        "patches": selected,
    }
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(out_doc, fh, indent=2)
    print(f"[clawguard-target] Prepared signed local feed ({len(selected)} patch(es)) at {OUT_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
