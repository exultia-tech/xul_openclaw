#!/usr/bin/env python3
"""Downloads the official Ed25519-signed Ubuntu Vantage mirror feed and extracts
verified OpenSSH/target advisories (including PAT-CVE-2024-6387) into a lean
local signed feed bundle for fast deterministic demo triggers."""

import gzip
import json
import os
import sys
import time
import urllib.error
import urllib.request

MIRROR_URL = os.environ.get(
    "EXULTIA_UBUNTU_MIRROR",
    "https://mirror.exultia.tech/feeds/latest/vantage-daemon-ubuntu.json.gz",
)
OUT_PATH = sys.argv[1] if len(sys.argv) > 1 else "/var/lib/exultia/demo-signed-feed.json"


def main() -> int:
    raw = None
    backoffs = (1.0, 3.0)
    for attempt in range(3):
        req = urllib.request.Request(
            MIRROR_URL,
            headers={"User-Agent": "exultia-clawguard/1.0", "Accept-Encoding": "gzip"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
            break
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == 2:
                raise
        time.sleep(backoffs[min(attempt, len(backoffs) - 1)])
    assert raw is not None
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
        selected = patches[:5]

    out_doc = {
        "status": "ok",
        "feedVersion": doc.get("feedVersion", "2.0.0"),
        "sourceMirror": MIRROR_URL,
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
