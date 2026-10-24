#!/usr/bin/env python3
"""Generate offline interoperability fixtures from the pinned official RFC text.

No fixture keys are generated here: these are published, non-secret RFC examples.
Derived files go under target/interop/, not in the user's keyring.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import urllib.request

URL = "https://www.rfc-editor.org/rfc/rfc9980.txt"
EXPECTED_SHA256 = "3d2b30bdaecaf28bfde85545bd24e661a97f1e7b371a963778d4314a678c93ac"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--digest", action="store_true")
    args = parser.parse_args()
    with urllib.request.urlopen(URL, timeout=60) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("RFC size limit exceeded")
    digest = hashlib.sha256(raw).hexdigest()
    if args.digest:
        print(digest)
        return
    if digest != EXPECTED_SHA256:
        raise ValueError(f"RFC digest changed: {digest}; review the source before updating the pin")
    output = Path(__file__).resolve().parents[1] / "target/interop/rfc9980"
    output.mkdir(parents=True, exist_ok=True)
    current = None
    block = None
    found = {}
    for line in raw.decode("utf-8").splitlines():
        heading = re.match(r"^\s*(A\.[1-7]\.[1-4])\.\s+\S", line)
        if heading:
            current = heading.group(1)
        stripped = line.strip()
        if stripped.startswith("-----BEGIN PGP "):
            if block is not None:
                raise ValueError("nested armor in RFC source")
            block = [stripped]
        elif block is not None:
            block.append(stripped)
            if stripped.startswith("-----END PGP "):
                if current in {f"A.{suite}.{item}" for suite in (3, 4) for item in range(1, 5)}:
                    if current in found:
                        raise ValueError(f"duplicate fixture {current}")
                    found[current] = "\n".join(block) + "\n"
                block = None
    names = {1: "secret", 2: "public", 3: "message", 4: "signature"}
    manifest = {"source": URL, "rfc_sha256": digest, "expected_plaintext": "Testing\n", "files": {}}
    for suite in (3, 4):
        for item, kind in names.items():
            section = f"A.{suite}.{item}"
            content = found[section].encode("ascii")
            name = f"a{suite}-{kind}.asc"
            (output / name).write_bytes(content)
            manifest["files"][name] = {"section": section, "sha256": hashlib.sha256(content).hexdigest()}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"8 official RFC 9980 fixtures written to {output}")
    print("Copyright IETF Trust 2026; RFC legal provisions apply: https://trustee.ietf.org/license-info/")


if __name__ == "__main__":
    main()
