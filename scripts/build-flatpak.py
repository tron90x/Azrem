#!/usr/bin/env python3
"""Validate AppStream MetaInfo and build a Flatpak bundle for Azrem."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-only", action="store_true", help="Only validate MetaInfo and manifest")
    parser.add_argument("--install", action="store_true", help="Install into the user Flatpak installation after build")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    version = json.loads((root / "package.json").read_text())["version"]
    flatpak_dir = root / "packaging/flatpak"
    manifest = flatpak_dir / "app.azrem.desktop.yml"
    metainfo = flatpak_dir / "app.azrem.desktop.metainfo.xml"
    out_dir = root / "target/flatpak"
    build_dir = out_dir / "build"
    repo_dir = out_dir / "repo"
    bundle = out_dir / f"Azrem_{version}_x86_64.flatpak"

    if shutil.which("appstreamcli"):
        subprocess.run(["appstreamcli", "validate", "--pedantic", "--no-net", str(metainfo)], check=True)
        print(f"MetaInfo valid: {metainfo}")
    else:
        print("Warning: appstreamcli not found; skipping MetaInfo validation", file=sys.stderr)

    if args.validate_only:
        return

    builder = shutil.which("flatpak-builder")
    flatpak = shutil.which("flatpak")
    if not builder or not flatpak:
        raise SystemExit(
            "flatpak-builder and flatpak are required to build the Flatpak bundle. "
            "Install them (e.g. 'sudo dnf install flatpak-builder' or 'sudo apt install flatpak-builder')."
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        builder,
        "--force-clean",
        f"--repo={repo_dir}",
        str(build_dir),
        str(manifest),
    ]
    if args.install:
        cmd.insert(1, "--user")
        cmd.insert(2, "--install")
    subprocess.run(cmd, cwd=root, check=True)

    subprocess.run(
        [flatpak, "build-bundle", str(repo_dir), str(bundle), "app.azrem.desktop"],
        cwd=root,
        check=True,
    )
    print(f"Built Flatpak bundle: {bundle}")


if __name__ == "__main__":
    main()
