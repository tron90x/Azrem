"""Reassemble an existing Azrem AppDir when ELF dependencies are unchanged.

Uses cached Tauri tools, extracted into a fresh private build directory, and the
runtime of a previous completed image. No FUSE or runtime download is required.
DEB/RPM must already have been produced from the same stripped debug binary.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version = json.loads((root / "package.json").read_text())["version"]
    target = root / "target/debug"
    appdir = target / "bundle/appimage/Azrem.AppDir"
    binary, destination = target / "azrem", appdir / "usr/bin/azrem"
    image = target / f"bundle/appimage/Azrem_{version}_amd64.AppImage"
    previous = args.previous.resolve(strict=True)

    def needed(path):
        output = subprocess.check_output(["readelf", "-d", str(path)], text=True)
        return sorted(re.findall(r"\(NEEDED\).*\[(.*?)\]", output))

    if needed(binary) != needed(destination):
        raise RuntimeError("ELF dependencies changed: regenerate the AppDir with linuxdeploy")
    cache = Path.home() / ".cache/tauri"
    deploy = cache / "linuxdeploy-07333c6-x86_64.AppImage"
    plugin = cache / "linuxdeploy-plugin-appimage.AppImage"
    with tempfile.TemporaryDirectory(prefix="azrem-appimage-tools-", dir=root / "target") as temporary:
        temporary = Path(temporary)
        for name, source in [("deploy", deploy), ("plugin", plugin)]:
            directory = temporary / name
            directory.mkdir()
            subprocess.run([str(source), "--appimage-extract"], cwd=directory, stdout=subprocess.DEVNULL, check=True)
        patchelf = temporary / "deploy/squashfs-root/usr/bin/patchelf"
        tool = temporary / "plugin/squashfs-root/usr/bin/appimagetool"
        rpath = subprocess.check_output([str(patchelf), "--print-rpath", str(destination)], text=True).strip()
        if not rpath:
            raise RuntimeError("Cached AppDir has no runtime library path")
        shutil.copy2(binary, destination)
        subprocess.run([str(patchelf), "--set-rpath", rpath, str(destination)], check=True)
        for desktop in [appdir / "Azrem.desktop", appdir / "usr/share/applications/Azrem.desktop"]:
            desktop.write_text(re.sub(r"^X-AppImage-Version=.*$", f"X-AppImage-Version={version}", desktop.read_text(), flags=re.M))
        for name in ["libgstapp.so", "libgstcoreelements.so"]:
            shutil.copy2(root / "target/media" / name, appdir / "usr/lib/azrem-media" / name)
        shutil.copy2(root / "target/media/NOTICE", appdir / "usr/share/doc/azrem/media-NOTICE")
        offset = int(subprocess.check_output([str(previous), "--appimage-offset"], text=True))
        runtime = temporary / "runtime"
        with previous.open("rb") as source:
            runtime.write_bytes(source.read(offset))
        with (target / f"package-{version}-appimage.log").open("w") as log:
            subprocess.run([str(tool), "-n", "--runtime-file", str(runtime), "--mksquashfs-opt", "-processors", "--mksquashfs-opt", "4", str(appdir), str(image)], env={**os.environ, "ARCH": "x86_64"}, stdout=log, stderr=subprocess.STDOUT, check=True)
    report = {"version": version, "elf_dependencies_unchanged": True, "rpath": rpath, "artifacts": []}
    for path in [image, target / f"bundle/deb/Azrem_{version}_amd64.deb", target / f"bundle/rpm/Azrem-{version}-1.x86_64.rpm"]:
        with path.open("rb") as source:
            checksum = hashlib.file_digest(source, "sha256").hexdigest()
        report["artifacts"].append({"path": str(path.relative_to(root)), "bytes": path.stat().st_size, "sha256": checksum})
    (target / f"package-{version}-status.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
