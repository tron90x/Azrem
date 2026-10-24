"""Register Azrem's Linux Native Messaging connector for explicit extension IDs.
No browser is installed, no extension permissions are granted in Azrem, and no
HTTP server is configured. --prefix uses an isolated home for checks/staging.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

HOST = "app.azrem.browser"
MAX_BINARY = 64 * 1024 * 1024


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def atomic(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


def firefox_id(value):
    email = re.fullmatch(r"[A-Za-z0-9._+\-]+@[A-Za-z0-9._+\-]+", value)
    guid = re.fullmatch(r"\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}", value)
    if len(value) > 254 or not (email or guid):
        raise ValueError("Invalid Firefox extension ID; use the declared ID or GUID")
    return value


def chrome_id(value):
    if not re.fullmatch(r"[a-p]{32}", value):
        raise ValueError("Chrome extension ID must contain exactly 32 letters a-p")
    return value


def receipt_read(path):
    if not path.exists():
        return None
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 32768:
        raise ValueError("Installer receipt is not a regular bounded file")
    data = json.loads(path.read_text())
    if data.get("kind") != "azrem-native-host-installation" or data.get("version") != 1:
        raise ValueError("Unrecognized installer receipt; existing files preserved")
    return data


def safe_target(prefix, name):
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Unsafe installation path")
    target = prefix / relative
    if not target.resolve().is_relative_to(prefix):
        raise ValueError("Installation path escapes the selected prefix")
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", type=Path)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--firefox-id", action="append", default=[])
    parser.add_argument("--chrome-id", action="append", default=[])
    parser.add_argument("--prefix", type=Path, default=Path.home())
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    prefix = args.prefix.resolve()
    prefix.mkdir(parents=True, exist_ok=True)
    receipt_path = prefix / ".config/azrem/native-host-installation.json"
    old = receipt_read(receipt_path)
    if args.uninstall:
        if not old:
            raise ValueError("No Azrem native-host installation receipt")
        removed, preserved = [], []
        for entry in old["files"]:
            path = safe_target(prefix, entry["path"])
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_BINARY and checksum(path.read_bytes()) == entry["sha256"]:
                path.unlink()
                removed.append(entry["path"])
            elif path.exists() or path.is_symlink():
                preserved.append(entry["path"])
        if not preserved:
            receipt_path.unlink()
        print(json.dumps(dict(uninstalled=removed, modified_files_preserved=preserved)))
        return
    if not args.host or not args.data_dir:
        raise ValueError("--host and --data-dir are required for installation")
    firefox = sorted(set(map(firefox_id, args.firefox_id)))
    chrome = sorted(set(map(chrome_id, args.chrome_id)))
    if not (firefox or chrome) or len(firefox) + len(chrome) > 16:
        raise ValueError("Supply 1 to 16 explicit extension IDs; wildcards are forbidden")
    source = args.host.resolve(strict=True)
    if not source.is_file() or not os.access(source, os.X_OK) or source.stat().st_size > MAX_BINARY:
        raise ValueError("Native host must be a built executable of at most 64 MiB")
    root = args.data_dir.resolve(strict=True)
    if not root.is_dir() or not (root / "profiles.json").is_file():
        raise ValueError("Choose an initialized Azrem data root, not a keyring or arbitrary folder")
    library = prefix / ".local/lib/azrem-browser"
    binary = library / "azrem-native-host"
    launcher = library / "azrem-native-messaging"
    config = prefix / ".config/azrem/native-messaging.json"
    launch = ("#!/usr/bin/python3\nimport os, sys\nos.execv(" + repr(str(binary)) + ", [" + repr(str(binary)) + ", '--config', " + repr(str(config)) + ", *sys.argv[1:]])\n").encode()
    files = {
        binary: (source.read_bytes(), 0o700),
        launcher: (launch, 0o700),
        config: (encoded(dict(kind="azrem-native-host", version=1, endpoint_file=str(root / "browser-bridge-endpoint.json"))), 0o600),
    }
    common = dict(name=HOST, description="Azrem restricted local browser bridge", path=str(launcher), type="stdio")
    if firefox:
        files[prefix / f".mozilla/native-messaging-hosts/{HOST}.json"] = (encoded({**common, "allowed_extensions": firefox}), 0o600)
    if chrome:
        manifest = encoded({**common, "allowed_origins": [f"chrome-extension://{identity}/" for identity in chrome]})
        for browser in ["google-chrome", "chromium"]:
            files[prefix / f".config/{browser}/NativeMessagingHosts/{HOST}.json"] = (manifest, 0o600)
    previous = {entry["path"]: entry["sha256"] for entry in old["files"]} if old else {}
    for path, (data, _) in files.items():
        name = str(path.relative_to(prefix))
        safe_target(prefix, name)
        if path.is_symlink() or path.exists() and not path.is_file():
            raise ValueError("Existing non-regular installation target preserved")
        if path.exists() and path.stat().st_size > MAX_BINARY:
            raise ValueError("Oversized existing file preserved")
        if path.exists() and path.read_bytes() != data:
            if not args.replace or previous.get(name) != checksum(path.read_bytes()):
                raise ValueError("Existing or modified file preserved; replace only an intact recorded installation")
    # Replacing may update only the same browser targets; uninstallation is
    # explicit when changing the set of installed browser manifests.
    if old and set(previous) - {str(path.relative_to(prefix)) for path in files}:
        raise ValueError("Uninstall before removing a browser from the installation")
    for path, (data, mode) in files.items():
        atomic(path, data, mode)
    receipt = dict(kind="azrem-native-host-installation", version=1,
                   files=[dict(path=str(path.relative_to(prefix)), sha256=checksum(data), mode=stat.S_IMODE(mode)) for path, (data, mode) in files.items()])
    atomic(receipt_path, encoded(receipt), 0o600)
    print(json.dumps(dict(host=HOST, installed=[entry["path"] for entry in receipt["files"]],
                         firefox_ids=firefox, chrome_ids=chrome, desktop_authorization_required=True), ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as error:
        raise SystemExit(str(error)) from None
