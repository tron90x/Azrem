"""Build Firefox MV3 event-page and Chrome MV3 service-worker packages.
The Chrome public key pins the unpacked development ID; it is not a signing key.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import zipfile


def chrome_identity(public_key):
    digest = hashlib.sha256(base64.b64decode(public_key, validate=True)).digest()[:16].hex()
    return "".join(chr(ord("a")+int(n, 16)) for n in digest)


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=root / "target/browser-extensions")
    args = parser.parse_args()
    source = root / "browser-extensions"
    definition = json.loads((source / "extension.json").read_text())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    identity = chrome_identity(definition["chrome_public_key"])
    common = dict(manifest_version=3, name="Azrem — Key selection", version=definition["version"],
                  description="Select authorized Azrem profiles, local identities and recipient public keys through Native Messaging.",
                  permissions=["nativeMessaging", "storage", "activeTab", "scripting"], incognito="not_allowed",
                  icons={"32":"icons/32.png", "64":"icons/64.png", "128":"icons/128.png"},
                  action=dict(default_title="Azrem"),
                  content_security_policy=dict(extension_pages="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; connect-src 'none'; base-uri 'none'; frame-ancestors 'none'"))
    shared = ["background.mjs", "protocol.mjs", "i18n.mjs", "panel.mjs", "panel.html", "panel.css", "page-field.mjs", "text-actions.mjs", "text-i18n.mjs"]
    packages = []
    for browser in ["firefox", "chrome"]:
        directory = output / browser
        directory.mkdir(exist_ok=True)
        manifest = {**common}
        if browser == "firefox":
            manifest["background"] = dict(scripts=["background.mjs"], type="module")
            manifest["browser_specific_settings"] = dict(gecko=dict(id=definition["firefox_id"], strict_min_version="128.0", data_collection_permissions=dict(required=["none"])))
        else:
            manifest["minimum_chrome_version"] = "116"
            manifest["background"] = dict(service_worker="background.mjs", type="module")
            manifest["key"] = definition["chrome_public_key"]
        (directory / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2)+"\n")
        names = ["manifest.json", *shared]
        for name in shared:
            shutil.copy2(source / "shared" / name, directory / name)
        (directory / "icons").mkdir(exist_ok=True)
        for size in [32,64,128]:
            name = f"icons/{size}.png"
            shutil.copy2(root / f"src-tauri/icons/{size}x{size}.png", directory / name)
            names.append(name)
        suffix = "xpi" if browser == "firefox" else "zip"
        archive = output / f"Azrem_{browser}_{definition['version']}.{suffix}"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as package:
            for name in sorted(names):
                info = zipfile.ZipInfo(name, date_time=(2000,1,1,0,0,0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                package.writestr(info, (directory / name).read_bytes())
        packages.append(dict(browser=browser, file=archive.name, bytes=archive.stat().st_size,
                             sha256=hashlib.sha256(archive.read_bytes()).hexdigest()))
    metadata = dict(kind="azrem-browser-extension-identities", version=1, extension_version=definition["version"],
                    host_name=definition["host_name"], firefox_id=definition["firefox_id"], chrome_id=identity,
                    chrome_id_scope="pinned unpacked development extension, not a Chrome Web Store assignment",
                    firefox_package="unsigned temporary/development installation", packages=packages)
    (output / "extension-identities.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2)+"\n")
    print(json.dumps(metadata, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
