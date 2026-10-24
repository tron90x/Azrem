"""Desktop -> authorized Unix API -> actual Native Messaging connector.
Browser launch conventions are simulated; no website/add-on is installed.
All profiles, registrations and approval IDs belong to disposable fixtures.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location("native_qa", Path(__file__).with_name("check-native-linux.py"))
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)
project = Path(__file__).resolve().parents[1]


def message(launcher, arguments, operation):
    request = dict(api_version=1, request_id="native-fixture", operation=operation)
    data = json.dumps(request).encode("utf-8")
    output = subprocess.run([str(launcher), *arguments], input=struct.pack("=I", len(data)) + data, capture_output=True, check=True, timeout=15)
    assert not output.stderr, output.stderr.decode(errors="replace")
    assert len(output.stdout) >= 4
    length = struct.unpack("=I", output.stdout[:4])[0]
    assert length == len(output.stdout)-4
    return json.loads(output.stdout[4:])


def wait(predicate):
    deadline = time.monotonic()+20
    while not predicate():
        assert time.monotonic() < deadline, "Browser bridge native condition timed out"
        time.sleep(.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host", type=Path, default=project / "target/debug/azrem-native-host")
    parser.add_argument("--extract",action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azrem-browser-native-", dir="/tmp/opencode") as temporary:
        root = Path(temporary)
        data = root / "data"
        home = root / "registration home"
        environment = dict(os.environ)
        environment.pop("NO_AT_BRIDGE", None)
        environment.pop("APPIMAGE_EXTRACT_AND_RUN", None)
        if args.extract:
            environment["APPIMAGE_EXTRACT_AND_RUN"]="1"
        binary=args.binary.resolve(strict=True)
        if binary.suffix!=".AppImage":
            copied = root / "azrem"
            shutil.copy2(binary,copied)
            binary=copied
        chrome = "a"*32
        firefox = "native-fixture@example.invalid"

        def scenario(app):
            qa.click(app, "Profils")
            enabled = qa.wait_control(app, "Autoriser la lecture du catalogue de ce profil", qa.Atspi.Role.CHECK_BOX)
            assert enabled.get_action_iface().do_action(0)
            qa.type_text(app, "Identifiants des extensions Chrome/Chromium", chrome, qa.Atspi.Role.ENTRY)
            qa.click(app, "Enregistrer l’autorisation de ce profil")
            wait(lambda: (data / "browser-bridge-endpoint.json").exists())
            subprocess.run(["python3", str(project / "scripts/install-browser-bridge.py"), "--host", str(args.host.resolve(strict=True)), "--data-dir", str(data), "--chrome-id", chrome, "--firefox-id", firefox, "--prefix", str(home)], check=True)
            launcher = home / ".local/lib/azrem-browser/azrem-native-messaging"
            caller = [f"chrome-extension://{chrome}/"]
            hello = message(launcher, caller, {"op":"hello"})
            assert hello["ok"] and hello["result"]["private_operations"] is True
            assert hello["result"]["operations"] == ["hello", "status", "list_profiles", "list_keys", "propose_text", "text_result", "cancel_text"]
            profiles = message(launcher, caller, {"op":"list_profiles"})
            assert profiles["ok"] and [p["id"] for p in profiles["result"]["profiles"]] == ["default"]
            for engine in ["gnupg", "rpgp"]:
                keys = message(launcher, caller, {"op":"list_keys", "profile_id":"default", "engine":engine, "offset":0, "limit":5})
                assert keys["ok"] and keys["result"]["keys"] == []
                assert str(data) not in json.dumps(keys)
            denied = message(launcher, [str(home / f".mozilla/native-messaging-hosts/app.azrem.browser.json"), firefox], {"op":"hello"})
            assert denied["error"]["code"] == "client_not_authorized"
            private = message(launcher, caller, {"op":"decrypt", "password":"must not echo"})
            assert private["error"]["code"] == "invalid_request" and "must not echo" not in json.dumps(private)
            qa.click(app, "Révoquer tous les navigateurs et tous les profils")
            wait(lambda: not (data / "browser-bridge-endpoint.json").exists())
            revoked = message(launcher, caller, {"op":"hello"})
            assert revoked["error"]["code"] == "bridge_unavailable"
            subprocess.run(["python3", str(project / "scripts/install-browser-bridge.py"), "--prefix", str(home), "--uninstall"], check=True)
            print(json.dumps(dict(native_bridge=True, actual_connector=True, chrome_launch=True,
                                  firefox_unapproved_denied=True, public_catalog_only=True,
                                  private_request_denied=True, revoke=True, isolated_install_uninstall=True)), flush=True)
            qa.click(app, "Espace de travail")

        qa.run(binary, data, environment, scenario=scenario)
        assert not (data / "browser-bridge-endpoint.json").exists()
        qa.run(binary, data, environment, restored=True)


if __name__ == "__main__":
    main()
