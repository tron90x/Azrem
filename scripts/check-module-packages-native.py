"""Native E regression: real signed/boxed module, rollback and publisher revoke.
Build managed_module_fixture first. All publishing material and profiles are fixtures.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location("native_qa", Path(__file__).with_name("check-native-linux.py"))
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)
project = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--extract", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azrem-managed-", dir="/tmp/opencode") as temporary:
        root = Path(temporary)
        data = root / "data"
        subprocess.run([str(project / "target/debug/examples/managed_module_fixture"), str(data)], check=True, timeout=30)
        environment = dict(os.environ)
        environment.pop("NO_AT_BRIDGE", None)
        environment.pop("APPIMAGE_EXTRACT_AND_RUN", None)
        if args.extract:
            environment["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        binary = args.binary.resolve(strict=True)
        if binary.suffix != ".AppImage":
            copied = root / "azrem"
            shutil.copy2(binary, copied)
            binary = copied

        def scenario(app):
            # Wait for profile preferences/vault bootstrap, not just the first
            # editable WebView frame which can still be replaced asynchronously.
            qa.click(app, "Profils")
            qa.wait_control(app, "Créer le coffre et conserver", qa.Atspi.Role.PUSH_BUTTON)
            qa.click(app, "Espace de travail")
            qa.type_text(app, "Entrée", "native boxed module source", qa.Atspi.Role.ENTRY)
            initial = qa.Atspi.Text.get_text(qa.find(app, "Entrée", qa.Atspi.Role.ENTRY), 0, -1)
            assert initial == "native boxed module source", repr(initial)
            qa.click(app, "Moteurs")
            qa.click(app, "Activer")
            grant = qa.wait_control(app, "Texte du document ciblé", qa.Atspi.Role.CHECK_BOX)
            assert grant.get_action_iface().do_action(0)
            qa.click(app, "Enregistrer les autorisations")
            qa.type_text(app, "Line prefix", "prefix ", qa.Atspi.Role.ENTRY)
            prefix = qa.Atspi.Text.get_text(qa.find(app, "Line prefix", qa.Atspi.Role.ENTRY), 0, -1)
            assert prefix == "prefix ", repr(prefix)
            qa.click(app, "Exécuter l’action")
            qa.click(app, "Remplacer l’entrée du document ciblé")
            qa.click(app, "Espace de travail")
            actual = qa.Atspi.Text.get_text(qa.wait_control(app, "Entrée", qa.Atspi.Role.ENTRY), 0, -1)
            assert actual == "prefix native boxed module source", repr(actual)
            qa.click(app, "Moteurs")
            qa.click(app, "Revenir à la version conservée")
            deadline = time.monotonic() + 15
            while True:
                entry = json.loads((data / "application-modules.json").read_text())["modules"][0]
                if entry["manifest"]["version"] == "1.0.0" and not entry["enabled"] and not entry["grants"]:
                    break
                assert time.monotonic() < deadline, "Rollback did not reset authorizations"
                time.sleep(.2)
            assert entry["isolation"] == "bubblewrap"
            assert entry["installation"]["highest_release"] == 2
            qa.click(app, "Révoquer cet éditeur")
            deadline = time.monotonic() + 15
            while json.loads((data / "module-publishers.json").read_text())["publishers"][0]["enabled"]:
                assert time.monotonic() < deadline, "Publisher not revoked"
                time.sleep(.2)
            print(json.dumps(dict(native_signed_module=True, bubblewrap_required=True,
                                  explicit_apply=True, rollback_permissions_cleared=True,
                                  publisher_revoked=True)), flush=True)
            qa.click(app, "Espace de travail")
            qa.click(app, "Nouveau texte")

        qa.run(binary, data, environment, scenario=scenario)
        qa.run(binary, data, environment, restored=True)


if __name__ == "__main__":
    main()
