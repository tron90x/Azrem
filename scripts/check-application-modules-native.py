"""Native API v1 regression with a real Python module and isolated profile.
Build application_module_fixture first. Uses the shared X11/AT-SPI QA harness.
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
    with tempfile.TemporaryDirectory(prefix="azrem-module-", dir="/tmp/opencode") as temporary:
        root = Path(temporary)
        data = root / "data"
        (data / "pq").mkdir(parents=True, mode=0o700)
        subprocess.run([str(project / "target/debug/examples/application_module_fixture"), str(data),
                        str(project / "packaging/extensions/text-tools/module.json")], check=True, timeout=30)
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
            qa.type_text(app, "Entrée", "native module source", qa.Atspi.Role.ENTRY)
            qa.click(app, "Moteurs")
            qa.click(app, "Activer")
            grant = qa.wait_control(app, "Texte du document ciblé", qa.Atspi.Role.CHECK_BOX)
            assert grant.get_action_iface().do_action(0)
            qa.click(app, "Enregistrer les autorisations")
            qa.type_text(app, "Line prefix", "prefix ", qa.Atspi.Role.ENTRY)
            qa.click(app, "Exécuter l’action")
            qa.click(app, "Remplacer l’entrée du document ciblé")
            qa.click(app, "Espace de travail")
            actual = qa.Atspi.Text.get_text(qa.wait_control(app, "Entrée", qa.Atspi.Role.ENTRY), 0, -1)
            assert actual == "prefix native module source", repr(actual)
            qa.click(app, "Moteurs")
            qa.click(app, "Recontrôler et désactiver")
            deadline = time.monotonic() + 15
            while True:
                entry = json.loads((data / "application-modules.json").read_text())["modules"][0]
                if not entry["enabled"] and not entry["grants"]:
                    break
                assert time.monotonic() < deadline, "Recheck did not revoke permissions"
                time.sleep(.2)
            print(json.dumps(dict(native_application_module=True, declarative_form=True,
                                  explicit_target_apply=True, recheck_revokes=True)), flush=True)
            qa.click(app, "Espace de travail")
            qa.click(app, "Nouveau texte")

        qa.run(binary, data, environment, scenario=scenario)
        qa.run(binary, data, environment, restored=True)


if __name__ == "__main__":
    main()
