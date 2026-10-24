"""Real native SOP task: no startup execution, navigation, cancel, diagnostic, close.

Build `cargo build -p azrem-core --example sop_fixture --locked` first.
Uses the same isolated X11/AT-SPI machinery as check-native-linux.py.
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


def wait(predicate, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.2)
    raise RuntimeError("Native extension condition timed out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--extract", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azrem-sop-native-", dir="/tmp/opencode") as temporary:
        root = Path(temporary)
        data = root / "data with spaces"
        (data / "pq").mkdir(parents=True)
        block, marker, calls = root / "block", root / "provider-pid", root / "calls"
        wrapper = f"""import os,pathlib,runpy,sys,time
script=sys.argv[1];args=sys.argv[2:]
with open({str(calls)!r},'a') as file:file.write(' '.join(args[:2])+'\\n')
if args and args[0]!='version' and '--help' not in args and pathlib.Path({str(block)!r}).exists():
 pathlib.Path({str(marker)!r}).write_text(str(os.getpid()));time.sleep(60)
sys.argv=[script]+args
runpy.run_path(script,run_name='__main__')
"""
        subprocess.run([str(project / "target/debug/examples/sop_fixture"), str(data / "extensions.json"),
                        "/usr/bin/python3", "-c", wrapper, str(project / "packaging/extensions/gnupg-sop.py")],
                       check=True, capture_output=True, timeout=60)
        initial_calls = calls.read_text()
        environment = dict(os.environ)
        environment.pop("NO_AT_BRIDGE", None)
        environment.pop("APPIMAGE_EXTRACT_AND_RUN", None)
        environment["AZREM_DATA_DIR"] = str(root / "unselected data")
        if args.extract:
            environment["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        binary = args.binary.resolve(strict=True)
        # A separate inode also avoids holding a build artifact open during packaging.
        if binary.suffix != ".AppImage":
            copied = root / "azrem"
            shutil.copy2(binary, copied)
            binary = copied

        def registry():
            return json.loads((data / "extensions.json").read_text())["providers"][0]

        def start_blocked(app):
            block.write_text("test-only blocking flag")
            marker.unlink(missing_ok=True)
            qa.click(app, "Moteurs")
            qa.click(app, "Tester l’interopérabilité publique")
            wait(marker.exists)

        def first_scenario(app):
            qa.click(app, "Moteurs")
            qa.wait_control(app, "Tester l’interopérabilité publique", qa.Atspi.Role.PUSH_BUTTON)
            assert calls.read_text() == initial_calls, "Provider executed at startup/list refresh"
            start_blocked(app)
            child = int(marker.read_text())
            qa.click(app, "Le projet")
            qa.click(app, "Annuler la tâche")
            qa.wait_control(app, "Masquer", qa.Atspi.Role.PUSH_BUTTON)
            wait(lambda: not Path(f"/proc/{child}").exists())
            assert registry()["diagnostic"] is None
            block.unlink()
            qa.click(app, "Moteurs")
            qa.click(app, "Tester l’interopérabilité publique")
            wait(lambda: registry()["diagnostic"] is not None)
            diagnostic = registry()["diagnostic"]
            assert diagnostic["encrypt"] and diagnostic["verify"] and diagnostic["rejects_tampering"]
            assert not registry()["enabled"]
            qa.wait_control(app, "Activer", qa.Atspi.Role.PUSH_BUTTON)
            print(json.dumps({"no_startup_execution": True, "navigation_during_task": True,
                              "cancelled_child_reaped": True, "real_sop_diagnostic": diagnostic}), flush=True)

        qa.run(binary, data, environment, scenario=first_scenario)
        # The second launch also verifies native shutdown of a currently blocked provider.
        qa.run(binary, data, environment, restored=True, before_close=start_blocked)
        child = int(marker.read_text())
        assert not Path(f"/proc/{child}").exists()
        assert not (root / "unselected data").exists()
        print(json.dumps({"native_close_cancelled_provider": True, "restored_session": True}), flush=True)


if __name__ == "__main__":
    main()
