"""Installer tests use a disposable home, never the user's browser registrations."""
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT / "scripts/install-browser-bridge.py"
HOST = "app.azrem.browser"


class Installation(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="azrem-host-install-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "isolated home"
        self.data = self.root / "data root"
        self.data.mkdir()
        (self.data / "profiles.json").write_text("{}")
        self.binary = self.root / "source host"
        self.binary.write_text("#!/usr/bin/python3\nraise SystemExit(0)\n")
        self.binary.chmod(0o700)

    def install(self, *extra, success=True):
        command = ["python3", str(SCRIPT), "--prefix", str(self.home), "--host", str(self.binary), "--data-dir", str(self.data),
                   "--firefox-id", "fixture@example.invalid", "--chrome-id", "a"*32, *extra]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result

    def test_manifests_are_browser_specific_private_and_do_not_enable_the_desktop(self):
        self.install()
        firefox = json.loads((self.home / f".mozilla/native-messaging-hosts/{HOST}.json").read_text())
        chrome = json.loads((self.home / f".config/google-chrome/NativeMessagingHosts/{HOST}.json").read_text())
        self.assertEqual(firefox["allowed_extensions"], ["fixture@example.invalid"])
        self.assertNotIn("allowed_origins", firefox)
        self.assertEqual(chrome["allowed_origins"], ["chrome-extension://"+"a"*32+"/"])
        self.assertNotIn("allowed_extensions", chrome)
        self.assertTrue(Path(chrome["path"]).is_absolute())
        self.assertEqual(stat.S_IMODE(Path(chrome["path"]).stat().st_mode), 0o700)
        config = self.home / ".config/azrem/native-messaging.json"
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
        self.assertNotIn("token", json.loads(config.read_text()))
        self.assertFalse((self.data / "browser-bridge.json").exists())
        self.install()  # Same installation is idempotent.

    def test_uninstallation_preserves_modified_files(self):
        self.install()
        manifest = self.home / f".config/google-chrome/NativeMessagingHosts/{HOST}.json"
        manifest.write_text('{"personal":"preserve"}')
        result = subprocess.run(["python3", str(SCRIPT), "--prefix", str(self.home), "--uninstall"], capture_output=True, text=True, check=True)
        self.assertEqual(manifest.read_text(), '{"personal":"preserve"}')
        self.assertIn(str(manifest.relative_to(self.home)), json.loads(result.stdout)["modified_files_preserved"])

    def test_replacement_is_explicit_and_rejects_unrecorded_or_modified_targets(self):
        target = self.home / ".local/lib/azrem-browser/azrem-native-host"
        target.parent.mkdir(parents=True)
        target.write_text("unrelated executable")
        self.install("--replace", success=False)
        self.assertEqual(target.read_text(), "unrelated executable")
        target.unlink()
        self.install()
        self.binary.write_text("#!/usr/bin/python3\nprint('new fixture')\n")
        self.install(success=False)
        self.install("--replace")
        self.assertEqual(target.read_text(), self.binary.read_text())

    def test_wildcard_identifiers_are_rejected_before_registration(self):
        self.install("--firefox-id", "*", success=False)
        self.assertFalse((self.home / ".config/azrem/native-messaging.json").exists())


if __name__ == "__main__":
    unittest.main()
