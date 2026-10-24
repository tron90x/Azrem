"""Check packaged permissions, browser identities and deterministic archives."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]


class BrowserExtensionPackages(unittest.TestCase):
    def test_archives_are_reproducible_and_restricted(self):
        with tempfile.TemporaryDirectory(prefix="azrem-addon-packages-") as temporary:
            output = Path(temporary)
            command = ["python3", str(ROOT / "scripts/build-browser-extensions.py"), "--output", str(output)]
            subprocess.run(command, check=True, capture_output=True)
            metadata = json.loads((output / "extension-identities.json").read_text())
            original = {}
            for package in metadata["packages"]:
                archive = output / package["file"]
                original[archive.name] = archive.read_bytes()
                self.assertEqual(hashlib.sha256(original[archive.name]).hexdigest(), package["sha256"])
                with zipfile.ZipFile(archive) as zipped:
                    manifest = json.loads(zipped.read("manifest.json"))
                    self.assertEqual(set(manifest["permissions"]), {"nativeMessaging", "storage", "activeTab", "scripting"})
                    self.assertFalse(set(manifest) & {"host_permissions", "content_scripts", "externally_connectable", "web_accessible_resources"})
                    self.assertIn("connect-src 'none'", manifest["content_security_policy"]["extension_pages"])
                    if package["browser"] == "firefox":
                        self.assertEqual(manifest["browser_specific_settings"]["gecko"]["id"], metadata["firefox_id"])
                        self.assertEqual(manifest["background"]["scripts"], ["background.mjs"])
                    else:
                        import base64
                        digest = hashlib.sha256(base64.b64decode(manifest["key"])).digest()[:16].hex()
                        self.assertEqual("".join(chr(ord("a") + int(n, 16)) for n in digest), metadata["chrome_id"])
                        self.assertEqual(manifest["background"]["service_worker"], "background.mjs")
            subprocess.run(command, check=True, capture_output=True)
            for name, contents in original.items():
                self.assertEqual((output / name).read_bytes(), contents)


if __name__ == "__main__":
    unittest.main()
