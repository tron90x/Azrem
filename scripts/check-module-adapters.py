"""Build and execute all six signed adapters with disposable publishing keys.
Requires the built module_package, stripped im_adapter, check_module_adapters.
Uses real Bubblewrap and local HTTP fixtures; no personal profile or public server.
"""
from pathlib import Path
import subprocess
import tempfile


def main():
    project = Path(__file__).resolve().parents[1]
    sdk = project / "target/debug/examples/module_package"
    with tempfile.TemporaryDirectory(prefix="azrem-adapters-acceptance-", dir="/tmp/opencode") as temporary:
        root = Path(temporary)
        key = root / "publisher.key"
        output = root / "packages"
        subprocess.run([str(sdk), "keygen", str(key)], check=True)
        subprocess.run(["python3", str(project / "scripts/build-module-adapters.py"), "--key", str(key), "--output", str(output), "--release", "1"], check=True)
        subprocess.run([str(project / "target/debug/examples/check_module_adapters"), str(output)], check=True, timeout=120)


if __name__ == "__main__":
    main()
