"""Build six independently adapted, explicitly scoped .azmod packages.
Signing keys are supplied by the publisher, never bundled or generated implicitly.
Build and strip target/debug/examples/im_adapter and build module_package first.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--release", required=True, type=int)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    source = project / "packaging/extensions/adapters"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    for manifest in sorted((source / "manifests").glob("*.json")):
        definition = json.loads(manifest.read_text())
        with tempfile.TemporaryDirectory(prefix="azrem-adapter-build-") as temporary:
            root = Path(temporary)
            shutil.copy2(manifest, root / "module.json")
            shutil.copy2(source / "runtime.py", root / "runtime.py")
            if manifest.stem == "im":
                shutil.copy2(project / "target/debug/examples/im_adapter", root / "im-codec")
            target = output / f"{definition['id']}_{definition['version']}_{args.release}.azmod"
            subprocess.run([str(project / "target/debug/examples/module_package"), "pack", str(args.key.resolve(strict=True)), str(root), str(args.release), str(target)], check=True)


if __name__ == "__main__":
    main()
