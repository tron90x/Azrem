"""Record the complete serial Rust suite; optional detached execution for long runs."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--background", action="store_true")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version = json.loads((root / "package.json").read_text())["version"]
    target = root / "target/debug"
    target.mkdir(parents=True, exist_ok=True)
    status = target / f"checks-{version}-rust-status.json"
    log = target / f"checks-{version}-rust.log"
    if args.background:
        if status.exists():
            old = json.loads(status.read_text())
            if old.get("state") == "running":
                try:
                    os.kill(old["worker_pid"], 0)
                except ProcessLookupError:
                    pass
                else:
                    raise SystemExit("A recorded Rust check is already running")
        process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--worker"], cwd=root,
                                   start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(json.dumps(dict(worker_pid=process.pid, status=str(status), log=str(log))))
        return
    def report(value):
        temporary = status.with_suffix(".tmp")
        temporary.write_text(json.dumps(value, indent=2) + "\n")
        temporary.replace(status)
    command = ["cargo", "test", "--workspace", "--", "--test-threads=1"]
    started = time.time()
    report(dict(state="running", worker_pid=os.getpid(), command=command))
    with log.open("w") as output:
        result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
    report(dict(state="completed" if result.returncode == 0 else "failed", returncode=result.returncode,
                elapsed_seconds=round(time.time()-started, 2), command=command))
    if not args.worker:
        print(log.read_text())
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
