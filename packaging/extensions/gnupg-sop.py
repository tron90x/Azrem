#!/usr/bin/env python3
"""SOP messaging example: public operations and explicitly granted Linux FD secrets.

Protected keys/passwords are accepted through @FD only; never argv values.
This ordinary process is not a sandbox. Private temporary work lives below the
broker's work directory, and its foreground agent remains in the supervised group.
"""
import datetime
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time


def fd(spec):
    if not spec.startswith("@FD:") or not spec[4:].isdigit() or int(spec[4:]) < 3:
        raise ValueError("this example requires dedicated @FD inputs")
    return int(spec[4:])


def run(command, password_fd=None, **options):
    if password_fd is not None:
        os.lseek(password_fd, 0, os.SEEK_SET)
        command = command[:1] + ["--pinentry-mode", "loopback", "--passphrase-fd", str(password_fd)] + command[1:]
    process = subprocess.Popen(command, stderr=subprocess.PIPE,
                               pass_fds=() if password_fd is None else (password_fd,), **options)
    diagnostics = process.stderr.read(1024 * 1024 + 1)
    if len(diagnostics) > 1024 * 1024:
        process.kill()
    status = process.wait()
    if status or len(diagnostics) > 1024 * 1024:
        raise ValueError("GnuPG operation failed")
    return diagnostics


def verification_records(status):
    result = []
    for line in status.decode("utf8", errors="replace").splitlines():
        if line.startswith("[GNUPG:] VALIDSIG "):
            fields = line.split()
            primary = fields[11] if len(fields) > 11 else fields[2]
            stamp = datetime.datetime.fromtimestamp(int(fields[4]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            result.append(f"{stamp} {fields[2]} {primary}\n")
    return "".join(result).encode()


def main():
    if len(sys.argv) < 2:
        raise ValueError("expected SOP operation")
    operation, args = sys.argv[1], sys.argv[2:]
    if operation == "version":
        print("~draft-dkg-openpgp-stateless-cli-16" if args == ["--sop-spec"] else "Azrem GnuPG SOP messaging example 2")
        return
    if operation not in ("encrypt", "verify", "sign", "decrypt"):
        sys.exit(69)
    if args == ["--help"]:
        print("Usage: sop", operation, "--with-key-password=@FD:N -- @FD:M; public certificates by filename")
        return
    named = {}
    for arg in args:
        if arg.startswith("--") and "=" in arg:
            name, value = arg.split("=", 1)
            named.setdefault(name, []).append(value)
    files = [arg for arg in args if arg != "--" and not arg.startswith("--")]
    signing_key = named.get("--sign-with", [None])[0]
    private_key = signing_key if operation == "encrypt" else files[0] if operation in ("sign", "decrypt") and files else None
    password_fd = fd(named["--with-key-password"][0]) if private_key else None
    certificates = files if operation == "encrypt" else files[1:] if operation == "verify" else named.get("--verify-with", [])
    parent = os.environ.get("AZREM_SOP_WORKDIR")
    with tempfile.TemporaryDirectory(prefix="azrem-sop-", dir=parent) as home:
        os.chmod(home, 0o700)
        base = ["gpg", "--no-options", "--homedir", home, "--batch", "--no-tty", "--no-autostart", "--status-fd", "2"]
        agent = None
        try:
            for certificate in certificates:
                run(base + ["--import", certificate], stdout=subprocess.DEVNULL)
            recipients = []
            if operation == "encrypt":
                # Capture only explicitly supplied recipients BEFORE importing the signer.
                listed = subprocess.check_output(base + ["--with-colons", "--list-keys"], stderr=subprocess.DEVNULL).decode()
                primary = False
                for line in listed.splitlines():
                    fields = line.split(":")
                    if fields[0] == "pub": primary = True
                    elif fields[0] == "fpr" and primary:
                        recipients.append(fields[9]); primary = False
                if not recipients: raise ValueError("no public recipients")
            if private_key:
                agent = subprocess.Popen(["gpg-agent", "--homedir", home, "--daemon", "--no-detach", "--allow-loopback-pinentry"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                socket = subprocess.check_output(["gpgconf", "--homedir", home, "--list-dirs", "agent-socket"], stderr=subprocess.DEVNULL).decode().strip()
                end = time.monotonic() + 5
                while not pathlib.Path(socket).exists():
                    if agent.poll() not in (None, 0) or time.monotonic() > end: raise ValueError("foreground agent unavailable")
                    time.sleep(.02)
                while True:
                    connection = subprocess.run(["gpg-connect-agent", "--no-autostart", "--homedir", home, "GETINFO pid", "/bye"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    if connection.returncode == 0:
                        information = connection.stdout.decode(); break
                    if time.monotonic() > end: raise ValueError("foreground agent not ready")
                    time.sleep(.02)
                actual_pid = int(next(line[2:] for line in information.splitlines() if line.startswith("D ")))
                if os.getpgid(actual_pid) != os.getpgrp(): raise ValueError("agent escaped supervised process group")
                key_fd = fd(private_key)
                with os.fdopen(os.dup(key_fd), "rb") as source:
                    key = source.read(32 * 1024 * 1024 + 1)
                if len(key) > 32 * 1024 * 1024: raise ValueError("key limit")
                os.lseek(password_fd, 0, os.SEEK_SET)
                process = subprocess.Popen(base + ["--pinentry-mode", "loopback", "--passphrase-fd", str(password_fd), "--import"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, pass_fds=(password_fd,))
                _, diagnostics = process.communicate(key)
                if process.returncode: raise ValueError("private key import failed")
            if operation in ("encrypt", "sign"):
                command = base + ([] if "--no-armor" in args else ["--armor"])
                if operation == "encrypt":
                    command += ["--trust-model", "always", "--cipher-algo", "AES256"]
                    for recipient in recipients: command += ["--recipient", recipient]
                    command += ["--sign", "--encrypt"] if signing_key else ["--encrypt"]
                else: command += ["--detach-sign"]
                run(command, password_fd, stdin=sys.stdin.buffer, stdout=sys.stdout.buffer)
            elif operation == "verify":
                if not files or not certificates: raise ValueError("signature/certificates required")
                status = run(base + ["--verify", "--", files[0], "-"], stdin=sys.stdin.buffer, stdout=subprocess.DEVNULL)
                sys.stdout.buffer.write(verification_records(status))
            else:
                with tempfile.TemporaryFile(dir=home) as clear:
                    status = run(base + ["--decrypt"], password_fd, stdin=sys.stdin.buffer, stdout=clear)
                    if "--verifications-out" in named:
                        if not certificates: raise ValueError("verification certificates required")
                        os.write(fd(named["--verifications-out"][0]), verification_records(status))
                    clear.seek(0); shutil.copyfileobj(clear, sys.stdout.buffer, 65536)
        finally:
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if agent is not None:
                if agent.poll() is None: agent.terminate()
                try: agent.wait(timeout=2)
                except subprocess.TimeoutExpired: agent.kill(); agent.wait()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, IndexError, subprocess.SubprocessError) as error:
        print("SOP example operation failed:", str(error), file=sys.stderr)
        sys.exit(3)
