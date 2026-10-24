"""Disposable, real Roundcube + GreenMail installation for browser integration QA.

Downloads are cached under target/webmail-tools; no system package is installed.
Roundcube's application/editor sources are unmodified. All services bind loopback.
"""
import argparse
import hashlib
import imaplib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import time
import urllib.request
import select
import socketserver
import threading
from email import policy
from email.parser import BytesParser

PROJECT = Path(__file__).resolve().parents[1]
TOOLS = PROJECT / "target/webmail-tools"
ROUNDCUBE = {
    "version": "1.7.5",
    "url": "https://github.com/roundcube/roundcubemail/releases/download/1.7.5/roundcubemail-1.7.5-complete.tar.gz",
    "sha256": "93a66c94e3efff7db93187c1c9d7f35546647a3e1e7b9327cc87911564edf9d1",
}
GREENMAIL = {
    "version": "2.1.14",
    "url": "https://repo.maven.apache.org/maven2/com/icegreen/greenmail-standalone/2.1.14/greenmail-standalone-2.1.14.jar",
    "sha256": "0381392f3a44e4d8ae78051778440f58820d01acaf5757c3f43649deda8c1d23",
}


def digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def download(definition, target):
    if not target.exists():
        staged = target.with_suffix(target.suffix + ".part")
        with urllib.request.urlopen(definition["url"], timeout=60) as source, staged.open("wb") as output:
            shutil.copyfileobj(source, output)
        if digest(staged) != definition["sha256"]:
            staged.unlink()
            raise RuntimeError("Downloaded tool digest mismatch")
        staged.replace(target)
    if digest(target) != definition["sha256"]:
        raise RuntimeError("Cached tool digest mismatch: " + str(target))


def prepare():
    TOOLS.mkdir(parents=True, exist_ok=True)
    download(ROUNDCUBE, TOOLS / "roundcube.tar.gz")
    download(GREENMAIL, TOOLS / "greenmail.jar")
    receipt = TOOLS / "php-packages.json"
    if not receipt.exists():
        packages = ["php8.3-cli", "php8.3-common", "php8.3-sqlite3", "php8.3-mbstring", "php8.3-xml", "php8.3-intl", "libonig5"]
        debs = TOOLS / "debs"
        debs.mkdir(exist_ok=True)
        records = []
        for name in packages:
            output = subprocess.check_output(["apt-cache", "show", "--no-all-versions", name], text=True)
            fields = dict(line.split(": ", 1) for line in output.split("\n\n")[0].splitlines() if ": " in line and not line.startswith(" "))
            subprocess.run(["apt-get", "download", f"{name}={fields['Version']}"], cwd=debs, check=True)
            archive = debs / Path(fields["Filename"]).name
            if digest(archive) != fields["SHA256"]:
                raise RuntimeError("Debian package digest mismatch: " + name)
            subprocess.run(["dpkg-deb", "-x", str(archive), str(TOOLS / "php")], check=True)
            records.append({"package": name, "version": fields["Version"], "sha256": fields["SHA256"], "file": archive.name})
        receipt.write_text(json.dumps(records, indent=2) + "\n")
    records=json.loads(receipt.read_text())
    # Recreate the portable PHP runtime from its recorded, verified packages.
    for record in records:
        archive=TOOLS / "debs" / record["file"]
        if digest(archive)!=record["sha256"]:raise RuntimeError("Cached PHP package digest mismatch")
        subprocess.run(["dpkg-deb","-x",str(archive),str(TOOLS / "php")],check=True)
    return records


def port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Roundcube:
    def __init__(self, root):
        self.root = Path(root)
        self.processes = []
        self.logs = []
        self.smtp_proxy = None
        self.smtp_contacts = 0
        self.user = "azrem@example.invalid"
        self.password = "roundcube ephemeral mailbox phrase"
        self.provenance = {"roundcube": ROUNDCUBE, "greenmail": GREENMAIL}

    def php(self):
        modules = TOOLS / "php/usr/lib/php/20230831"
        return [str(TOOLS / "php/usr/bin/php8.3"), "-n", "-d", f"extension_dir={modules}",
                *[argument for name in ["ctype", "dom", "fileinfo", "iconv", "intl", "mbstring", "pdo", "pdo_sqlite", "xml", "xmlreader", "xmlwriter"] for argument in ["-d", f"extension={name}"]],
                "-d", f"session.save_path={self.root / 'sessions'}"]

    def start(self, command, name):
        log = (self.root / (name + ".log")).open("wb")
        self.logs.append(log)
        process = subprocess.Popen(command, cwd=self.root, env=self.environment, stdout=log, stderr=log)
        self.processes.append(process)
        return process

    def __enter__(self):
        try:
            self.provenance["php_packages"] = prepare()
            self.root.mkdir(mode=0o700, parents=True)
            (self.root / "sessions").mkdir(mode=0o700)
            self.environment = {**os.environ, "HOME": str(self.root), "LD_LIBRARY_PATH": str(TOOLS / "php/usr/lib/x86_64-linux-gnu")}
            php_version = subprocess.check_output([*self.php(), "-v"], env=self.environment, text=True)
            assert php_version.startswith("PHP 8.3"), php_version
            self.provenance["php"] = php_version.splitlines()[0]
            self.provenance["php_binary_sha256"] = digest(TOOLS / "php/usr/bin/php8.3")
            with tarfile.open(TOOLS / "roundcube.tar.gz") as archive:
                archive.extractall(self.root, filter="data")
            self.webroot = next(self.root.glob("roundcubemail-*"))
            self.imap_port, self.smtp_port, self.http_port = port(), port(), port()
            self.url = f"http://127.0.0.1:{self.http_port}/"
            self.start([shutil.which("java") or "java", "-Xmx192m", f"-Dgreenmail.imap.hostname=127.0.0.1", f"-Dgreenmail.imap.port={self.imap_port}",
                        "-Dgreenmail.smtp.hostname=127.0.0.1", f"-Dgreenmail.smtp.port={self.smtp_port}", "-Dgreenmail.users.login=email",
                        f"-Dgreenmail.users=azrem:{self.password}@example.invalid", "-jar", str(TOOLS / "greenmail.jar")], "greenmail")
            deadline = time.monotonic() + 30
            while True:
                try:
                    with imaplib.IMAP4("127.0.0.1", self.imap_port, timeout=3) as mailbox:
                        mailbox.login(self.user, self.password)
                    break
                except (OSError, imaplib.IMAP4.error):
                    assert time.monotonic() < deadline, (self.root / "greenmail.log").read_text()
                    time.sleep(.1)
            fixture=self
            class SMTPProxy(socketserver.BaseRequestHandler):
                def handle(self):
                    fixture.smtp_contacts+=1
                    with socket.create_connection(("127.0.0.1",fixture.smtp_port),timeout=3) as upstream:
                        while True:
                            readable,_,_=select.select([self.request,upstream],[],[],1)
                            for source in readable:
                                data=source.recv(65536)
                                if not data:return
                                (upstream if source is self.request else self.request).sendall(data)
            self.smtp_proxy=socketserver.ThreadingTCPServer(("127.0.0.1",0),SMTPProxy)
            self.smtp_proxy.daemon_threads=True
            threading.Thread(target=self.smtp_proxy.serve_forever,daemon=True).start()
            db = self.root / "roundcube.sqlite"
            subprocess.run([*self.php(), "-r", '$db=new PDO("sqlite:".$argv[1]);$db->exec(file_get_contents($argv[2]));', str(db), str(self.webroot / "SQL/sqlite.initial.sql")], env=self.environment, check=True)
            config = {"db_dsnw": "sqlite:///" + str(db), "imap_host": f"127.0.0.1:{self.imap_port}", "smtp_host": f"127.0.0.1:{self.smtp_proxy.server_address[1]}",
                      "smtp_user": "%u", "smtp_pass": "%p", "des_key": "azrem-roundcube-fixture!!", "auto_create_user": True, "language": "en_US",
                      "htmleditor": 0, "draft_autosave": 0, "skin": "elastic", "support_url": "", "log_driver": "file", "session_lifetime": 30,
                      "drafts_mbox": "Drafts", "sent_mbox": "Sent", "trash_mbox": "Trash", "junk_mbox": "Junk", "enable_installer": False}
            def php_value(value):
                return json.dumps(value, ensure_ascii=False).replace("\\/", "/")
            (self.webroot / "config/config.inc.php").write_text("<?php\n" + "\n".join(f"$config[{php_value(k)}] = {php_value(v)};" for k, v in config.items()) + "\n")
            self.start([*self.php(), "-S", f"127.0.0.1:{self.http_port}", "-t", str(self.webroot / "public_html")], "roundcube")
            deadline = time.monotonic() + 20
            while True:
                try:
                    with urllib.request.urlopen(self.url, timeout=3) as response:
                        page = response.read().decode()
                    assert "rcmloginuser" in page, page[:2000]
                    break
                except OSError:
                    assert time.monotonic() < deadline, (self.root / "roundcube.log").read_text()
                    time.sleep(.1)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def configuration(self):
        return {"url": self.url, "username": self.user, "password": self.password, "version": ROUNDCUBE["version"]}

    def verify_drafts(self, expected):
        assert self.smtp_contacts==0,"Composer actions must not initiate SMTP connections"
        proof = []
        with imaplib.IMAP4("127.0.0.1", self.imap_port, timeout=10) as mailbox:
            mailbox.login(self.user, self.password)
            assert mailbox.select("INBOX", readonly=True)[1] == [b"0"], "No mail should have been sent"
            if mailbox.select("Sent", readonly=True)[0] == "OK":
                assert mailbox.search(None, "ALL")[1] == [b""], "No sent messages expected"
            assert mailbox.select("Drafts", readonly=True)[0] == "OK"
            for case in expected:
                status, numbers = mailbox.search(None, "HEADER", "Subject", f'"{case["subject"]}"')
                assert status == "OK" and numbers[0], f"Draft absent: {case['subject']}"
                status, data = mailbox.fetch(numbers[0].split()[-1], "(RFC822)")
                raw = next(item[1] for item in data if isinstance(item, tuple))
                message = BytesParser(policy=policy.default).parsebytes(raw)
                body = message.get_body(preferencelist=("plain",)) or message
                text = body.get_content().replace("\r\n", "\n").rstrip("\n")
                assert text == case["ciphertext"].replace("\r\n", "\n").rstrip("\n"), "Saved MIME body differs from inserted ciphertext"
                assert str(message["Subject"]) == case["subject"]
                assert "recipient@example.invalid" in str(message["To"])
                assert body.get_content_type() == "text/plain"
                assert "BEGIN PGP MESSAGE" in text
                proof.append({"browser": case["browser"], "subject": case["subject"], "body_type": body.get_content_type(), "draft_mime_sha256": hashlib.sha256(raw).hexdigest(), "inserted_ciphertext_sha256":hashlib.sha256(case["ciphertext"].encode()).hexdigest(),"comparison":"CRLF normalized to LF; trailing LF ignored in armored block only","stored_body_matches": True})
        return proof

    def __exit__(self, *_):
        if self.smtp_proxy:
            self.smtp_proxy.shutdown()
            self.smtp_proxy.server_close()
        for process in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for log in self.logs:
            log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", action="store_true", required=True)
    parser.parse_args()
    print(json.dumps({"roundcube": ROUNDCUBE, "greenmail": GREENMAIL, "php_packages": prepare()}, indent=2))
