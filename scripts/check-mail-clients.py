#!/usr/bin/env python3
"""Read the generated interoperability corpus in isolated Thunderbird and NeoMutt profiles.

Generate it first with cargo run -p azrem-core --example mail_interop -- generate DIR.
No real accounts, user profiles or external mail servers are used.
"""
import argparse
import email.policy
from email.parser import BytesParser
import fcntl
import json
import os
import pathlib
import pty
import select
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import termios
import time


class Marionette:
    def __init__(self, port):
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=2)
        self.socket.settimeout(120)
        self.buffer, self.serial = b"", 0
        self.receive()
        self.command("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {}}})
        self.command("Marionette:SetContext", {"value": "chrome"})
        self.command("WebDriver:SetTimeouts", {"script": 120000})

    def receive(self):
        while b":" not in self.buffer:
            chunk = self.socket.recv(65536)
            if not chunk:
                raise RuntimeError("Marionette connection closed")
            self.buffer += chunk
        size, body = self.buffer.split(b":", 1)
        size = int(size)
        while len(body) < size:
            chunk = self.socket.recv(65536)
            if not chunk:
                raise RuntimeError("Marionette response truncated")
            body += chunk
        self.buffer = body[size:]
        return json.loads(body[:size])

    def command(self, command, parameters):
        self.serial += 1
        wire = json.dumps([0, self.serial, command, parameters]).encode()
        self.socket.sendall(str(len(wire)).encode() + b":" + wire)
        response = self.receive()
        if response[2]:
            raise RuntimeError(response[2])
        return response[3]

    def run(self, script, args=None):
        wrapped = "let done=arguments[arguments.length-1]; (async()=>{" + script + "})().then(value=>done({ok:true,value}),error=>done({ok:false,error:String(error),stack:error.stack}));"
        result = self.command("WebDriver:ExecuteAsyncScript", {"script": wrapped, "args": args or [], "newSandbox": False, "sandbox": "system"})
        value = result.get("value", result)
        if not value.get("ok"):
            raise RuntimeError(value)
        return value.get("value")


def thunderbird(binary, corpus, root, manifest):
    profile = root / "thunderbird-profile"
    profile.mkdir(mode=0o700)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    prefs = {"marionette.port": port, "marionette.enabled": True, "mail.provider.enabled": False, "mail.shell.checkDefaultClient": False, "mail.startup.enabledMailCheckOnce": False, "app.update.auto": False, "datareporting.policy.dataSubmissionEnabled": False, "toolkit.telemetry.enabled": False, "mailnews.start_page.enabled": False, "mail.openMessageBehavior": 0, "mailnews.message_display.disable_remote_image": True}
    (profile / "user.js").write_text("\n".join(f"user_pref({json.dumps(key)}, {json.dumps(value)});" for key, value in prefs.items()))
    with (root / "thunderbird.log").open("wb") as log:
        process = subprocess.Popen([binary, "--headless", "--no-remote", "--profile", str(profile), "--marionette", "--remote-allow-system-access", "--offline"], stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "HOME": str(root), "MOZ_CRASHREPORTER_DISABLE": "1"})
        try:
            client = None
            for _ in range(120):
                if process.poll() is not None:
                    raise RuntimeError("Thunderbird exited; inspect thunderbird.log")
                try:
                    client = Marionette(port)
                    break
                except (ConnectionRefusedError, TimeoutError):
                    time.sleep(.5)
            if client is None:
                raise RuntimeError("Thunderbird Marionette timeout")
            version = client.run("return Services.appinfo.version;")
            imported = client.run("""
                const {RNP}=ChromeUtils.importESModule('chrome://openpgp/content/modules/RNP.sys.mjs');
                await RNP.init();
                let imported=await RNP.importSecKeyBlockImpl(null,(_win,_prompt,flags)=>{flags.canceled=false;return arguments[2];},false,await IOUtils.readUTF8(arguments[0]));
                if(imported.exitCode) throw new Error(JSON.stringify(imported));
                const {EnigmailKeyRing}=ChromeUtils.importESModule('chrome://openpgp/content/modules/keyRing.sys.mjs');
                let error={}, keys={};
                let status=await EnigmailKeyRing.importKeyAsync(null,false,await IOUtils.readUTF8(arguments[1]),false,'',error,keys,false,[],'verified');
                if(status) throw new Error(JSON.stringify(error));
                const {PgpSqliteDb2}=ChromeUtils.importESModule('chrome://openpgp/content/modules/sqliteDb.sys.mjs');
                await PgpSqliteDb2.acceptAsPersonalKey(arguments[3]); EnigmailKeyRing.clearCache(); return imported;
            """, [str(corpus / "private.asc"), str(corpus / "public.asc"), manifest["test_passphrase"], manifest["fingerprint"]])
            results = []
            for name in [case["name"] for case in manifest["cases"]] + ["bad-signature.eml"]:
                client.run("""
                    for(let win of Services.wm.getEnumerator(null)) if(win.location.href.includes('messageWindow.xhtml')) win.close();
                    const {MailUtils}=ChromeUtils.importESModule('resource:///modules/MailUtils.sys.mjs');
                    const file=Cc['@mozilla.org/file/local;1'].createInstance(Ci.nsIFile); file.initWithPath(arguments[0]);
                    MailUtils.openEMLFile(Services.wm.getMostRecentWindow('mail:3pane'),file,Services.io.newFileURI(file).QueryInterface(Ci.nsIURL)); return true;
                """, [str(corpus / name)])
                state = None
                for _ in range(100):
                    state = client.run("""
                        const win=[...Services.wm.getEnumerator(null)].find(win=>win.location.href.includes('messageWindow.xhtml'));
                        const message=win?.document.getElementById('messageBrowser')?.contentWindow;
                        if(!message) return null;
                        const body=message.document.getElementById('messagepane')?.contentDocument?.body?.textContent || '';
                        const info=message.Enigmail?.msg?.securityInfo;
                        const images=[...message.document.getElementById('messagepane')?.contentDocument?.images||[]].map(image=>({complete:image.complete,width:image.naturalWidth,height:image.naturalHeight}));
                        return {body,images,subject:message.currentHeaderData?.subject?.headerValue || message.document.getElementById('expandedsubjectBox')?.textContent || '',status_flags:Number(info?.statusFlags||0),signature_state:info?.msgSigned ?? null,encryption_state:message.Enigmail?.hdrView?.msgEncryptionState ?? null,attachments:[...message.currentAttachments||[]].map(item=>({name:item.name,size:item.size,type:item.contentType}))};
                    """)
                    if state and ("AZREM INTEROP" in state["body"] or name == "bad-signature.eml" and state["status_flags"] & 2):
                        if (name == "plain-rich.eml" or state["status_flags"]) and (name == "bad-signature.eml" or any(image["width"] == 1 for image in state["images"])):
                            break
                    time.sleep(.2)
                if not state:
                    raise RuntimeError(f"Thunderbird failed to display {name}")
                valid = bool(state["status_flags"] & 1)
                if name == "bad-signature.eml":
                    assert state["status_flags"] & 2 and not valid, state
                else:
                    assert "AZREM INTEROP" in state["body"], state
                    assert any(image["width"] == 1 and image["height"] == 1 for image in state["images"]), state
                    if name != "plain-rich.eml":
                        assert valid, state
                state["name"] = name
                state["signature_valid"] = valid
                results.append(state)
            return {"version": version, "secret_import": imported, "cases": results}
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def pty_run(command, env, timeout=40):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
    def controlling_terminal():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=env, preexec_fn=controlling_terminal)
    os.close(slave)
    deadline = time.monotonic() + timeout
    output = bytearray()
    try:
        while process.poll() is None and time.monotonic() < deadline:
            if env.get("AZREM_PAGER_OUTPUT") and pathlib.Path(env["AZREM_PAGER_OUTPUT"] + ".ready").exists():
                # The actual MUA has finished MIME decoding and cryptographic verification.
                # Stop its read-only UI after the external pager has persisted the result.
                process.terminate()
                process.wait(timeout=5)
                return output.decode(errors="replace")
            if select.select([master], [], [], .2)[0]:
                try:
                    output.extend(os.read(master, 65536))
                except OSError:
                    break
        if process.poll() is None:
            raise RuntimeError("NeoMutt timeout: " + output.decode(errors="replace")[-2000:])
        if process.returncode:
            raise RuntimeError("NeoMutt failure: " + output.decode(errors="replace")[-2000:])
        return output.decode(errors="replace")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)


def neomutt(binary, library, corpus, root, manifest):
    home = root / "neomutt-home"
    home.mkdir(mode=0o700)
    (home / "Mail").mkdir(mode=0o700)
    gnupg = home / "gnupg"
    gnupg.mkdir(mode=0o700)
    env = {**os.environ, "HOME": str(home), "GNUPGHOME": str(gnupg), "TERM": "xterm-256color", "LC_ALL": "C.UTF-8"}
    if library:
        env["LD_LIBRARY_PATH"] = library
    subprocess.run(["gpg", "--batch", "--import", str(corpus / "private.asc")], env=env, check=True, capture_output=True)
    encrypted = BytesParser(policy=email.policy.default).parsebytes((corpus / "encrypted-rfc9788-nested.eml").read_bytes())
    warmup = home / "warmup.asc"
    warmup.write_bytes(encrypted.get_payload()[1].get_payload(decode=True))
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--decrypt", str(warmup)], input=manifest["test_passphrase"].encode()+b"\n", stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, check=True)
    pager = home / "pager.py"
    pager.write_text("import os,pathlib,sys\npathlib.Path(os.environ['AZREM_PAGER_OUTPUT']).write_bytes(pathlib.Path(sys.argv[-1]).read_bytes())\npathlib.Path(os.environ['AZREM_PAGER_OUTPUT']+'.ready').touch()\n")
    config = home / "neomuttrc"
    config.write_text(f'set crypt_use_gpgme=yes\nset crypt_verify_sig=yes\nset crypt_protected_headers_read=yes\nset pgp_auto_decode=yes\nset wait_key=no\nset sleep_time=0\nset pager="python3 {shlex.quote(str(pager))}"\nalternative_order text/plain text/html\n')
    version = subprocess.run([binary, "-v"], env=env, check=True, capture_output=True, text=True).stdout.splitlines()[0]
    results = []
    try:
        for name in [case["name"] for case in manifest["cases"]] + ["bad-signature.eml"]:
            mailbox = home / (name + ".mbox")
            raw = (corpus / name).read_bytes().replace(b"\r\n", b"\n")
            mailbox.write_bytes(b"From interop@example.invalid Sun Oct 18 00:00:00 2026\n" + raw + b"\n")
            rendered = home / (name + ".rendered")
            screen = pty_run([binary, "-n", "-F", str(config), "-R", "-f", str(mailbox), "-e", "push <display-message>"], {**env, "AZREM_PAGER_OUTPUT": str(rendered)})
            (home / (name + ".terminal")).write_text(screen)
            text = rendered.read_text(errors="replace")
            valid = "Good signature" in text
            if name == "bad-signature.eml":
                assert "BAD signature" in text or "Bad signature" in text or "*BAD* signature" in text, text
            else:
                assert "AZREM INTEROP" in text, text
                if name != "plain-rich.eml":
                    assert valid, text
            results.append({"name": name, "signature_valid": valid, "rendered": str(rendered), "text": text})
        return {"version": version, "cases": results}
    finally:
        subprocess.run(["gpgconf", "--kill", "all"], env=env, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path)
    parser.add_argument("--thunderbird", default=shutil.which("thunderbird"))
    parser.add_argument("--neomutt", default=shutil.which("neomutt"))
    parser.add_argument("--library-dir")
    parser.add_argument("--only", choices=["thunderbird", "neomutt"])
    args = parser.parse_args()
    corpus = args.directory.resolve()
    manifest = json.loads((corpus / "manifest.json").read_text())
    root = pathlib.Path(tempfile.mkdtemp(prefix="client-run-", dir=corpus))
    report = {"run": str(root), "clients": {}}
    for name, runner, binary in [("thunderbird", thunderbird, args.thunderbird), ("neomutt", neomutt, args.neomutt)]:
        if args.only and name != args.only:
            continue
        if not binary:
            raise RuntimeError(f"{name} executable required")
        print(f"Testing {name}", flush=True)
        try:
            report["clients"][name] = runner(binary, corpus, root, manifest) if name == "thunderbird" else runner(binary, args.library_dir, corpus, root, manifest)
        finally:
            (root / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(root / "report.json")


if __name__ == "__main__":
    main()
