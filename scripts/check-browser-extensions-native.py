"""Seed temporary keys/approvals, then test actual Firefox and Chromium add-ons.
This test never registers a host in the user's real home or opens a user profile.
Requires built extensions, target/debug/azrem and azrem-native-host, Playwright.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import importlib.util
import http.server
import threading
import contextlib

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("native_qa", PROJECT / "scripts/check-native-linux.py")
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=PROJECT / "target/debug/azrem")
    parser.add_argument("--host", type=Path, default=PROJECT / "target/debug/azrem-native-host")
    parser.add_argument("--extract",action="store_true",help="Run an AppImage through its extraction runtime")
    parser.add_argument("--roundcube",action="store_true",help="Validate the real Roundcube plaintext composer and stored IMAP drafts")
    parser.add_argument("--report",type=Path,help="Persist the Roundcube validation report (no private keys or passphrases)")
    args = parser.parse_args()
    identities = json.loads((PROJECT / "target/browser-extensions/extension-identities.json").read_text())
    with tempfile.TemporaryDirectory(prefix="azrem-actual-addons-", dir="/tmp/opencode") as temporary, contextlib.ExitStack() as services:
        root = Path(temporary)
        if args.roundcube:
            from roundcube_test_server import Roundcube, digest
            webmail=services.enter_context(Roundcube(root / "webmail"))
        data, home = root / "data", root / "home"
        data.mkdir(mode=0o700)
        (data / "pq").mkdir(mode=0o700)
        gpg = data / "gnupg"
        gpg.mkdir(mode=0o700)
        base = ["gpg", "--no-options", "--homedir", str(gpg), "--batch", "--pinentry-mode", "loopback", "--passphrase-fd", "0"]
        phrase = b"browser extension fixture phrase\n"
        subprocess.run([*base, "--quick-generate-key", "Azrem Browser Fixture <browser-fixture@example.invalid>", "ed25519", "sign", "1y"], input=phrase, capture_output=True, check=True)
        listed = subprocess.check_output(["gpg", "--no-options", "--homedir", str(gpg), "--with-colons", "--list-keys"], stderr=subprocess.DEVNULL).decode()
        fingerprint = next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:"))
        subprocess.run([*base, "--quick-add-key", fingerprint, "cv25519", "encr", "1y"], input=phrase, capture_output=True, check=True)
        policy = data / "browser-bridge.json"
        policy.write_text(json.dumps(dict(kind="azrem-browser-bridge", version=1, revision=1,
            grants=[dict(client=dict(browser=browser, extension_id=identities[key]), profile_id="default", read_catalog=True)
                    for browser, key in [("firefox", "firefox_id"), ("chrome", "chrome_id")]])))
        policy.chmod(0o600)
        environment = {**os.environ, "XDG_DATA_HOME":str(root / "xdg-data"), "XDG_CACHE_HOME":str(root / "xdg-cache"), "XDG_CONFIG_HOME":str(root / "xdg-config")}
        environment.pop("NO_AT_BRIDGE",None)
        environment.pop("APPIMAGE_EXTRACT_AND_RUN",None)
        if args.extract:environment["APPIMAGE_EXTRACT_AND_RUN"]="1"
        application = subprocess.Popen([str(args.app.resolve(strict=True)), "--data-dir", str(data)], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        def owned(pid):
            try:return pid>0 and os.getpgid(pid)==application.pid
            except ProcessLookupError:return False
        try:
            deadline = time.monotonic()+40
            while not (data / "browser-bridge-endpoint.json").exists():
                assert application.poll() is None, "Desktop application exited"
                assert time.monotonic() < deadline, "Desktop bridge not published"
                time.sleep(.1)
            subprocess.run(["python3", str(PROJECT / "scripts/install-browser-bridge.py"), "--host", str(args.host.resolve(strict=True)), "--data-dir", str(data), "--prefix", str(home), "--firefox-id", identities["firefox_id"], "--chrome-id", identities["chrome_id"]], check=True)
            chrome_profile = root / "chromium-profile"
            (chrome_profile / "NativeMessagingHosts").mkdir(parents=True)
            shutil.copy2(home / ".config/chromium/NativeMessagingHosts/app.azrem.browser.json", chrome_profile / "NativeMessagingHosts/app.azrem.browser.json")
            firefox_profile = root / "firefox-profile"
            firefox_profile.mkdir()
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            uuid = "133bdf10-bfde-4d7b-9b24-7393f6748ca2"
            preferences = {"marionette.port":port, "marionette.log.level":"Warn", "extensions.webextensions.uuids":json.dumps({identities["firefox_id"]:uuid}),
                           "app.update.auto":False, "extensions.update.enabled":False, "datareporting.policy.dataSubmissionEnabled":False,
                           "toolkit.telemetry.enabled":False, "browser.newtabpage.enabled":False, "browser.startup.homepage":"about:blank",
                           "network.captive-portal-service.enabled":False, "network.connectivity-service.enabled":False}
            (firefox_profile / "user.js").write_text("\n".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});" for k, v in preferences.items()))
            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    body=b'<!doctype html><html><head><title>Azrem field fixture</title></head><body><form onsubmit="window.submitted=true;return false"><textarea id="field">Azrem browser action fixture</textarea><input id="password" type="password" value="must not read"></form></body></html>'
                    self.send_response(200);self.send_header("Content-Type","text/html; charset=utf-8");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
                def log_message(self,*args): pass
            server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            fixture = {**identities, "site_url":f"http://127.0.0.1:{server.server_port}/", "root":str(root), "home":str(home), "chrome_profile":str(chrome_profile), "firefox_profile":str(firefox_profile), "firefox_port":port,
                       "firefox_uuid":uuid, "chrome_extension":str(PROJECT / "target/browser-extensions/chrome"), "firefox_extension":str(PROJECT / "target/browser-extensions/firefox"), "fingerprint":fingerprint}
            if args.roundcube:fixture["roundcube"]=webmail.configuration()
            configuration = root / "fixture.json"
            configuration.write_text(json.dumps(fixture))
            app=None
            deadline=time.monotonic()+20
            while app is None:
                desktop=qa.Atspi.get_desktop(0)
                for index in range(desktop.get_child_count()):
                    candidate=desktop.get_child_at_index(index)
                    if owned(candidate.get_process_id()):app=candidate;break
                assert time.monotonic()<deadline,"Native accessibility tree unavailable"
                if app is None:time.sleep(.1)
            qa.click(app,"Profils")
            checker="check-roundcube-extensions.mjs" if args.roundcube else "check-browser-extensions.mjs"
            node=subprocess.Popen(["node", str(PROJECT / "scripts" / checker), str(configuration)], cwd=PROJECT)
            try:
                deadline=time.monotonic()+360
                while node.poll() is None:
                    pending=root / "native-approval.json"
                    if pending.exists():
                        approval=json.loads(pending.read_text())
                        qa.click(app,"Actualiser l’état du pont")
                        if approval["approve"]:
                            if approval.get("password"):qa.type_text(app,"Phrase de la clé",phrase.decode().strip())
                            qa.click(app,"Approuver cette demande et transmettre le résultat")
                        else:qa.click(app,"Refuser")
                        pending.unlink()
                        (root / f"native-approval-{approval['id']}.done").write_text("done")
                    assert time.monotonic()<deadline,"Actual extension acceptance timed out"
                    time.sleep(.1)
                if node.returncode and args.roundcube:
                    for log in (webmail.webroot / "logs").glob("errors*"):print(log.read_text()[-8000:],flush=True)
                assert node.returncode==0,f"Extension acceptance exited {node.returncode}"
                if args.roundcube:
                    results=json.loads((root / "roundcube-results.json").read_text())
                    proof=webmail.verify_drafts(results["cases"])
                    for case in results["cases"]:case.pop("ciphertext")
                    report={"kind":"azrem-roundcube-browser-validation","version":1,"application":str(args.app.relative_to(PROJECT) if args.app.is_relative_to(PROJECT) else args.app),"application_sha256":digest(args.app),"host_sha256":digest(args.host),"appimage_extraction":args.extract,"extension_identities":identities,"services":webmail.provenance,"browser_results":results,"imap_proof":proof,"smtp_connections":webmail.smtp_contacts,"no_sent_messages":True}
                    destination=args.report or PROJECT / "target/debug" / ("checks-roundcube-appimage.json" if args.extract else "checks-roundcube-binary.json")
                    destination.parent.mkdir(parents=True,exist_ok=True)
                    destination.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
                    print(json.dumps({"roundcube":webmail.provenance["roundcube"]["version"],"real_editor":True,"stored_drafts_verified":len(proof),"no_sent_messages":True,"report":str(destination)}),flush=True)
            finally:
                if node.poll() is None:node.terminate();node.wait(timeout=10)
                server.shutdown();server.server_close()
        finally:
            if application.poll() is None:
                listing = subprocess.check_output(["wmctrl", "-lp"], text=True)
                for line in listing.splitlines():
                    parts = line.split()
                    if len(parts)>2 and owned(int(parts[2])):
                        subprocess.run(["wmctrl", "-ic", parts[0]], check=False)
                try:
                    application.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    application.terminate()
                    application.wait(timeout=10)
            subprocess.run(["gpgconf", "--homedir", str(gpg), "--kill", "all"], capture_output=True, timeout=10)


if __name__ == "__main__":
    main()
