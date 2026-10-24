"""Native B regression: SOP per document, another tab editable, correct result owner.
Build `cargo build -p azrem-core --example sop_stream_fixture --locked` first.
All keys, provider configuration, UI cache and documents are temporary fixtures.
"""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

spec=importlib.util.spec_from_file_location("native_qa",Path(__file__).with_name("check-native-linux.py"))
qa=importlib.util.module_from_spec(spec);spec.loader.exec_module(qa)
project=Path(__file__).resolve().parents[1]


def key(keysym):
    x=ctypes.CDLL("libX11.so.6");xt=ctypes.CDLL("libXtst.so.6");x.XOpenDisplay.restype=ctypes.c_void_p
    x.XKeysymToKeycode.argtypes=[ctypes.c_void_p,ctypes.c_ulong];x.XKeysymToKeycode.restype=ctypes.c_uint
    xt.XTestFakeKeyEvent.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_int,ctypes.c_ulong];x.XFlush.argtypes=[ctypes.c_void_p];x.XCloseDisplay.argtypes=[ctypes.c_void_p]
    display=x.XOpenDisplay(None);code=x.XKeysymToKeycode(display,keysym);xt.XTestFakeKeyEvent(display,code,1,0);xt.XTestFakeKeyEvent(display,code,0,0);x.XFlush(display);x.XCloseDisplay(display)


def wait(predicate):
    end=time.monotonic()+40
    while time.monotonic()<end:
        if predicate():return
        time.sleep(.2)
    raise RuntimeError("Native SOP document condition timed out")


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("binary",type=Path);parser.add_argument("--extract",action="store_true");args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azrem-sop-doc-",dir="/tmp/opencode") as temporary:
        root=Path(temporary);data=root/"data";block=root/"block";marker=root/"provider-started"
        wrapper=f"""import pathlib,runpy,sys,time
script=sys.argv[1];args=sys.argv[2:]
if args and args[0]=='encrypt' and '--help' not in args and pathlib.Path({str(block)!r}).exists():
 pathlib.Path({str(marker)!r}).write_text('started')
 while pathlib.Path({str(block)!r}).exists():time.sleep(.05)
sys.argv=[script]+args;runpy.run_path(script,run_name='__main__')
"""
        subprocess.run([str(project/"target/debug/examples/sop_stream_fixture"),str(data),"/usr/bin/python3","-c",wrapper,str(project/"packaging/extensions/gnupg-sop.py")],check=True,capture_output=True,timeout=60)
        environment=dict(os.environ);environment.pop("NO_AT_BRIDGE",None);environment.pop("APPIMAGE_EXTRACT_AND_RUN",None)
        if args.extract:environment["APPIMAGE_EXTRACT_AND_RUN"]="1"
        binary=args.binary.resolve(strict=True)
        if binary.suffix!=".AppImage":copied=root/"azrem";shutil.copy2(binary,copied);binary=copied

        def scenario(app):
            qa.click(app,"Moteurs");qa.click(app,"Activer");qa.click(app,"Espace de travail")
            # The last enabled option is the sole registered SOP provider.
            combo=qa.wait_control(app,"Moteur de ce document",qa.Atspi.Role.COMBO_BOX)
            assert combo.get_action_iface().do_action(0);time.sleep(.2)
            option=qa.find(combo,"SOP · Native stream provider",qa.Atspi.Role.MENU_ITEM)
            assert option.get_action_iface().do_action(0)
            key(0xff1b);time.sleep(.3)  # Dismiss the native popup after its AT-SPI selection.
            requirement=qa.wait_control(app,"Exiger des algorithmes PQ",qa.Atspi.Role.CHECK_BOX);assert requirement.get_action_iface().do_action(0)
            recipient=qa.find(app,"Native stream fixture",qa.Atspi.Role.CHECK_BOX);assert recipient.get_action_iface().do_action(0)
            qa.type_text(app,"Entrée","native sop document plaintext",qa.Atspi.Role.ENTRY)
            actual=qa.Atspi.Text.get_text(qa.find(app,"Entrée",qa.Atspi.Role.ENTRY),0,-1)
            assert actual=="native sop document plaintext",repr(actual)
            block.write_text("block fixture");qa.click(app,"Chiffrer");wait(marker.exists)
            qa.click(app,"Nouveau texte");qa.type_text(app,"Entrée","other document edited",qa.Atspi.Role.ENTRY)
            block.unlink();qa.wait_control(app,"Masquer",qa.Atspi.Role.PUSH_BUTTON)
            actual=qa.Atspi.Text.get_text(qa.find(app,"Entrée",qa.Atspi.Role.ENTRY),0,-1)
            assert actual=="other document edited",repr(actual)
            assert qa.Atspi.Text.get_text(qa.find(app,"Résultat",qa.Atspi.Role.ENTRY),0,-1)==""
            first=qa.find(app,"Document ",qa.Atspi.Role.PAGE_TAB);assert first.get_action_iface().do_action(0);time.sleep(.5)
            ciphertext=qa.Atspi.Text.get_text(qa.wait_control(app,"Résultat",qa.Atspi.Role.ENTRY),0,-1)
            assert ciphertext.startswith("-----BEGIN PGP MESSAGE-----")
            decrypted=subprocess.run(["gpg","--no-options","--homedir",str(data/"fixture-gnupg"),"--batch","--pinentry-mode","loopback","--passphrase","public native stream fixture phrase","--decrypt"],input=ciphertext.encode(),capture_output=True,check=True,timeout=20)
            assert decrypted.stdout==b"native sop document plaintext"
            print(json.dumps({"native_document_sop":True,"other_tab_editable":True,"correct_result_owner":True,"native_gpg_decrypt":True}),flush=True)
            qa.click(app,"Nouveau texte")  # Empty built-in document for the vault/close regression.

        try:
            qa.run(binary,data,environment,scenario=scenario)
            qa.run(binary,data,environment,restored=True)
        finally:
            subprocess.run(["gpgconf","--homedir",str(data/"fixture-gnupg"),"--kill","all"],capture_output=True,timeout=10)


if __name__=="__main__":main()
