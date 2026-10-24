"""Native C regression: explicit key grant, real external sign/encrypt/decrypt, revoke.
Build `cargo build -p azrem-core --example sop_private_fixture --locked` first.
The phrase and keys below are public disposable fixtures, never personal data.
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

spec=importlib.util.spec_from_file_location("native_qa",Path(__file__).with_name("check-native-linux.py"));qa=importlib.util.module_from_spec(spec);spec.loader.exec_module(qa)
project=Path(__file__).resolve().parents[1]
PHRASE="public native private fixture phrase"


def escape_popup():
    x=ctypes.CDLL("libX11.so.6");xt=ctypes.CDLL("libXtst.so.6");x.XOpenDisplay.restype=ctypes.c_void_p;x.XKeysymToKeycode.argtypes=[ctypes.c_void_p,ctypes.c_ulong];x.XKeysymToKeycode.restype=ctypes.c_uint;xt.XTestFakeKeyEvent.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_int,ctypes.c_ulong];x.XFlush.argtypes=[ctypes.c_void_p];x.XCloseDisplay.argtypes=[ctypes.c_void_p];display=x.XOpenDisplay(None);code=x.XKeysymToKeycode(display,0xff1b);xt.XTestFakeKeyEvent(display,code,1,0);xt.XTestFakeKeyEvent(display,code,0,0);x.XFlush(display);x.XCloseDisplay(display)


def choose(app,label,option):
    combo=qa.wait_control(app,label,qa.Atspi.Role.COMBO_BOX);assert combo.get_action_iface().do_action(0);time.sleep(.2);assert qa.find(combo,option,qa.Atspi.Role.MENU_ITEM).get_action_iface().do_action(0);escape_popup();time.sleep(.3)


def wait(predicate):
    end=time.monotonic()+60
    while time.monotonic()<end:
        try:
            if predicate():return
        except Exception:pass
        time.sleep(.2)
    raise RuntimeError("Native private SOP condition timed out")


def result(app):return qa.Atspi.Text.get_text(qa.find(app,"Résultat",qa.Atspi.Role.ENTRY),0,-1)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("binary",type=Path);parser.add_argument("--extract",action="store_true");args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azrem-sop-private-",dir="/tmp/opencode") as temporary:
        root=Path(temporary);data=root/"data"
        subprocess.run([str(project/"target/debug/examples/sop_private_fixture"),str(data),"/usr/bin/python3",str(project/"packaging/extensions/gnupg-sop.py")],check=True,capture_output=True,timeout=60)
        environment=dict(os.environ);environment.pop("NO_AT_BRIDGE",None);environment.pop("APPIMAGE_EXTRACT_AND_RUN",None)
        if args.extract:environment["APPIMAGE_EXTRACT_AND_RUN"]="1"
        binary=args.binary.resolve(strict=True)
        if binary.suffix!=".AppImage":copied=root/"azrem";shutil.copy2(binary,copied);binary=copied

        def scenario(app):
            qa.click(app,"Moteurs");qa.click(app,"Activer")
            qa.wait_control(app,"Enregistrer l’autorisation des clés cochées",qa.Atspi.Role.PUSH_BUTTON)
            def key_boxes():
                boxes=[]
                for node in qa.walk(app):
                    try:
                        if node.get_role()==qa.Atspi.Role.CHECK_BOX and "Native private fixture" in (node.get_name() or ""):boxes.append(node)
                    except Exception:pass
                return boxes
            wait(lambda:len(key_boxes())>=2);boxes=key_boxes()
            assert boxes[-1].get_action_iface().do_action(0);qa.click(app,"Enregistrer l’autorisation des clés cochées")
            wait(lambda:json.loads((data/"extensions.json").read_text())["providers"][0]["private_access"] is not None)
            qa.click(app,"Espace de travail");choose(app,"Moteur de ce document","SOP · Native private provider")
            assert qa.find(app,"Exiger des algorithmes PQ",qa.Atspi.Role.CHECK_BOX).get_action_iface().do_action(0)
            choose(app,"Clé de signature","Native private fixture");choose(app,"Clé privée","Native private fixture")
            assert qa.find(app,"Native private fixture",qa.Atspi.Role.CHECK_BOX).get_action_iface().do_action(0)
            qa.type_text(app,"Entrée","native private message",qa.Atspi.Role.ENTRY)
            qa.type_text(app,"Phrase de la clé sélectionnée",PHRASE);qa.click(app,"Signer");wait(lambda:result(app).startswith("-----BEGIN PGP SIGNATURE-----"))
            qa.type_text(app,"Phrase de la clé sélectionnée",PHRASE);qa.click(app,"Chiffrer + signer");wait(lambda:result(app).startswith("-----BEGIN PGP MESSAGE-----"))
            qa.click(app,"Utiliser comme entrée");qa.type_text(app,"Phrase de la clé sélectionnée",PHRASE);qa.click(app,"Déchiffrer + vérifier");wait(lambda:result(app)=="native private message")
            qa.click(app,"Moteurs");qa.click(app,"Révoquer l’accès privé");wait(lambda:json.loads((data/"extensions.json").read_text())["providers"][0].get("private_access") is None)
            print(json.dumps({"explicit_private_key_grant":True,"native_external_sign":True,"native_external_encrypt_sign":True,"native_external_decrypt_verify":True,"permission_revoked":True}),flush=True)
            qa.click(app,"Espace de travail");qa.click(app,"Nouveau texte")

        qa.run(binary,data,environment,scenario=scenario)
        qa.run(binary,data,environment,restored=True)


if __name__=="__main__":main()
