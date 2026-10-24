"""Real GTK/WebKit skins, native controls, persistence and guarded close.
X11/AT-SPI drives this test; the app itself uses portable Tauri window APIs.
"""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location("native_qa", Path(__file__).with_name("check-native-linux.py"))
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)
THEMES={"azrem":"Azrem — par défaut","material":"Material Design","fluent":"Fluent Design","high-contrast":"Contraste élevé","nord":"Nord"}


def key(keysym):
    x = ctypes.CDLL("libX11.so.6")
    xt = ctypes.CDLL("libXtst.so.6")
    x.XOpenDisplay.restype = ctypes.c_void_p
    x.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xt.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    x.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x.XCloseDisplay.argtypes = [ctypes.c_void_p]
    display = x.XOpenDisplay(None)
    code = x.XKeysymToKeycode(display, keysym)
    xt.XTestFakeKeyEvent(display, code, 1, 0)
    xt.XTestFakeKeyEvent(display, code, 0, 0)
    x.XSync(display, False)
    x.XCloseDisplay(display)
    time.sleep(.1)


def choose(app, name):
    window = window_id(app)
    subprocess.run(["wmctrl", "-ia", window], check=True)
    for _ in range(40):
        if "HIDDEN" not in qa.command("xprop", "-id", window, "_NET_WM_STATE"):
            break
        time.sleep(.1)
    combo = qa.wait_control(app, "Thème", qa.Atspi.Role.COMBO_BOX)
    assert combo.get_component_iface().grab_focus()
    combo.get_component_iface().scroll_to(qa.Atspi.ScrollType.BOTTOM_EDGE)
    time.sleep(.2)
    assert combo.get_action_iface().do_action(0)
    time.sleep(.2)
    key(0xff50)  # Home, followed by the ordered native entries.
    index=list(THEMES.values()).index(name)
    for _ in range(index):
        key(0xff54)  # Down.
    key(0xff0d)  # Commit before GTK's window decoration changes.
    key(0xff1b)
    time.sleep(.4)
    selected = [node.get_name() for node in qa.walk(combo) if node.get_state_set().contains(qa.Atspi.StateType.SELECTED)]
    print(json.dumps({"requested_theme":name,"selected_accessible":selected}),flush=True)
    assert name in selected, selected


def window_id(app):
    for line in qa.command("wmctrl", "-lpG").splitlines():
        row = line.split(None, 8)
        if len(row) > 8 and int(row[2]) == app.get_process_id() and row[8] == "Azrem":
            return row[0]
    raise RuntimeError("Cannot attribute native theme window")


def wait_decorations(window, decorated):
    # Mutter can retain _NET_FRAME_EXTENTS after GTK removes the frame. Check
    # the actual X11 parent and Motif declaration, not that cached property.
    for _ in range(40):
        tree = qa.command("xwininfo", "-id", window, "-tree")
        root = re.search(r"Root window id:\s*(0x[0-9a-fA-F]+)", tree)
        parent = re.search(r"Parent window id:\s*(0x[0-9a-fA-F]+)", tree)
        hints = qa.command("xprop", "-id", window, "_MOTIF_WM_HINTS")
        fields = re.findall(r"0x[0-9a-fA-F]+", hints)
        if root and parent and len(fields) >= 3:
            has_frame = int(parent.group(1), 16) != int(root.group(1), 16)
            requested = int(fields[2], 16) != 0
            if has_frame == decorated and requested == decorated:
                return
        time.sleep(.1)
    raise AssertionError(dict(expected_native_frame=decorated, tree=tree, motif=hints))


def geometry(window):
    info = qa.command("xwininfo", "-id", window)
    return [int(re.search(pattern, info).group(1)) for pattern in [
        r"Absolute upper-left X:\s*(-?\d+)", r"Absolute upper-left Y:\s*(-?\d+)",
        r"Width:\s*(\d+)", r"Height:\s*(\d+)"]]


def drag_pointer(x0, y0, dx, dy):
    x = ctypes.CDLL("libX11.so.6")
    xt = ctypes.CDLL("libXtst.so.6")
    x.XOpenDisplay.restype = ctypes.c_void_p
    x.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x.XCloseDisplay.argtypes = [ctypes.c_void_p]
    xt.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
    xt.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    display = x.XOpenDisplay(None)
    xt.XTestFakeMotionEvent(display, -1, x0, y0, 0)
    xt.XTestFakeButtonEvent(display, 1, 1, 0)
    x.XSync(display, False)
    time.sleep(.2)
    for step in range(1, 6):
        xt.XTestFakeMotionEvent(display, -1, x0 + dx*step//5, y0 + dy*step//5, 30)
    xt.XTestFakeButtonEvent(display, 1, 0, 0)
    x.XSync(display, False)
    x.XCloseDisplay(display)
    time.sleep(.4)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--extract", action="store_true")
    parser.add_argument("--theme",choices=[name for name in THEMES if name!="azrem"],default="material")
    args = parser.parse_args()
    Path("/tmp/opencode/material-outer-frame.png").unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="azrem-theme-", dir="/tmp/opencode") as temporary:
        root = Path(temporary)
        data = root / "data"
        environment = dict(os.environ)
        environment.pop("NO_AT_BRIDGE", None)
        environment.pop("APPIMAGE_EXTRACT_AND_RUN", None)
        if args.extract:
            environment["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        binary = args.binary.resolve(strict=True)
        if binary.suffix != ".AppImage":
            copy = root / "azrem"
            shutil.copy2(binary, copy)
            binary = copy

        def scenario(app):
            qa.click(app, "Profils")
            qa.wait_control(app, "Créer le coffre et conserver", qa.Atspi.Role.PUSH_BUTTON)
            qa.click(app, "Espace de travail")
            qa.type_text(app, "Entrée", "native theme draft", qa.Atspi.Role.ENTRY)
            actual = qa.Atspi.Text.get_text(qa.find(app, "Entrée", qa.Atspi.Role.ENTRY), 0, -1)
            assert actual == "native theme draft", repr(actual)
            choose(app, THEMES[args.theme])
            qa.wait_control(app, "Agrandir", qa.Atspi.Role.PUSH_BUTTON)
            actual = qa.Atspi.Text.get_text(qa.find(app, "Entrée", qa.Atspi.Role.ENTRY), 0, -1)
            assert actual == "native theme draft", repr(actual)
            window = window_id(app)
            wait_decorations(window, False)
            qa.click(app, "Agrandir")
            qa.wait_control(app, "Restaurer", qa.Atspi.Role.PUSH_BUTTON)
            state = qa.command("xprop", "-id", window, "_NET_WM_STATE")
            assert "MAXIMIZED_VERT" in state and "MAXIMIZED_HORZ" in state, state
            qa.click(app, "Restaurer")
            qa.wait_control(app, "Agrandir", qa.Atspi.Role.PUSH_BUTTON)
            before = geometry(window)
            drag_pointer(before[0]+200, before[1]+22, -24, 0)
            moved = geometry(window)
            assert moved[0] < before[0], (before, moved)
            drag_pointer(moved[0]+moved[2]-2, moved[1]+moved[3]-2, -24, -24)
            resized = geometry(window)
            assert resized[2] < moved[2] and resized[3] < moved[3], (moved, resized)
            qa.click(app, "Réduire")
            time.sleep(.3)
            assert "HIDDEN" in qa.command("xprop", "-id", window, "_NET_WM_STATE")
            subprocess.run(["wmctrl", "-ia", window], check=True)
            time.sleep(.4)
            choose(app, "Azrem — par défaut")
            time.sleep(.3)
            wait_decorations(window, True)
            choose(app, THEMES[args.theme])
            qa.wait_control(app, "Fermer", qa.Atspi.Role.PUSH_BUTTON)
            print(json.dumps(dict(theme=args.theme, native_skin=True, single_titlebar=True, minimize=True,
                                  maximize_restore=True, default_native_chrome_restored=True,
                                  native_drag=True, native_resize=True, draft_preserved=True)), flush=True)
            qa.click(app, "Nouveau texte")

        def restored(app):
            qa.wait_control(app, "Agrandir", qa.Atspi.Role.PUSH_BUTTON)
            print(json.dumps(dict(theme=args.theme, restored_before_vault_unlock=True)), flush=True)

        close = lambda app, window: qa.click(app, "Fermer")
        qa.run(binary, data, environment, scenario=scenario, close_action=close)
        qa.run(binary, data, environment, restored=True, scenario=restored, close_action=close)


if __name__ == "__main__":
    main()
