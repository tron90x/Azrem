"""Manual X11 regression: real WebKit UI, frame bounds, vault and native close.

Requires Python GI/AT-SPI, wmctrl, xprop, xwininfo and libXtst. Run in a desktop
session. All application data is temporary; --portable copies the AppImage first.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib

PHRASE = "native qa vault phrase"
TEXT = "native autosave pending text"


def walk(root):
    context=GLib.MainContext.default()
    for _ in range(100):
        if not context.pending():break
        context.iteration(False)
    pending = [root]
    for _ in range(2500):
        if not pending:
            return
        node = pending.pop()
        try:
            node.clear_cache()
            yield node
            pending.extend(reversed([node.get_child_at_index(i) for i in range(node.get_child_count())]))
        except Exception:
            pass  # WebKit may replace the accessibility subtree during rendering.


def find(app, name, role):
    for node in walk(app):
        try:
            if name in (node.get_name() or "") and node.get_role() == role:
                return node
        except Exception:
            pass
    raise RuntimeError("Accessible control missing: " + name)


def click(app, name):
    assert wait_control(app, name, Atspi.Role.PUSH_BUTTON).get_action_iface().do_action(0)
    time.sleep(.2)


def rendered_client(x,y,width,height):
    """Check real client pixels as well as AX nodes: an empty WebView may expose both."""
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk
    Gdk.init([])
    # Read the composited desktop crop, not the parent window's backing pixmap:
    # accelerated WebKit child surfaces need not appear in that parent pixmap.
    picture = Gdk.pixbuf_get_from_window(Gdk.get_default_root_window(), x, y, width, height)
    assert picture is not None, "Native client screenshot unavailable"
    pixels, stride, channels = picture.get_pixels(), picture.get_rowstride(), picture.get_n_channels()
    width, height = picture.get_width(), picture.get_height()
    # Exclude native title bar and borders; sample the WebView's central region.
    colors = {tuple(pixels[y*stride+x*channels:y*stride+x*channels+3])
              for y in range(height//4, 3*height//4, 4)
              for x in range(width//4, 3*width//4, 4)}
    assert len(colors) >= 16, f"Native WebView looks empty/uniform: {len(colors)} sampled colors"
    return len(colors)


def wait_control(app, name, role):
    for _ in range(60):
        try:
            app.clear_cache()
            node = find(app, name, role)
            node.clear_cache()
            if node.get_state_set().contains(Atspi.StateType.SENSITIVE):
                return node
        except RuntimeError:
            pass
        time.sleep(.2)
    raise RuntimeError("Control did not become ready: " + name)


def type_text(app, name, value, role=Atspi.Role.PASSWORD_TEXT):
    # Password inputs deliberately do not expose AT-SPI EditableText.
    listing=subprocess.run(["wmctrl","-lpG"],text=True,capture_output=True,timeout=10)
    own_window=None
    for line in listing.stdout.splitlines():
        row=line.split(None,8)
        if len(row)>8 and int(row[2])==app.get_process_id() and row[8]=="Azrem":
            own_window=int(row[0],16)
            subprocess.run(["wmctrl","-ia",row[0]],check=True,timeout=10);break
    x = ctypes.CDLL("libX11.so.6")
    xt = ctypes.CDLL("libXtst.so.6")
    x.XOpenDisplay.restype = ctypes.c_void_p
    x.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    x.XKeysymToKeycode.restype = ctypes.c_uint
    xt.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    x.XFlush.argtypes = [ctypes.c_void_p]
    x.XSync.argtypes = [ctypes.c_void_p,ctypes.c_int]
    x.XCloseDisplay.argtypes = [ctypes.c_void_p]
    display = x.XOpenDisplay(None)
    assert display
    try:
        assert own_window,"Native input window could not be attributed to the application"
        # EWMH activation is asynchronous. Let the WM map/activate the client;
        # direct XSetInputFocus during that transition can terminate Xlib with
        # BadMatch, especially for an extracted AppImage's first window.
        for attempt in range(60):
            mapped=subprocess.run(["xwininfo","-id",hex(own_window)],text=True,capture_output=True,timeout=10)
            active=subprocess.run(["xprop","-root","_NET_ACTIVE_WINDOW"],text=True,capture_output=True,timeout=10)
            selected=re.search(r"0x[0-9a-fA-F]+",active.stdout)
            if mapped.returncode==0 and re.search(r"Map State:\s*IsViewable",mapped.stdout) and selected and int(selected.group(),16)==own_window:
                break
            if attempt%5==0:
                subprocess.run(["wmctrl","-ia",hex(own_window)],check=True,timeout=10)
            time.sleep(.1)
        else:
            raise RuntimeError("Native input window did not become viewable and active")
        node=wait_control(app, name, role)
        assert node.get_component_iface().grab_focus()
        time.sleep(.2)
        # AX focus may expose only a sliver of the first text line at the
        # bottom edge. Align the whole input's bottom before pointer delivery,
        # keeping clicks away from native resize borders and fixed titlebars.
        try:
            node.get_component_iface().scroll_to(Atspi.ScrollType.BOTTOM_EDGE)
            time.sleep(.2)
            node=wait_control(app,name,role)
        except GLib.Error:
            pass
        # WebKit's accessible DOM focus does not always focus the GTK WebView
        # for keyboard delivery. Click inside the visible part of the control.
        if own_window:
            bounds=command("xwininfo","-id",hex(own_window))
            wx,wy,ww,wh=[int(re.search(pattern,bounds).group(1)) for pattern in [
                r"Absolute upper-left X:\s*(-?\d+)",r"Absolute upper-left Y:\s*(-?\d+)",
                r"Width:\s*(\d+)",r"Height:\s*(\d+)"]]
            rect=node.get_component_iface().get_extents(Atspi.CoordType.SCREEN)
            if os.environ.get("AZREM_NATIVE_FOCUS_DEBUG"):
                relative=node.get_component_iface().get_extents(Atspi.CoordType.WINDOW)
                print("native_focus",{"name":name,"client":[wx,wy,ww,wh],"screen":[rect.x,rect.y,rect.width,rect.height],"window":[relative.x,relative.y,relative.width,relative.height],"focused":node.get_state_set().contains(Atspi.StateType.FOCUSED)},flush=True)
            left,top=max(rect.x,wx),max(rect.y,wy)
            right,bottom=min(rect.x+rect.width,wx+ww),min(rect.y+rect.height,wy+wh)
            assert right-left>2 and bottom-top>2,"Input is outside the visible native client"
            px,py=min(left+12,right-2),min(top+12,bottom-2)
            xt.XTestFakeMotionEvent.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_ulong]
            xt.XTestFakeButtonEvent.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_int,ctypes.c_ulong]
            assert xt.XTestFakeMotionEvent(display,-1,px,py,0)
            assert xt.XTestFakeButtonEvent(display,1,1,0)
            assert xt.XTestFakeButtonEvent(display,1,0,0)
            x.XSync(display,False);time.sleep(.2)
        for _ in range(40):
            node=wait_control(app,name,role)
            node.clear_cache()
            if node.get_state_set().contains(Atspi.StateType.FOCUSED):
                break
            time.sleep(.05)
        else:
            raise RuntimeError("Native input did not acknowledge focus: "+name)
        for char in value:  # Test strings intentionally use only lowercase ASCII/spaces.
            code = x.XKeysymToKeycode(display, ord(char))
            assert xt.XTestFakeKeyEvent(display, code, 1, 5)
            assert xt.XTestFakeKeyEvent(display, code, 0, 5)
        x.XSync(display,False)
    finally:
        x.XCloseDisplay(display)
    time.sleep(.3)


def command(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def run(binary, data, environment, restored=False, portable=False, scenario=None, before_close=None, close_action=None, extra_args=()):
    # --data-dir isolates the application profile, but WebKit also has XDG
    # website/cache storage (including the pre-unlock language fallback).
    environment = {**environment, "XDG_DATA_HOME": str(data.parent / "xdg-data"),
                   "XDG_CACHE_HOME": str(data.parent / "xdg-cache"),
                   "XDG_CONFIG_HOME": str(data.parent / "xdg-config")}
    log_path = data.parent / ("restored.log" if restored else "initial.log")
    arguments = ["--portable"] if portable else ["--data-dir", str(data)]
    arguments.extend(extra_args)
    with log_path.open("wb") as log:
        process = subprocess.Popen([str(binary), *arguments], stdout=log, stderr=log,
                                   env=environment, start_new_session=True)
        try:
            window = None
            for _ in range(100):
                assert process.poll() is None, log_path.read_text()
                listing = subprocess.run(["wmctrl", "-lpG"], text=True, capture_output=True, timeout=10)
                # EWMH can briefly retain a just-destroyed window on restart.
                if listing.returncode:
                    time.sleep(.3)
                    continue
                for line in listing.stdout.splitlines():
                    row = line.split(None, 8)
                    if len(row) > 8 and row[8] == "Azrem":
                        pid = int(row[2])
                        try:
                            owned = os.getpgid(pid) == process.pid
                        except ProcessLookupError:
                            owned = False
                        if owned:
                            window = row[0]
                            break
                if window and (data / "profiles.json").exists():
                    break
                time.sleep(.3)
            assert window and (data / "profiles.json").exists(), "Native bootstrap failed"
            app = None
            for _ in range(100):
                desktop = Atspi.get_desktop(0)
                desktop.clear_cache()
                for i in range(desktop.get_child_count()):
                    candidate = desktop.get_child_at_index(i)
                    if candidate.get_process_id() == pid:
                        app = candidate
                        break
                try:
                    if app:
                        app.clear_cache()
                        find(app, "Espace de travail", Atspi.Role.PUSH_BUTTON)
                        break
                except RuntimeError:
                    pass
                time.sleep(.2)
            assert app
            wait_control(app, "Espace de travail", Atspi.Role.PUSH_BUTTON)
            time.sleep(1)

            # wmctrl adds relative frame offsets on this Cinnamon setup. Use
            # xwininfo's absolute client coordinates plus EWMH decoration extents.
            info = command("xwininfo", "-id", window)
            patterns = [r"Absolute upper-left X:\s*(-?\d+)", r"Absolute upper-left Y:\s*(-?\d+)",
                        r"Width:\s*(\d+)", r"Height:\s*(\d+)"]
            x, y, w, h = [int(re.search(pattern, info).group(1)) for pattern in patterns]
            work = command("xprop", "-root", "_NET_WORKAREA").split("=")[1]
            wx, wy, ww, wh = list(map(int, re.findall(r"-?\d+", work)))[:4]
            extents = command("xprop", "-id", window, "_NET_FRAME_EXTENTS").split("=")[1]
            left, right, top, bottom = map(int, re.findall(r"\d+", extents))
            assert x-left >= wx and y-top >= wy and x+w+right <= wx+ww and y+h+bottom <= wy+wh
            subprocess.run(["wmctrl", "-ia", window], check=True, timeout=10)
            time.sleep(.3)
            rendered_colors = rendered_client(x,y,w,h)
            if scenario:
                scenario(app)

            if restored:
                type_text(app, "Phrase du coffre", PHRASE)
                click(app, "Déverrouiller le coffre")
                entry = wait_control(app, "Entrée", Atspi.Role.ENTRY)
                actual = Atspi.Text.get_text(entry, 0, -1)
                assert actual == TEXT, repr(actual)
            else:
                click(app, "Profils")
                type_text(app, "Phrase du coffre", PHRASE)
                type_text(app, "Confirmer la phrase secrète", PHRASE)
                click(app, "Créer le coffre et conserver")
                wait_control(app, "Enregistrer puis verrouiller", Atspi.Role.PUSH_BUTTON)
                before = list(map(int, Path(f"/proc/{pid}/stat").read_text().split(") ")[1].split()[11:13]))
                time.sleep(15)
                after = list(map(int, Path(f"/proc/{pid}/stat").read_text().split(") ")[1].split()[11:13]))
                idle_cpu = (sum(after) - sum(before)) / os.sysconf("SC_CLK_TCK")
                click(app, "Enregistrer puis verrouiller")
                type_text(app, "Phrase du coffre", PHRASE)
                click(app, "Déverrouiller le coffre")
                click(app, "Espace de travail")
                # Capture before editing: on slower desktops the debounce may
                # finish during accessibility reads before the close request.
                # Either autosave or close must persist the new text, which the
                # restored run then checks exactly after decrypting the vault.
                revision_before_edit = json.loads((data / "application-vault.json").read_text())["revision"]
                type_text(app, "Entrée", TEXT, Atspi.Role.ENTRY)
                actual = Atspi.Text.get_text(find(app, "Entrée", Atspi.Role.ENTRY), 0, -1)
                assert actual == TEXT, repr(actual)
            if before_close:
                before_close(app)
            if close_action:
                close_action(app, window)
            else:
                subprocess.run(["wmctrl", "-ic", window], check=True, timeout=10)
            process.wait(timeout=15)
            assert process.returncode == 0
            saved = (data / "application-vault.json").read_text()
            assert TEXT not in saved
            if not restored:
                assert json.loads(saved)["revision"] > revision_before_edit, "Edited session was not persisted before closing"
            assert "gst-plugin-scanner" not in log_path.read_text(), "Unexpected media scanner"
            report = {"native_close": True, "frame_inside_work_area": True,
                      "client": [x, y, w, h], "restored_session": restored,"rendered_client_sample_colors":rendered_colors}
            if "--diagnostics" in extra_args:
                log=log_path.read_text()
                report["frontend_ready"]="[azrem startup] frontend-ready" in log
                report["render_policy"]=next((line.removeprefix("[azrem startup] ") for line in log.splitlines() if line.startswith("[azrem startup] webview-hardware-policy=")),"unreported")
            if not restored:
                report["idle_main_cpu_seconds_over_15s"] = idle_cpu
            print(json.dumps(report), flush=True)
        except Exception:
            print(log_path.read_text(), flush=True)
            if "window" in locals() and window:
                try:
                    gi.require_version("Gdk","3.0");gi.require_version("GdkX11","3.0")
                    from gi.repository import Gdk,GdkX11
                    Gdk.init([])
                    native=GdkX11.X11Window.foreign_new_for_display(Gdk.Display.get_default(),int(window,16))
                    picture=Gdk.pixbuf_get_from_window(native,0,0,native.get_width(),native.get_height())
                    picture.savev("/tmp/opencode/native-failure.png","png",[],[])
                except Exception:pass
            if "app" in locals() and app:
                labels=[]
                for node in walk(app):
                    try:
                        name=node.get_name()
                        if name: labels.append((node.get_role_name(),name[:120]))
                    except Exception:pass
                    if len(labels)>=30:break
                print("accessible_labels",labels,flush=True)
            raise
        finally:
            if process.poll() is None:
                print(log_path.read_text(), flush=True)
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
            subprocess.run(["gpgconf", "--homedir", str(data / "gnupg"), "--kill", "all"],
                           capture_output=True, timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--extract", action="store_true")
    parser.add_argument("--portable", action="store_true")
    parser.add_argument("--software-rendering",action="store_true")
    parser.add_argument("--diagnostics",action="store_true")
    args = parser.parse_args()
    source = args.binary.resolve(strict=True)
    if args.portable and source.suffix != ".AppImage":
        parser.error("--portable requires an AppImage")
    with tempfile.TemporaryDirectory(prefix="azrem-native-", dir="/tmp/opencode") as temp:
        root = Path(temp)
        environment = dict(os.environ)
        environment.pop("NO_AT_BRIDGE", None)
        environment.pop("APPIMAGE_EXTRACT_AND_RUN", None)
        environment["AZREM_DATA_DIR"] = str(root / "unselected data")
        if args.extract:
            environment["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        if args.portable:
            folder = root / "portable folder"
            folder.mkdir()
            binary = folder / source.name
            shutil.copy2(source, binary)
            data = folder / "Azrem-data"
        else:
            binary, data = source, root / "test data"
        extra_args=[flag for enabled,flag in [(args.software_rendering,"--software-rendering"),(args.diagnostics,"--diagnostics")] if enabled]
        run(binary, data, environment, portable=args.portable,extra_args=extra_args)
        if args.portable:
            (data / "test-marker").write_text("preserved")
            folder.rename(root / "moved folder")
            binary, data = root / "moved folder" / source.name, root / "moved folder/Azrem-data"
        run(binary, data, environment, restored=True, portable=args.portable,extra_args=extra_args)
        if args.diagnostics:
            for name in ["initial.log","restored.log"]:
                log=(data.parent / name).read_text()
                assert "[azrem startup] frontend-ready" in log,"Frontend readiness was not confirmed"
                assert "[azrem startup] page-load=Finished" in log,"Page load did not finish"
                if args.software_rendering:
                    assert "dmabuf-disabled=1" in log
                    assert "webview-hardware-policy=Never policy-source=software-override" in log
                else:
                    assert "policy-source=webkit-default" in log
                    assert "software-override" not in log
        assert not (root / "unselected data").exists()
        if args.portable:
            assert (data / "test-marker").read_text() == "preserved"
