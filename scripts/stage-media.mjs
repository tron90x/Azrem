// WebKit needs app/core elements even in a text-only view. Stage these two
// CPU-only plugins for AppImage; never bundle a driver discovery directory.
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

if (process.platform === "linux") {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const arch = ({ x64: "x86_64", arm64: "aarch64" })[process.arch] || process.arch;
  const configured = spawnSync("pkg-config", ["--variable=pluginsdir", "gstreamer-1.0"], { encoding: "utf8" });
  const roots = [configured.status === 0 ? configured.stdout.trim() : "", `/usr/lib/${arch}-linux-gnu/gstreamer-1.0`, "/usr/lib64/gstreamer-1.0", "/usr/lib/gstreamer-1.0"].filter(Boolean);
  const target = join(root, "target", "media");
  mkdirSync(target, { recursive: true });
  for (const name of ["libgstapp.so", "libgstcoreelements.so"]) {
    const source = roots.map(path => join(path, name)).find(existsSync);
    if (!source) throw new Error(`Missing ${name}; install GStreamer core and base plugins before packaging`);
    copyFileSync(source, join(target, name));
  }
  const notices = ["/usr/share/doc/gstreamer1.0-plugins-base/copyright", "/usr/share/doc/libgstreamer1.0-0/copyright", "/usr/share/licenses/gstreamer1-plugins-base/COPYING", "/usr/share/licenses/gstreamer1/COPYING"].filter(existsSync);
  const license = ["/usr/share/common-licenses/LGPL-2.1", "/usr/share/licenses/gstreamer1-plugins-base/COPYING", "/usr/share/licenses/gstreamer1/COPYING"].find(existsSync);
  if (!notices.length || !license) throw new Error("Missing GStreamer redistribution notices/license on the build host");
  writeFileSync(join(target, "NOTICE"), "GStreamer coreelements and app plugins — LGPL.\nSource: https://gstreamer.freedesktop.org/src/\n\n" + [...new Set([...notices, license])].map(path => `${path}\n${readFileSync(path, "utf8")}`).join("\n\n"));
  console.log("Staged GStreamer app/core elements and their notices");
}
