#!/usr/bin/env python3
"""MiniMax-lesson regression checks for CloneForge by A.R.J.

Standalone (stdlib only) so it can run without the Android toolchain:
  python3 tests/minimax-lessons-check.py

Locks lessons that string-only checks missed elsewhere:
  * dex completeness including anonymous $ classes, parsed from the
    release APK's class_defs (classes actually defined, not merely
    named in the dex string table), against android/build/classes;
  * relative manifest component expansion (.MainActivity,
    .AdminReceiver, .InstallStatusReceiver) into dex-defined classes;
  * predictive-back registration plus double-dialog / busy guards;
  * launcher icon pixels at every density (no white/off-white,
    transparent corners, adaptive foreground/monochrome inside the
    mask safe zone, round icon shipped at every density);
  * onDestroy zombie cleanup (futures cancelled, executor stopped,
    handler callbacks removed, receiver unregistered, dialogs gone).

Split-set identity/key/version refusals, zip-slip traversal, and
custom-icon refusals are already covered behaviourally by
tests/CoreTest.java and are not duplicated here.
Exit code is non-zero on any failure; skips are printed, never folded
into the pass count.
"""
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
passed, failed, skipped = [], [], []


def check(name, condition, detail=""):
    (passed if condition else failed).append(name)
    print(f"[{'PASS' if condition else 'FAIL'}] {name}"
          + (f" — {detail}" if detail else ""))


def skip(name, detail):
    skipped.append(name)
    print(f"[SKIP] {name} — {detail}")


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="ignore")


# ---------------------------------------------------------------- dex
def dex_defined_classes(dex):
    assert dex[:4] == b"dex\n", "dex magic"
    u32 = lambda o: struct.unpack_from("<I", dex, o)[0]  # noqa: E731

    def uleb(o):
        result = shift = 0
        while True:
            byte = dex[o]
            o += 1
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result, o
            shift += 7

    strings = []
    for i in range(u32(56)):
        _, start = uleb(u32(u32(60) + 4 * i))  # skip utf16 length
        strings.append(dex[start:dex.index(b"\0", start)].decode(
            "utf-8", "replace"))
    types = [strings[u32(u32(68) + 4 * i)] for i in range(u32(64))]
    return {types[u32(u32(100) + 32 * i)] for i in range(u32(96))}


def manifest_facts():
    tree = ET.parse(ROOT / "android/AndroidManifest.xml")
    root = tree.getroot()
    package = root.get("package")
    version = root.get(ANDROID_NS + "versionName")
    components = []
    for tag in ("activity", "activity-alias", "service", "receiver",
                "provider"):
        for el in root.iter(tag):
            name = el.get(ANDROID_NS + "name")
            if name:
                components.append(name)
    app = root.find("application")
    predictive = app.get(ANDROID_NS + "enableOnBackInvokedCallback")
    return package, version, components, predictive


def release_defined_classes(version):
    candidates = [p for p in (ROOT / "release").glob("*.apk")
                  if f"-{version}-" in p.name]
    if not candidates:
        return None, None
    apk = sorted(candidates)[0]
    defs = set()
    with zipfile.ZipFile(apk) as zf:
        for name in zf.namelist():
            if re.fullmatch(r"classes\d*\.dex", name):
                defs |= dex_defined_classes(zf.read(name))
    return apk, defs


def check_dex_and_components():
    package, version, components, predictive = manifest_facts()
    apk, defs = release_defined_classes(version)
    check("release APK for manifest version exists", apk is not None,
          f"version {version}")
    if apk is None:
        return
    anon = [c for c in defs if re.search(r"\$\d", c)]
    check("anonymous inner classes defined in dex", len(anon) >= 50,
          f"{len(anon)} anonymous of {len(defs)} defined classes")
    classes_dir = ROOT / "android/build/classes"
    # Stale build output must not masquerade as current-source proof:
    # after a source edit (pre-reviewer rounds, before final pack) the
    # compiled classes and release dex both predate the source, so
    # comparing them only proves the old build was complete.
    src_newest = max((p.stat().st_mtime for p in
                      (ROOT / "src/main/java").rglob("*.java")),
                     default=0)
    class_files = list(classes_dir.rglob("*.class")) \
        if classes_dir.is_dir() else []
    class_newest = max((p.stat().st_mtime for p in class_files),
                       default=0)
    if class_files and src_newest > class_newest:
        skip("dex completeness compiled-vs-defined",
             "source newer than android/build/classes (stale build); "
             "build.py asserts completeness at final pack")
    elif classes_dir.is_dir():
        compiled = {"L" + str(p.relative_to(classes_dir))[:-6] + ";"
                    for p in classes_dir.rglob("*.class")}
        missing = sorted(compiled - defs)
        extras = sorted(c for c in defs - compiled if "$$" not in c)
        check("dex completeness incl. $ classes (compiled == defined)",
              not missing and not extras,
              f"compiled {len(compiled)}, defined {len(defs)}, "
              f"missing {missing[:5]}, non-synthetic extras {extras[:5]}")
    else:
        skip("dex completeness compiled-vs-defined",
             "android/build/classes absent (fresh checkout); build.py "
             "asserts it at build time")
    expanded = []
    for name in components:
        full = (package + name if name.startswith(".")
                else name if "." in name else package + "." + name)
        expanded.append((name, full))
    unresolved = [f"{n} -> {f}" for n, f in expanded
                  if "L" + f.replace(".", "/") + ";" not in defs]
    check("relative components expand into dex-defined classes",
          bool(expanded) and not unresolved,
          "; ".join(f"{n} -> {f}" for n, f in expanded)
          if not unresolved else "unresolved: " + ", ".join(unresolved))
    check("predictive back enabled in manifest", predictive == "true",
          f"enableOnBackInvokedCallback={predictive}")
    build = read("android/build.py")
    check("build dexes recursive *.class glob with completeness assert",
          'rglob("*.class")' in build and "missing from dex" in build)


# ---------------------------------------------------------------- png
def png_pixels(path):
    buf = path.read_bytes()
    assert buf[1:4] == b"PNG", f"{path} is a PNG"
    off, width, height, idat = 8, 0, 0, []
    while off < len(buf):
        length = struct.unpack_from(">I", buf, off)[0]
        kind = buf[off + 4:off + 8]
        data = buf[off + 8:off + 8 + length]
        if kind == b"IHDR":
            width, height = struct.unpack_from(">II", data)
            assert data[8] == 8 and data[9] == 6 and data[12] == 0, \
                f"{path}: expected 8-bit RGBA non-interlaced"
        elif kind == b"IDAT":
            idat.append(data)
        off += 12 + length
    raw = zlib.decompress(b"".join(idat))
    stride = width * 4
    px = bytearray(stride * height)

    def paeth(a, b, c):
        p, pa, pb, pc = a + b - c, abs(a + b - c - a), abs(a + b - c - b), \
            abs(a + b - c - c)
        return a if pa <= pb and pa <= pc else b if pb <= pc else c

    for y in range(height):
        filt = raw[y * (stride + 1)]
        row = raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
        for x in range(stride):
            a = px[y * stride + x - 4] if x >= 4 else 0
            b = px[(y - 1) * stride + x] if y else 0
            c = px[(y - 1) * stride + x - 4] if x >= 4 and y else 0
            pred = (0 if filt == 0 else a if filt == 1 else b if filt == 2
                    else (a + b) >> 1 if filt == 3 else paeth(a, b, c))
            px[y * stride + x] = (row[x] + pred) & 0xFF
    return width, height, px


def icon_stats(path):
    width, height, px = png_pixels(path)
    near_white = 0
    min_x, min_y, max_x, max_y = width, height, -1, -1
    for y in range(height):
        for x in range(width):
            i = (y * width + x) * 4
            if px[i + 3] <= 10:
                continue
            if px[i] >= 230 and px[i + 1] >= 230 and px[i + 2] >= 230:
                near_white += 1
            min_x, max_x = min(min_x, x), max(max_x, x)
            min_y, max_y = min(min_y, y), max(max_y, y)
    corners = [px[p * 4 + 3] for p in
               (0, width - 1, (height - 1) * width, height * width - 1)]
    return near_white, corners, (max_x - min_x + 1) / width


def check_icons():
    densities = ["mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"]
    problems, frames = [], {}
    for density in densities:
        base = ROOT / f"android/res/mipmap-{density}"
        for kind in ("ic_launcher", "ic_launcher_round",
                     "ic_launcher_foreground", "ic_launcher_monochrome",
                     "ic_launcher_background"):
            path = base / f"{kind}.png"
            if not path.exists():
                problems.append(f"missing {density}/{kind}.png")
                continue
            near_white, corners, frame = icon_stats(path)
            frames[f"{density}/{kind}"] = round(frame, 3)
            if near_white:
                problems.append(f"{density}/{kind} near-white={near_white}")
            # Background layer is a full-bleed opaque plate by design;
            # every other layer must keep transparent corners.
            if kind != "ic_launcher_background" and any(corners):
                problems.append(f"{density}/{kind} corners={corners}")
            # Adaptive layers are mask-cropped by the launcher, so the
            # artwork must sit well inside the safe zone at all sizes.
            if kind in ("ic_launcher_foreground", "ic_launcher_monochrome") \
                    and not 0.40 <= frame <= 0.68:
                problems.append(
                    f"{density}/{kind} frame={frame:.3f} outside safe zone")
    check("launcher icons all densities: no white, transparent corners, "
          "adaptive safe zone, round shipped", not problems,
          "; ".join(problems) if problems else
          "legacy frames " + ", ".join(
              f"{d}={frames[f'{d}/ic_launcher']}" for d in densities)
          + "; foreground frames " + ", ".join(
              f"{d}={frames[f'{d}/ic_launcher_foreground']}"
              for d in densities))


# ------------------------------------------------------- back / zombie
def check_back_and_cleanup():
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    check("predictive back callback registered and unregistered",
          "registerOnBackInvokedCallback" in main
          and "unregisterOnBackInvokedCallback" in main)
    check("exit dialog double-tap guard (no stacked dialogs)",
          "exitDialog != null && exitDialog.isShowing()) return;" in main)
    check("busy submit guard after destroy/shutdown",
          "if (destroyed || executor == null || executor.isShutdown())"
          " return false;" in main)
    destroy = main[main.find("protected void onDestroy()"):]
    destroy = destroy[:destroy.find("private void registerInstallReceiver")]
    terms = ["destroyed = true", "buildCancel.set(true)",
             "extractCancel.set(true)", "f.cancel(true)",
             "executor.shutdownNow()", "unregisterReceiver(installReceiver)",
             "unregisterOnBackInvokedCallback", "exitDialog.dismiss()",
             "progressDialog.dismiss()",
             "ui.removeCallbacksAndMessages(null)"]
    missing = [t for t in terms if t not in destroy]
    check("onDestroy zombie cleanup (futures/executor/handler/receiver/"
          "dialogs)", not missing,
          "missing: " + ", ".join(missing) if missing else
          f"all {len(terms)} cleanup steps present")


def main():
    check_dex_and_components()
    check_icons()
    check_back_and_cleanup()
    print(f"\n{len(passed)} passed, {len(failed)} failed, "
          f"{len(skipped)} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
