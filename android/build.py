#!/usr/bin/env python3
"""CloneForge Android release build — manual, auditable pipeline.

No Gradle. Every stage is explicit and verified:

  1. Generate launcher mipmaps from ../icon-512.png into res/:
     legacy + round icons (48 dp) and adaptive foreground / background /
     monochrome layers (108 dp) for mdpi..xxxhdpi, plus the adaptive-icon
     XML in mipmap-anydpi-v26. The artwork is placed at 75% of the 108 dp
     foreground layer, so the glossy black frame spans 60.75 dp — inside
     the 66 dp safe zone no OEM mask clips — over a full-bleed glossy
     black background layer.
  2. aapt2 compile res/, then aapt2 link the manifest with a strict asset
     whitelist (GUIDE.md, LICENSE, icon-512.png, arj-home.webp,
     arj-donate.webp) and nothing else.
  3. javac every .java file under ../src/main/java recursively, Java 8
     language level, bootclasspath android-35.
  4. d8 over ALL compiled class files, then assert dex completeness:
     every compiled class — including inner/anonymous $ classes — must be
     present in classes.dex. Only synthetic $$ classes added by
     desugaring may appear as extras. (Omitting $ classes once shipped
     APKs that passed packaging yet crashed on real devices with
     NoClassDefFoundError; this assertion exists so that cannot recur.)
  5. zipalign, then apksigner sign with the stable A.R.J release key.
     The password is supplied only via the apksigner password file; this
     script never reads, prints, or logs the secret.
  6. Verify: signing certificate SHA-256 digest, package badging
     (com.arj.cloneforge, versionCode 10002, versionName 1.0.2), no
     INTERNET permission, asset whitelist, and SHA256SUMS via
     `sha256sum -c`.

Output: ../release/CloneForge-1.0.2-android.apk and ../release/SHA256SUMS.

Toolchain (A.R.J native build layout):
  ~/workspace/native-build/toolchain/jdk21
  ~/workspace/native-build/toolchain/android-sdk/build-tools/35.0.0
  ~/workspace/native-build/toolchain/android-sdk/platforms/android-35/android.jar
Signing material:
  ~/workspace/native-signing/arj-release.keystore (alias arj-release)
  ~/workspace/native-signing/apksigner-pass.txt (password file, unread here)
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ANDROID_DIR = Path(__file__).resolve().parent
ROOT = ANDROID_DIR.parent
RES_DIR = ANDROID_DIR / "res"
MANIFEST = ANDROID_DIR / "AndroidManifest.xml"
SRC_DIR = ROOT / "src" / "main" / "java"
BUILD_DIR = ANDROID_DIR / "build"
RELEASE_DIR = ROOT / "release"
APK_NAME = "CloneForge-1.0.2-android.apk"
APK_OUT = RELEASE_DIR / APK_NAME

TOOLCHAIN = Path.home() / "workspace" / "native-build" / "toolchain"
JDK = TOOLCHAIN / "jdk21"
BUILD_TOOLS = TOOLCHAIN / "android-sdk" / "build-tools" / "35.0.0"
ANDROID_JAR = TOOLCHAIN / "android-sdk" / "platforms" / "android-35" / "android.jar"
SIGNING_DIR = Path.home() / "workspace" / "native-signing"
KEYSTORE = SIGNING_DIR / "arj-release.keystore"
PASS_FILE = SIGNING_DIR / "apksigner-pass.txt"
KEY_ALIAS = "arj-release"

PACKAGE = "com.arj.cloneforge"
VERSION_CODE = "10002"
VERSION_NAME = "1.0.2"
MIN_SDK = "26"
TARGET_SDK = "35"
EXPECTED_CERT_SHA256 = (
    "9aa27638b892a5b50a9501d4039a158b54abbb75e5b633234c76dacfa7e9afdc"
)
ASSET_WHITELIST = {"GUIDE.md", "LICENSE", "icon-512.png",
                   "arj-home.webp", "arj-donate.webp"}

# density -> (legacy 48dp px, adaptive 108dp px)
DENSITIES = {
    "mdpi": (48, 108),
    "hdpi": (72, 162),
    "xhdpi": (96, 216),
    "xxhdpi": (144, 324),
    "xxxhdpi": (192, 432),
}

ENV = dict(os.environ)
ENV["JAVA_HOME"] = str(JDK)
ENV["PATH"] = str(JDK / "bin") + os.pathsep + ENV.get("PATH", "")


def fail(message):
    print(f"BUILD FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def run(cmd, cwd=None, quiet=False):
    """Run a command, echoing it (never contains secrets) and failing fast."""
    print("+", " ".join(str(c) for c in cmd))
    result = subprocess.run(
        [str(c) for c in cmd], cwd=cwd, env=ENV,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.stdout.strip() and not quiet:
        print(result.stdout.rstrip())
    if result.returncode != 0:
        fail(f"command exited {result.returncode}: {cmd[0]}")
    return result.stdout


def require(path, what):
    if not path.exists():
        fail(f"missing {what}: {path}")


# --------------------------------------------------------------------------
# Stage 1: launcher mipmaps generated from icon-512.png
# --------------------------------------------------------------------------

def generate_mipmaps():
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        fail("Pillow (PIL) is required to generate launcher mipmaps")
    icon_path = ROOT / "icon-512.png"
    require(icon_path, "icon-512.png")
    icon = Image.open(icon_path).convert("RGBA")
    if icon.size != (512, 512):
        fail(f"icon-512.png must be 512x512, got {icon.size}")

    def black_gradient(px):
        # Glossy black diagonal, matching the icon frame (no white).
        import numpy as np
        axis = np.linspace(0.0, 1.0, px, dtype=np.float32)
        t = (axis[None, :] + axis[:, None]) / 2.0
        hi = np.array((58, 58, 66), dtype=np.float32)
        lo = np.array((4, 4, 6), dtype=np.float32)
        rgb = hi[None, None, :] * (1.0 - t[:, :, None]) \
            + lo[None, None, :] * t[:, :, None]
        return Image.fromarray(rgb.astype("uint8"), "RGB").convert("RGBA")

    def monochrome_of(source):
        # Silhouette of the saturated gold/red tiles; Android tints the
        # monochrome layer from its alpha channel for themed icons.
        import numpy as np
        arr = np.array(source).astype("int16")
        r, g, b, a = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2], arr[:, :, 3]
        saturated = (np.maximum(np.maximum(r, g), b)
                     - np.minimum(np.minimum(r, g), b) > 70) & (a > 128)
        out = np.zeros((source.height, source.width, 4), dtype="uint8")
        out[saturated] = (232, 179, 60, 255)
        return Image.fromarray(out, "RGBA")

    mono = monochrome_of(icon)

    for density, (legacy_px, layer_px) in DENSITIES.items():
        folder = RES_DIR / f"mipmap-{density}"
        folder.mkdir(parents=True, exist_ok=True)

        # Legacy icon: artwork as designed (frame at 75%, transparent out).
        icon.resize((legacy_px, legacy_px), Image.LANCZOS).save(
            folder / "ic_launcher.png")

        # Round icon: glossy black disc behind the same artwork, so the
        # circular launcher shape is filled and nothing is cropped.
        round_img = black_gradient(legacy_px)
        disc = Image.new("L", (legacy_px, legacy_px), 0)
        ImageDraw.Draw(disc).ellipse(
            (0, 0, legacy_px - 1, legacy_px - 1), fill=255)
        round_img.putalpha(disc)
        round_img.alpha_composite(
            icon.resize((legacy_px, legacy_px), Image.LANCZOS))
        round_img.save(folder / "ic_launcher_round.png")

        # Adaptive layers (108 dp). Foreground artwork at 75% of the layer
        # keeps the frame (75% of the artwork) at 60.75 dp, inside the
        # 66 dp safe zone. Background is full-bleed glossy black.
        fg_px = int(round(layer_px * 0.75))
        offset = (layer_px - fg_px) // 2
        foreground = Image.new("RGBA", (layer_px, layer_px), (0, 0, 0, 0))
        foreground.alpha_composite(
            icon.resize((fg_px, fg_px), Image.LANCZOS), (offset, offset))
        foreground.save(folder / "ic_launcher_foreground.png")

        black_gradient(layer_px).save(folder / "ic_launcher_background.png")

        monochrome = Image.new("RGBA", (layer_px, layer_px), (0, 0, 0, 0))
        monochrome.alpha_composite(
            mono.resize((fg_px, fg_px), Image.LANCZOS), (offset, offset))
        monochrome.save(folder / "ic_launcher_monochrome.png")

    anydpi = RES_DIR / "mipmap-anydpi-v26"
    anydpi.mkdir(parents=True, exist_ok=True)
    adaptive_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<!-- Generated by android/build.py from icon-512.png. -->\n"
        '<adaptive-icon xmlns:android="'
        'http://schemas.android.com/apk/res/android">\n'
        '    <background android:drawable="@mipmap/ic_launcher_background"/>\n'
        '    <foreground android:drawable="@mipmap/ic_launcher_foreground"/>\n'
        '    <monochrome android:drawable="@mipmap/ic_launcher_monochrome"/>\n'
        "</adaptive-icon>\n"
    )
    (anydpi / "ic_launcher.xml").write_text(adaptive_xml, encoding="utf-8")
    (anydpi / "ic_launcher_round.xml").write_text(adaptive_xml, encoding="utf-8")
    print("mipmaps generated for", ", ".join(DENSITIES))


# --------------------------------------------------------------------------
# Stages 2-6
# --------------------------------------------------------------------------

def main():
    require(MANIFEST, "android/AndroidManifest.xml")
    require(SRC_DIR, "src/main/java")
    require(JDK / "bin" / "javac", "JDK 21 javac")
    require(ANDROID_JAR, "android-35 android.jar")
    for tool in ("aapt2", "d8", "dexdump", "zipalign", "apksigner"):
        require(BUILD_TOOLS / tool, f"build-tools {tool}")
    require(KEYSTORE, "A.R.J release keystore")
    require(PASS_FILE, "apksigner password file")

    generate_mipmaps()

    # Clean, guarded build directory (only ever android/build).
    if BUILD_DIR.exists():
        if BUILD_DIR.resolve().parent != ANDROID_DIR.resolve():
            fail(f"refusing to clean unexpected path {BUILD_DIR}")
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    # Asset whitelist staging: exactly these files may enter the APK.
    assets_dir = BUILD_DIR / "assets"
    assets_dir.mkdir()
    for name in sorted(ASSET_WHITELIST):
        require(ROOT / name, f"whitelisted asset {name}")
        shutil.copyfile(ROOT / name, assets_dir / name)

    aapt2 = BUILD_TOOLS / "aapt2"
    run([aapt2, "compile", "--dir", RES_DIR, "-o", BUILD_DIR / "res.zip"])
    unsigned = BUILD_DIR / "unsigned.apk"
    run([aapt2, "link", "-o", unsigned,
         "-I", ANDROID_JAR,
         "--manifest", MANIFEST,
         "-A", assets_dir,
         "--min-sdk-version", MIN_SDK,
         "--target-sdk-version", TARGET_SDK,
         "--version-code", VERSION_CODE,
         "--version-name", VERSION_NAME,
         BUILD_DIR / "res.zip"])

    # Compile every Java source recursively.
    sources = sorted(SRC_DIR.rglob("*.java"))
    if not sources:
        fail(f"no Java sources under {SRC_DIR}")
    classes_dir = BUILD_DIR / "classes"
    classes_dir.mkdir()
    argfile = BUILD_DIR / "sources.txt"
    argfile.write_text("\n".join(str(s) for s in sources) + "\n",
                       encoding="utf-8")
    run([JDK / "bin" / "javac",
         "-encoding", "UTF-8",
         "-source", "8", "-target", "8",
         "-bootclasspath", ANDROID_JAR,
         "-d", classes_dir,
         f"@{argfile}"])

    # Dex ALL class files, including inner/anonymous $ classes.
    class_files = sorted(classes_dir.rglob("*.class"))
    if not class_files:
        fail("javac produced no class files")
    inner = [c for c in class_files if "$" in c.name]
    print(f"compiled {len(class_files)} class files "
          f"({len(inner)} inner/anonymous $ classes)")
    run([BUILD_TOOLS / "d8",
         "--lib", ANDROID_JAR,
         "--min-api", MIN_SDK,
         "--output", BUILD_DIR] + class_files)
    dex = BUILD_DIR / "classes.dex"
    require(dex, "classes.dex")

    # Dex completeness assertion.
    expected = {
        str(c.relative_to(classes_dir))[:-len(".class")].replace(os.sep, ".")
        for c in class_files
    }
    dump = run([BUILD_TOOLS / "dexdump", dex], quiet=True)
    in_dex = {
        m.group(1).replace("/", ".")
        for m in re.finditer(r"Class descriptor\s*:\s*'L([^;]+);'", dump)
    }
    missing = sorted(expected - in_dex)
    if missing:
        fail("classes missing from dex (would crash on device): "
             + ", ".join(missing))
    extras = sorted(c for c in in_dex - expected if "$$" not in c)
    if extras:
        fail("unexpected non-synthetic classes in dex: " + ", ".join(extras))
    print(f"dex completeness OK: {len(expected)} compiled classes present, "
          f"{len(in_dex - expected)} synthetic $$ extras allowed")

    # Insert dex, align, sign. Password only via the password file.
    with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED) as apk:
        if "classes.dex" in apk.namelist():
            fail("unsigned APK already contains classes.dex")
        apk.write(dex, "classes.dex")
    aligned = BUILD_DIR / "aligned.apk"
    run([BUILD_TOOLS / "zipalign", "-f", "-p", "4", unsigned, aligned])
    run([BUILD_TOOLS / "apksigner", "sign",
         "--ks", KEYSTORE,
         "--ks-key-alias", KEY_ALIAS,
         "--ks-pass", f"file:{PASS_FILE}",
         "--key-pass", f"file:{PASS_FILE}",
         "--out", APK_OUT,
         aligned])

    # Verification: signature digest, badging, permissions, assets.
    verify = run([BUILD_TOOLS / "apksigner", "verify",
                  "--verbose", "--print-certs", APK_OUT])
    match = re.search(r"SHA-256 digest:\s*([0-9a-fA-F:]+)", verify)
    if not match:
        fail("could not read signing certificate SHA-256 digest")
    digest = match.group(1).replace(":", "").lower()
    if digest != EXPECTED_CERT_SHA256:
        fail(f"signing certificate digest mismatch: {digest}")
    print("signing certificate digest OK")

    badging = run([aapt2, "dump", "badging", APK_OUT])
    pkg = re.search(
        r"package: name='([^']+)' versionCode='([^']+)' "
        r"versionName='([^']+)'", badging)
    if not pkg or pkg.groups() != (PACKAGE, VERSION_CODE, VERSION_NAME):
        fail(f"badging mismatch: {pkg.groups() if pkg else 'unparsed'}")
    print(f"badging OK: {PACKAGE} versionCode {VERSION_CODE} "
          f"versionName {VERSION_NAME}")

    permissions = run([aapt2, "dump", "permissions", APK_OUT])
    if "android.permission.INTERNET" in permissions:
        fail("INTERNET permission present; CloneForge is local-only")
    print("permissions OK: no INTERNET")

    with zipfile.ZipFile(APK_OUT) as apk:
        assets = {name[len("assets/"):] for name in apk.namelist()
                  if name.startswith("assets/") and not name.endswith("/")}
    if assets != ASSET_WHITELIST:
        fail(f"asset whitelist mismatch: {sorted(assets)}")
    print("asset whitelist OK:", ", ".join(sorted(assets)))

    # Release assets and checksums, verified with sha256sum -c.
    shutil.copy2(ROOT / "icon-512.png", RELEASE_DIR / "icon-512.png")
    idsig = RELEASE_DIR / (APK_NAME + ".idsig")
    if idsig.exists():
        idsig.unlink()
    digest_hex = hashlib.sha256(APK_OUT.read_bytes()).hexdigest()
    sums = RELEASE_DIR / "SHA256SUMS"
    lines = []
    for name in (APK_NAME, "RELEASE_NOTES.md", "icon-512.png"):
        asset = RELEASE_DIR / name
        require(asset, f"release asset {name}")
        lines.append(f"{hashlib.sha256(asset.read_bytes()).hexdigest()}  {name}\n")
    sums.write_text("".join(lines), encoding="utf-8")
    run(["sha256sum", "-c", "SHA256SUMS"], cwd=RELEASE_DIR)

    print(f"\nBUILD OK: {APK_OUT} ({APK_OUT.stat().st_size} bytes)")
    print(f"SHA-256: {digest_hex}")


if __name__ == "__main__":
    main()
