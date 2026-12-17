#!/usr/bin/env python3
"""CloneForge static checks — no device, UI, or core required.

Verifies the parts of the product that must hold before any release:
file completeness, English-only documentation with no competitor names,
the proprietary A.R.J license, complete guide sections, manifest
permissions (never INTERNET) when the manifest is present, icon rules
(no white/off-white, transparent corners, safe-zone geometry, maskable
inset), documentation links, absence of secret patterns, and the build
script's hardening assertions.

This is a release gate, so it fails closed: a missing manifest, missing
icon tooling, permission creep, or documentation that contradicts the
implemented split/Rust/test status is a FAIL, never a SKIP. Exit code is
non-zero on any FAIL.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RESULTS = []


def record(status, name, detail=""):
    RESULTS.append((status, name, detail))
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))


def check(name, condition, detail=""):
    record("PASS" if condition else "FAIL", name, detail)
    return condition


REQUIRED_FILES = [
    "README.md", "GUIDE.md", "LICENSE", "CONTRIBUTING.md", "CONTRIBUTORS.md",
    "CHANGELOG.md", "docs/LESSONS.md", "docs/RUST_ASSESSMENT.md",
    "docs/TEST_REPORT.md", "release/RELEASE_NOTES.md", "android/build.py",
    "android/AndroidManifest.xml", "android/res/xml/device_admin.xml",
    "tests/static-check.py", "tests/run-core-tests.sh", "tests/CoreTest.java",
    "scripts/generate-icon.py", "icon.svg", "icon-1024.png", "icon-512.png",
    "icon-192.png", "icon-maskable-512.png", "apple-touch-icon.png",
    "favicon.ico", "icon-contact-sheet.png",
]

DOC_FILES = [
    "README.md", "GUIDE.md", "LICENSE", "CONTRIBUTING.md", "CONTRIBUTORS.md",
    "CHANGELOG.md", "docs/LESSONS.md", "docs/RUST_ASSESSMENT.md",
    "docs/TEST_REPORT.md", "release/RELEASE_NOTES.md",
]

# Generic denylist: competing product names must never appear in CloneForge
# documentation, artwork, or marketing copy (clean-room rule).
COMPETITOR_NAMES = [
    "parallel space", "dual space", "app cloner", "clone app",
    "2accounts", "multi space", "do multiple accounts", "shelter app",
    "island app", "multi parallel", "dual accounts",
]

GUIDE_SECTIONS = [
    "Setup", "Clone an app", "Sandbox and work profile",
    "Extract package files", "Permissions", "Compatibility limits",
    "Data safety", "Managing clones", "Troubleshooting",
    "Contributor credit",
]

SECRET_PATTERNS = [
    r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY",
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"sk-[A-Za-z0-9]{20,}",
    r"(?i)(password|passwd|secret|token)\s*[:=]\s*['\"][^'\"]{4,}['\"]",
    r"-----BEGIN",
]


def read(rel):
    path = ROOT / rel
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def slug(heading):
    return re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-")


def check_files():
    missing = [f for f in REQUIRED_FILES if not (ROOT / f).is_file()]
    check("file completeness", not missing,
          "missing: " + ", ".join(missing) if missing
          else f"{len(REQUIRED_FILES)} required files present")


def check_docs_language_and_names():
    non_english = re.compile(
        r"[\u0400-\u04FF\u0600-\u06FF\u4E00-\u9FFF\u3040-\u30FF"
        r"\uAC00-\uD7AF\u0590-\u05FF]")
    problems = []
    for rel in DOC_FILES:
        text = read(rel)
        if non_english.search(text):
            problems.append(f"{rel}: non-English script found")
        lowered = text.lower()
        for name in COMPETITOR_NAMES:
            if re.search(r"\b" + re.escape(name) + r"\b", lowered):
                problems.append(f"{rel}: competitor name '{name}'")
    check("English docs, no competitor names", not problems,
          "; ".join(problems) if problems else
          f"{len(DOC_FILES)} documents clean")


def check_license_and_credit():
    license_text = read("LICENSE")
    ok = ("Proprietary A.R.J License" in license_text
          and "Copyright (c) A.R.J" in license_text
          and "All rights reserved" in license_text
          and not re.search(r"\bMIT\b", license_text))
    check("proprietary A.R.J license", ok)
    credit_ok = all("A.R.J" in read(rel) for rel in
                    ("README.md", "GUIDE.md", "CONTRIBUTORS.md",
                     "release/RELEASE_NOTES.md"))
    check("A.R.J sole credit present", credit_ok)


def check_guide_sections():
    guide = read("GUIDE.md")
    headings = {slug(m.group(1).strip())
                for m in re.finditer(r"^#{1,3}\s+(.+)$", guide, re.M)}
    missing = [s for s in GUIDE_SECTIONS if slug(s) not in headings]
    check("guide sections complete", not missing,
          "missing: " + ", ".join(missing) if missing
          else f"{len(GUIDE_SECTIONS)} sections present")
    limits = guide.lower()
    for term in ("split apk", "anti-tamper", "signature", "work profile",
                 "data safety", "troubleshooting"):
        if term not in limits:
            check(f"guide covers '{term}'", False)
            return
    check("guide covers split/anti-tamper/signature limits", True)


EXPECTED_PERMISSIONS = {
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.REQUEST_DELETE_PACKAGES",
    # Signature-level guard for the internal install-result broadcast;
    # only CloneForge itself (same signing key) can hold it.
    "com.arj.cloneforge.permission.INSTALL_RESULT",
}


def check_manifest():
    manifest = ROOT / "android" / "AndroidManifest.xml"
    if not manifest.is_file():
        check("manifest present", False,
              "android/AndroidManifest.xml missing (release gate)")
        check("device-admin least privilege (wipe-data only)", False,
              "manifest missing")
        return
    text = manifest.read_text(encoding="utf-8", errors="replace")
    declared = set(re.findall(
        r'<uses-permission[^>]*android:name="([^"]+)"', text))
    check("manifest permissions are exactly the declared set",
          declared == EXPECTED_PERMISSIONS
          and "android.permission.INTERNET" not in text
          and 'android:protectionLevel="signature"' in text,
          "declared: " + (", ".join(sorted(declared)) or "none"))
    check("manifest package/version/sdk/backup/cleartext",
          'package="com.arj.cloneforge"' in text
          and 'android:versionCode="10000"' in text
          and 'android:versionName="1.0.0"' in text
          and 'android:minSdkVersion="26"' in text
          and 'android:targetSdkVersion="35"' in text
          and 'android:allowBackup="false"' in text
          and 'android:usesCleartextTraffic="false"' in text)
    admin = read("android/res/xml/device_admin.xml")
    check("device-admin least privilege (wipe-data only)",
          "<wipe-data" in admin and all(
              tag not in admin for tag in (
                  "reset-password", "expire-password", "force-lock",
                  "encrypted-storage", "disable-keyguard-features")),
          "only wipe-data policy declared")


def check_icons():
    try:
        import numpy as np
        from PIL import Image
    except ImportError:
        check("icon pixel checks", False,
              "Pillow/numpy unavailable (release gate fails closed)")
        return
    missing_icons = [rel for rel in (
        "icon-1024.png", "icon-512.png", "icon-192.png",
        "icon-maskable-512.png", "apple-touch-icon.png",
        "icon-contact-sheet.png") if not (ROOT / rel).is_file()]
    if missing_icons:
        check("icon files present", False,
              "missing: " + ", ".join(missing_icons))
    expected_sizes = {
        "icon-1024.png": 1024, "icon-512.png": 512, "icon-192.png": 192,
        "icon-maskable-512.png": 512, "apple-touch-icon.png": 180,
    }
    for rel, size in expected_sizes.items():
        if not (ROOT / rel).is_file():
            continue
        img = Image.open(ROOT / rel).convert("RGBA")
        arr = np.array(img)
        near_white = int(((arr[:, :, 3] > 0) & (arr[:, :, 0] >= 240)
                          & (arr[:, :, 1] >= 240)
                          & (arr[:, :, 2] >= 240)).sum())
        corners = [img.getpixel(p)[3] for p in
                   ((0, 0), (size - 1, 0), (0, size - 1),
                    (size - 1, size - 1))]
        check(f"{rel} {size}px, 0 white, transparent corners",
              img.size == (size, size) and near_white == 0
              and corners == [0, 0, 0, 0],
              f"size={img.size} near-white={near_white} corners={corners}")

    # Frame occupies ~75% of the canvas; maskable is inset further.
    frame_ratio = None
    if (ROOT / "icon-1024.png").is_file():
        bbox = Image.open(ROOT / "icon-1024.png").convert("RGBA") \
            .getchannel("A").getbbox()
        frame_ratio = (bbox[2] - bbox[0]) / 1024
        check("frame inset ~75% of canvas", 0.72 <= frame_ratio <= 0.78,
              f"frame width ratio {frame_ratio:.3f}, bbox {bbox}")
    if frame_ratio is not None and (ROOT / "icon-maskable-512.png").is_file():
        mbbox = Image.open(ROOT / "icon-maskable-512.png").convert("RGBA") \
            .getchannel("A").getbbox()
        check("maskable extra inset", (mbbox[2] - mbbox[0]) / 512 < frame_ratio,
              f"maskable bbox {mbbox}")

    # Adaptive safe zone: artwork placed at 75% of the 108 dp foreground
    # layer must keep every saturated (gold/red) pixel inside the central
    # 66x66 dp safe-zone square no OEM mask clips, and inside the 72 dp
    # visible circle (the strictest common mask shape).
    if not (ROOT / "icon-1024.png").is_file():
        svg = re.sub(r"<!--.*?-->", "", read("icon.svg"), flags=re.S).lower()
        check("icon.svg has no white", not re.search(
            r"#fff\b|#ffffff\b|fill=\"white\"|stop-color=\"white\"", svg))
        if (ROOT / "icon-contact-sheet.png").is_file():
            sheet = Image.open(ROOT / "icon-contact-sheet.png")
            check("contact sheet present", sheet.width >= 1200
                  and sheet.height >= 1000, f"{sheet.size}")
        return
    icon = Image.open(ROOT / "icon-1024.png").convert("RGBA")
    arr = np.array(icon).astype("int16")
    r, g, b, a = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2], arr[:, :, 3]
    saturated = (np.maximum(np.maximum(r, g), b)
                 - np.minimum(np.minimum(r, g), b) > 70) & (a > 128)
    ys, xs = np.nonzero(saturated)
    # Map icon coordinates into the 108 dp layer: scale 0.75, centred.
    lx = 0.125 + 0.75 * (xs / 1024)
    ly = 0.125 + 0.75 * (ys / 1024)
    radius = np.sqrt((lx - 0.5) ** 2 + (ly - 0.5) ** 2)
    safe_half = (66 / 108) / 2          # 66 dp safe-zone square half-width
    visible_radius = (72 / 108) / 2     # 72 dp visible viewport / circle
    in_square = bool((np.abs(lx - 0.5) <= safe_half).all()
                     and (np.abs(ly - 0.5) <= safe_half).all())
    check("gold/red artwork inside 66dp safe square + 72dp visible circle",
          in_square and float(radius.max()) <= visible_radius,
          f"max radius {float(radius.max()):.3f} <= {visible_radius:.3f}, "
          f"safe-square half-width {safe_half:.3f}")

    svg = re.sub(r"<!--.*?-->", "", read("icon.svg"), flags=re.S).lower()
    check("icon.svg has no white", not re.search(
        r"#fff\b|#ffffff\b|fill=\"white\"|stop-color=\"white\"", svg))
    if (ROOT / "icon-contact-sheet.png").is_file():
        sheet = Image.open(ROOT / "icon-contact-sheet.png")
        check("contact sheet present", sheet.width >= 1200
              and sheet.height >= 1000, f"{sheet.size}")


def check_links():
    problems = []
    for rel in DOC_FILES:
        text = read(rel)
        base = (ROOT / rel).parent
        for target in re.findall(r"\]\(([^)]+)\)", text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path_part, _, anchor = target.partition("#")
            dest = (base / path_part).resolve() if path_part else ROOT / rel
            if path_part and not dest.is_file():
                problems.append(f"{rel} -> {target} (missing file)")
                continue
            if anchor and dest.is_file() and dest.suffix == ".md":
                headings = {slug(m.group(1).strip()) for m in re.finditer(
                    r"^#{1,6}\s+(.+)$",
                    dest.read_text(encoding="utf-8", errors="replace"), re.M)}
                if anchor not in headings:
                    problems.append(f"{rel} -> {target} (missing anchor)")
    check("documentation links resolve", not problems,
          "; ".join(problems) if problems else "all relative links OK")


def check_no_secrets():
    problems = []
    text_files = [ROOT / f for f in DOC_FILES] + [
        ROOT / "android" / "build.py", ROOT / "scripts" / "generate-icon.py",
        ROOT / "tests" / "run-core-tests.sh", ROOT / "icon.svg"]
    for path in text_files:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, text):
                problems.append(f"{path.name}: pattern {pattern!r}")
    check("no secret patterns in docs/scripts", not problems,
          "; ".join(problems) if problems else "clean")


def check_build_script():
    build = read("android/build.py")
    required = [
        "9aa27638b892a5b50a9501d4039a158b54abbb75e5b633234c76dacfa7e9afdc",
        "com.arj.cloneforge", "10000", "1.0.0", "aapt2", "d8", "zipalign",
        "apksigner", "sha256sum", "GUIDE.md", "LICENSE", "icon-512.png",
        "classes missing from dex", "ic_launcher_foreground",
        "ic_launcher_background", "ic_launcher_monochrome",
        "CloneForge-1.0.0-android.apk",
    ]
    missing = [term for term in required if term not in build]
    check("build script hardening present", not missing,
          "missing: " + ", ".join(missing) if missing
          else "cert digest, whitelist, dex assertion, mipmaps present")
    check("build script never embeds a password",
          "--ks-pass" in build and "file:" in build
          and not re.search(r"--ks-pass[\"']?\s*,\s*[\"']pass:", build)
          and "pass:" not in build)


def _norm(rel):
    return re.sub(r"\s+", " ", read(rel).lower())


def check_doc_consistency():
    """Guard the reconciled claims so they cannot silently drift again."""
    problems = []
    # Split: installed split apps and picked .apks bundles are cloned
    # as a full set in one install; a lone split file cannot be cloned.
    # Every user-facing doc must state both halves of that behaviour.
    for rel in ("README.md", "GUIDE.md", "CHANGELOG.md",
                "docs/LESSONS.md"):
        text = _norm(rel)
        if not any(phrase in text for phrase in (
                "full set", "whole split set", "whole set")):
            problems.append(f"{rel}: full split-set cloning not stated")
        if "lone split" not in text or not any(phrase in text for phrase in (
                "cannot be cloned", "disables building")):
            problems.append(f"{rel}: lone-split refusal not stated")
    # Docs reconciled separately must not still claim split installs
    # are refused for cloning.
    for rel in ("release/RELEASE_NOTES.md", "docs/RUST_ASSESSMENT.md",
                "docs/TEST_REPORT.md"):
        text = _norm(rel)
        if any(phrase in text for phrase in (
                "split installs are not cloned",
                "installed split apps are not cloned",
                "installed split apps are refused for cloning",
                "split refusal")):
            problems.append(f"{rel}: stale split-clone refusal claim")
    # The UI must implement the full-set path and must not resurrect
    # the old blocking refusal dialog for installed split apps.
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    for term in ("inspectSet", "transformSet", "extractBundle",
                 "installApks"):
        if term not in main:
            problems.append(f"MainActivity: missing {term} split-set path")
    if "Split app — clone not safe" in main:
        problems.append("MainActivity: old split refusal dialog present")
    for rel in ("README.md", "GUIDE.md", "CHANGELOG.md",
                "release/RELEASE_NOTES.md"):
        if "picked apk" not in _norm(rel) and \
                "apk file you pick" not in _norm(rel):
            problems.append(f"{rel}: picked-APK path not stated")
    # Stale claims that contradicted the implementation.
    stale = {
        "GUIDE.md": ["extraction produced several files",
                     "clone it again with the same label",
                     "written only to the folder you pick"],
        "docs/RUST_ASSESSMENT.md": [
            "platform parsers where possible",
            "platform's own signing machinery",
            "deferred to the parent build phase",
            "large split-apk app",
            "keeps memory flat"],
    }
    for rel, phrases in stale.items():
        text = _norm(rel)
        for phrase in phrases:
            if phrase in text:
                problems.append(f"{rel}: stale claim {phrase!r}")
    rust = _norm("docs/RUST_ASSESSMENT.md")
    for phrase in ("no rust component", "no benchmark",
                   "hand-write", "already true in 1.0.0"):
        if phrase not in rust:
            problems.append(f"RUST_ASSESSMENT.md: missing {phrase!r}")
    report = _norm("docs/TEST_REPORT.md")
    for phrase in ("not published", "real-device",
                   "pending", "0 failed", "no rust"):
        if phrase not in report:
            problems.append(f"TEST_REPORT.md: missing {phrase!r}")
    fingerprint = ("9a:a2:76:38:b8:92:a5:b5:0a:95:01:d4:03:9a:15:8b:"
                   "54:ab:bb:75:e5:b6:33:23:4c:76:da:cf:a7:e9:af:dc")
    for rel in ("README.md", "release/RELEASE_NOTES.md"):
        if fingerprint not in _norm(rel):
            problems.append(f"{rel}: cert fingerprint mismatch/missing")
    for rel in ("README.md", "CHANGELOG.md", "release/RELEASE_NOTES.md"):
        if "1.0.0" not in read(rel):
            problems.append(f"{rel}: version 1.0.0 not stated")
    check("docs consistent on split/Rust/test status", not problems,
          "; ".join(problems) if problems else
          "full split-set cloning, lone-split refusal, picked-APK path, "
          "Rust and test limits stated")


def check_test_runner():
    runner = read("tests/run-core-tests.sh")
    problems = []
    for term in ("set -euo pipefail", "mktemp -d", "SYNTHETIC_SIGNED",
                 "LARGE_SIGNED", "apksigner is required",
                 "aapt2 is required", "PASS .* assertions"):
        if not re.search(term, runner):
            problems.append(f"missing {term!r}")
    if re.search(r"\|\s*head\b", runner):
        problems.append("producer | head under pipefail (SIGPIPE risk)")
    if "/tmp/cloneforge-test-classes" in runner:
        problems.append("predictable fixed /tmp classes path")
    check("core test runner fails closed", not problems,
          "; ".join(problems) if problems else
          "pipefail, private temp dir, required artifacts/tools")


def check_medium_fix_invariants():
    """Source-level guards for the medium-severity fixes.

    These are deliberately narrow substring checks: they cannot prove
    behaviour (the core tests do that), but they stop a future edit from
    silently removing a fix while the documentation still claims it.
    """
    expectations = {
        "src/main/java/com/arj/cloneforge/InstallStatusReceiver.java": [
            "ACTION_SESSION", "goAsync()",
            "com.arj.cloneforge.permission.INSTALL_RESULT",
            "sendBroadcast(out, PERMISSION)",
        ],
        "src/main/java/com/arj/cloneforge/Registry.java": [
            "private static final Object LOCK", "MAX_CORRUPT_BACKUPS",
        ],
        "src/main/java/com/arj/cloneforge/core/ApkTransformer.java": [
            "MAX_ENTRIES = 65534", "MAX_ENTRY_NAME_CHARS = 1024",
            "MAX_TOTAL_UNCOMPRESSED",
        ],
        "src/main/java/com/arj/cloneforge/core/Compatibility.java": [
            "boolean splitFile", "else if (splitInstalled)",
        ],
        "android/AndroidManifest.xml": [
            "com.arj.cloneforge.permission.INSTALL_RESULT",
            'android:protectionLevel="signature"',
        ],
    }
    problems = []
    for rel, terms in expectations.items():
        text = read(rel)
        if not text:
            problems.append(f"{rel}: missing")
            continue
        for term in terms:
            if term not in text:
                problems.append(f"{rel}: missing {term!r}")
    check("medium-fix invariants present", not problems,
          "; ".join(problems) if problems else
          "broadcast guard, registry lock, ZIP caps, split dedup present")


def check_back_and_layout_invariants():
    """Guard the 2026-12-17 real-phone fixes: root Back asks Stay/Exit,
    dirty/build confirmation keeps precedence, and English rows stay
    LTR with weighted, wrapping label/value columns."""
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    ui = read("src/main/java/com/arj/cloneforge/Ui.java")
    manifest = read("android/AndroidManifest.xml")
    guide = read("GUIDE.md")
    problems = []
    for term in ('"Exit CloneForge?"', '"Stay"', '"Exit"',
                 "confirmExit()", "requestLeaveEditor",
                 "LAYOUT_DIRECTION_LTR"):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    # Precedence: drawer, then editor (dirty/build), then detail, then
    # section, then root exit confirmation — in that order in handleBack.
    handle = main[main.find("private void handleBack()"):]
    handle = handle[:handle.find("private void confirmExit()")]
    order = [handle.find(t) for t in (
        "drawerOpen", "editorOpen", "detailOpen",
        '"Dashboard".equals(section)', "confirmExit()")]
    if -1 in order or order != sorted(order):
        problems.append("handleBack precedence order changed")
    if handle.count("finish()") != 0:
        problems.append("handleBack finishes directly (silent exit)")
    if main.count("finish()") != 1:
        problems.append("finish() must exist only in the Exit choice")
    for term in ("LAYOUT_DIRECTION_LTR", "TEXT_DIRECTION_LTR",
                 "TEXT_ALIGNMENT_VIEW_START", "setMarginEnd",
                 "BREAK_STRATEGY_SIMPLE"):
        if term not in ui:
            problems.append(f"Ui missing {term!r}")
    if "dp(c, 118)" in ui:
        problems.append("kv label column back to fixed narrow width")
    if 'android:supportsRtl="false"' not in manifest:
        problems.append("manifest must pin LTR (supportsRtl=false)")
    if "Navigation and Back" not in guide or "**Stay**" not in guide:
        problems.append("GUIDE.md Back behaviour not documented")
    if "Sandbox exists on this device" in main:
        problems.append("profile count must not claim a sandbox exists")
    for term in ("OTHER_PROFILE_WITHOUT_CLONEFORGE",
                 "not CloneForge's sandbox",
                 "sandboxInOtherProfileCache"):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    state = read("src/main/java/com/arj/cloneforge/core/SandboxState.java")
    if "canOpenOtherProfileCopy" not in state:
        problems.append("SandboxState classification missing")
    if "not CloneForge's sandbox" not in guide:
        problems.append("GUIDE.md existing-profile case not documented")
    check("root Back asks Stay/Exit; LTR label/value rows", not problems,
          "; ".join(problems) if problems
          else "exit confirmation, precedence, LTR weighted kv rows present")


def check_custom_icon_invariants():
    """Guard the custom clone icon feature (2026-12-17): editor picker
    with preview/reset, dirty-Back includes icon changes, private
    storage, registry boolean only, core options wired."""
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    registry = read("src/main/java/com/arj/cloneforge/Registry.java")
    options = read("src/main/java/com/arj/cloneforge/core/CloneOptions.java")
    guide = read("GUIDE.md")
    problems = []
    for term in ("Choose custom icon", "Use original icon",
                 "REQ_PICK_ICON", "centreCropSquare", "paddedIconBitmap",
                 "clone-icons", "customIconPng", "initialIconHash",
                 "iconHash()", "options.customIconPng",
                 "options.customIconWebp", "options.customIconJpeg"):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    if "boolean customIcon" not in registry:
        problems.append("Registry customIcon flag missing")
    for term in ("customIconPng", "customIconPngPadded",
                 "customIconWebp", "customIconWebpPadded",
                 "customIconJpeg"):
        if term not in options:
            problems.append(f"CloneOptions missing {term!r}")
    if "custom clone icon" not in guide.lower():
        problems.append("GUIDE.md custom icon not documented")
    if "vector-only" not in guide.lower():
        problems.append("GUIDE.md vector icon refusal not documented")
    check("custom clone icon picker/storage/core wiring", not problems,
          "; ".join(problems) if problems
          else "picker, preview, reset, private storage, dirty hash present")


def main():
    check_files()
    check_docs_language_and_names()
    check_license_and_credit()
    check_guide_sections()
    check_manifest()
    check_icons()
    check_links()
    check_no_secrets()
    check_build_script()
    check_doc_consistency()
    check_test_runner()
    check_medium_fix_invariants()
    check_back_and_layout_invariants()
    check_custom_icon_invariants()
    failed = [r for r in RESULTS if r[0] == "FAIL"]
    skipped = [r for r in RESULTS if r[0] == "SKIP"]
    passed = [r for r in RESULTS if r[0] == "PASS"]
    print(f"\n{len(passed)} passed, {len(failed)} failed, "
          f"{len(skipped)} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
