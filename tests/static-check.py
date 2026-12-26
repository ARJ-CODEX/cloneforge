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
    ".gitignore",
    "README.md", "GUIDE.md", "LICENSE", "CONTRIBUTING.md", "CONTRIBUTORS.md",
    "CHANGELOG.md", "docs/LESSONS.md", "docs/RUST_ASSESSMENT.md",
    "docs/TEST_REPORT.md", "release/RELEASE_NOTES.md", "android/build.py",
    "android/AndroidManifest.xml", "android/res/xml/device_admin.xml",
    "tests/static-check.py", "tests/run-core-tests.sh", "tests/CoreTest.java",
    "scripts/generate-icon.py", "icon.svg", "icon-1024.png", "icon-512.png",
    "icon-192.png", "icon-maskable-512.png", "apple-touch-icon.png",
    "favicon.ico", "icon-contact-sheet.png", "arj-home.webp",
    "arj-donate.webp", "android/res/drawable/arj_github.xml",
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
          and 'android:versionCode="10002"' in text
          and 'android:versionName="1.0.2"' in text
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
        "com.arj.cloneforge", "10002", "1.0.2", "aapt2", "d8", "zipalign",
        "apksigner", "sha256sum", "GUIDE.md", "LICENSE", "icon-512.png",
        "classes missing from dex", "ic_launcher_foreground",
        "ic_launcher_background", "ic_launcher_monochrome",
        "CloneForge-1.0.2-android.apk",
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
                "docs/TEST_REPORT.md", "CHANGELOG.md"):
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
        if "1.0.2" not in read(rel):
            problems.append(f"{rel}: version 1.0.2 not stated")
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


def check_registry_roundtrip_invariants():
    """Own export must always re-import; own registry must always load.

    Regression guard: with a 1 MB cap and pretty-printed JSON, a full
    500-entry registry with many removed permissions exported larger
    than the import cap (and its own file then parsed as corrupt).
    Also: one unusual permission name in the pending record used to
    throw in the install receiver and silently drop the installed
    clone's registry record.
    """
    problems = []
    reg = read("src/main/java/com/arj/cloneforge/Registry.java")
    recv = read("src/main/java/com/arj/cloneforge/InstallStatusReceiver.java")
    gitignore = read(".gitignore")

    def const(name):
        m = re.search(rf"{name} = ([0-9]+(?: \* [0-9]+)*);", reg)
        return eval(m.group(1)) if m else None

    cap = const("MAX_IMPORT_BYTES")
    entries = const("MAX_ENTRIES")
    label = const("MAX_LABEL_CHARS")
    version = const("MAX_VERSION_NAME_CHARS")
    perms = const("MAX_REMOVED_PERMISSIONS")
    perm_chars = const("MAX_PERMISSION_CHARS")
    if None in (cap, entries, label, version, perms, perm_chars):
        problems.append("registry bound constants missing")
    else:
        # Worst-case compact entry: 2x255 packages, label/version with
        # 6-byte JSON escapes, perms quoted+comma, keys/punctuation.
        worst_entry = (2 * 255 + label * 6 + version * 6
                       + perms * (perm_chars + 3) + 400)
        worst = entries * worst_entry + 100
        if cap < worst:
            problems.append(
                f"import cap {cap} < worst-case own export {worst}")
    if "return root.toString();" not in reg:
        problems.append("registry JSON is not compact")
    if "Entry clean = sanitize(entry);" not in reg:
        problems.append("upsert does not sanitize to parse bounds")
    if 'throw new IllegalArgumentException("permission' in recv:
        problems.append("install receiver still throws on permission names")
    if "Registry.MAX_REMOVED_PERMISSIONS" not in recv:
        problems.append("install receiver does not filter to registry cap")
    for needed in ("android/build/", "*.keystore", "*.idsig", ".env"):
        if needed not in gitignore:
            problems.append(f".gitignore missing {needed}")
    check("registry export/import round-trip + .gitignore invariants",
          not problems,
          "; ".join(problems) if problems else
          f"cap {cap} >= worst-case own export; sanitize/filter present")


def check_deep_hardening_invariants():
    """2026-12-24 self bug-hunt guards (pre-reviewer, fresh2):
    build snapshot/busy guard, icon decode pixel cap, export-before-
    truncate ordering, extract re-import caps, per-package pending
    install records, corrupt-registry recovery, storage preflight."""
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    reg = read("src/main/java/com/arj/cloneforge/Registry.java")
    recv = read("src/main/java/com/arj/cloneforge/InstallStatusReceiver.java")
    keys = read("src/main/java/com/arj/cloneforge/CloneKeyManager.java")
    gitignore = read(".gitignore")
    for term in ("copyForBuild()", "editorState.copyForBuild()",
                 "if (buildRunning) {",
                 "editorBuildButton.setEnabled(!buildRunning",
                 "boolean submitted = submit(",
                 "4L * 1024L * 1024L",
                 "String json = registry.toJson();",
                 "item.sizeBytes > MAX_APK_BYTES",
                 "item.splitDirs.length > 64",
                 "pendingKey(st.clonePackage)",
                 "getUsableSpace()"):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    # Export must serialize before the truncating open.
    if main.find("String json = registry.toJson();") > main.find(
            'openOutputStream(uri, "wt")', main.find("handleExportRegistry")):
        problems.append("registry export opens/truncates before serializing")
    if "corruptUnpreserved = false;" not in reg.split("if (!file.isFile())")[1][:400]:
        problems.append("missing registry file does not clear corrupt guard")
    for term in ("static String pendingKey(", "confirm == null",
                 "pendingCount != 1", "remove(usedKey)"):
        if term not in recv:
            problems.append(f"InstallStatusReceiver missing {term!r}")
    if keys.count("tmp.delete();") < 2:
        problems.append("key store does not clean tmp on write failure")
    for needed in ("local.properties", ".gradle/", "*.class",
                   "apksigner-pass.txt"):
        if needed not in gitignore:
            problems.append(f".gitignore missing {needed}")
    check("deep-hardening invariants (build/icon/export/pending/storage)",
          not problems,
          "; ".join(problems) if problems else
          "snapshot+busy, pixel cap, serialize-first, extract caps, "
          "per-package pending, corrupt recovery present")


def check_round3_job_identity_invariants():
    """2026-12-24 round-3 self bug-hunt guards: an earlier install
    result must not disturb a different in-progress build; the stored
    custom icon changes only after install success; remove-record and
    clear-cache must not false-succeed / delete in-flight files;
    inspect/import/extract jobs carry generation + per-job cancel so a
    cancelled job cannot be revived by the next job resetting a shared
    flag; extract staging is unique and bundle bytes are cap-checked
    as written."""
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    recv = read("src/main/java/com/arj/cloneforge/InstallStatusReceiver.java")
    keys = read("src/main/java/com/arj/cloneforge/CloneKeyManager.java")
    for term in ("if (buildRunning) {",
                 "writePendingCloneIcon(st.clonePackage",
                 "deletePendingCloneIcon(st.clonePackage)",
                 "boolean removedRecord =",
                 "boolean keyDeleted =",
                 "if (!beginCacheClear())",
                 "importSeq.incrementAndGet()",
                 "extractSeq.incrementAndGet()",
                 "seq != importSeq.get()",
                 "seq != extractSeq.get()",
                 '"extract-staging-" + System.nanoTime()',
                 '"imported-" + System.nanoTime()',
                 "doneBefore + copied > MAX_APK_BYTES",
                 "accepted == 0",
                 'replaceAll("[^A-Za-z0-9._-]", "_")'):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    if "writeStoredCloneIcon(st.clonePackage" in main:
        problems.append("stored icon still written before install outcome")
    if "same length as the original. \"" in main:
        problems.append("guide duplicated-word typo present")
    for term in ("applyPendingIcon(context, e)",
                 "deletePendingIcon(context, pkg)",
                 '".pending.png"'):
        if term not in recv:
            problems.append(f"InstallStatusReceiver missing {term!r}")
    if "synchronized boolean delete(" not in keys:
        problems.append("key delete does not report failure")
    check("round-3 job-identity/icon/remove/cache invariants",
          not problems,
          "; ".join(problems) if problems else
          "install-result guard, pending icon, honest remove, "
          "cache guard, job generations, unique staging, bundle cap")


def check_round4_install_and_build_identity_invariants():
    """Qwen round-4 blockers B1/B2/B3 regression guards.

    B1: an install result was applied to whatever editor was open
    (success closed/deleted a different editor, failure rewrote its
    status/buttons) because the receiver ignored the result package.
    B2: the shared buildCancel flag was reset by the next build, so a
    cancelled build still finishing could resurrect and its stale UI
    callbacks could clear/rewrite the next build/editor.
    B3: CHANGELOG put split cloning/custom icon under Unreleased while
    1.0.0 (the shipped versionName, README and release notes) claimed
    split installs are not cloned and real-phone use was unverified.
    """
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    changelog = read("CHANGELOG.md")
    norm_changelog = _norm("CHANGELOG.md")
    for term in ("PackageInstaller.EXTRA_PACKAGE_NAME",
                 "awaitingInstallEditor = buildEditor",
                 "awaitingInstallPackage = st.clonePackage",
                 "awaitingInstallFingerprint = st.fingerprint()",
                 "editor == awaitingInstallEditor",
                 "editor.fingerprint().equals(",
                 "if (!appliesToEditor) {",
                 "buildCancel = jobCancel",
                 "if (buildCancel != jobCancel) return false;",
                 "finishBuild(jobCancel, buildEditor)",
                 "wasCurrent && editor == buildEditor",
                 "editor != buildEditor || !editorOpen",
                 "final AtomicBoolean jobCancel",
                 "final EditorState buildEditor"):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    if "buildCancel.set(false)" in main:
        problems.append("shared buildCancel reset revives cancelled build")
    if main.count("jobCancel.get()") < 8:
        problems.append("build/install cancel checks not on per-build token")
    receiver = main[main.find("installReceiver = new BroadcastReceiver()"):]
    receiver = receiver[:receiver.find("protected void onCreate")]
    if "buildRunning = false" in receiver:
        problems.append("install receiver clears another build's busy guard")
    if not (0 <= receiver.find("if (!appliesToEditor)")
            < receiver.find("leaveEditorCleanup()")):
        problems.append("install success closes editor before identity guard")
    for stale in ("## unreleased", "split installs are not cloned",
                  "installed split apps are refused for cloning",
                  "have not been verified", "prepared, not published",
                  "awaiting release approval"):
        if stale in norm_changelog:
            problems.append(f"CHANGELOG stale contradiction {stale!r}")
    heading = changelog.find("## 1.0.0")
    for feature in ("Split-APK apps can be cloned as a full set",
                    "Custom clone icon",
                    "Verified on a real phone"):
        if not (0 <= heading < changelog.find(feature)):
            problems.append(f"CHANGELOG {feature!r} not under 1.0.0")
    check("round-4 B1/B2/B3 install/build identity + changelog",
          not problems,
          "; ".join(problems) if problems else
          "install result correlated to editor/package/fingerprint, "
          "per-build cancel token, CHANGELOG 1.0.0 reconciled")


def check_fresh4_m1_m2_invariants():
    """Qwen fresh4 blockers M1/M2 regression guards.

    M1: sandbox "Reset app data" called the API 28
    clearApplicationUserData + listener unguarded with minSdk 26, so
    Android 8.0/8.1 crashed with an Error catch (Exception) cannot
    catch. The button must be disabled with an explanation below
    API 28 and the API 28 references must sit behind that guard.
    M2: the pending install record and staged icon are keyed only by
    clone package, so a second build of the same package before the
    first install resolved overwrote them and the first result could
    register/delete the second build's state. startBuild must reject
    early, savePendingClone must re-check at the overwrite point, and
    a build that wrote pending state but never committed must clear
    only its own record so the package is not blocked forever.
    """
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    recv = read("src/main/java/com/arj/cloneforge/InstallStatusReceiver.java")

    def section(start, end):
        i = main.find(start)
        j = main.find(end, i + 1) if i >= 0 else -1
        return main[i:j] if 0 <= i < j else ""

    # M1 ordering inside sandboxAppRow.
    row = section("private LinearLayout sandboxAppRow",
                  "private void pickPersonalAppForSandbox")
    order = [row.find(t) for t in (
        "Build.VERSION.SDK_INT < 28",
        "clearData.setEnabled(false)",
        "Resetting sandbox app data requires Android 9 or newer.",
        "dpm.clearApplicationUserData",
        "OnClearApplicationUserDataListener")]
    if -1 in order or order != sorted(order):
        problems.append("sandbox reset-data API 28 guard/disabled order")
    if main.count("dpm.clearApplicationUserData") != 1:
        problems.append("clearApplicationUserData referenced outside guard")
    if main.count("installExistingPackage") != 1 or \
            "Build.VERSION.SDK_INT < 28" not in section(
                "private void installExistingInSandbox",
                "private void buildSandbox"):
        problems.append("installExistingPackage API 28 guard missing")

    # M2 early rejection: before the busy guard and any build work.
    build = section("private void startBuild",
                    "private boolean hasPendingClone")
    early = build.find("hasPendingClone(st.clonePackage)")
    if not (0 <= early < build.find("buildRunning = true")
            < build.find("savePendingClone(st, pendingOwned)")):
        problems.append("startBuild pending-collision rejection not early")
    if "handlePendingCloneCollision(editorState, st)" not in build:
        problems.append("pending collision not handled at startBuild")
    if '"Install already in progress"' not in main:
        problems.append("pending-collision rejection has no clear message")
    # Pre-commit failure clears only this build's pending state.
    for term in ("pendingOwned.get() && !installCommitted.get()",
                 "clearPendingClone(st.clonePackage)"):
        if term not in build:
            problems.append(f"MainActivity missing {term!r}")
    # Save-point re-check before overwriting icon or record.
    save = section("private void savePendingClone",
                   "private void installApks")
    order = [save.find(t) for t in (
        "hasPendingClone(st.clonePackage)",
        "pendingOwned.set(true)",
        "writePendingCloneIcon(st.clonePackage",
        "pendingKey(st.clonePackage)")]
    if -1 in order or order != sorted(order):
        problems.append("savePendingClone guard/ownership order")
    # Commit flag is set before commit, so a throwing commit still
    # leaves clearing to the receiver.
    install = section("private void installApks",
                      "private void copyStream")
    if not (0 <= install.find("installCommitted.set(true)")
            < install.find("session.commit(")):
        problems.append("installCommitted not set before session.commit")
    # The receiver still clears pending state on every resolution, so
    # a retry after success/failure/cancel is allowed again.
    for term in ("remove(pendingKey(pkg))", "deletePendingIcon(context, pkg)",
                 "remove(usedKey)"):
        if term not in recv:
            problems.append(f"InstallStatusReceiver missing {term!r}")
    check("fresh4 M1 API28 guard + M2 pending-collision rejection",
          not problems,
          "; ".join(problems) if problems else
          "reset-data disabled below Android 9, same-package build "
          "rejected while install unresolved, pre-commit cleanup owned")


def check_orphan_pending_recovery_invariants():
    """Restart/process-death orphan pending-record recovery guards.

    A pending record whose install result never arrives (restart or
    process death during confirmation) blocked that clone package
    forever. Recovery must: timestamp the record and record its
    session id before commit; never clear/promote an install live in
    the current process; promote only a provably landed install
    (same version, updated after the record — a previous clone proves
    nothing); offer clearing only as an explicit user-confirmed
    dialog for a gone/never-committed/stale/legacy record; never
    clear silently at startup; and session-correlate results so a
    stale session cannot register or delete a newer build's record.
    """
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    recv = read("src/main/java/com/arj/cloneforge/InstallStatusReceiver.java")
    core = read("src/main/java/com/arj/cloneforge/core/"
                "PendingInstallRecovery.java")
    coretest = read("tests/CoreTest.java")
    guide = read("GUIDE.md")

    def section(text, start, end):
        i = text.find(start)
        j = text.find(end, i + 1) if i >= 0 else -1
        return text[i:j] if 0 <= i < j else ""

    for term in ("BLOCK_LIVE", "PROMOTE_INSTALLED",
                 "OFFER_CLEAR_ORPHAN", "BLOCK_WAIT",
                 "SESSION_GONE", "SESSION_NOT_COMMITTED",
                 "STALE_MS", "if (liveInProcess) return BLOCK_LIVE;"):
        if term not in core:
            problems.append(f"PendingInstallRecovery missing {term!r}")
    for term in ("testPendingInstallRecovery()",
                 "live install never cleared or promoted",
                 "previous clone is not proof of landing",
                 "legacy record offers clear, never promotes"):
        if term not in coretest:
            problems.append(f"CoreTest missing {term!r}")

    # Record bookkeeping: timestamp + not-committed sentinel, live
    # mark only after the same-package guard.
    save = section(main, "private void savePendingClone",
                   "private void installApks")
    order = [save.find(t) for t in (
        "hasPendingClone(st.clonePackage)",
        "markLivePending(st.clonePackage)",
        'o.put("pendingSince"',
        'o.put("pendingSessionId", -1)',
        "writePendingCloneIcon(st.clonePackage")]
    if -1 in order or order != sorted(order):
        problems.append("savePendingClone recovery bookkeeping order")
    # Session id recorded before commit, so a committed session is
    # always identifiable after a restart.
    install = section(main, "private void installApks",
                      "private void copyStream")
    order = [install.find(t) for t in (
        "recordPendingSession(clonePackage, sessionId)",
        "installCommitted.set(true)",
        "session.commit(")]
    if -1 in order or order != sorted(order):
        problems.append("pending session not recorded before commit")

    # Collision handling: promote / wait / confirmed clear only.
    handle = section(main, "private void handlePendingCloneCollision",
                     "private void clearOrphanPendingAndBuild")
    for term in ("PROMOTE_INSTALLED", "OFFER_CLEAR_ORPHAN",
                 "BLOCK_WAIT", '"Clear and build"', '"Keep waiting"',
                 "Only clear it if no system "):
        if term not in handle:
            problems.append(f"collision handler missing {term!r}")
    if "clearPendingClone(" in handle:
        problems.append("collision handler clears without confirmation")
    clear = section(main, "private void clearOrphanPendingAndBuild",
                    "private int pendingSessionState")
    order = [clear.find(t) for t in (
        "isLivePending(clonePackage)",
        "currentSince != pendingSince",
        "abandonSession(pendingSessionId)",
        "clearPendingClone(clonePackage)",
        "startBuild(editorState)")]
    if -1 in order or order != sorted(order):
        problems.append("orphan clear live/identity/abandon order")

    # Startup reconciliation promotes landed installs only; it must
    # never silently clear an orphan.
    startup = section(main, "private void reconcilePendingInstallsAsync",
                      "private void recordPendingSession")
    if "PROMOTE_INSTALLED" not in startup \
            or "isLivePending(clonePackage)" not in startup:
        problems.append("startup reconciliation missing promote/live guard")
    if "clearPendingClone(" in startup or "abandonSession" in startup:
        problems.append("startup reconciliation silently clears orphans")
    if "reconcilePendingInstallsAsync();" not in section(
            main, "protected void onCreate", "protected void onResume"):
        problems.append("startup reconciliation not called from onCreate")

    # Receiver: live set, session correlation, guarded clear/finalize.
    for term in ("LIVE_PENDING", "markLivePending(pkg)",
                 "EXTRA_SESSION_ID", "sessionMismatch(",
                 "clearPendingIfSessionMatches(context, pkg,",
                 "static void finalizePendingClone(",
                 "pendingBelongsToOtherSession("):
        if term not in recv:
            problems.append(f"InstallStatusReceiver missing {term!r}")
    # Registry promotion only after STATUS_SUCCESS (review pin
    # 2026-12-25): failure clears only the pending record.
    finish = section(recv, "private void finishAsync",
                     "static String describe")
    forder = [finish.find(x) for x in (
        "if (status == PackageInstaller.STATUS_SUCCESS)",
        "finalizePendingClone(context, pkg, sessionId)",
        "} else if (pkg != null",
        "clearPendingIfSessionMatches(context, pkg,")]
    if -1 in forder or forder != sorted(forder):
        problems.append("registry finalize not gated on STATUS_SUCCESS")
    # API 31+ SessionInfo methods would crash on minSdk 26 devices.
    for term in (".isCommitted()", ".getCreatedMillis()",
                 ".getUpdatedMillis()"):
        if term in main or term in recv:
            problems.append(f"unguarded newer SessionInfo API {term!r}")
    if "unfinished install record" not in guide:
        problems.append("GUIDE.md orphan recovery not documented")
    check("orphan pending-install recovery (live/promote/confirmed clear)",
          not problems,
          "; ".join(problems) if problems else
          "timestamp+session recorded, live install untouchable, "
          "landed promotes, orphan clear user-confirmed, "
          "stale results session-correlated")


def check_guide_and_race_identity_invariants():
    """In-app guide parity/accessibility + async race identity guards.

    The in-app guide lagged GUIDE.md: it never explained the
    unfinished-install-record recovery, registry export/import, or
    that clearing the registry keeps keys while removing a record
    deletes them, and its titles were not accessibility headings.
    Races: install results were correlated to the editor by package
    only (a stale session for the same package could clear/close a
    rebuild's editor); pending record/icon mutations were not atomic
    against the receiver; a slow icon decode could overwrite a newer
    pick or undo a reset; a forced inventory reload during a load
    was dropped; a superseded job could dismiss its replacement's
    progress dialog.
    """
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    recv = read("src/main/java/com/arj/cloneforge/InstallStatusReceiver.java")
    ui = read("src/main/java/com/arj/cloneforge/Ui.java")

    def section(text, start, end):
        i = text.find(start)
        j = text.find(end, i + 1) if i >= 0 else -1
        return text[i:j] if 0 <= i < j else ""

    guide = section(main, "private void buildGuide()",
                    "private void buildSupport()")
    for term in ('guideSection("Managing clones"',
                 "unfinished install record",
                 "Clear and build",
                 "over 30 minutes",
                 "Clearing removes the ",
                 "keys are kept",
                 "never signing keys",
                 "Hardening also removes Internet"):
        if term not in guide:
            problems.append(f"in-app guide missing {term!r}")
    if "setAccessibilityHeading(true)" not in ui \
            or "SDK_INT >= 28" not in ui:
        problems.append("Ui titles are not guarded accessibility headings")

    # Session-correlated UI result: id forwarded, recorded pre-commit,
    # stale session never clears/applies to the awaiting editor.
    if "putExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId)" not in recv:
        problems.append("receiver does not forward session id to UI")
    for term in ("awaitingInstallSessionId",
                 "boolean sessionMismatch",
                 "sessionKnownMatch || !buildRunning",
                 "awaitingInstallSessionId = sessionId;"):
        if term not in main:
            problems.append(f"MainActivity missing {term!r}")
    install = section(main, "private void installApks",
                      "private void copyStream")
    order = [install.find(x) for x in (
        "recordPendingSession(clonePackage, sessionId)",
        "awaitingInstallSessionId = sessionId;",
        "session.commit(")]
    if -1 in order or order != sorted(order):
        problems.append("awaiting session id not recorded before commit")

    # Pending mutations atomic under one lock on both sides.
    if "static final Object PENDING_LOCK" not in recv:
        problems.append("receiver missing PENDING_LOCK")
    if recv.count("synchronized (PENDING_LOCK)") < 2:
        problems.append("receiver finalize/result not under PENDING_LOCK")
    if "Wait for the " not in main:
        problems.append("remove-record not guarded against live build/install")
    if main.count("PENDING_LOCK") < 6:
        problems.append("pending save/clear/promote/orphan/record "
                        "not all under PENDING_LOCK")

    # Icon pick generation: reset and leave invalidate in-flight decode.
    for term in ("iconPickSeq.incrementAndGet()",
                 "pickSeq != iconPickSeq.get()"):
        if term not in main:
            problems.append(f"icon pick generation missing {term!r}")
    if main.count("pickSeq != iconPickSeq.get()") < 2:
        problems.append("icon decode success/error not both guarded")

    # Forced inventory reload while loading is queued, not dropped;
    # Clones re-renders when fresh inventory lands.
    for term in ("appsReloadPending = true;",
                 "if (appsReloadPending)",
                 '"Clones".equals(section)'):
        if term not in main:
            problems.append(f"inventory reload guard missing {term!r}")

    # Progress dialog generation identity.
    for term in ("private int showProgressDialog(",
                 "gen != progressDialogGen",
                 "dismissProgressDialog(dialogGen)"):
        if term not in main:
            problems.append(f"progress dialog generation missing {term!r}")
    if "dismissProgressDialog();" in main \
            or "updateProgressDialog(percent" in main:
        problems.append("unguarded progress dialog update/dismiss remains")

    check("guide parity/headings + race identity guards",
          not problems,
          "; ".join(problems) if problems else
          "in-app guide covers recovery/registry/keys, headings set, "
          "session-correlated results, pending lock, icon/inventory/"
          "dialog generations")


def check_fresh7_f1_f4_invariants():
    """Qwen fresh7 blockers F1-F4 regression guards.

    F1: targetSdk 35 enforces edge-to-edge on Android 15/16 but no
    WindowInsets were applied, so the top bar sat under the status
    bar and the package field under the keyboard. Insets must pad
    main + drawer on every side (IME included), typed insets only
    behind API 30, cutout only behind API 28, legacy insets below,
    and dialogs must fit the bars / resize for the IME.
    F2: an editor edited while the installer waited never matched the
    submitted fingerprint, so its install result left Build disabled
    and Cancel visible but dead.
    F3: clear-cache checked build/extract flags at tap time only
    (import unchecked), then ran later on the executor, deleting a
    build/import/export started in between.
    F4: hardcoded content:// authorities in dex are not rewritten;
    GUIDE.md and the in-app guide must both warn, and no doc may
    claim the in-app guide is the same text as GUIDE.md.
    """
    problems = []
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    guide_md = read("GUIDE.md")

    def section(text, start, end):
        i = text.find(start)
        j = text.find(end, i + 1) if i >= 0 else -1
        return text[i:j] if 0 <= i < j else ""

    # F1 window setup: decor fitting off only behind API 30, legacy
    # layout flags below it.
    create = section(main, "protected void onCreate",
                     "protected void onResume")
    order = [create.find(t) for t in (
        "Build.VERSION.SDK_INT >= 30",
        "window.setDecorFitsSystemWindows(false)",
        "SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN",
        "SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION")]
    if -1 in order or order != sorted(order):
        problems.append("F1 edge-to-edge opt-in guard/order in onCreate")
    # F1 listener + padding targets.
    shell = section(main, "private void buildShell()",
                    "private void applyWindowInsets")
    for term in ("root.setOnApplyWindowInsetsListener",
                 "applyWindowInsets(insets)",
                 "root.requestApplyInsets()"):
        if term not in shell:
            problems.append(f"F1 shell missing {term!r}")
    apply_insets = section(main, "private void applyWindowInsets",
                           "private LinearLayout buildDrawer()")
    order = [apply_insets.find(t) for t in (
        "Build.VERSION.SDK_INT >= 30",
        "WindowInsets.Type.systemBars()",
        "WindowInsets.Type.displayCutout()",
        "WindowInsets.Type.ime()",
        "Math.max(bars.bottom, ime.bottom)",
        "getSystemWindowInsetLeft()",
        "getSystemWindowInsetTop()",
        "getSystemWindowInsetRight()",
        "getSystemWindowInsetBottom()",
        "Build.VERSION.SDK_INT >= 28",
        "insets.getDisplayCutout()",
        "mainPanel.setPadding(left, top, right, bottom)",
        "drawerPanel.setPadding(Ui.dp(this, 18) + left",
        "Ui.dp(this, 22) + top",
        "Ui.dp(this, 18) + bottom)")]
    if -1 in order or order != sorted(order):
        problems.append("F1 typed/legacy/cutout inset order or padding")
    # F1 dialogs fit bars + resize for IME, API 30 guarded.
    dialog = section(main, "private final class DialogBuilder",
                     "private void confirm(")
    order = [dialog.find(t) for t in (
        "Build.VERSION.SDK_INT >= 30",
        "window.setDecorFitsSystemWindows(true)",
        "SOFT_INPUT_ADJUST_RESIZE")]
    if -1 in order or order != sorted(order):
        problems.append("F1 dialog decor-fit/IME guard order")
    if main.count("window.setDecorFitsSystemWindows") != 2:
        problems.append("F1 setDecorFitsSystemWindows outside the two "
                        "guarded sites")

    # F2 edited-editor install result resets its own controls only.
    receiver = section(main, "installReceiver = new BroadcastReceiver()",
                       "protected void onCreate")
    order = [receiver.find(t) for t in (
        "EditorState awaitingEditor = awaitingInstallEditor;",
        "boolean editedAwaitingEditor = matchesAwaiting",
        "editor == awaitingEditor",
        "resetEditorBuildControls(editor);",
        "Your later edits were ")]
    if "&& !buildRunning" not in receiver[
            receiver.find("boolean editedAwaitingEditor"):][:300]:
        problems.append("F2 edited-editor reset not gated on no build")
    if -1 in order or order != sorted(order):
        problems.append("F2 edited-editor capture/reset order")
    reset = section(main, "private void resetEditorBuildControls",
                    "private boolean beginCacheUse()")
    for term in ("!buildRunning", "editorPackageValid",
                 "!isLoneSplit(st)", "View.GONE"):
        if term not in reset:
            problems.append(f"F2 reset helper missing {term!r}")
    if "editorPackageValid = error == null;" not in main:
        problems.append("F2 package validity not tracked for reset")

    # F3 atomic cache exclusion for build/import/extract vs clear.
    for term in ("private final Object cacheLock",
                 "synchronized (cacheLock)",
                 "if (cacheClearing) return false;",
                 "if (cacheClearing || cacheUsers > 0) return false;"):
        if term not in main:
            problems.append(f"F3 cache lock missing {term!r}")
    if "if (buildRunning || extractRunning)" in main:
        problems.append("F3 racy tap-time clear-cache check remains")
    build = section(main, "private void startBuild",
                    "private boolean hasPendingClone")
    if not (0 <= build.find("if (!beginCacheUse())")
            < build.find("buildRunning = true")):
        problems.append("F3 build registers cache use after starting")
    if "endCacheUse();" not in build:
        problems.append("F3 build never releases cache use")
    picked = section(main, "private void handlePickedApk",
                     "private static boolean isApksBundle")
    if not (0 <= picked.find("if (!beginCacheUse())")
            < picked.find("importSeq.incrementAndGet()")):
        problems.append("F3 import registers cache use after starting")
    if picked.count("releaseCacheUse.run()") < 4:
        problems.append("F3 import cache use not released on all paths")
    extract = section(main, "private void handleExtractDestination",
                      "private void writeExtract")
    if not (0 <= extract.find("if (!beginCacheUse())")
            < extract.find("extractRunning = true")):
        problems.append("F3 extract registers cache use after starting")
    if extract.count("endCacheUse();") < 2:
        problems.append("F3 extract cache use not released on all paths")
    clear = section(main, 'Ui.button(this, "Clear cache"',
                    'Ui.dangerButton(this, "Clear registry')
    order = [clear.find(t) for t in (
        "if (!beginCacheClear())",
        "boolean submitted = submit(",
        "clearCacheContents();",
        "endCacheClear();",
        "if (!submitted)")]
    if -1 in order or order != sorted(order):
        problems.append("F3 clear-cache exclusive registration order")

    # F4 hardcoded content:// authority warning in both guides, and
    # truthful guide-parity wording in the docs.
    in_app_guide = section(main, "private void buildGuide()",
                           "private void buildSupport()")
    for label, text in (("GUIDE.md", guide_md),
                        ("in-app guide", in_app_guide)):
        lowered = text.lower()
        for term in ("content://", "not rewritten",
                     "original app's provider"):
            if term not in lowered:
                problems.append(f"F4 {label} missing {term!r} warning")
    for term in ("Android 8.0 (API 26)",
                 "document picker",
                 "Links open the wrong copy",
                 "notifications arrive twice",
                 "cannot see an app",
                 "Preparation seems stuck"):
        if term not in in_app_guide:
            problems.append(f"guide parity: in-app guide missing {term!r}")
    for rel in ("README.md", "CHANGELOG.md",
                "release/RELEASE_NOTES.md"):
        text = _norm(rel)
        if "same text as" in text or "same guide is bundled" in text:
            problems.append(f"{rel}: false same-text guide claim")
        if "condensed" not in text:
            problems.append(f"{rel}: condensed in-app guide not stated")
    check("fresh7 F1 insets / F2 edited editor / F3 cache race / "
          "F4 content authority warning",
          not problems,
          "; ".join(problems) if problems else
          "edge-to-edge padding main+drawer+dialogs (API30/28 guarded), "
          "edited-editor controls reset, atomic cache exclusion, "
          "content:// warning in both guides, truthful guide claims")



def check_arj_links_overlap_invariants():
    """A.R.J bar is an attached full-width in-flow bottom strip,
    never a floating pill or overlay: the
    content ScrollView (weight 1) ends above it, the drawer nav scrolls
    above its pinned link row, toast clears it, drawer/IME hide it."""
    main = read("src/main/java/com/arj/cloneforge/MainActivity.java")
    problems = []
    for term, label in (
            ("mainPanel.addView(scrollView, new LinearLayout.LayoutParams(\n"
             "                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))",
             "content scroller weight 1 above footer"),
            ("arjFooter = buildArjFooter();", "footer built"),
            ("drawer.addView(navScroll, new LinearLayout.LayoutParams(\n"
             "                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))",
             "drawer nav scroller weight 1 above link row"),
            ("toast.setGravity(Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL,\n"
             "                0, Ui.dp(this, 118))", "toast clears bar"),
            ("arjFooter.setVisibility(View.INVISIBLE)",
             "footer hidden under drawer"),
            ("arjFooter.setVisibility(View.GONE)",
             "footer hidden under keyboard"),
            ("bar.setBackgroundColor(Ui.SURFACE)",
             "full-width panel background, no floating card"),
            ("topBorder.setBackgroundColor(0x59E8B73A)",
             "top border on the attached bar"),
            ("inner.setPadding(Ui.dp(this, 12), Ui.dp(this, 8),",
             "bar inner padding, no margin gap")):
        if term not in main:
            problems.append(f"missing {label}")
    # Order in buildShell: scroller added before footer strip.
    if main.find("mainPanel.addView(scrollView") > \
            main.find("mainPanel.addView(arjFooter"):
        problems.append("footer added before content scroller")
    if main.find("drawer.addView(navScroll") > \
            main.find("drawer.addView(drawerLinks"):
        problems.append("drawer links added before nav scroller")
    footer_block = main[main.find("private LinearLayout buildArjFooter()"):
                        main.find("private LinearLayout buildArjLinks()")]
    for term, label in (("setElevation", "footer elevation/shadow"),
                        ("Ui.gloss", "footer gloss card background"),
                        ("40f", "footer pill corner radius")):
        if term in footer_block:
            problems.append(f"floating-pill {label} still present")
    check("A.R.J links overlap invariants (in-flow strip, pinned "
          "drawer row, toast/drawer/IME clearance)",
          not problems,
          "; ".join(problems) if problems else
          "scroll weight-1 above attached bar; drawer nav scrolls above "
          "pinned links; toast 118dp; INVISIBLE drawer / GONE IME")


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
    check_registry_roundtrip_invariants()
    check_deep_hardening_invariants()
    check_round3_job_identity_invariants()
    check_round4_install_and_build_identity_invariants()
    check_fresh4_m1_m2_invariants()
    check_orphan_pending_recovery_invariants()
    check_guide_and_race_identity_invariants()
    check_fresh7_f1_f4_invariants()
    check_arj_links_overlap_invariants()
    failed = [r for r in RESULTS if r[0] == "FAIL"]
    skipped = [r for r in RESULTS if r[0] == "SKIP"]
    passed = [r for r in RESULTS if r[0] == "PASS"]
    print(f"\n{len(passed)} passed, {len(failed)} failed, "
          f"{len(skipped)} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
