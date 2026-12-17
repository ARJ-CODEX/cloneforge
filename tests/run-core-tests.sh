#!/bin/bash
# CloneForge core test runner. Copyright A.R.J. All rights reserved.
# Compiles the core and tests with --release 8 (proving Java 8
# compatibility), runs the test suite, then independently verifies the
# signed clones with apksigner (and aapt2 for a real-APK clone when one
# was produced). Missing verification tools or missing required signed
# test APKs are hard failures, never quiet skips. The real-APK clone is
# optional evidence: when no real APK exists in the environment it is
# reported as skipped, not folded into the pass claim.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JDK="$HOME/workspace/native-build/toolchain/jdk21"
JAVAC="$JDK/bin/javac"
JAVA="$JDK/bin/java"
if [ ! -x "$JAVAC" ] || [ ! -x "$JAVA" ]; then
    JAVAC="$(command -v javac || true)"
    JAVA="$(command -v java || true)"
    if [ -z "$JAVAC" ] || [ -z "$JAVA" ]; then
        echo "JDK not found; core tests cannot run." >&2
        exit 1
    fi
else
    # apksigner/aapt2 wrappers look up java on PATH.
    PATH="$JDK/bin:$PATH"
    export PATH
fi

APKSIGNER="$HOME/workspace/native-build/toolchain/android-sdk/build-tools/35.0.0/apksigner"
AAPT2="$HOME/workspace/native-build/toolchain/android-sdk/build-tools/35.0.0/aapt2"
if [ ! -x "$APKSIGNER" ]; then
    APKSIGNER="$(command -v apksigner || true)"
fi
if [ ! -x "$AAPT2" ]; then
    AAPT2="$(command -v aapt2 || true)"
fi
if [ -z "$APKSIGNER" ] || [ ! -x "$APKSIGNER" ]; then
    echo "apksigner is required for independent verification." >&2
    exit 1
fi
if [ -z "$AAPT2" ] || [ ! -x "$AAPT2" ]; then
    echo "aapt2 is required for independent verification." >&2
    exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/cloneforge-core-tests.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/classes"
mkdir -p "$OUT"
LOG="$WORK/core-test.log"

echo "Compiling core + tests (Java 8 target)..."
"$JAVAC" --release 8 -Xlint:-options -d "$OUT" \
    "$ROOT"/src/main/java/com/arj/cloneforge/core/*.java \
    "$ROOT/tests/CoreTest.java"

echo "Running CoreTest..."
"$JAVA" -cp "$OUT" com.arj.cloneforge.core.CoreTest | tee "$LOG"

if ! grep -Eq '^PASS [0-9]+ assertions$' "$LOG"; then
    echo "CoreTest did not report a PASS assertion count." >&2
    exit 1
fi

# Synthetic and large signed clones are always produced by CoreTest;
# their absence means verification did not happen.
for key in SYNTHETIC_SIGNED LARGE_SIGNED; do
    apk="$(grep "^$key=" "$LOG" | cut -d= -f2- || true)"
    if [ -z "$apk" ] || [ ! -f "$apk" ]; then
        echo "Required signed test APK missing: $key" >&2
        exit 1
    fi
    echo "apksigner verify: $apk"
    "$APKSIGNER" verify --verbose "$apk"
done

REAL_APK="$(grep '^REAL_SIGNED=' "$LOG" | cut -d= -f2- || true)"
if [ -n "$REAL_APK" ]; then
    if [ ! -f "$REAL_APK" ]; then
        echo "Real signed clone reported but missing: $REAL_APK" >&2
        exit 1
    fi
    echo "apksigner verify: $REAL_APK"
    "$APKSIGNER" verify --verbose "$REAL_APK"
    echo "aapt2 dump badging: $REAL_APK"
    "$AAPT2" dump badging "$REAL_APK" > "$WORK/badging.txt"
    sed -n '1,5p' "$WORK/badging.txt"
    echo "aapt2 dump xmltree (manifest):"
    "$AAPT2" dump xmltree "$REAL_APK" --file AndroidManifest.xml \
        > "$WORK/manifest-tree.txt"
    sed -n '1,25p' "$WORK/manifest-tree.txt"
    grep -q 'MainActivity' "$WORK/manifest-tree.txt"
else
    echo "Real-APK clone: SKIPPED (no real APK in this environment;" \
        "not counted as verified)."
fi

echo "ALL CORE TESTS PASSED"
