# CloneForge

![CloneForge icon](icon-512.png)

CloneForge is an Android app by **A.R.J** for running a second, separate copy
of an app you already have installed — for example a second account — and for
extracting an installed app's package files for backup or inspection. It works
entirely on the device: CloneForge has no Internet permission and sends no
data anywhere.

- **Platform:** Android only (Android 8.0 / API 26 or newer)
- **Package:** `com.arj.cloneforge`
- **Version:** 1.0.1
- **Source repository:** https://github.com/ARJ-CODEX/cloneforge
- **License:** proprietary A.R.J license — see [LICENSE](LICENSE)

## What CloneForge does

- **Clone an app, single-APK or split.** CloneForge reads an installed
  app's package, a single APK file you pick, or a full `.apks` bundle,
  produces a copy with a distinct package identity, signs it on the
  device, and hands it to the Android installer so the copy installs
  alongside the original instead of replacing it. Installed split-APK
  apps are cloned as a full set: base plus every split, rewritten with
  one clone identity and installed together in a single install (see
  Honest limits).
- **Managed sandbox.** CloneForge can create an Android work profile and,
  from inside it, add unchanged apps, freeze or suspend them, reset data,
  set permission policy, and control sharing/copy-paste restrictions.
- **Extract package files.** Export a single APK or a `.apks` bundle
  containing base, splits, and metadata to a destination you choose.
- **Custom clone name and icon.** Rename the clone (with an optional
  badge) and optionally pick a photo or image as its launcher icon; it
  is centre-cropped, previewed, stored privately, and reused on
  rebuilds. Vector-only launcher icons cannot be replaced safely and
  the build says so instead of producing a broken clone.
- **Permission removal and hardening.** Remove selected declared
  permissions from a clone, or apply a hardened profile that removes
  network/install permissions, disables backup, and blocks cleartext.
- **Clone registry.** Track installed/update status, rebuild clones with
  their stored key, and export/import records without signing keys.
- **Permission review.** Before cloning or extracting, review the permissions
  the source app declares, in plain language, so you know what the copy will
  be able to ask for.
- **Compatibility check.** CloneForge checks for known blockers — split APK
  sets that must stay together, signature-bound features, and anti-tamper
  protection — and tells you honestly when a clone is unlikely to work
  instead of failing silently.

## Honest limits

A clone is a re-signed copy, and that has real consequences. The clone cannot
receive updates from the original publisher, features that verify the
publisher's signature (some sign-in, payment, and DRM flows) may refuse to
run, and apps with anti-tamper protection may detect the change and stop.
CloneForge does not copy the original app's private data, accounts, or
settings; the clone starts empty, like a fresh install.

Split installs are cloned as a full set, never from the base alone: the
base APK and every split are rewritten with one clone identity, signed
with the clone's key, and installed together in one install, whether the
set comes from an installed app or a picked `.apks` bundle. The cloned
set is still re-signed, so signature, licensing, and integrity checks
inside the app may refuse to run; the unchanged work-profile sandbox
keeps the original signature. A lone split file cannot be cloned — it
has no base APK — so the editor warns and disables building for it. The
full list is in the [user guide](GUIDE.md#compatibility-limits).

Only clone and extract apps you have the right to use, on devices you own or
manage, and respect each app publisher's terms.

## Install

Download `CloneForge-1.0.1-android.apk` from the GitHub release, verify it
against `SHA256SUMS` as described in
[release/RELEASE_NOTES.md](release/RELEASE_NOTES.md), and install it. Android
will ask you to allow installs from your browser or file manager once; the
[setup section of the guide](GUIDE.md#setup) walks through every permission
CloneForge requests and why.

Official releases are signed with the A.R.J release key. SHA-256 certificate
fingerprint:

```
9A:A2:76:38:B8:92:A5:B5:0A:95:01:D4:03:9A:15:8B:54:AB:BB:75:E5:B6:33:23:4C:76:DA:CF:A7:E9:AF:DC
```

## Documentation

- [GUIDE.md](GUIDE.md) — complete user guide: setup, cloning, sandbox and
  work profile, extraction, permissions, compatibility limits, data safety,
  and troubleshooting. `GUIDE.md` is bundled in the APK, and the in-app
  Guide section covers the same topics in condensed form.
- [CHANGELOG.md](CHANGELOG.md) — version history.
- [docs/LESSONS.md](docs/LESSONS.md) — engineering lessons recorded while
  building CloneForge.
- [docs/RUST_ASSESSMENT.md](docs/RUST_ASSESSMENT.md) — why the core is Java
  today, what has not been benchmarked, and when Rust would be reconsidered.
- [docs/TEST_REPORT.md](docs/TEST_REPORT.md) — what was tested locally and
  what still requires a real Android device. Prepared is not published:
  real-device install and launch remain pending.
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CONTRIBUTORS.md](CONTRIBUTORS.md) —
  how verified bug reporters can be credited.

## Build from source

The Android build is a manual, auditable pipeline — no Gradle. With the
A.R.J native toolchain in place (JDK 21, Android SDK build-tools 35.0.0,
platform android-35) run:

```
python3 android/build.py
```

The script generates launcher mipmaps from `icon-512.png`, compiles
resources with `aapt2`, compiles every Java source under `src/main/java`
against the Android 35 bootclasspath, dexes **all** class files (including
inner and anonymous `$` classes) with `d8`, asserts dex completeness,
zipaligns, signs with the stable A.R.J release key, and verifies the
certificate digest, package badging, asset whitelist, and SHA-256 checksums
before writing `release/CloneForge-1.0.1-android.apk`. Signing material is
read only through the apksigner password file; it is never printed or
committed.

Static checks that do not need a device (they fail closed: a missing
manifest, missing icon tooling, or a documentation claim that contradicts
the split/Rust/test status is a failure, not a skip):

```
python3 tests/static-check.py
bash tests/run-core-tests.sh
```

The core runner requires `apksigner` and `aapt2` for independent
verification and fails if the synthetic/large signed test APKs are not
produced. See [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for the current
evidence and its limits.

## Support and Pro

CloneForge is free to use. The in-app Support section explains that a Pro
tier and sponsor options are planned, but checkout is not enabled in
1.0.1: there is no payment flow, wallet address, or purchase button in
this build. Payment details will only appear once A.R.J publishes them —
CloneForge never shows a placeholder checkout or invented payment addresses.

## Credit and license

CloneForge is designed, built, and owned by **A.R.J**. Verified bug reporters
may opt in to be credited by name and GitHub profile in
[CONTRIBUTORS.md](CONTRIBUTORS.md); ownership remains with A.R.J.

Copyright © A.R.J. All rights reserved. Use of CloneForge is governed by the
proprietary [A.R.J license](LICENSE). The CloneForge name, FORGE brand, and
icon may not be reused for other products.
