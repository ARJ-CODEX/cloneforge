# CloneForge 1.0.0 — Release Notes

CloneForge by **A.R.J** is an Android app for running a second, separate
copy of an app you already have installed, and for extracting an installed
app's package files for backup or inspection. It works entirely on the
device and has no Internet permission.

## Highlights

- **Clone an app** — a single-APK app, an installed split app (base plus
  every split), or a picked APK / full `.apks` bundle — into a second copy
  with a distinct package identity, signed on the device and installed
  alongside the original, for example a second account in the same
  profile. Split sets are rewritten as a whole and installed together in
  one install; their resources are never merged or rebuilt.
- **Custom clone name and icon.** Rename the clone, add an optional
  badge, and optionally pick a photo or image as its launcher icon
  (centre-cropped, previewed, stored privately, reused on rebuilds).
  Vector-only launcher icons cannot be replaced safely; the build
  stops with an explanation instead of producing a broken clone.
- **Compatibility check first.** Split APK sets, signature-change risks,
  and suspected anti-tamper protection are reported honestly before any
  work begins. A lone split file cannot be cloned on its own; clone the
  installed app or the full `.apks` bundle instead.
- **Managed sandbox** using Android's work profile: add unchanged apps,
  freeze or suspend them, reset their data, set permission policy and
  cross-profile restrictions, and remove the sandbox with typed confirmation.
- **Extract package files**: export a single APK, or a `.apks` bundle with
  base, splits, and metadata, to a destination you choose.
- **Permission removal and hardening**: remove selected declared
  permissions from a clone, or harden it by removing network/install
  permissions, disabling backup, and blocking cleartext traffic.
- **Clone registry**: track, rebuild, update, export, and import clone
  records without exporting signing keys.
- **Plain-language permission review** of the source app before cloning or
  extracting.
- **Complete in-app user guide**, the same text as `GUIDE.md` in the
  repository, plus the bundled proprietary A.R.J license.
- **Launcher icon** with adaptive, round, and monochrome themed variants:
  glossy black FORGE frame, shiny gold and glossy red overlapping phone
  tiles, transparent outside the frame, no white anywhere.
- **Local only**: no Internet permission, no accounts, no tracking, no
  background processes left running after close or cancel.

## Requirements

- Android 8.0 (API 26) or newer.
- Free storage roughly twice the size of the app being cloned during
  preparation.
- Permission to install apps, granted by you to CloneForge in Android
  Settings, so prepared clones can be handed to the Android installer.

## Install and verify

1. Download `CloneForge-1.0.0-android.apk` and `SHA256SUMS` from the
   official release.
2. Verify the download:

   ```
   sha256sum -c SHA256SUMS
   ```

3. Install the APK. Android will ask you to allow installs from your
   browser or file manager once, and to allow CloneForge to install the
   clones it prepares.

Official builds are signed with the A.R.J release key. SHA-256 certificate
fingerprint:

```
9A:A2:76:38:B8:92:A5:B5:0A:95:01:D4:03:9A:15:8B:54:AB:BB:75:E5:B6:33:23:4C:76:DA:CF:A7:E9:AF:DC
```

Package `com.arj.cloneforge`, versionCode 10000, versionName 1.0.0. Future
updates signed with the same key install over this release and keep your
data and clone signing key.

## Known limits

- A clone is a re-signed copy. It does not receive publisher updates, and
  signature-bound sign-in, payment, licence, or DRM features may refuse to
  run inside it.
- Apps with anti-tamper protection may detect the signature change and
  stop. CloneForge does not bypass anti-tamper or licence checks.
- The original app's private data and accounts are not copied; a clone
  starts empty.
- Split installs are cloned as a full set: base and every split are
  rewritten with one clone identity, signed with one clone key, and
  installed together. A lone split APK file cannot be cloned; the editor
  refuses it and points to the installed app or a full `.apks` bundle.
  Extraction and the sandbox remain available, and the sandbox still runs
  the unchanged split app with its original signature.
- Testing status: local core/static/build verification is recorded in
  `docs/TEST_REPORT.md` in the repository, and a split-app clone was
  verified working on a real phone before this release.
- Only clone and extract apps you have the right to use, on devices you own
  or manage, respecting each publisher's terms.

See `GUIDE.md` for the full compatibility list and troubleshooting.

## Credit and license

CloneForge is designed, built, and owned by **A.R.J**. Verified bug
reporters may opt in to be credited in `CONTRIBUTORS.md`. Use is governed
by the proprietary A.R.J license in `LICENSE`.
