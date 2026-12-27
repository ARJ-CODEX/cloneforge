# Changelog

All notable changes to CloneForge are recorded here. Versions follow the
`versionName` shown in Android app info; `versionCode` 10003 corresponds to
version 1.0.3 (10002 was 1.0.2, 10001 was 1.0.1, 10000 was 1.0.0).

## 1.0.3

Interface label cleanup update for Android (API 26 and newer), package
`com.arj.cloneforge`, versionCode 10003. Installs over 1.0.2 with the
same A.R.J signing key and keeps your data and clone signing key.

### Changed

- Removed the redundant author label from the interface; the three
  circular A.R.J link icons (GitHub, A.R.J apps home, and the coffee
  donate icon) and © A.R.J remain.

## 1.0.2

A.R.J links update for Android (API 26 and newer), package
`com.arj.cloneforge`, versionCode 10002. Installs over 1.0.1 with the
same A.R.J signing key and keeps your data and clone signing key.

### Added

- Three circular A.R.J link icons (GitHub, A.R.J apps home, and the
  coffee donate icon) in the drawer menu footer and in the attached
  bottom bar above © A.R.J. You can support A.R.J voluntarily through the coffee icon in the app, which opens the official donate page: https://arj-donate.pages.dev. No feature is locked behind a donation.

## 1.0.1

Maintenance update for Android (API 26 and newer), package
`com.arj.cloneforge`, versionCode 10001. Installs over 1.0.0 with the
same A.R.J signing key and keeps your data and clone signing key.

### Fixed

- Hardening fixes from independent review rounds after 1.0.0,
  including install-result correlation to the editor that started the
  install, per-build cancel tokens, pending-install recovery after a
  restart or process death, sandbox reset behaviour on Android
  8.0/8.1, Android 15/16 edge-to-edge insets, and cache-clear
  registration for build, import, and export work. Split-APK apps are
  still cloned as a full set, a picked `.apks` bundle is cloned the
  same way, and a lone split file still cannot be cloned and
  disables building.

## 1.0.0

First CloneForge release for Android (API 26 and newer), package
`com.arj.cloneforge`.

### Added

- Split-APK apps can be cloned as a full set. An installed app made
  of a base APK plus split APKs is cloned whole: every part is rewritten
  with one clone identity, signed with the clone's key, and installed
  together in a single multi-APK install. A picked `.apks` bundle
  (including one CloneForge extracted earlier) is cloned the same way.
  Rebuilding or updating a split clone reuses the same name, package,
  and key, as with single-APK clones.
- The clone editor shows the whole set (installed base plus split count,
  or the picked bundle), its total size, and the combined permissions
  and native ABIs before building.
- Custom clone icon: pick any photo or image in the editor, centre-cropped
  to a square with a live preview, or keep/reset to the original icon.
  Raster launcher icons (PNG/WebP/JPEG, adaptive-icon layers, icons in
  splits) are replaced in single-APK and split clones alike; the image
  is stored in private app storage and reused on rebuilds. Vector-only
  or otherwise unsafe icon structures stop the build with guidance
  instead of producing a broken clone. Verified on a real phone
  (2026-12-17): a split app (base + 8 splits) cloned and launched
  successfully before this feature was requested.

### Known limits

- A cloned split set is still re-signed, so signature, licensing,
  anti-tamper, and integrity checks inside the app may refuse to run.
  The unchanged work-profile sandbox keeps the original signature and
  remains the safer home for those apps.
- A lone split file cannot be cloned: it has no base APK, so the editor
  warns and disables building. Clone the installed app or pick a full
  `.apks` bundle instead. Split sets over the 1.5 GB safety limit in
  total are rejected.

### Fixed after independent review

- Relative component class names are expanded against the original package
  so clones launch correctly instead of crashing on a missing class.
- Label/badge limits, invalid-package handling, dex checksum ranges,
  device-admin least privilege, signing-key fail-closed behavior, and
  independent post-build verification were hardened.
- Medium-severity fixes: install-result broadcasts are guarded by a
  signature-level permission so they cannot be spoofed; the clone
  registry uses one process-wide lock and preserves a corrupt registry
  file instead of overwriting it; ZIP entry count, entry-name length,
  and total uncompressed size are capped before output is written; and
  the split compatibility warning is no longer double-counted.
- An install interrupted by a device restart or process death during
  the system confirmation no longer blocks that clone package forever:
  the pending install record carries a timestamp and its install
  session, a clone that did install has its record restored on
  startup, and an orphaned record can be cleared with explicit
  confirmation when building again. A live install is never cleared
  or overwritten, and a stale install result cannot register or
  delete a newer build's record.
- Documentation and static gates were reconciled with the implementation:
  installed split apps and picked `.apks` bundles are cloned as a full
  set, a lone split file cannot be cloned and disables building, no Rust
  component or Rust benchmark is claimed, and `docs/TEST_REPORT.md`
  records the local evidence. Static checks now fail closed instead of
  skipping missing manifest/icon tooling, and the core test runner fails
  if its required signed test APKs or independent verification tools are
  missing.

### Fixed after real-phone testing (2026-12-17)

- Back on the dashboard/root screen now asks **Stay / Exit** instead of
  closing CloneForge silently. Internal Back stays immediate, and the
  clone editor still asks first when unsaved changes or a running build
  would be lost.
- Sandbox detection no longer claims a sandbox exists just because a
  second profile is present. If CloneForge is not installed inside that
  profile, the app says so plainly, does not offer to open a missing
  copy, and gives the correct next step for the device.
- Status label/value rows (for example the Sandbox profile card) are
  pinned to clean LTR alignment with weighted, wrapping columns and a
  clear label/value gap, so RTL system locales and large fonts no
  longer mirror, cramp, or overlap them.

### Also added

- Clone an installed single-APK app, or a single APK file you pick, into
  a second copy with a distinct package identity, signed on the device
  and installed alongside the original (split sets are covered above).
- Compatibility check before cloning, covering split APK sets, signature
  changes, and anti-tamper risk, with honest explanations.
- Managed work-profile sandbox with add, freeze, suspend, reset,
  permission-policy, and cross-profile restriction controls.
- Extract a single APK or an `.apks` bundle with base, splits, and
  metadata to a destination you choose.
- Permission removal and hardening for clones, plus a clone registry with
  rebuild/update tracking and key-free export/import.
- Plain-language permission review for the source app before cloning or
  extracting.
- Complete in-app user guide covering the same topics as `GUIDE.md` in
  condensed form (`GUIDE.md` itself is bundled in the APK), bundled license,
  and launcher icon with adaptive, round, and monochrome themed variants.
- Local-only design: no Internet permission, no accounts, no tracking.

### General known limits

- Clones are re-signed copies: they do not receive publisher updates, and
  signature-bound sign-in, payment, or DRM features may refuse to run.
- Apps with anti-tamper protection may detect the signature change and stop.
- The original app's private data and accounts are not copied; a clone
  starts empty.
- Split installs are cloned as a full set (see Added above); a lone
  split file cannot be cloned, and extraction and the unchanged sandbox
  remain available.
- A split-app clone (base + 8 splits) was verified working on a real
  phone (2026-12-17); see `docs/TEST_REPORT.md` for the local evidence.
