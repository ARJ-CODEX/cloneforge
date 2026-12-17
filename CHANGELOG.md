# Changelog

All notable changes to CloneForge are recorded here. Versions follow the
`versionName` shown in Android app info; `versionCode` 10000 corresponds to
version 1.0.0.

## Unreleased

### Added

- Split-APK apps can now be cloned as a full set. An installed app made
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

## 1.0.0 — prepared, awaiting release approval

First CloneForge release for Android (API 26 and newer), package
`com.arj.cloneforge`.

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
- Documentation and static gates were reconciled with the implementation:
  installed split apps are refused for cloning (extraction/sandbox are
  offered), a picked split-declaring APK only warns, no Rust component or
  Rust benchmark is claimed, and `docs/TEST_REPORT.md` records local
  evidence separately from pending real-device verification. Static
  checks now fail closed instead of skipping missing manifest/icon
  tooling, and the core test runner fails if its required signed test
  APKs or independent verification tools are missing.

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

### Added

- Clone an installed single-APK app, or a single APK file you pick, into
  a second copy with a distinct package identity, signed on the device
  and installed alongside the original.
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
- Complete in-app user guide (the same text as `GUIDE.md`), bundled license,
  and launcher icon with adaptive, round, and monochrome themed variants.
- Local-only design: no Internet permission, no accounts, no tracking.

### Known limits

- Clones are re-signed copies: they do not receive publisher updates, and
  signature-bound sign-in, payment, or DRM features may refuse to run.
- Apps with anti-tamper protection may detect the signature change and stop.
- The original app's private data and accounts are not copied; a clone
  starts empty.
- Split installs are not cloned in 1.0.0; extraction and the unchanged
  sandbox are offered instead. A picked APK file that declares split
  APKs warns in the editor and may produce a clone that cannot run.
- Real Android phone/emulator install and launch have not been verified
  yet in this environment; see `docs/TEST_REPORT.md`. This release is
  prepared, not published.
