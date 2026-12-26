# CloneForge Test Report

Status: CloneForge 1.0.2 is prepared for owner approval. It is not
published. Split-set cloning is real-device verified (below); custom
clone icon verification on a real phone is still pending. This report separates
local evidence from work that still requires a real Android device, so a
local pass is never read as a device pass.

## Local evidence (2026-12-16/17)

- Core tests: 1547 assertions, three full runs passed after custom
  clone icon support landed (`bash tests/run-core-tests.sh`, Java 8
  target; 1287 assertions after split-set cloning, 1115 before it). Coverage
  includes synthetic UTF-16/UTF-8/styled string pools, large entries,
  split-set transform/sign/verify and bundle extraction (below),
  relative component-name expansion,
  label/badge limits, padded-dex checksums, ZIP entry/name/size caps,
  still-compressed entry copying, tamper detection by the independent
  verifier, and a real ChatForge APK clone verified with `apksigner`
  and `aapt2`.
- Real-APK simulation (rerun after the medium-severity fixes): CloneForge, ChatForge, NoteForge,
  TaskForge, HealthForge, ARJO Music, CalcForge Lite, and CalcForge Pro
  were cloned with all declared permissions removed and hardening
  enabled; 8/8 transformed, v2-signed, independently verified,
  `apksigner`-verified, `zipalign`-verified, with the `aapt2`
  launchable activity expanded correctly. These are single-APK clones;
  split-set cloning is covered by the synthetic split fixtures below,
  not by a real split app in this environment.
- Static checks: `python3 tests/static-check.py` passed, 36 passed,
  0 failed, 0 skipped.
  The checks fail closed: missing files, a missing manifest, missing
  icon tooling, permission creep beyond the declared permission set,
  or documentation that contradicts the split/Rust/test status are
  failures, not skips. A missing-file simulation fails gracefully with a
  non-zero exit instead of crashing.
- Orphan pending-install recovery (2026-12-24): a pending install
  record left by a restart or process death during the system
  confirmation no longer blocks that clone package forever. The
  record carries a timestamp and its PackageInstaller session id
  (recorded before commit); an install live in the current process
  is never cleared or promoted, a provably landed install (same
  version, updated after the record) is registered on startup or on
  the next build attempt, and clearing a gone/never-committed/
  stale/legacy record requires explicit user confirmation. Install
  results are session-correlated so a stale session cannot register
  or delete a newer build's record. Evidence: 17 new core decision
  assertions including negative cases (live install, previous clone
  mistaken for landing, legacy record), core suite rerun at 1564
  assertions passed, static gate 36 passed, full Java sources
  compiled with the build script's Java 8 flags against the
  Android 35 jar, and mutation checks confirming the static gate
  fails on a silent startup clear and on removing the live-install
  block. Real restart/process death during install confirmation on
  a phone is NOT TESTED.
- Fresh7 review fixes (2026-12-24): Android 15/16 edge-to-edge window
  insets pad the main panel and drawer content by the system-bar,
  display-cutout and IME insets (typed insets behind API 30, cutout
  behind API 28, legacy insets on API 26-29; dialogs fit the bars and
  resize for the keyboard); an install result for an editor edited
  while the installer waited resets that editor's build controls
  instead of leaving Build disabled and Cancel dead; build, import
  and export register atomically as cache users against an exclusive
  cache clear; and both guides warn that hardcoded `content://`
  provider authorities in dex are not rewritten. Evidence: static
  gate 36 passed including the fresh7 F1-F4 check (mutation-checked:
  removing the main inset padding, the edited-editor reset, the
  import cache registration, or the guide warning each fails it),
  core suite rerun at 1564 assertions passed, and full Java sources
  compiled with Java 8 flags against the Android 35 jar (242 class
  files). Real Android 15/16 device behaviour — status/navigation
  bar and keyboard overlap, edited-editor install, and cache-clear
  timing — is NOT TESTED.
- Build (fresh 1.0.1 pack, 2026-12-25):
  242 compiled classes were present in the dex, including inner and
  anonymous classes; package `com.arj.cloneforge`, versionCode 10001,
  versionName 1.0.1, minSdk 26, targetSdk 35, 478,192 bytes,
  SHA-256 95c0b308bb00c356aaa9cd139bb03e54a194235aa16710a3df115dd9da84c6b9.
  apksigner v2+v3 verified, zipalign verified.
  `sha256sum -c release/SHA256SUMS` passed for the APK, release notes,
  and icon. Static gate 36 passed, 0 failed; core suite 1564
  assertions passed. Real-phone install/launch of 1.0.1 is NOT
  TESTED (real-device verification remains pending for this build).
- Build (fresh 1.0.2 pack, 2026-12-26): A.R.J links update;
  package `com.arj.cloneforge`, versionCode 10002, versionName 1.0.2,
  minSdk 26, targetSdk 35, 490,687 bytes, SHA-256
  e7ee080a61b6bec57065cfb47e5844d58fb8c25ae3868dad3ce89be41ca398e6.
  apksigner v2+v3 verified with the stable A.R.J certificate, zipalign
  verified, asset whitelist exactly GUIDE.md, LICENSE, icon-512.png,
  arj-home.webp and arj-donate.webp (GitHub mark is the compiled
  `res/drawable/arj_github.xml` vector), `sha256sum -c` passed.
  Static gate 37 passed, 0 failed; core suite passed
  (`bash tests/run-core-tests.sh`, ALL CORE TESTS PASSED). Real-phone
  install/launch of 1.0.2 is NOT TESTED.
- Permissions: `QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`, and
  `REQUEST_DELETE_PACKAGES`, plus CloneForge's own signature-level
  `com.arj.cloneforge.permission.INSTALL_RESULT` guard for its internal
  install-result broadcast; no `INTERNET`. Device-admin policy is
  `wipe-data` only. Backup and cleartext traffic are disabled in the
  manifest.
- Icon: 0 white/off-white pixels, transparent corners, frame about 75.6%
  of the canvas, maskable extra inset, and adaptive safe-zone checks
  passed.

## Split behaviour verified locally

- Split-set cloning (2026-12-17, after real-phone feedback that a
  competing cloner clones split apps such as Instagram base + 8 splits):
  synthetic base + config split (`hasCode=false`, own label,
  `resources.arsc`, `res/` entry) + feature split (dex, stored native
  library) fixtures are transformed as one set — clone package and
  preserved split names/versionCode in every file, label changed on the
  base only, split `<application>` untouched, permissions removed in
  all files, each output v2-signed with one key and independently
  verified. Resources are preserved per split; `resources.arsc` tables
  are deliberately never merged.
- Fail-closed refusals verified: lone split (no base), two bases,
  duplicate split names, package mismatch, versionCode mismatch, empty
  set, `.apks` bundle with a zip-slip entry, bundle missing its base.
  Partial outputs are deleted on failure.
- `.apks` bundle round-trip verified: extract (flat bundle, metadata
  ignored) -> inspect set -> transform set.
- Compatibility scoring: full split set available scores -10 with
  honest signature/integrity wording; a lone split file scores -45 and
  the editor disables Build with guidance to clone the installed app or
  the full bundle.
- Real-device verified (2026-12-17): the owner cloned a large split
  app (base + 8 splits) on a real phone through the multi-APK
  PackageInstaller session and reported it worked. The sandbox remains
  the original-signature alternative for apps that refuse re-signing.

## Custom clone icon verified locally

- Editor: SAF image pick, EXIF orientation, centre-crop to a canonical
  512x512 square, preview, keep-original/reset, dirty-Back includes
  icon changes, private storage keyed by clone package, registry
  boolean only, rebuild reuse, missing stored image handled honestly.
- Core: launcher icon/roundIcon resolution (application, activity,
  activity-alias) through `resources.arsc` (sparse/offset16/compact
  entries, multi-package, alias chains); legacy PNG/WebP/JPEG replaced
  full-bleed per config; adaptive background full-bleed, foreground
  and monochrome safe-zone padded, colour/framework background kept,
  unreplaceable monochrome kept; icon files in splits and cross-part
  references replaced; whole-set preflight, partial outputs deleted.
- Refusals verified with guidance and no output: vector foreground or
  icon, nine-patch, GIF/other formats, missing files, no icon
  declared, complex/colour/theme values, full-vs-padded conflicts,
  invalid supplied images, lone split.
- Real APKs: CloneForge's own release APK cloned with a custom icon
  (25 icon entries replaced across densities/layers) and a real
  legacy-PNG app icon replaced, both signed and verified.
- Not yet verified: custom icon appearance under real launcher masks
  on the owner's phone, for single-APK and split clones.

## Rust status

No Rust component ships in 1.0.2 and no Rust/Java benchmark has been run.
No speed or memory figure is claimed for either language. See
[RUST_ASSESSMENT.md](RUST_ASSESSMENT.md), including the hand-written
parser trigger that has already fired.

## Pending — not verified, not claimed

- Real Android phone or emulator install and launch. No emulator, system
  image, `/dev/kvm`, or `adb` device was available in this environment.
- Launcher icon appearance under real OEM masks, clone install
  confirmation, and clone launch.
- Managed-profile provisioning and sandbox controls (add, freeze,
  suspend, reset, permission policy, restrictions, removal), including
  split-app behaviour inside the sandbox.
- Custom clone icon on a real phone (pick, preview, launcher mask
  appearance, split clone, rebuild reuse), picked `.apks` bundle
  import, document pickers for extraction and registry export/import,
  rotation, and process death (including restart/process death during
  install confirmation; orphan recovery above is local evidence only).
  Split-set clone install/launch itself
  is real-phone verified (2026-12-17).
- Rust/Java benchmark and peak-memory measurement on a real device.

## Release-asset freshness

`GUIDE.md` is bundled inside the APK and `release/SHA256SUMS` covers the
APK, release notes, and icon. The 1.0.2 APK was rebuilt fresh for this
update (2026-12-26) and its checksums verified; any later source or
bundled-documentation edit makes it stale and requires a rebuild
before any release.
Prepared is not published. No Rust component ships; that status is
unchanged.
