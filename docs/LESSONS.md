# CloneForge Engineering Lessons

Experience, decisions, and lessons recorded while building CloneForge, kept
so later A.R.J apps can reuse them. CloneForge is an original clean-room
product: no code, text, artwork, or design was copied from any existing
product.

## Icon and launcher standards

- Android adaptive icons use 108 dp foreground and background layers. Only
  the inner 72 dp is ever shown, and the central 66 dp is the safe zone no
  OEM mask (circle, squircle, rounded square, teardrop) clips. A logo
  should be at least 48 dp and must not exceed the 66 dp safe zone; the
  outer 18 dp on each side is reserved for masking and motion effects.
- CloneForge reconciles that standard with the FORGE house rule — glossy
  black rounded frame inset to about 75% of the canvas, transparent
  outside, complete inside the frame. The standalone and legacy icons carry
  the frame at 75% of the canvas. For the adaptive icon, the build places
  the same artwork at 75% of the 108 dp foreground layer, so the frame
  spans 60.75 dp, inside the 66 dp safe zone, over a full-bleed glossy
  black background layer. No mask can crop the frame or the tiles.
- Legacy launcher icons are 48 dp: 48, 72, 96, 144, and 192 px across the
  mdpi to xxxhdpi densities. Adaptive layers are 108 dp: 108, 162, 216,
  324, and 432 px. Both sets are generated at build time from
  `icon-512.png`; generated mipmaps are never edited by hand.
- A monochrome layer is included for themed icons (Android 13 and newer).
  It is derived from the saturated gold/red tile shapes so the silhouette
  stays recognisable when the system tints it.
- Palette discipline is verified mechanically, not by eye: the icon
  generator and the static checks assert zero white or off-white pixels
  (no pixel with all channels at or above 240) and fully transparent
  corners in every raster size. Gloss is a lighter tint of the same hue —
  pale gold, light red, lifted black — never white.
- Every icon is proofed on a contact sheet before approval: standalone on a
  transparency checker, adaptive circle/squircle/rounded masks, true-pixel
  96/64/48/32 sizes with magnified views, maskable inset, and the
  monochrome silhouette. Icons that fill most of their frame get cropped by
  launcher masks; the 75% inset plus mask proofing prevents that class of
  bug.

## Manual Android build pipeline

- The build is a manual, auditable pipeline (`android/build.py`): generate
  mipmaps, `aapt2 compile`, `aapt2 link` with an asset whitelist, `javac`
  against the android-35 bootclasspath at Java 8 language level, `d8`,
  `zipalign`, `apksigner`, then verification of certificate digest, package
  badging, asset whitelist, and SHA-256 checksums.
- Dex completeness is asserted, not assumed. Every compiled class file —
  including inner and anonymous `$1`, `$2` classes — is passed to `d8`,
  and the resulting dex class list is compared against the compiled class
  list. Omitting `$` classes passes packaging checks yet crashes on a real
  device with `NoClassDefFoundError`; only the explicit comparison (and a
  real-device install and launch) catches it. Synthetic `$$` classes added
  by desugaring are the only permitted extras.
- Assets are whitelisted (`GUIDE.md`, `LICENSE`, `icon-512.png`). Nothing
  else from the repository can leak into the APK, and the static check
  fails if the whitelist and the built APK disagree.
- Signing uses the stable A.R.J release key through the apksigner password
  file only. The build never reads, prints, or logs the secret, and it
  verifies the signing certificate digest against the expected value
  before declaring success. Losing or changing the key would make Android
  refuse updates, so the key is backed up outside the repository and never
  committed.

## Product honesty for cloning

- A clone changes package identity and signing key. That necessarily breaks
  publisher updates and can break signature-bound sign-in, payment, DRM,
  and anti-tamper checks. The guide and the in-app compatibility check say
  so plainly, before the user invests effort, instead of promising a
  perfect copy.
- Split APK sets must move together. Treating a base APK as the whole app
  produces installs that fail or apps that crash. CloneForge therefore
  clones the full split set together (installed base plus every split,
  or a picked `.apks` bundle), extraction exports the full set as one
  `.apks` bundle naming every part, and the sandbox runs the unchanged
  split app. A picked lone split file is a different path — it has no
  base APK, so the editor warns and disables building — and the
  documentation must state that distinction instead of claiming a lone
  split can be cloned.
- System separation (work profile, secondary user) keeps the publisher's
  signature and is safer than cloning when available. Guiding the user to
  the safer system option is part of the product, not a competitor to it.
- Private data cannot and must not be copied between apps. A clone starts
  empty; claiming otherwise would be false and a privacy violation.
- Local-only is a feature: no Internet permission means the app list,
  prepared clones, and extracted files cannot leave the device through
  CloneForge. The manifest is checked mechanically so the permission can
  never creep in unnoticed.

## Process

- Research current platform standards before building; never build blindly.
  The adaptive-icon geometry above came from the current Android
  documentation, checked at design time.
- Record mistakes with their solutions and reuse them. The dex `$`-class
  assertion and the 75% icon inset both exist because earlier A.R.J builds
  hit those failures on real devices and real launchers.
- Nothing is published before the owner approves the icon contact sheet and
  the release assets. Prepared is not published, and the documentation says
  which state the release is in.

## Integration audit (2026-12-16)

- Adaptive-icon previews must crop the central 72 dp viewport from the
  108 dp layer before applying launcher masks; masking the full layer
  makes the artwork look incorrectly small.
- Documentation must be reconciled with the finished implementation:
  managed-profile controls, permission removal/hardening, split-set
  cloning with lone-split refusal, registry backup, and document-picker
  extraction are described as implemented, with no unsupported
  notification or folder claims.
- Release checksums cover the APK, release notes, and icon; stray
  `.idsig` files are removed from the release folder.

## MiniMax review fixes (2026-12-16)

- C1: Relative component class names (`.MainActivity`, bare `SyncService`)
  must be expanded against the original package before the manifest package
  is rewritten. Leaving them relative makes Android resolve them under the
  clone package and the clone crashes with `ClassNotFoundException` even
  though it installs. Activity-alias names stay clone-relative; only
  `targetActivity` expands. Private `:remote` processes stay unchanged.
- H1: UI and core length limits must agree end to end, including the
  combined label + badge string actually passed to the core.
- H2: Never feed an unvalidated manifest package name into a throwing
  suggestion helper on the UI thread; validate and show a dialog.
- H3: Dex header checksums cover bytes `[32, fileSize)` and
  `[12, fileSize)`, never padding beyond the declared `fileSize`.
- H4: A test runner must not hide failures behind a pipe; use
  `pipefail` and treat missing independent verification tools as failure.
- H5: Static checks must report missing files as FAIL and continue, never
  crash; review packages must include every required file.
- H6: Device-admin policies follow least privilege: declare only
  `wipe-data`, the one policy the sandbox removal actually uses.
- H7: A clone signing key is never silently replaced. Unreadable key
  material fails closed and preserves the file; replacement requires an
  explicit user decision, because a new key breaks clone updates forever.
- H8: Finished clones are verified independently of the transformer:
  duplicate ZIP entries, entry CRCs, dex checksums, manifest identity, and
  the v2 content digest/signature/certificate are re-checked on disk
  before install, with external `apksigner`/`aapt2` gates in pipelines.

## Documentation and static-gate audit (2026-12-16)

- A claim is only as good as its gate. Static checks that SKIP a missing
  manifest or missing icon tooling let a release-shaped tree pass while
  unverified; release gates fail closed and report every missing file.
- Test runners must require the artifacts they claim to verify. If the
  synthetic/large signed APKs are absent, or `apksigner`/`aapt2` are
  missing, that is a failure, not a quiet skip. Optional evidence (a real
  third-party APK that may not exist in the environment) is labelled as
  skipped in the output and in `docs/TEST_REPORT.md`, never folded into
  an unqualified pass claim.
- Avoid `producer | head` under `pipefail`: `head` closing the pipe can
  kill the producer with SIGPIPE and turn a passing verification flaky.
  Redirect to a file, then print a bounded excerpt from the file.
- Predictable fixed paths under `/tmp` collide between runs and users;
  test runners use a private `mktemp -d` directory and clean it up.
- Identity is package name plus signing key, never the label. Guides
  that tell users to "clone again with the same label" to update a clone
  teach the wrong invariant; the registry rebuild action is the update
  path because it preserves both.
- Extraction of a split install produces one `.apks` bundle file, not
  several loose files. Troubleshooting text must describe the artifact
  the code actually writes.
- Editing `GUIDE.md` or `release/RELEASE_NOTES.md` invalidates the
  prepared APK (the guide is bundled) and `release/SHA256SUMS`. Prepared
  assets must be rebuilt and re-checksummed after any documentation
  change, before owner approval or publication.
- The Rust assessment must describe the parser surface that exists.
  CloneForge hand-writes binary XML, resources, dex, ZIP, certificate,
  and APK Signature Scheme v2 parsing/signing in Java; claiming platform
  parsers or platform signing would understate the memory-safety
  argument for Rust and hide a revisit trigger that has already fired.

## Medium-severity fixes (2026-12-16)

- Install results are a trust boundary. A dynamically registered
  receiver is exported by default on older Android versions, so any app
  could broadcast a fake "install succeeded". The result broadcast is
  now package-scoped and guarded by a signature-level permission, the
  session receiver accepts only its exact session action, and registry
  finalization runs off the main thread with committed writes.
- Two objects owning the same file need one lock, not one lock each.
  The activity and the install receiver each held a registry instance;
  per-instance synchronization let saves interleave and overwrite each
  other. The registry now shares a process-wide lock, re-reads before
  mutating, rolls back in-memory state on write failure, and preserves
  a corrupt registry file aside instead of silently overwriting the
  only copy of the user's records.
- ZIP inputs are untrusted. Entry count (non-zip64 writer limit), entry
  name length, and total uncompressed size are capped and checked
  before output is written, so a zip bomb fails in the pre-scan rather
  than on disk. Unmodified entries are copied still-compressed, byte
  for byte, instead of being decompressed and recompressed.
- One fact, one warning. "Installed as splits" and "this file is a
  split" were scored as two penalties for the same condition; the
  compatibility check now reports and penalises it once.
- Verification should be a single pass where possible: the verifier
  captures manifest/dex bytes while streaming entries instead of
  re-decompressing and re-hashing the whole file afterwards.

## Hamburger menu and Back behaviour

- The hamburger drawer exposes every section and quick action with
  selected state, 56 dp rows, ellipsized labels, a tappable scrim, and
  reduced-motion support; essential controls are never hidden.
- Back confirms discard only when editor fields differ from their saved
  snapshot or a build is running, and that confirmation takes precedence
  over every other Back action. Drawer, detail, and section Back actions
  stay immediate when nothing unsaved can be lost.
- Root exit asks (2026-12-17 real-phone feedback): Back on the
  Dashboard/root screen shows Stay / Exit instead of exiting silently.
  "Ask only when data could be lost" was incomplete — leaving the app
  itself is a consequential step the user wants confirmed.
- English UI must pin LTR (2026-12-17 real-phone screenshot): with
  `supportsRtl=true` on an RTL system locale, Android mirrored the
  Sandbox status rows — labels pushed right, values left, and the
  profile count ran into its label. The manifest now declares
  `supportsRtl=false`, the shell root and text views pin LTR direction,
  and label/value rows share width by weight with a clear gap and
  wrapping on both sides instead of a fixed narrow label column, so
  large fonts grow the row instead of colliding or clipping.

## Sandbox state honesty (2026-12-17 real-phone report)

- A second user profile existing does not mean a CloneForge sandbox
  exists. The old UI inferred "Sandbox exists on this device" from the
  profile count and offered "Open CloneForge in the sandbox", which
  failed because CloneForge was not installed in that profile.
- Classify explicitly (`core/SandboxState`, unit-tested): owner here;
  managed but not owner; other profile with CloneForge verified inside
  (LauncherApps activity lookup); other profile without CloneForge;
  other profile unverified; no profile with provisioning allowed or
  blocked. Only verified presence may offer opening the badged copy,
  and only Android-reported provisioning permission may offer creation.
  Another owner's profile is never claimed, taken over, or removed.

## N1-N4 and M10 fixes (2026-12-16)

- N1: One dex-name rule everywhere. The verifier matching
  `classes*.dex` more broadly than the transformer rejected
  nonstandard entries (`classesExtra.dex`) the transformer copies
  untouched; both now share `ApkTransformer.isDexEntry`.
- N2: Verify signed bytes exactly once. `ApkSignerV2.sign` now takes
  the expected package and verifies internally; callers must not run
  a second full `verifySigned`. Transform also no longer re-hashes
  the whole output APK for an inspect result nobody reads.
- N3: Dex header checksums stream. SHA-1/Adler-32 update chunk by
  chunk with only the 112-byte header buffered; a large dex is never
  captured whole in memory during verification.
- N4: Fail closed with guidance. A source dex whose own header
  checksum is already invalid (and unchanged by patching) stops the
  build with reinstall-from-official-source / sandbox guidance, not
  a bare technical mismatch.
- M10: `.apks` bundles store APK entries at zip level 0; APKs are
  already compressed, so deflating them again only burns CPU.

## Split-set cloning (2026-12-17)

- Refusing installed split apps was honest but useless for the apps
  users most want to duplicate, which are exactly the large split
  installs. The safe unit of cloning is the whole set, not the base
  and not a merged APK.
- Merging splits into one APK was rejected as unsafe. Split resource
  tables (`resources.arsc`) share resource IDs and overlay semantics
  across base and splits; merging them by hand risks ID collisions,
  broken density/language selection, and native-library placement
  errors that only appear on a real device. A multi-APK
  `PackageInstaller` session preserves each part's resources exactly
  as Android delivered them, so the clone keeps the original split
  structure and only the identity changes.
- Every part of the set is rewritten with the same clone package name
  and signed with the same clone key, then committed in one session
  with unique session entry names (`base.apk`, `split-1.apk`, …) and
  the summed size. Android requires one signer and one session for a
  split set; installing parts separately fails or leaves an
  incomplete app. Any error abandons the session, and the per-build
  cache directory is deleted recursively on success, failure, and
  cancellation alike.
- The clone label is applied to the base APK only. Splits keep their
  declared split names, and the split manifest's `application` element
  is left untouched: a split has no launcher identity of its own, and
  rewriting it risks breaking how Android binds the split to the base.
  Permission removal and hardening apply per part from the union shown
  in the editor, so a permission declared only in a split is still
  visible and removable.
- A lone split still cannot be cloned. Without its base it is not an
  app, so the editor warns and disables building, and guides the user
  to clone the installed app or pick a full `.apks` bundle. The same
  full-set path serves installed apps and picked bundles, and rebuilds
  of a split clone go through the installed-app path with the stored
  name, package, and key. Signature, licensing, and integrity checks
  may still refuse a re-signed set; the sandbox remains the
  original-signature alternative, and the docs say so.

## Custom clone icon and real-phone split success (2026-12-17)

- Real-phone proof landed: the owner cloned a large split app
  (base + 8 splits) and it installed and worked. The multi-APK session
  approach is therefore device-verified for at least one major split
  app; synthetic fixtures alone no longer carry that claim. The next
  request was identity polish: change the clone's name and icon/photo.
  Name editing already existed and applies to the base APK of a split
  set; the icon did not.
- Replace icon files, never invent resources. The safe unit is the
  existing launcher-icon resource: resolve application/activity
  `icon`/`roundIcon` references through `resources.arsc` to the actual
  per-config files (which may live in a density split, not the base),
  and replace those entry bytes with a same-format image. Adding new
  resource entries or merging tables risks ID/config corruption that
  only appears on a device.
- Adaptive icons are layers, not one image. Foreground and monochrome
  layers get a safe-zone padded variant (image in the central 72/108)
  so launcher masks show the whole square; the background layer and
  legacy raster icons get the full-bleed image. A colour background is
  kept; a vector foreground cannot be replaced by raster bytes and
  must refuse with guidance, while a vector/colour monochrome layer is
  kept (themed icons stay original) rather than blocking the clone.
- Fail closed before writing: preflight the whole set (base + splits)
  for icon structure, format availability, missing files, nine-patch,
  and full-vs-padded conflicts, so a refused icon never leaves a
  partial or broken clone. Keep-original is always available.
- The picked image is private user data: centre-crop to a canonical
  512x512 PNG, store it only in app-private storage keyed by clone
  package, record only a boolean in the registry/export, delete it
  with the record, and treat a missing stored image on rebuild as
  "pick again or keep original", never as a build failure. Icon
  changes count as unsaved editor changes for Back confirmation.
