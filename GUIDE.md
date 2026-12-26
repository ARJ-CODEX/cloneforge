# CloneForge User Guide

CloneForge by **A.R.J** lets you run a second, separate copy of an app you
already have installed — for example a second account — and extract an
installed app's package files for backup or inspection. Everything happens
on your device. CloneForge has no Internet permission, no account, and no
tracking.

This guide covers setup, cloning, sandbox and work-profile options,
extraction, permissions, compatibility limits, data safety, and
troubleshooting. Read the compatibility limits before cloning an app you
depend on: a clone is a re-signed copy, and some apps will not accept that.

## Contents

- [Setup](#setup)
- [Navigation and Back](#navigation-and-back)
- [Clone an app](#clone-an-app)
- [Sandbox and work profile](#sandbox-and-work-profile)
- [Extract package files](#extract-package-files)
- [Permissions](#permissions)
- [Compatibility limits](#compatibility-limits)
- [Data safety](#data-safety)
- [Managing clones](#managing-clones)
- [Troubleshooting](#troubleshooting)
- [Contributor credit](#contributor-credit)

## Setup

Requirements: an Android phone or tablet running Android 8.0 (API 26) or
newer, with enough free storage for the clone (roughly the size of the
original app, twice over during preparation).

1. Download `CloneForge-1.0.2-android.apk` from the official A.R.J release
   and verify it against `SHA256SUMS` if you can (see the release notes).
2. Open the APK. Android asks whether your browser or file manager may
   install apps; allow it for that one app. This is Android's standard
   protection for installs outside an app store.
3. Open CloneForge and review the dashboard. Permission explanations are
   in [Permissions](#permissions) and in the in-app guide.
4. Grant "install unknown apps" for CloneForge when prompted. Without it,
   Android will not let CloneForge hand a prepared clone to the installer.
   You can revoke it later in Android Settings; cloning then stops working
   until you grant it again.

CloneForge never asks for your accounts, passwords, or payment details, and
it cannot contact any server: it has no Internet permission.

## Navigation and Back

Use the menu button in the top corner to open every section: Dashboard,
Apps, Clones, Sandbox, Extract, Guide, Support, and Settings.

Back moves one step back inside CloneForge. In the clone editor, Back asks
before discarding unsaved changes or cancelling a running build. On the
dashboard, Back asks whether you want to **Stay** or **Exit**, so the app
never closes by accident. Everywhere else, Back is immediate.

## Clone an app

CloneForge clones single-APK apps and split-APK apps. You can start from
an installed app, or use **Clone from APK / .apks file** on the dashboard
to pick one APK file or one full `.apks` bundle with Android's document
picker (files and split sets over the 1.5 GB safety limit are rejected).
Only clone files you have the right to use.

1. Open **Apps** from the menu. CloneForge lists the apps
   installed on the device with their names, package names, versions, and
   sizes. System apps that cannot be copied safely are marked as such.
   If the selected installed app is a split install (a base APK plus split
   APKs), CloneForge clones the whole split set together: the base and
   every split are rewritten with one clone identity, signed with the
   clone's key, and installed together in a single install. Rebuilding
   only the base would create a broken clone, so if any part of the set
   is missing or unreadable CloneForge refuses to start and says why.
2. Select the app. CloneForge runs a **compatibility check** and shows the
   result before doing any work:
   - whether the app is a single APK or a split APK set;
   - whether changing the signature is likely to break sign-in, payments,
     or DRM;
   - whether anti-tamper protection is suspected;
   - the permissions the copy will declare (see
     [Permissions](#permissions)).
3. Choose a label and optional badge text, review the same-length clone
   package name, select any declared permissions to remove, and decide
   whether to enable hardening. The label and badge work for split
   clones too: they are applied to the base APK, which carries the
   launcher identity for the whole set.
   You can also choose a **custom clone icon**: pick any photo or image
   with **Choose custom icon…**. It is centre-cropped to a square and
   previewed in the editor exactly as prepared; the original app is
   unchanged. **Use original icon** resets the choice. The custom image
   is stored only in CloneForge's private storage and is remembered
   when you rebuild or update that clone. Raster launcher icons
   (PNG/WebP/JPEG, including adaptive-icon layers and icons stored in a
   split) are replaced; an app whose launcher icon is vector-only, a
   nine-patch, or otherwise not safely replaceable stops the build with
   an explanation instead of producing a broken clone — keep the
   original icon for those apps.
4. Choose **Build and install clone**. CloneForge prepares the copy on the device: it rewrites the
   package identity, rebuilds the package, aligns it, and signs it with a
   key generated and kept on your device. For a split set, every part is
   rewritten and signed the same way and the whole set is handed to
   Android in one install. Progress is shown for every stage, and you can
   cancel safely; cancelling removes the temporary files and leaves no
   background work running.
5. Android's installer opens and asks you to confirm installing the clone.
   Review the name and permissions, then install.
6. The clone appears in your launcher with its own icon label. Open it and
   sign in with the second account. The clone starts empty — it does not
   contain the original app's data, accounts, or settings.

If the compatibility check warns that the app is unlikely to work as a
clone, believe it: you can still try, but expect the limits described in
[Compatibility limits](#compatibility-limits). A picked `.apks` bundle is
cloned as a full split set, exactly like an installed split app. A picked
APK file that is itself one split is different: a lone split has no base
APK and cannot be cloned, so the editor warns and disables building.
Clone the installed app instead, or pick a full `.apks` bundle containing
the base and every split.

## Sandbox and work profile

Cloning changes an app's package identity. The sandbox does not modify
apps at all: it uses Android's managed work profile.

1. Open **Sandbox** and choose **Create sandbox**. Android walks through
   managed-profile setup and makes CloneForge the profile owner.
2. Open the badged CloneForge icon inside the sandbox.
3. Add an unchanged personal app, then freeze/unfreeze, suspend/resume,
   reset its data, or uninstall it from the sandbox controls.
4. Set permission policy and restrictions for sharing into the profile,
   cross-profile copy/paste, and unknown-source installs.
5. Removing the sandbox requires typing `REMOVE` and deletes sandbox apps
   and their data.

Android allows one managed profile. If another profile owner already
uses it, CloneForge cannot create a second sandbox until that profile is
removed by its owner. Prefer the sandbox for apps that reject re-signing —
including split apps whose signature or integrity checks refuse a cloned
set; use a clone when you need multiple copies in the same profile.

**If a work profile already exists but CloneForge is not in it:** that
profile is not CloneForge's sandbox, and CloneForge cannot take it over,
install itself into it, or remove it. The Sandbox section says this
plainly instead of offering to open a copy that is not there. If Android
reports that creating a managed profile is allowed, you can try setup;
otherwise remove the existing work profile in Android Settings first
(that deletes that profile's apps and data), then create the sandbox.
Cloning and extraction work without a sandbox.

## Extract package files

Extraction copies an installed app's package files exactly as Android holds
them — nothing is modified or re-signed.

1. Open **Extract** or an app's detail page and choose export.
2. A single-APK app exports as one `.apk`. A split install exports as one
   `.apks` bundle containing the base APK, every split, and
   `metadata.json`.
3. Choose the destination file with Android's document picker. CloneForge
   writes only to the destination you choose.

Keep split sets together: installing only the base APK of a split app can
fail or produce an app that crashes or lacks resources. Extracted files keep
the publisher's signature, so they install as the original app — they
replace, not duplicate, an existing copy of the same package. An extracted
`.apks` bundle can also be picked later with **Clone from APK / .apks
file** to clone the whole split set. Only extract apps you have the right
to use, and do not redistribute other publishers' packages.

## Permissions

CloneForge requests the minimum Android allows for its job, explains each
request in the app, and works without the optional ones:

- **See installed apps** (`QUERY_ALL_PACKAGES`). Required to list what can
  be cloned or extracted and to read each app's package details.
  CloneForge reads names, package names, versions, sizes, and declared
  permissions — not other apps' private data, which Android does not
  allow it to read.
- **Install packages** (`REQUEST_INSTALL_PACKAGES`). Required to hand a
  prepared clone to Android's installer. Android always shows its own
  confirmation screen; CloneForge cannot install anything silently.
- **Delete packages** (`REQUEST_DELETE_PACKAGES`). Used only when you ask
  CloneForge to uninstall a clone or sandbox app; Android shows its own
  confirmation.
- **Storage access.** Only through Android's document picker, only for
  files you choose: a picked APK or registry file to read, and an
  extraction or registry destination to write. CloneForge declares no
  broad storage permission.
- **Internal install-result guard.** CloneForge declares its own
  signature-level permission so only CloneForge itself can deliver or
  receive its install-result broadcasts; other apps cannot spoof a
  successful clone install. This is not a permission you grant or manage.
- **Work-profile (device-admin) role.** Only inside the sandbox profile
  you create, where CloneForge is the profile owner. The declared
  device-admin policy is limited to wiping that managed profile when you
  remove the sandbox.

CloneForge does **not** request Internet access, contacts, messages,
location, camera, microphone, or accessibility control.

When you review a clone, you may remove selected declared permissions.
Hardening also removes Internet, package-query, and package install/delete
permissions, disables backup, and blocks cleartext traffic. Removing a
permission can break features that depend on it. Grant runtime permissions
to the clone separately; the original's grants do not carry over.

## Compatibility limits

A clone is the same app code under a new package identity, signed with a
different key. That is what lets it install beside the original, and it is
also the source of every limit below. CloneForge's compatibility check
flags these risks, but it cannot remove them.

- **No publisher updates.** The clone is not the publisher's package, so app
  stores will not update it. To update a clone, clone the updated original
  again. Your clone data is kept only if the new clone has the same package
  identity and signing key as the old clone.
- **Signature-bound features may refuse to run.** Some sign-in flows,
  payment SDKs, licence checks, and DRM systems verify the publisher's
  signature or the original package name. In a clone they can fail, fall
  back to limited function, or block the app entirely.
- **Anti-tamper protection.** Apps that check their own integrity may detect
  the changed signature or package name and stop, show an error, or behave
  unpredictably. CloneForge does not bypass anti-tamper protection.
- **Split APK sets.** Installed split apps are cloned as a full set: the
  base APK and every split are rewritten with one clone identity, signed
  with the clone's key, and installed together in one install — nothing
  is merged into a single APK and nothing is left out. A picked `.apks`
  bundle is cloned the same way. Two limits remain. First, the cloned set
  is still re-signed, so signature, licensing, anti-tamper, and integrity
  checks inside the app may refuse to run, exactly as with a single-APK
  clone; the unchanged sandbox keeps the original signature. Second, a
  lone split file is not a complete split set and cannot be cloned: it
  has no base APK, so the editor warns and disables building. Clone the
  installed app or pick a full `.apks` bundle instead.
- **Data is not copied.** The clone starts empty. Accounts, chats, files,
  settings, and offline content from the original are not transferred, and
  Android prevents CloneForge from reading another app's private data.
- **Shared identity features.** Widgets, deep links, "open with" choices,
  notification channels, and accounts registered with Android belong to a
  package identity. The clone registers its own; links may open the
  original, the clone, or ask you to choose.
- **Hardcoded provider URIs.** CloneForge rewrites the provider
  authorities declared in the manifest, but a `content://` URI hardcoded
  in the app's code (for example
  `content://com.example.app.provider/...`) still names the original
  app's authority and is not rewritten. Such a clone may read or write
  the original app's provider data, be denied access to it, or fail
  where it uses that URI — the two copies are then not fully separate.
  If an app depends on its own content provider this way, prefer the
  sandbox, which keeps the original package identity and signature.
- **Device and account limits.** Some services limit how many sessions or
  devices one account may use. A clone counts as another installation and
  may trigger those limits or the publisher's terms. You are responsible
  for respecting each publisher's terms.
- **System and preinstalled apps.** Many system apps depend on privileged
  permissions or shared system identity and cannot be cloned usefully.
  CloneForge marks these instead of producing a broken copy.

If an app is essential — banking, work authentication, health — prefer the
work-profile route, which keeps the original signature, and test a clone
with a spare account before relying on it.

## Data safety

- **Local only.** CloneForge has no Internet permission. App lists,
  compatibility results, prepared clones, and extracted files never leave
  the device through CloneForge.
- **Your files, your choice.** Extracted packages and registry exports
  are written only to the destination file you pick. Prepared clones live
  in CloneForge's private storage until you install or delete them.
- **Signing keys stay on the device.** Each clone package has its own
  signing key, generated on the device. The private key material is
  encrypted (AES-256-GCM) with a wrapping key held in the Android
  Keystore and stored only in CloneForge's private storage; it is never
  uploaded or included in a registry export. CloneForge never silently
  replaces an unreadable key, because a new key would break clone
  updates. If you uninstall CloneForge or clear its data, the keys are
  gone and future clones cannot update existing ones — they would install
  as yet another copy, without the old clone's data.
- **Backups.** Android backup of CloneForge itself is disabled, so its
  private storage is not copied to cloud backups. Back up anything
  important inside your clones through those apps' own export features.
- **Clean exit.** Closing CloneForge or cancelling a job stops its work and
  removes temporary files. No background services, timers, or processes are
  left running.
- **Deleting.** Deleting a clone is done like any app: long-press its icon
  and uninstall, or use Android Settings. Deleting a prepared-but-not-
  installed clone inside CloneForge removes its package file from private
  storage.

## Managing clones

- **Tell copies apart.** Give each clone a distinct label and, if you
  like, a custom icon when creating it. The package identity also
  differs, which CloneForge shows in the clone's details. Rebuilding
  reuses the stored custom icon; registry exports record only that a
  custom icon was used, never the image itself, so after importing a
  registry on another device you may need to pick the image again.
- **Update a clone.** Update the original app first, then use the clone
  registry's rebuild action for that clone. The label alone does not
  identify a clone: the rebuilt copy must keep the same clone package
  name, and CloneForge reuses that package's stored signing key. When
  both match the existing clone, Android installs it as an update and
  keeps the clone's data.
- **Registry export and import.** The registry tracks clone records,
  installed/update status, and rebuild settings. Export writes those
  records to a file you choose, without signing keys. Import is
  size-capped and validated, and merges records by clone package name;
  importing a record does not restore a signing key or clone data.
- **Remove a clone.** Uninstall it from the launcher or Settings. The
  original app and its data are unaffected.
- **Remove record vs. clear registry.** **Remove record** in the Clones
  section deletes that clone's record and its signing key, so a later
  rebuild cannot update the installed clone. Clearing the whole registry
  in Settings deletes the records but keeps the keys, so rebuilding the
  same clone package can still update it.
- **Storage.** Each clone uses roughly the original app's storage, plus its
  own data. Extracted split sets can be large; delete exports you no longer
  need.

## Troubleshooting

**Android blocks the install ("app not installed" or a security warning).**
Allow "install unknown apps" for CloneForge (and for your browser or file
manager when installing CloneForge itself), then retry. If Android reports a
signature conflict, a copy with the same package identity but a different
key already exists — uninstall that copy first, knowing its data will be
removed.

**The clone installs but crashes immediately.**
The app may have anti-tamper protection or depend on its original identity.
This applies to cloned split sets too: the whole set was installed, but it
is re-signed, and integrity checks may still refuse it. Review the
compatibility warnings and try the unchanged sandbox instead, which keeps
the original signature.

**Sign-in, payments, or premium features fail inside the clone.**
These features commonly verify the publisher's signature or package name,
which a clone cannot present. Use the original app or a work profile for
those features. CloneForge does not bypass signature or licence checks.

**The clone shows no data from the original.**
That is expected: clones start empty and Android does not allow copying
another app's private data. Sign in again inside the clone and let it sync,
or use the app's own export/import if it offers one.

**Links open the wrong copy.**
Both copies can handle the same links. Android may ask which to use, or use
a remembered default. Clear the default in Android Settings under the app's
"Open by default" entry, then choose again.

**Notifications arrive twice, or not at all.**
Each copy has its own notification channels and battery settings. Check the
clone's notification permission and battery optimisation exemption in
Android Settings.

**Extraction produced an `.apks` file. What is inside it?**
One bundle file containing `base.apk`, every split APK, and
`metadata.json`. Keep the set together: installing only the base APK of a
split install is incomplete and can fail or crash. You can pick the bundle
with **Clone from APK / .apks file** to clone the whole split set, or keep
it as a backup for tools that understand split sets.

**The editor says "This file is a split APK" and building is disabled.**
You picked a lone split, which has no base APK and cannot run or be cloned
on its own. Clone the installed app instead — CloneForge clones its whole
split set together — or pick a full `.apks` bundle containing the base and
every split.

**CloneForge refuses to inspect an installed split app.**
A part of the installed set is missing or unreadable, and CloneForge will
not clone an incomplete set. Reinstall the app from its official source,
then try again, or use the sandbox, which runs the installed app
unchanged.

**CloneForge cannot see an app in the list.**
Work-profile and secondary-user apps are listed only in their own profile.
Open CloneForge in the profile where the app is installed. Some system apps
are hidden because they cannot be cloned safely.

**Building says an earlier install has not finished, or offers to clear an
unfinished install record.** If the device restarted, or CloneForge was
closed by Android, while the system install confirmation was waiting, the
install result may never arrive and the unfinished record would otherwise
block that clone package. CloneForge checks on startup and when you tap
**Build and install clone** again: if the clone did install, its record is
restored automatically. If the earlier install session is gone, was never
handed to Android, or has been unfinished for over 30 minutes, CloneForge
offers **Clear and build** — only confirm when no system install prompt for
that clone is waiting. Clearing removes the unfinished record and its
staged icon; it does not uninstall anything. An install that is still
running is never cleared this way: finish or cancel it in the system
installer first.

**Preparation seems stuck.**
Large apps take time to rebuild and sign. Keep CloneForge in the foreground
and the device charged. If it truly stops progressing, cancel — temporary
files are cleaned up — and retry with more free storage.

Still stuck? Report the problem with the details listed in
[CONTRIBUTING.md](CONTRIBUTING.md). Never include passwords, tokens, or
another publisher's APK files in a report.

## Support and Pro

CloneForge is free to use. A Pro tier is planned, but no Pro checkout is
configured yet and nothing in the app asks for payment. To support A.R.J,
tap the coffee icon — it opens the official donate page.

## Contributor credit

CloneForge is designed, built, and owned by **A.R.J**. Verified bug
reporters may opt in to be credited by name and GitHub profile in
[CONTRIBUTORS.md](CONTRIBUTORS.md) as development contributors. Credit is
added only with the reporter's consent after verification, and ownership
remains solely with A.R.J under the proprietary A.R.J license in
[LICENSE](LICENSE).
