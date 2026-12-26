// CloneForge core tests. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Heavy self-contained tests for the CloneForge core. Synthetic binary
 * manifests (UTF-8 and UTF-16 string pools), a synthetic dex and
 * resources.arsc, certificate generation, and the v2 signer structure are
 * all exercised. When the real ChatForge APK is present it is cloned and
 * signed too; the shell script then verifies signatures with apksigner.
 */
public final class CoreTest {

    private static int assertions;
    private static final File WORK = new File("/tmp/cloneforge-test");
    private static final Charset UTF8 = Charset.forName("UTF-8");

    public static void main(String[] args) throws Exception {
        deleteRecursively(WORK);
        if (!WORK.mkdirs()) {
            throw new IOException("Could not create " + WORK);
        }
        testPackageNames();
        testSandboxState();
        testPendingInstallRecovery();
        testCompatibility();
        File syntheticSigned = testSyntheticUtf16();
        testSyntheticUtf8AddedAttributes();
        testStyledStringPool();
        File largeSigned = testLargeEntries();
        testSplitInspect();
        testSplitSet();
        testCustomIconLegacy();
        testCustomIconAdaptive();
        testCustomIconFormats();
        testCustomIconSplitSet();
        testCustomIconRefusals();
        testCertificateAndSignerErrors();
        testTransformErrors();
        testMiniMaxRegressions();
        testMediumCoreFixes();
        testNRegressions();
        File realSigned = testRealApkIfPresent();
        testRealCustomIconIfPresent();
        System.out.println("SYNTHETIC_SIGNED=" + syntheticSigned.getPath());
        System.out.println("LARGE_SIGNED=" + largeSigned.getPath());
        if (realSigned != null) {
            System.out.println("REAL_SIGNED=" + realSigned.getPath());
        }
        System.out.println("PASS " + assertions + " assertions");
    }

    // ------------------------------------------------------------------
    // Sandbox state classification (2026-12-17 real-phone regression:
    // a second profile without CloneForge inside is NOT a sandbox)

    private static void testSandboxState() {
        checkEq(SandboxState.OWNER_HERE,
                SandboxState.classify(true, true, 2, null, false),
                "owner here wins");
        checkEq(SandboxState.MANAGED_NOT_OWNER,
                SandboxState.classify(false, true, 2, Boolean.TRUE, true),
                "managed but not owner");
        checkEq(SandboxState.OTHER_PROFILE_WITH_CLONEFORGE,
                SandboxState.classify(false, false, 2, Boolean.TRUE, false),
                "other profile with CloneForge");
        checkEq(SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE,
                SandboxState.classify(false, false, 2, Boolean.FALSE, false),
                "other profile without CloneForge is not a sandbox");
        checkEq(SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE,
                SandboxState.classify(false, false, 3, Boolean.FALSE, true),
                "other profile without CloneForge, provisioning allowed");
        checkEq(SandboxState.OTHER_PROFILE_UNKNOWN,
                SandboxState.classify(false, false, 2, null, true),
                "other profile unverified stays unknown");
        checkEq(SandboxState.NO_PROFILE_PROVISION_ALLOWED,
                SandboxState.classify(false, false, 1, null, true),
                "no profile, provisioning allowed");
        checkEq(SandboxState.NO_PROFILE_PROVISION_BLOCKED,
                SandboxState.classify(false, false, 1, null, false),
                "no profile, provisioning blocked");
        check(SandboxState.canOpenOtherProfileCopy(
                SandboxState.OTHER_PROFILE_WITH_CLONEFORGE),
                "open copy only when verified present");
        check(!SandboxState.canOpenOtherProfileCopy(
                SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE),
                "never offer open copy when absent");
        check(!SandboxState.canOpenOtherProfileCopy(
                SandboxState.OTHER_PROFILE_UNKNOWN),
                "never offer open copy when unknown");
        check(SandboxState.canOfferProvisioning(
                SandboxState.NO_PROFILE_PROVISION_ALLOWED, true),
                "offer creation when allowed");
        check(!SandboxState.canOfferProvisioning(
                SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE, false),
                "no creation offer when Android blocks it");
        check(SandboxState.canOfferProvisioning(
                SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE, true),
                "creation may be tried when Android allows it");
        check(!SandboxState.canOfferProvisioning(
                SandboxState.MANAGED_NOT_OWNER, true),
                "no creation offer inside another owner's profile");
    }

    // ------------------------------------------------------------------
    // Orphan pending-install recovery (restart/process death during
    // install confirmation left a pending record blocking the clone
    // package forever). Negative cases matter most: a live install is
    // never cleared or promoted, and a previously installed clone is
    // never mistaken for proof the pending install landed.

    private static void testPendingInstallRecovery() {
        long now = 1700000000000L;
        long stale = PendingInstallRecovery.STALE_MS;
        // Live in this process wins over every other signal.
        checkEq(PendingInstallRecovery.BLOCK_LIVE,
                PendingInstallRecovery.decide(true, now - 10 * stale, now,
                        PendingInstallRecovery.SESSION_GONE,
                        true, 5L, 5L, now),
                "live install never cleared or promoted");
        checkEq(PendingInstallRecovery.BLOCK_LIVE,
                PendingInstallRecovery.decide(true, now - 60000L, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        false, -1L, 5L, 0L),
                "live young install blocks");
        // Provably landed: same version, updated after the record.
        checkEq(PendingInstallRecovery.PROMOTE_INSTALLED,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        true, 5L, 5L, now - 30000L),
                "landed install promotes");
        checkEq(PendingInstallRecovery.PROMOTE_INSTALLED,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_GONE,
                        true, 5L, 5L, now - 30000L),
                "landed install promotes before orphan clear");
        checkEq(PendingInstallRecovery.PROMOTE_INSTALLED,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_UNKNOWN,
                        true, 5L, 5L,
                        now - 60000L
                                - PendingInstallRecovery.CLOCK_SKEW_MS),
                "landed within clock skew promotes");
        // A previous clone installed before the record proves nothing.
        checkEq(PendingInstallRecovery.BLOCK_WAIT,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        true, 5L, 5L, now - 3600000L),
                "previous clone is not proof of landing");
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_GONE,
                        true, 5L, 5L, now - 3600000L),
                "previous clone plus gone session offers clear");
        checkEq(PendingInstallRecovery.BLOCK_WAIT,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        true, 6L, 5L, now - 30000L),
                "different installed version does not promote");
        // Definitive orphans, even when young.
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_GONE,
                        false, -1L, 5L, 0L),
                "gone session offers clear");
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_NOT_COMMITTED,
                        false, -1L, 5L, 0L),
                "never-committed record offers clear");
        // Legacy record: no timestamp, so no landing proof and no age.
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, 0L, now,
                        PendingInstallRecovery.SESSION_UNKNOWN,
                        true, 5L, 5L, now),
                "legacy record offers clear, never promotes");
        // Stale boundary, session exists or unknown.
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, now - stale, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        false, -1L, 5L, 0L),
                "stale record offers clear at threshold");
        checkEq(PendingInstallRecovery.BLOCK_WAIT,
                PendingInstallRecovery.decide(false, now - stale + 1L, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        false, -1L, 5L, 0L),
                "record younger than threshold waits");
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, now - stale, now,
                        PendingInstallRecovery.SESSION_UNKNOWN,
                        true, 6L, 5L, now - 30000L),
                "stale version mismatch offers clear, not promote");
        // Young records that may still resolve wait for the system.
        checkEq(PendingInstallRecovery.BLOCK_WAIT,
                PendingInstallRecovery.decide(false, now - 60000L, now,
                        PendingInstallRecovery.SESSION_UNKNOWN,
                        false, -1L, 5L, 0L),
                "young unknown-session record waits");
        checkEq(PendingInstallRecovery.BLOCK_WAIT,
                PendingInstallRecovery.decide(false, now + 3600000L, now,
                        PendingInstallRecovery.SESSION_EXISTS,
                        false, -1L, 5L, 0L),
                "future timestamp is not stale");
        checkEq(PendingInstallRecovery.OFFER_CLEAR_ORPHAN,
                PendingInstallRecovery.decide(false, now + 3600000L, now,
                        PendingInstallRecovery.SESSION_GONE,
                        false, -1L, 5L, 0L),
                "gone session offers clear despite future timestamp");
    }

    // ------------------------------------------------------------------
    // Package names and compatibility
    // ------------------------------------------------------------------

    private static void testPackageNames() {
        check(PackageNames.isValid("com.example.app"), "valid package");
        check(PackageNames.isValid("a.b"), "short valid package");
        check(!PackageNames.isValid("com"), "single segment invalid");
        check(!PackageNames.isValid("com..app"), "empty segment invalid");
        check(!PackageNames.isValid("1com.example"), "digit start invalid");
        check(!PackageNames.isValid("com.example-app"), "dash invalid");
        check(!PackageNames.isValid("com.class.app"), "keyword invalid");
        check(!PackageNames.isValid(null), "null invalid");
        check(!PackageNames.isValid(""), "empty invalid");

        String original = "com.example.app";
        List<String> seen = new ArrayList<String>();
        for (int attempt = 0; attempt < 200; attempt++) {
            String suggestion = PackageNames.suggestClone(original, attempt);
            check(suggestion.length() == original.length(),
                    "suggestion same length: " + suggestion);
            check(PackageNames.isValid(suggestion),
                    "suggestion valid: " + suggestion);
            check(!suggestion.equals(original), "suggestion differs");
            check(!seen.contains(suggestion),
                    "suggestion distinct per attempt: " + suggestion);
            seen.add(suggestion);
        }
        // Short and digit-bearing names still suggest correctly.
        String[] tricky = {"a.b", "com.a1.b2", "x.y9", "com.example.a"};
        for (int i = 0; i < tricky.length; i++) {
            for (int attempt = 0; attempt < 20; attempt++) {
                String s = PackageNames.suggestClone(tricky[i], attempt);
                check(s.length() == tricky[i].length()
                        && PackageNames.isValid(s)
                        && !s.equals(tricky[i]),
                        "tricky suggestion " + tricky[i] + " -> " + s);
            }
        }
        check(PackageNames.validateClone(original, "com.example.xyz")
                == null, "validateClone accepts same length");
        check(PackageNames.validateClone(original, original) != null,
                "validateClone rejects identical");
        check(PackageNames.validateClone(original, "com.example.xy")
                != null, "validateClone rejects shorter");
        check(PackageNames.validateClone(original, "com.example.xyzw")
                != null, "validateClone rejects longer");
        check(PackageNames.validateClone(original, "com..example.xyz!")
                != null, "validateClone rejects malformed");
        check(PackageNames.validateClone(original, null) != null,
                "validateClone rejects null");
        boolean threw = false;
        try {
            PackageNames.suggestClone("not a package", 0);
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, "suggestClone rejects invalid original");
    }

    private static void testCompatibility() {
        ApkInfo info = new ApkInfo();
        info.packageName = "com.example.app";
        info.label = "Example";
        info.permissions.add("android.permission.INTERNET");
        List<String> warnings = Compatibility.assess(info, false);
        check(warnings.size() == 1, "only signature warning for clean app");
        check(Compatibility.score(info, false) == 100, "clean score 100");

        info.hasNativeCode = true;
        info.nativeAbis.add("armeabi-v7a");
        info.splitNames.add("config.arm64_v8a");
        info.permissions.add(
                "android.permission.BIND_ACCESSIBILITY_SERVICE");
        warnings = Compatibility.assess(info, true);
        check(warnings.size() >= 5, "risky app gets many warnings");
        int score = Compatibility.score(info, true);
        check(score >= 5 && score < 50, "risky score low: " + score);
        check(Compatibility.assess(null, false).size() == 1,
                "null info warning");
        check(Compatibility.score(null, false) == 0, "null info score");

        // Split-file and split-installed are one fact, not two: no
        // double warning and no double score penalty.
        ApkInfo split = new ApkInfo();
        split.packageName = "com.example.app";
        split.label = "Example";
        split.splitNames.add("config.en");
        int splitWarnings = 0;
        for (String w : Compatibility.assess(split, true)) {
            if (w.indexOf("split") >= 0) splitWarnings++;
        }
        check(splitWarnings == 1,
                "split file warns once even if splitInstalled: "
                        + Compatibility.assess(split, true));
        check(Compatibility.score(split, true)
                == Compatibility.score(split, false),
                "split score penalised once");
        // A lone split file stays heavily penalised, with guidance to
        // clone the installed app or a full .apks bundle instead.
        check(Compatibility.score(split, false) == 55,
                "lone split file score 55");
        boolean loneGuidance = false;
        for (String w : Compatibility.assess(split, false)) {
            if (w.indexOf(".apks") >= 0
                    && w.indexOf("installed app") >= 0) {
                loneGuidance = true;
            }
        }
        check(loneGuidance, "lone split refusal guidance: "
                + Compatibility.assess(split, false));
        // splitInstalled now means the full split set is available and
        // will be cloned and installed together: only a modest penalty,
        // and the warning says so honestly.
        ApkInfo base = new ApkInfo();
        base.packageName = "com.example.app";
        base.label = "Example";
        check(Compatibility.score(base, true) == 90,
                "split-installed base penalised by 10");
        check(Compatibility.assess(base, true).size() == 2,
                "split-installed base still warns");
        boolean together = false;
        for (String w : Compatibility.assess(base, true)) {
            if (w.indexOf("full split set") >= 0
                    && w.indexOf("installed together") >= 0
                    && w.indexOf("integrity") >= 0) {
                together = true;
            }
        }
        check(together, "split set cloned together warning: "
                + Compatibility.assess(base, true));
    }

    // ------------------------------------------------------------------
    // Synthetic APK, UTF-16 pool
    // ------------------------------------------------------------------

    private static File testSyntheticUtf16() throws Exception {
        byte[] manifest = buildManifest(false, false);
        byte[] dex = buildDex(new String[] {
            "com.example.app",
            "com.example.app.provider",
            "com.example.app.permission.SEND",
            "com.example.app.MainActivity",
            "Lcom/example/app/MainActivity;",
            "unrelated.string"
        });
        byte[] arsc = buildArsc("com.example.app");
        File input = new File(WORK, "synthetic.apk");
        writeApk(input, manifest, dex, arsc);

        ApkInfo before = ApkTransformer.inspect(input);
        checkEq("com.example.app", before.packageName, "inspect package");
        checkEq("Original App", before.label, "inspect label");
        checkEq("1.2", before.versionName, "inspect versionName");
        check(before.versionCode == 42, "inspect versionCode");
        check(before.permissions.size() == 3, "inspect permissions");
        check(before.hasNativeCode, "inspect native code");
        check(before.nativeAbis.contains("arm64-v8a"), "inspect ABI");
        check(before.sha256 != null && before.sha256.length() == 64,
                "inspect sha256");
        check(before.entryCount == 11, "inspect entry count");

        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        options.label = "Clone App";
        options.badgeText = "2";
        options.harden = true;
        options.removePermissions.add("android.permission.CAMERA");
        File unsigned = new File(WORK, "synthetic-clone-unsigned.apk");
        final List<Integer> progress = new ArrayList<Integer>();
        ApkInfo after = ApkTransformer.transform(input, unsigned, options,
                new ProgressListener() {
                    public void onProgress(int percent, String message) {
                        progress.add(Integer.valueOf(percent));
                    }
                });
        checkEq("com.example.xyz", after.packageName, "clone package");
        checkEq("Clone App", after.label, "clone label");
        check(after.permissions.size() == 1
                && after.permissions.contains(
                        "com.example.xyz.permission.SEND"),
                "clone permissions renamed and pruned: "
                        + after.permissions);
        check(!after.entryNames.contains("META-INF/CERT.SF"),
                "v1 signature stripped");
        check(!after.entryNames.contains("META-INF/MANIFEST.MF"),
                "manifest.mf stripped");
        check(progress.size() > 2
                && progress.get(progress.size() - 1).intValue() == 100,
                "progress reaches 100");
        for (int i = 1; i < progress.size(); i++) {
            check(progress.get(i).intValue()
                    >= progress.get(i - 1).intValue(),
                    "progress is monotonic");
        }

        byte[] outManifest = readZipEntry(unsigned, "AndroidManifest.xml");
        AxmlEditor editor = new AxmlEditor(outManifest);
        checkEq("com.example.xyz",
                editor.elementAttrString("manifest", "package"),
                "manifest package attr");
        check(editor.elementAttrString("manifest", "sharedUserId") == null,
                "sharedUserId removed");
        checkEq(Boolean.FALSE,
                editor.elementAttrBoolean("application", "allowBackup"),
                "harden allowBackup false");
        checkEq(Boolean.FALSE, editor.elementAttrBoolean("application",
                "usesCleartextTraffic"), "harden cleartext false");
        checkEq(Boolean.TRUE, editor.elementAttrBoolean("application",
                "extractNativeLibs"), "extractNativeLibs true");
        checkEq("com.example.app.App",
                editor.elementAttrString("application", "name"),
                "C1 application relative class expanded");
        checkEq("com.example.app.MainActivity",
                editor.elementAttrString("activity", "name"),
                "C1 activity relative class expanded");
        checkEq("com.example.app.Backup",
                editor.elementAttrString("application", "backupAgent"),
                "C1 backupAgent expanded");
        checkEq("com.example.app.Factory",
                editor.elementAttrString("application", "appComponentFactory"),
                "C1 bare appComponentFactory expanded");
        checkEq("com.example.app.app",
                editor.elementAttrString("application", "process"),
                "C1 application process expanded");
        checkEq("com.example.app.Parent",
                editor.elementAttrString("activity", "parentActivityName"),
                "C1 parentActivityName expanded");
        checkEq(":remote",
                editor.elementAttrString("activity", "process"),
                "C1 private process preserved");
        checkEq("com.example.app.SyncService",
                editor.elementAttrString("service", "name"),
                "C1 bare service class expanded");
        checkEq("com.example.app.BootReceiver",
                editor.elementAttrString("receiver", "name"),
                "C1 receiver class expanded");
        checkEq(".Alias",
                editor.elementAttrString("activity-alias", "name"),
                "C1 alias name stays clone-relative");
        checkEq("com.example.app.MainActivity",
                editor.elementAttrString("activity-alias", "targetActivity"),
                "C1 alias target expanded");
        checkEq("com.example.app.Runner",
                editor.elementAttrString("instrumentation", "name"),
                "C1 instrumentation class expanded");
        checkEq("com.example.xyz",
                editor.elementAttrString("instrumentation", "targetPackage"),
                "C1 instrumentation targetPackage renamed");
        checkEq("com.example.xyz.provider;other.authority",
                editor.elementAttrString("provider", "authorities"),
                "provider authority renamed");
        checkEq("com.example.xyz.permission.SEND",
                editor.elementAttrString("provider", "readPermission"),
                "provider permission renamed");
        checkEq("com.example.xyz.permission.SEND",
                editor.elementAttrString("permission", "name"),
                "permission definition renamed");
        check(!editor.hasElement("original-package"),
                "no original-package element");
        check(!containsUtf16(outManifest, "com.example.app.provider"),
                "old authority scrubbed from pool");
        check(!containsUtf16(outManifest, "android.permission.INTERNET"),
                "removed permission scrubbed from pool");
        check(!containsUtf16(outManifest, "Original App"),
                "old label scrubbed from pool");
        check(containsUtf16(outManifest, "com.example.app.MainActivity"),
                "class name still present");

        byte[] outDex = readZipEntry(unsigned, "classes.dex");
        check(containsAscii(outDex, "com.example.xyz\0"),
                "dex exact package renamed");
        check(containsAscii(outDex, "com.example.xyz.provider"),
                "dex authority renamed");
        check(containsAscii(outDex, "com.example.xyz.permission.SEND"),
                "dex permission renamed");
        check(containsAscii(outDex, "com.example.app.MainActivity"),
                "dex dotted class name unchanged");
        check(containsAscii(outDex, "Lcom/example/app/MainActivity;"),
                "dex descriptor unchanged");
        verifyDexChecksums(outDex);

        byte[] outArsc = readZipEntry(unsigned, "resources.arsc");
        check(containsUtf16(outArsc, "com.example.xyz"),
                "arsc package name renamed");
        check(containsAscii(outArsc, "com.example.xyz.provider"),
                "arsc authority string renamed");
        check(containsAscii(outArsc, "com.example.app.MainActivity"),
                "arsc class string unchanged");

        checkEq("hello asset",
                new String(readZipEntry(unsigned, "assets/data.txt"), UTF8),
                "deflated asset preserved");
        check(containsAscii(readZipEntry(unsigned, "classes2.dex"),
                "com.example.xyz.sync.provider"),
                "second dex authority renamed");
        AxmlEditor syncEditor = new AxmlEditor(
                readZipEntry(unsigned, "res/xml/sync.xml"));
        checkEq("com.example.xyz.sync.provider",
                syncEditor.elementAttrString("sync-adapter",
                        "contentAuthority"),
                "res/xml authority renamed");
        checkEq("com.example.xyz.account",
                syncEditor.elementAttrString("sync-adapter",
                        "accountType"),
                "res/xml account type renamed");
        check(readZipEntry(unsigned, "lib/arm64-v8a/libx.so").length == 64,
                "native library preserved");
        checkZipEntryMethod(unsigned, "resources.arsc", ZipEntry.STORED);
        checkZipEntryMethod(unsigned, "lib/arm64-v8a/libx.so",
                ZipEntry.STORED);
        checkStoredAlignment(unsigned, "resources.arsc", 4);
        checkStoredAlignment(unsigned, "lib/arm64-v8a/libx.so", 4096);

        // Sign, check the block structure, then re-sign the signed file.
        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge Test", 1001L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 365L * 86400000L));
        File signed = new File(WORK, "synthetic-clone-signed.apk");
        ApkSignerV2.sign(unsigned, signed, pair.getPrivate(), cert);
        checkSigningBlock(signed);
        File resigned = new File(WORK, "synthetic-clone-resigned.apk");
        ApkSignerV2.sign(signed, resigned, pair.getPrivate(), cert);
        check(resigned.length() == signed.length(),
                "re-signing replaces the block instead of stacking");
        checkSigningBlock(resigned);
        ApkInfo signedInfo = ApkTransformer.inspect(signed);
        checkEq("com.example.xyz", signedInfo.packageName,
                "signed clone still inspects");
        return signed;
    }

    // ------------------------------------------------------------------
    // Synthetic APK, UTF-8 pool, attributes must be added
    // ------------------------------------------------------------------

    private static void testSyntheticUtf8AddedAttributes()
            throws Exception {
        byte[] manifest = buildManifest(true, true);
        File input = new File(WORK, "synthetic-utf8.apk");
        writeApk(input, manifest,
                buildDex(new String[] {"com.example.app"}),
                buildArsc("com.example.app"));

        CloneOptions options = new CloneOptions();
        options.originalPackage = "com.example.app";
        options.clonePackage = "com.example.xyz";
        options.label = "Ünïcode Clone ✓";
        options.harden = true;
        File unsigned = new File(WORK, "synthetic-utf8-clone.apk");
        ApkInfo after = ApkTransformer.transform(input, unsigned, options,
                null);
        checkEq("Ünïcode Clone ✓", after.label,
                "UTF-8 pool unicode label");
        byte[] outManifest = readZipEntry(unsigned, "AndroidManifest.xml");
        AxmlEditor editor = new AxmlEditor(outManifest);
        checkEq(Boolean.TRUE, editor.elementAttrBoolean("application",
                "extractNativeLibs"), "added extractNativeLibs");
        checkEq(Boolean.FALSE,
                editor.elementAttrBoolean("application", "allowBackup"),
                "added allowBackup");
        checkEq(Boolean.FALSE, editor.elementAttrBoolean("application",
                "usesCleartextTraffic"), "added usesCleartextTraffic");
        // Added attributes must carry android.R.attr IDs in the resource
        // map, or Android would ignore them.
        Map<String, Integer> map = resourceMapByName(outManifest);
        checkEq(Integer.valueOf(0x010104EA), map.get("extractNativeLibs"),
                "resource map extractNativeLibs id");
        checkEq(Integer.valueOf(0x01010280), map.get("allowBackup"),
                "resource map allowBackup id");
        checkEq(Integer.valueOf(0x010104EC),
                map.get("usesCleartextTraffic"),
                "resource map usesCleartextTraffic id");
        checkEq(Integer.valueOf(0x01010001), map.get("label"),
                "resource map label id");
    }

    private static void testStyledStringPool() throws Exception {
        byte[] manifest = buildManifest(false, false, true);
        File input = new File(WORK, "styled.apk");
        writeApk(input, manifest,
                buildDex(new String[] {"com.example.app"}),
                buildArsc("com.example.app"));
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        options.label = "Styled Clone";
        File unsigned = new File(WORK, "styled-clone.apk");
        ApkInfo after = ApkTransformer.transform(input, unsigned, options,
                null);
        checkEq("Styled Clone", after.label, "styled pool clone label");
        byte[] outManifest = readZipEntry(unsigned, "AndroidManifest.xml");
        AxmlEditor editor = new AxmlEditor(outManifest);
        checkEq("com.example.xyz",
                editor.elementAttrString("manifest", "package"),
                "styled pool package renamed");
        // Chunk walk must end exactly at the file size.
        int off = 8;
        while (off + 8 <= outManifest.length) {
            int size = Le.u32(outManifest, off + 4);
            check(size >= 8, "styled pool chunk size sane");
            off += size;
        }
        check(off == outManifest.length,
                "styled pool chunks fill the file exactly");
    }

    private static File testLargeEntries() throws Exception {
        // Entries larger than the 1 MiB v2 digest chunk, stored and
        // deflated, streamed through the transformer.
        byte[] manifest = buildManifest(true, false);
        File input = new File(WORK, "large.apk");
        byte[] storedData = new byte[3 * 1024 * 1024 + 12345];
        byte[] deflatedData = new byte[2 * 1024 * 1024 + 999];
        java.util.Random random = new java.util.Random(12345L);
        random.nextBytes(storedData);
        for (int i = 0; i < deflatedData.length; i++) {
            deflatedData[i] = (byte) (i % 251);
        }
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(input));
        try {
            putDeflated(zip, "AndroidManifest.xml", manifest);
            putStored(zip, "assets/big-stored.bin", storedData);
            putDeflated(zip, "assets/big-deflated.bin", deflatedData);
        } finally {
            zip.close();
        }
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        options.label = "Large Clone";
        File unsigned = new File(WORK, "large-clone-unsigned.apk");
        ApkTransformer.transform(input, unsigned, options, null);
        check(Arrays.equals(storedData,
                readZipEntry(unsigned, "assets/big-stored.bin")),
                "large stored entry preserved byte for byte");
        check(Arrays.equals(deflatedData,
                readZipEntry(unsigned, "assets/big-deflated.bin")),
                "large deflated entry preserved byte for byte");
        checkStoredAlignment(unsigned, "assets/big-stored.bin", 4);
        // Unmodified entries are copied still-compressed, byte for
        // byte, not decompressed and recompressed.
        check(Arrays.equals(
                compressedPayload(input, "assets/big-deflated.bin"),
                compressedPayload(unsigned, "assets/big-deflated.bin")),
                "deflated entry payload copied verbatim");
        check(Arrays.equals(
                compressedPayload(input, "assets/big-stored.bin"),
                compressedPayload(unsigned, "assets/big-stored.bin")),
                "stored entry payload copied verbatim");
        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge Large", 3001L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 365L * 86400000L));
        File signed = new File(WORK, "large-clone-signed.apk");
        ApkSignerV2.sign(unsigned, signed, pair.getPrivate(), cert);
        checkSigningBlock(signed);
        return signed;
    }

    private static void testSplitInspect() throws Exception {
        byte[] manifest = buildSplitManifest();
        File input = new File(WORK, "split.apk");
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(input));
        try {
            zip.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            zip.write(manifest);
            zip.closeEntry();
        } finally {
            zip.close();
        }
        ApkInfo info = ApkTransformer.inspect(input);
        check(info.splitNames.contains("config.en"),
                "split name detected: " + info.splitNames);
        check(Compatibility.score(info, false) < 100,
                "split score penalised");
    }

    // ------------------------------------------------------------------
    // Split sets: inspectSet / transformSet / extractBundle
    // ------------------------------------------------------------------

    private static void testSplitSet() throws Exception {
        File dir = new File(WORK, "split-set");
        check(dir.mkdirs(), "split set dir");

        // Base: existing synthetic manifest (label "Original App",
        // INTERNET + CAMERA + custom permission, versionCode 42).
        File base = new File(dir, "base-input.apk");
        writeApk(base, buildManifest(false, false),
                buildDex(new String[] {"com.example.app"}),
                buildArsc("com.example.app"));

        // Config split: hasCode=false, own label that must not change,
        // resource table plus a res/ entry, INTERNET to be hardened
        // away.
        File config = new File(dir, "config-input.apk");
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(config));
        try {
            putDeflated(zip, "AndroidManifest.xml", buildSplitManifest(
                    "com.example.app", "config.en", 42,
                    "Split Config Label", Boolean.FALSE,
                    new String[] {"android.permission.INTERNET"}));
            putStored(zip, "resources.arsc",
                    buildArsc("com.example.app"));
            putDeflated(zip, "res/raw/config.txt",
                    "config payload".getBytes(UTF8));
        } finally {
            zip.close();
        }

        // Feature split: dex plus a stored native library, CAMERA to
        // be removed by options.
        File feature = new File(dir, "feature-input.apk");
        zip = new ZipOutputStream(new FileOutputStream(feature));
        try {
            putDeflated(zip, "AndroidManifest.xml", buildSplitManifest(
                    "com.example.app", "feature.camera", 42,
                    "Split Feature Label", Boolean.TRUE,
                    new String[] {"android.permission.CAMERA"}));
            putDeflated(zip, "classes.dex", buildDex(new String[] {
                "com.example.app",
                "com.example.app.provider",
                "com.example.app.MainActivity"
            }));
            byte[] so = new byte[64];
            so[0] = 0x7F;
            so[1] = 'E';
            so[2] = 'L';
            so[3] = 'F';
            putStored(zip, "lib/arm64-v8a/libfeature.so", so);
        } finally {
            zip.close();
        }

        // inspectSet: base first, splits in input order.
        List<File> inputs = Arrays.asList(feature, base, config);
        List<ApkInfo> infos = ApkTransformer.inspectSet(inputs);
        check(infos.size() == 3, "inspectSet size");
        check(infos.get(0).splitNames.isEmpty(),
                "inspectSet base first");
        checkEq("feature.camera", infos.get(1).splitNames.get(0),
                "inspectSet split order 1");
        checkEq("config.en", infos.get(2).splitNames.get(0),
                "inspectSet split order 2");
        for (int i = 0; i < infos.size(); i++) {
            checkEq("com.example.app", infos.get(i).packageName,
                    "inspectSet package " + i);
            check(infos.get(i).versionCode == 42,
                    "inspectSet versionCode " + i);
        }
        check(ApkTransformer.inspectSet(Arrays.asList(base)).size() == 1,
                "inspectSet lone base is a valid set of one");

        // transformSet: label/badge on the base only, permission
        // removal and hardening on every file.
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        options.label = "Clone App";
        options.badgeText = "2";
        options.harden = true;
        options.removePermissions.add("android.permission.CAMERA");
        File outDir = new File(dir, "out");
        final List<Integer> progress = new ArrayList<Integer>();
        final List<String> messages = new ArrayList<String>();
        List<File> outputs = ApkTransformer.transformSet(inputs, outDir,
                options, new ProgressListener() {
                    public void onProgress(int percent, String message) {
                        progress.add(Integer.valueOf(percent));
                        messages.add(message);
                    }
                });
        check(outputs.size() == 3, "transformSet output count");
        checkEq("base.apk", outputs.get(0).getName(),
                "transformSet base output name");
        checkEq("split-feature.camera.apk", outputs.get(1).getName(),
                "transformSet feature output name");
        checkEq("split-config.en.apk", outputs.get(2).getName(),
                "transformSet config output name");
        check(progress.size() > 3
                && progress.get(progress.size() - 1).intValue() == 100,
                "transformSet progress reaches 100");
        for (int i = 1; i < progress.size(); i++) {
            check(progress.get(i).intValue()
                    >= progress.get(i - 1).intValue(),
                    "transformSet progress monotonic");
            check(progress.get(i).intValue() <= 100,
                    "transformSet progress capped");
        }
        boolean namesConfig = false;
        boolean namesFeature = false;
        for (int i = 0; i < messages.size(); i++) {
            if (messages.get(i).indexOf("config.en") >= 0) {
                namesConfig = true;
            }
            if (messages.get(i).indexOf("feature.camera") >= 0) {
                namesFeature = true;
            }
        }
        check(namesConfig && namesFeature,
                "transformSet progress names the splits: " + messages);

        ApkInfo outBase = ApkTransformer.inspect(outputs.get(0));
        ApkInfo outFeature = ApkTransformer.inspect(outputs.get(1));
        ApkInfo outConfig = ApkTransformer.inspect(outputs.get(2));
        ApkInfo[] outInfos = {outBase, outFeature, outConfig};
        String[] expectedSplits = {null, "feature.camera", "config.en"};
        for (int i = 0; i < outInfos.length; i++) {
            checkEq("com.example.xyz", outInfos[i].packageName,
                    "clone package everywhere " + i);
            check(outInfos[i].versionCode == 42,
                    "versionCode preserved " + i);
            if (expectedSplits[i] == null) {
                check(outInfos[i].splitNames.isEmpty(),
                        "base declares no split name");
            } else {
                check(outInfos[i].splitNames.size() == 1
                        && expectedSplits[i].equals(
                                outInfos[i].splitNames.get(0)),
                        "split name preserved exactly " + i);
            }
            check(!outInfos[i].permissions.contains(
                    "android.permission.INTERNET"),
                    "INTERNET removed everywhere " + i);
            check(!outInfos[i].permissions.contains(
                    "android.permission.CAMERA"),
                    "CAMERA removed everywhere " + i);
        }
        checkEq("Clone App", outBase.label, "base label changed");
        checkEq("Split Feature Label", outFeature.label,
                "feature split label unchanged");
        checkEq("Split Config Label", outConfig.label,
                "config split label unchanged");

        // Split <application> elements stay as declared: hasCode is
        // preserved and hardening flags are not forced onto splits,
        // while the base gets them.
        AxmlEditor configEditor = new AxmlEditor(
                readZipEntry(outputs.get(2), "AndroidManifest.xml"));
        checkEq(Boolean.FALSE, configEditor.elementAttrBoolean(
                "application", "hasCode"), "config hasCode preserved");
        check(configEditor.elementAttrBoolean("application",
                "extractNativeLibs") == null,
                "config extractNativeLibs not forced");
        check(configEditor.elementAttrBoolean("application",
                "allowBackup") == null, "config allowBackup not forced");
        check(configEditor.elementAttrBoolean("application",
                "usesCleartextTraffic") == null,
                "config usesCleartextTraffic not forced");
        AxmlEditor featureEditor = new AxmlEditor(
                readZipEntry(outputs.get(1), "AndroidManifest.xml"));
        checkEq(Boolean.TRUE, featureEditor.elementAttrBoolean(
                "application", "hasCode"), "feature hasCode preserved");
        check(featureEditor.elementAttrBoolean("application",
                "extractNativeLibs") == null,
                "feature extractNativeLibs not forced");
        check(featureEditor.elementAttrBoolean("application",
                "allowBackup") == null,
                "feature allowBackup not forced");
        AxmlEditor baseEditor = new AxmlEditor(
                readZipEntry(outputs.get(0), "AndroidManifest.xml"));
        checkEq(Boolean.TRUE, baseEditor.elementAttrBoolean(
                "application", "extractNativeLibs"),
                "base extractNativeLibs forced");
        checkEq(Boolean.FALSE, baseEditor.elementAttrBoolean(
                "application", "allowBackup"), "base allowBackup forced");

        // Split payloads are patched/preserved like base payloads.
        byte[] featureDex = readZipEntry(outputs.get(1), "classes.dex");
        check(containsAscii(featureDex, "com.example.xyz\0"),
                "feature dex exact package renamed");
        check(containsAscii(featureDex, "com.example.xyz.provider"),
                "feature dex authority renamed");
        check(containsAscii(featureDex, "com.example.app.MainActivity"),
                "feature dex class name unchanged");
        verifyDexChecksums(featureDex);
        check(containsUtf16(
                readZipEntry(outputs.get(2), "resources.arsc"),
                "com.example.xyz"), "config arsc package renamed");
        checkEq("config payload", new String(
                readZipEntry(outputs.get(2), "res/raw/config.txt"), UTF8),
                "config res entry preserved");
        check(readZipEntry(outputs.get(1),
                "lib/arm64-v8a/libfeature.so").length == 64,
                "feature native library preserved");
        checkStoredAlignment(outputs.get(1),
                "lib/arm64-v8a/libfeature.so", 4096);

        // Every output signs with the same key and verifies.
        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge Split Set", 5001L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 365L * 86400000L));
        for (int i = 0; i < outputs.size(); i++) {
            File signed = new File(dir,
                    "signed-" + outputs.get(i).getName());
            ApkSignerV2.sign(outputs.get(i), signed, pair.getPrivate(),
                    cert, "com.example.xyz");
            ApkVerifier.verifySigned(signed, cert, "com.example.xyz");
            check(true, "signed split output verifies " + i);
            checkSigningBlock(signed);
            ApkInfo signedInfo = ApkTransformer.inspect(signed);
            checkEq("com.example.xyz", signedInfo.packageName,
                    "signed clone package " + i);
            if (expectedSplits[i] == null) {
                check(signedInfo.splitNames.isEmpty(),
                        "signed base has no split name");
            } else {
                checkEq(expectedSplits[i],
                        signedInfo.splitNames.get(0),
                        "signed split name preserved " + i);
            }
        }

        // transform() alone on a split is safe for any caller: the
        // label is suppressed and the application element untouched.
        CloneOptions direct = new CloneOptions();
        direct.clonePackage = "com.example.xyz";
        direct.label = "Should Not Apply";
        direct.harden = true;
        File directOut = new File(dir, "config-direct-clone.apk");
        ApkInfo directInfo = ApkTransformer.transform(config, directOut,
                direct, null);
        checkEq("Split Config Label", directInfo.label,
                "direct split transform suppresses label");
        checkEq("config.en", directInfo.splitNames.get(0),
                "direct split transform keeps split name");
        AxmlEditor directEditor = new AxmlEditor(
                readZipEntry(directOut, "AndroidManifest.xml"));
        checkEq(Boolean.FALSE, directEditor.elementAttrBoolean(
                "application", "hasCode"),
                "direct split transform keeps hasCode");
        check(directEditor.elementAttrBoolean("application",
                "extractNativeLibs") == null,
                "direct split transform does not force flags");

        // Output-name sanitization and collision guard.
        File slashSplit = writeManifestOnlyApk(dir, "slash-split.apk",
                buildSplitManifest("com.example.app", "a/b", 42,
                        "Slash", Boolean.FALSE, new String[0]));
        File underscoreSplit = writeManifestOnlyApk(dir,
                "underscore-split.apk",
                buildSplitManifest("com.example.app", "a_b", 42,
                        "Underscore", Boolean.FALSE, new String[0]));
        File spaceSplit = writeManifestOnlyApk(dir, "space-split.apk",
                buildSplitManifest("com.example.app", "my split", 42,
                        "Space", Boolean.FALSE, new String[0]));
        List<File> oddOutputs = ApkTransformer.transformSet(
                Arrays.asList(base, slashSplit, underscoreSplit,
                        spaceSplit),
                new File(dir, "odd-out"), options, null);
        checkEq("split-a_b.apk", oddOutputs.get(1).getName(),
                "split name sanitized");
        checkEq("split-a_b-2.apk", oddOutputs.get(2).getName(),
                "split output name collision suffixed");
        checkEq("split-my_split.apk", oddOutputs.get(3).getName(),
                "split name space sanitized");

        // Refusals, all fail-closed with guidance.
        String message = expectInspectSetFails(Arrays.asList(config),
                "lone split refused");
        check(message.indexOf(".apks") >= 0
                && message.indexOf("installed app") >= 0,
                "lone split guidance: " + message);
        File failDir = new File(dir, "fail-out");
        boolean threw = false;
        try {
            ApkTransformer.transformSet(Arrays.asList(config), failDir,
                    options, null);
        } catch (IOException e) {
            threw = true;
        }
        check(threw, "transformSet lone split refused");
        check(!failDir.exists() || failDir.list().length == 0,
                "no partial outputs after refusal");

        File base2 = new File(dir, "base2-input.apk");
        writeApk(base2, buildManifest(true, false),
                buildDex(new String[] {"com.example.app"}),
                buildArsc("com.example.app"));
        message = expectInspectSetFails(
                Arrays.asList(base, base2, config), "two bases refused");
        check(message.indexOf("exactly one base") >= 0,
                "two bases guidance: " + message);

        File configDup = writeManifestOnlyApk(dir, "config-dup.apk",
                buildSplitManifest("com.example.app", "config.en", 42,
                        "Dup", Boolean.FALSE, new String[0]));
        message = expectInspectSetFails(
                Arrays.asList(base, config, configDup),
                "duplicate split names refused");
        check(message.indexOf("Duplicate split name") >= 0,
                "duplicate split guidance: " + message);

        File configV43 = writeManifestOnlyApk(dir, "config-v43.apk",
                buildSplitManifest("com.example.app", "config.de", 43,
                        "V43", Boolean.FALSE, new String[0]));
        message = expectInspectSetFails(
                Arrays.asList(base, configV43),
                "versionCode mismatch refused");
        check(message.indexOf("versionCode") >= 0,
                "versionCode guidance: " + message);

        File otherPackage = writeManifestOnlyApk(dir, "other-pkg.apk",
                buildSplitManifest("com.other.app", "config.fr", 42,
                        "Other", Boolean.FALSE, new String[0]));
        message = expectInspectSetFails(
                Arrays.asList(base, otherPackage),
                "package mismatch refused");
        check(message.indexOf("package") >= 0,
                "package guidance: " + message);

        expectInspectSetFails(new ArrayList<File>(),
                "empty set refused");

        // .apks bundle round-trip: metadata ignored, base first, and
        // the extracted set clones as a set.
        File bundle = new File(dir, "app.apks");
        zip = new ZipOutputStream(new FileOutputStream(bundle));
        try {
            putDeflated(zip, "split_config.en.apk", readAll(config));
            putDeflated(zip, "metadata.json", "{}".getBytes(UTF8));
            putDeflated(zip, "base.apk", readAll(base));
            putDeflated(zip, "split_feature.camera.apk",
                    readAll(feature));
            putDeflated(zip, "icon.png", new byte[] {1, 2, 3});
        } finally {
            zip.close();
        }
        File extractDir = new File(dir, "extracted");
        List<File> extracted = ApkTransformer.extractBundle(bundle,
                extractDir);
        check(extracted.size() == 3, "bundle extracted count");
        checkEq("base.apk", extracted.get(0).getName(),
                "bundle base first");
        check(!new File(extractDir, "metadata.json").exists(),
                "bundle metadata ignored");
        check(!new File(extractDir, "icon.png").exists(),
                "bundle icon ignored");
        List<ApkInfo> extractedInfos =
                ApkTransformer.inspectSet(extracted);
        check(extractedInfos.get(0).splitNames.isEmpty(),
                "extracted set base first");
        List<File> bundleOutputs = ApkTransformer.transformSet(extracted,
                new File(dir, "bundle-out"), options, null);
        check(bundleOutputs.size() == 3, "bundle clone output count");
        for (int i = 0; i < bundleOutputs.size(); i++) {
            checkEq("com.example.xyz",
                    ApkTransformer.inspect(bundleOutputs.get(i))
                            .packageName,
                    "bundle clone package " + i);
        }

        // Zip-slip entry refuses the whole bundle and writes nothing.
        File evil = new File(dir, "evil.apks");
        zip = new ZipOutputStream(new FileOutputStream(evil));
        try {
            putDeflated(zip, "base.apk", readAll(base));
            putDeflated(zip, "../evil.apk", readAll(config));
        } finally {
            zip.close();
        }
        File evilDir = new File(dir, "evil-out");
        message = expectExtractFails(evil, evilDir,
                "zip-slip bundle refused");
        check(message.indexOf("plain APK file name") >= 0,
                "zip-slip guidance: " + message);
        check(!new File(dir, "evil.apk").exists(),
                "zip-slip wrote nothing outside the output dir");
        check(!evilDir.exists() || evilDir.list().length == 0,
                "zip-slip extracted nothing");

        // Bundle without a base refuses and deletes partials.
        File noBase = new File(dir, "no-base.apks");
        zip = new ZipOutputStream(new FileOutputStream(noBase));
        try {
            putDeflated(zip, "split_config.en.apk", readAll(config));
            putDeflated(zip, "split_feature.camera.apk",
                    readAll(feature));
            putDeflated(zip, "metadata.json", "{}".getBytes(UTF8));
        } finally {
            zip.close();
        }
        File noBaseDir = new File(dir, "no-base-out");
        message = expectExtractFails(noBase, noBaseDir,
                "bundle missing base refused");
        check(message.indexOf("base") >= 0,
                "bundle missing base guidance: " + message);
        check(noBaseDir.isDirectory()
                && noBaseDir.list().length == 0,
                "bundle partial extractions deleted");
    }

    // ------------------------------------------------------------------
    // Custom clone icon: legacy raster, adaptive layers, formats,
    // split sets, and fail-closed refusals. Fixtures carry real
    // ResTable type entries (mipmap/drawable types, several configs)
    // built by buildIconArsc below.
    // ------------------------------------------------------------------

    private static CloneOptions iconOptions() throws IOException {
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        options.label = "Clone App";
        options.customIconPng = pngFixture("custom-full");
        options.customIconPngPadded = pngFixture("custom-padded");
        options.customIconWebp = webpFixture("custom-webp-full");
        options.customIconWebpPadded = webpFixture("custom-webp-padded");
        options.customIconJpeg = jpegFixture("custom-jpeg");
        return options;
    }

    private static void checkEntryBytes(File apk, String name,
                                        byte[] expected,
                                        String message)
            throws IOException {
        check(Arrays.equals(readZipEntry(apk, name), expected),
                message + " (" + name + ")");
    }

    private static void testCustomIconLegacy() throws Exception {
        File dir = new File(WORK, "custom-icon");
        check(dir.mkdirs(), "custom icon dir");

        // Legacy icon + roundIcon across two density configs, plus an
        // activity icon pointing at the same resource.
        byte[] manifest = buildIconManifest(0x7F020000, 0x7F020001,
                0x7F020000);
        byte[] arsc = buildIconArsc("com.example.app", true, 0, false,
                new TestTypeChunk(2, 2).density(160)
                        .put(0, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher_round.png")),
                new TestTypeChunk(2, 2).density(640)
                        .put(0, TestResValue.file(
                                "res/mipmap-xxxhdpi/ic_launcher.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-xxxhdpi/"
                                        + "ic_launcher_round.png")));
        Map<String, byte[]> entries = entries(
                "res/mipmap-mdpi/ic_launcher.png", pngFixture("old-mdpi"),
                "res/mipmap-mdpi/ic_launcher_round.png",
                pngFixture("old-mdpi-round"),
                "res/mipmap-xxxhdpi/ic_launcher.png",
                pngFixture("old-xxxhdpi"),
                "res/mipmap-xxxhdpi/ic_launcher_round.png",
                pngFixture("old-xxxhdpi-round"),
                "res/raw/keep.txt", "keep me".getBytes(UTF8));
        File input = new File(dir, "legacy.apk");
        writeIconApk(input, manifest, arsc, entries, storedSet(
                "res/mipmap-mdpi/ic_launcher.png",
                "res/mipmap-mdpi/ic_launcher_round.png",
                "res/mipmap-xxxhdpi/ic_launcher.png",
                "res/mipmap-xxxhdpi/ic_launcher_round.png"));

        CloneOptions options = iconOptions();
        File output = new File(dir, "legacy-clone.apk");
        ApkInfo info = ApkTransformer.transform(input, output, options,
                null);
        checkEq("com.example.xyz", info.packageName,
                "legacy icon clone package");
        checkEq("Clone App", info.label, "legacy icon clone label");
        String[] iconFiles = {
            "res/mipmap-mdpi/ic_launcher.png",
            "res/mipmap-mdpi/ic_launcher_round.png",
            "res/mipmap-xxxhdpi/ic_launcher.png",
            "res/mipmap-xxxhdpi/ic_launcher_round.png"};
        for (int i = 0; i < iconFiles.length; i++) {
            checkEntryBytes(output, iconFiles[i], options.customIconPng,
                    "legacy icon replaced full-bleed");
            checkZipEntryMethod(output, iconFiles[i], ZipEntry.STORED);
            checkStoredAlignment(output, iconFiles[i], 4);
        }
        checkEq("keep me", new String(
                readZipEntry(output, "res/raw/keep.txt"), UTF8),
                "non-icon entry unchanged");
        check(containsUtf16(readZipEntry(output, "resources.arsc"),
                "com.example.xyz"), "legacy clone arsc renamed");
        check(containsAscii(readZipEntry(output, "classes.dex"),
                "com.example.xyz\0"), "legacy clone dex renamed");

        // The signed legacy clone verifies like any other clone.
        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge Icon", 6001L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 365L * 86400000L));
        File signed = new File(dir, "legacy-clone-signed.apk");
        ApkSignerV2.sign(output, signed, pair.getPrivate(), cert,
                "com.example.xyz");
        ApkVerifier.verifySigned(signed, cert, "com.example.xyz");
        check(true, "signed custom-icon clone verifies");
        checkSigningBlock(signed);
        checkEntryBytes(signed, iconFiles[0], options.customIconPng,
                "signed clone keeps custom icon");

        // Keep-original: customIconPng null keeps every icon byte,
        // even when other custom-icon fields are set.
        CloneOptions keep = new CloneOptions();
        keep.clonePackage = "com.example.xyz";
        keep.label = "Clone App";
        keep.customIconWebp = webpFixture("ignored");
        keep.customIconPngPadded = pngFixture("ignored");
        File keepOutput = new File(dir, "legacy-keep.apk");
        ApkTransformer.transform(input, keepOutput, keep, null);
        for (int i = 0; i < iconFiles.length; i++) {
            checkEntryBytes(keepOutput, iconFiles[i],
                    entries.get(iconFiles[i]),
                    "keep-original icon unchanged");
        }

        // Sparse + offset16 type chunks, compact entries, UTF-16
        // global pool, non-zero typeIdOffset, a second package chunk,
        // and an alias reference to a drawable entry.
        byte[] sparseManifest = buildIconManifest(0x7F020000, -1, -1);
        byte[] sparseArsc = buildIconArsc("com.example.app", false, 1,
                true,
                new TestTypeChunk(2, 4).sparse().density(160)
                        .put(0, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher.png")
                                .compact())
                        .put(3, TestResValue.file(
                                "res/mipmap-mdpi/unrelated.png")),
                new TestTypeChunk(2, 4).density(0)
                        .put(0, TestResValue.ref(0x7F030001)),
                new TestTypeChunk(3, 2).offset16()
                        .put(1, TestResValue.file(
                                "res/drawable/alias_icon.png")
                                .compact()));
        Map<String, byte[]> sparseEntries = entries(
                "res/mipmap-mdpi/ic_launcher.png", pngFixture("old-a"),
                "res/mipmap-mdpi/unrelated.png", pngFixture("old-keep"),
                "res/drawable/alias_icon.png", pngFixture("old-alias"));
        File sparseInput = new File(dir, "sparse.apk");
        writeIconApk(sparseInput, sparseManifest, sparseArsc,
                sparseEntries, null);
        CloneOptions sparseOptions = iconOptions();
        File sparseOutput = new File(dir, "sparse-clone.apk");
        ApkTransformer.transform(sparseInput, sparseOutput,
                sparseOptions, null);
        checkEntryBytes(sparseOutput, "res/mipmap-mdpi/ic_launcher.png",
                sparseOptions.customIconPng,
                "sparse/compact icon replaced");
        checkEntryBytes(sparseOutput, "res/drawable/alias_icon.png",
                sparseOptions.customIconPng,
                "offset16 alias icon replaced");
        checkEntryBytes(sparseOutput, "res/mipmap-mdpi/unrelated.png",
                sparseEntries.get("res/mipmap-mdpi/unrelated.png"),
                "unrelated sparse entry unchanged");
    }

    private static void testCustomIconAdaptive() throws Exception {
        File dir = new File(WORK, "custom-icon-adaptive");
        check(dir.mkdirs(), "adaptive icon dir");

        // Real-world shape: legacy densities plus anydpi adaptive
        // XML for icon and roundIcon, raster background/foreground/
        // monochrome layers in two densities.
        byte[] adaptiveXml = buildAdaptiveXml(
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001),
                layerRef("monochrome", 0x7F030002));
        byte[] manifest = buildIconManifest(0x7F020000, 0x7F020001, -1);
        byte[] arsc = buildIconArsc("com.example.app", true, 0, false,
                new TestTypeChunk(2, 2).density(160)
                        .put(0, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher_round.png")),
                new TestTypeChunk(2, 2)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml"))
                        .put(1, TestResValue.file(
                                "res/mipmap-anydpi-v26/"
                                        + "ic_launcher_round.xml")),
                new TestTypeChunk(3, 3).density(160)
                        .put(0, TestResValue.file(
                                "res/mipmap-mdpi/bg.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-mdpi/fg.png"))
                        .put(2, TestResValue.file(
                                "res/mipmap-mdpi/mono.png")),
                new TestTypeChunk(3, 3).density(640)
                        .put(0, TestResValue.file(
                                "res/mipmap-xxxhdpi/bg.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-xxxhdpi/fg.png")));
        Map<String, byte[]> entries = entries(
                "res/mipmap-mdpi/ic_launcher.png", pngFixture("old-l"),
                "res/mipmap-mdpi/ic_launcher_round.png",
                pngFixture("old-r"),
                "res/mipmap-anydpi-v26/ic_launcher.xml", adaptiveXml,
                "res/mipmap-anydpi-v26/ic_launcher_round.xml",
                adaptiveXml,
                "res/mipmap-mdpi/bg.png", pngFixture("old-bg"),
                "res/mipmap-mdpi/fg.png", pngFixture("old-fg"),
                "res/mipmap-mdpi/mono.png", pngFixture("old-mono"),
                "res/mipmap-xxxhdpi/bg.png", pngFixture("old-bg2"),
                "res/mipmap-xxxhdpi/fg.png", pngFixture("old-fg2"));
        File input = new File(dir, "adaptive.apk");
        writeIconApk(input, manifest, arsc, entries, storedSet(
                "res/mipmap-mdpi/bg.png", "res/mipmap-mdpi/fg.png",
                "res/mipmap-mdpi/mono.png", "res/mipmap-xxxhdpi/bg.png",
                "res/mipmap-xxxhdpi/fg.png",
                "res/mipmap-mdpi/ic_launcher.png",
                "res/mipmap-mdpi/ic_launcher_round.png"));
        CloneOptions options = iconOptions();
        File output = new File(dir, "adaptive-clone.apk");
        ApkInfo info = ApkTransformer.transform(input, output, options,
                null);
        checkEq("Clone App", info.label, "adaptive clone label");
        checkEntryBytes(output, "res/mipmap-mdpi/ic_launcher.png",
                options.customIconPng, "adaptive legacy full");
        checkEntryBytes(output, "res/mipmap-mdpi/ic_launcher_round.png",
                options.customIconPng, "adaptive legacy round full");
        checkEntryBytes(output, "res/mipmap-mdpi/bg.png",
                options.customIconPng, "adaptive background full");
        checkEntryBytes(output, "res/mipmap-xxxhdpi/bg.png",
                options.customIconPng, "adaptive background xxxhdpi");
        checkEntryBytes(output, "res/mipmap-mdpi/fg.png",
                options.customIconPngPadded,
                "adaptive foreground padded");
        checkEntryBytes(output, "res/mipmap-xxxhdpi/fg.png",
                options.customIconPngPadded,
                "adaptive foreground xxxhdpi padded");
        checkEntryBytes(output, "res/mipmap-mdpi/mono.png",
                options.customIconPngPadded,
                "adaptive monochrome padded");
        checkEntryBytes(output, "res/mipmap-anydpi-v26/ic_launcher.xml",
                adaptiveXml, "adaptive XML itself unchanged");

        // Color background (kept), alias foreground, vector
        // monochrome (kept original rather than refusing).
        byte[] colorBgXml = buildAdaptiveXml(
                layerRef("background", 0x7F040000),
                layerRef("foreground", 0x7F030000),
                layerRef("monochrome", 0x7F030002));
        byte[] vectorXml = buildDrawableXml("vector");
        byte[] colorArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 1)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 3)
                        .put(0, TestResValue.ref(0x7F030001))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png"))
                        .put(2, TestResValue.file(
                                "res/drawable/mono_vector.xml")),
                new TestTypeChunk(4, 1)
                        .put(0, TestResValue.color(0xFF102030)));
        Map<String, byte[]> colorEntries = entries(
                "res/mipmap-anydpi-v26/ic_launcher.xml", colorBgXml,
                "res/drawable/fg.png", pngFixture("old-fg"),
                "res/drawable/mono_vector.xml", vectorXml);
        File colorInput = new File(dir, "color-bg.apk");
        writeIconApk(colorInput, buildIconManifest(0x7F020000, -1, -1),
                colorArsc, colorEntries, null);
        CloneOptions colorOptions = iconOptions();
        File colorOutput = new File(dir, "color-bg-clone.apk");
        ApkTransformer.transform(colorInput, colorOutput, colorOptions,
                null);
        checkEntryBytes(colorOutput, "res/drawable/fg.png",
                colorOptions.customIconPngPadded,
                "alias foreground padded over color background");
        checkEntryBytes(colorOutput, "res/drawable/mono_vector.xml",
                vectorXml, "vector monochrome kept original");

        // Inline color background, inline bitmap foreground, and a
        // monochrome layer whose file is missing (kept original).
        TestElement inlineBg = new TestElement("background")
                .child(new TestElement("color")
                        .attrTyped("color", 0x1C, 0xFF000000));
        TestElement inlineFg = new TestElement("foreground")
                .child(new TestElement("bitmap")
                        .attrRef("src", 0x7F030001));
        byte[] inlineXml = buildAdaptiveXml(inlineBg, inlineFg,
                layerRef("monochrome", 0x7F030002));
        byte[] inlineArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 1)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 3)
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png"))
                        .put(2, TestResValue.file(
                                "res/drawable/mono_missing.png")));
        File inlineInput = new File(dir, "inline.apk");
        writeIconApk(inlineInput, buildIconManifest(0x7F020000, -1, -1),
                inlineArsc, entries(
                        "res/mipmap-anydpi-v26/ic_launcher.xml",
                        inlineXml,
                        "res/drawable/fg.png", pngFixture("old-fg")),
                null);
        CloneOptions inlineOptions = iconOptions();
        File inlineOutput = new File(dir, "inline-clone.apk");
        ApkTransformer.transform(inlineInput, inlineOutput,
                inlineOptions, null);
        checkEntryBytes(inlineOutput, "res/drawable/fg.png",
                inlineOptions.customIconPngPadded,
                "inline bitmap foreground padded");

        // Framework-color background (kept), foreground through a
        // bitmap drawable XML file, color monochrome (kept).
        byte[] bitmapXml = buildAxml(new TestElement("bitmap")
                .attrRef("src", 0x7F030001), true);
        byte[] frameworkXml = buildAdaptiveXml(
                layerRef("background", 0x0106000D),
                layerRef("foreground", 0x7F030000),
                layerColor("monochrome", 0xFF000000));
        byte[] frameworkArsc = buildIconArsc("com.example.app", true,
                0, false,
                new TestTypeChunk(2, 1)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/drawable/fg_bitmap.xml"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png")));
        File frameworkInput = new File(dir, "framework-bg.apk");
        writeIconApk(frameworkInput,
                buildIconManifest(0x7F020000, -1, -1), frameworkArsc,
                entries("res/mipmap-anydpi-v26/ic_launcher.xml",
                        frameworkXml,
                        "res/drawable/fg_bitmap.xml", bitmapXml,
                        "res/drawable/fg.png", pngFixture("old-fg")),
                null);
        CloneOptions frameworkOptions = iconOptions();
        File frameworkOutput = new File(dir, "framework-bg-clone.apk");
        ApkTransformer.transform(frameworkInput, frameworkOutput,
                frameworkOptions, null);
        checkEntryBytes(frameworkOutput, "res/drawable/fg.png",
                frameworkOptions.customIconPngPadded,
                "bitmap XML foreground padded");
    }

    private static void testCustomIconFormats() throws Exception {
        File dir = new File(WORK, "custom-icon-formats");
        check(dir.mkdirs(), "icon formats dir");

        // WebP legacy + adaptive WebP layers.
        byte[] adaptiveXml = buildAdaptiveXml(
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001),
                layerRef("monochrome", 0x7F030002));
        byte[] arsc = buildIconArsc("com.example.app", true, 0, false,
                new TestTypeChunk(2, 1).density(320)
                        .put(0, TestResValue.file(
                                "res/mipmap-xhdpi/ic_launcher.webp")),
                new TestTypeChunk(2, 1)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 3)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.webp"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.webp"))
                        .put(2, TestResValue.file(
                                "res/drawable/mono.webp")));
        File input = new File(dir, "webp.apk");
        writeIconApk(input, buildIconManifest(0x7F020000, -1, -1), arsc,
                entries(
                        "res/mipmap-xhdpi/ic_launcher.webp",
                        webpFixture("old-legacy"),
                        "res/mipmap-anydpi-v26/ic_launcher.xml",
                        adaptiveXml,
                        "res/drawable/bg.webp", webpFixture("old-bg"),
                        "res/drawable/fg.webp", webpFixture("old-fg"),
                        "res/drawable/mono.webp",
                        webpFixture("old-mono")),
                null);
        CloneOptions options = iconOptions();
        File output = new File(dir, "webp-clone.apk");
        ApkTransformer.transform(input, output, options, null);
        checkEntryBytes(output, "res/mipmap-xhdpi/ic_launcher.webp",
                options.customIconWebp, "legacy WebP full");
        checkEntryBytes(output, "res/drawable/bg.webp",
                options.customIconWebp, "background WebP full");
        checkEntryBytes(output, "res/drawable/fg.webp",
                options.customIconWebpPadded, "foreground WebP padded");
        checkEntryBytes(output, "res/drawable/mono.webp",
                options.customIconWebpPadded,
                "monochrome WebP padded");
        checkZipEntryMethod(output, "res/drawable/fg.webp",
                ZipEntry.DEFLATED);

        // Monochrome WebP without a padded WebP variant keeps the
        // original monochrome instead of refusing.
        CloneOptions noPaddedWebp = iconOptions();
        noPaddedWebp.customIconWebpPadded = null;
        // Foreground is WebP too, so use a PNG-foreground fixture:
        // rebuild with PNG fg/bg and WebP monochrome only.
        byte[] monoArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 1)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 3)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.png"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png"))
                        .put(2, TestResValue.file(
                                "res/drawable/mono.webp")));
        File monoInput = new File(dir, "mono-webp.apk");
        byte[] oldMono = webpFixture("old-mono-keep");
        writeIconApk(monoInput, buildIconManifest(0x7F020000, -1, -1),
                monoArsc, entries(
                        "res/mipmap-anydpi-v26/ic_launcher.xml",
                        adaptiveXml,
                        "res/drawable/bg.png", pngFixture("old-bg"),
                        "res/drawable/fg.png", pngFixture("old-fg"),
                        "res/drawable/mono.webp", oldMono),
                null);
        File monoOutput = new File(dir, "mono-webp-clone.apk");
        ApkTransformer.transform(monoInput, monoOutput, noPaddedWebp,
                null);
        checkEntryBytes(monoOutput, "res/drawable/mono.webp", oldMono,
                "monochrome kept when padded variant missing");
        checkEntryBytes(monoOutput, "res/drawable/fg.png",
                noPaddedWebp.customIconPngPadded,
                "PNG foreground still replaced");

        // JPEG legacy icon and round icon (.jpg and .jpeg).
        byte[] jpegArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 2)
                        .put(0, TestResValue.file(
                                "res/mipmap-xhdpi/ic_launcher.jpg"))
                        .put(1, TestResValue.file(
                                "res/mipmap-xhdpi/"
                                        + "ic_launcher_round.jpeg")));
        File jpegInput = new File(dir, "jpeg.apk");
        writeIconApk(jpegInput, buildIconManifest(0x7F020000,
                0x7F020001, -1), jpegArsc, entries(
                        "res/mipmap-xhdpi/ic_launcher.jpg",
                        jpegFixture("old-jpg"),
                        "res/mipmap-xhdpi/ic_launcher_round.jpeg",
                        jpegFixture("old-jpeg")),
                null);
        CloneOptions jpegOptions = iconOptions();
        File jpegOutput = new File(dir, "jpeg-clone.apk");
        ApkTransformer.transform(jpegInput, jpegOutput, jpegOptions,
                null);
        checkEntryBytes(jpegOutput, "res/mipmap-xhdpi/ic_launcher.jpg",
                jpegOptions.customIconJpeg, "legacy JPEG full");
        checkEntryBytes(jpegOutput,
                "res/mipmap-xhdpi/ic_launcher_round.jpeg",
                jpegOptions.customIconJpeg, "legacy JPEG round full");

        // JPEG adaptive background (full-bleed) with PNG foreground.
        File jpegBgInput = adaptiveIconApk(dir, "jpeg-bg.apk",
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.jpg"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png")),
                entries("res/drawable/bg.jpg", jpegFixture("old-bg"),
                        "res/drawable/fg.png", pngFixture("old-fg")));
        CloneOptions jpegBgOptions = iconOptions();
        File jpegBgOutput = new File(dir, "jpeg-bg-clone.apk");
        ApkTransformer.transform(jpegBgInput, jpegBgOutput,
                jpegBgOptions, null);
        checkEntryBytes(jpegBgOutput, "res/drawable/bg.jpg",
                jpegBgOptions.customIconJpeg,
                "JPEG background full-bleed");
        checkEntryBytes(jpegBgOutput, "res/drawable/fg.png",
                jpegBgOptions.customIconPngPadded,
                "PNG foreground over JPEG background");
    }

    private static void testCustomIconSplitSet() throws Exception {
        File dir = new File(WORK, "custom-icon-split");
        check(dir.mkdirs(), "icon split dir");

        // Base: manifest icon/roundIcon/label plus the mdpi legacy
        // file. Density split: xxxhdpi legacy file, the adaptive XML
        // and its layers, its own application label that must not
        // change. Feature split: no icon resources at all.
        File base = new File(dir, "base-input.apk");
        byte[] baseArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 2).density(160)
                        .put(0, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher_round.png")));
        writeIconApk(base, buildIconManifest(0x7F020000, 0x7F020001,
                -1), baseArsc, entries(
                        "res/mipmap-mdpi/ic_launcher.png",
                        pngFixture("old-base"),
                        "res/mipmap-mdpi/ic_launcher_round.png",
                        pngFixture("old-base-round")),
                storedSet("res/mipmap-mdpi/ic_launcher.png",
                        "res/mipmap-mdpi/ic_launcher_round.png"));

        byte[] adaptiveXml = buildAdaptiveXml(
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001),
                layerRef("monochrome", 0x7F030002));
        File config = new File(dir, "config-input.apk");
        byte[] configArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 2).density(640)
                        .put(0, TestResValue.file(
                                "res/mipmap-xxxhdpi/ic_launcher.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-xxxhdpi/"
                                        + "ic_launcher_round.png")),
                new TestTypeChunk(2, 2)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml"))
                        .put(1, TestResValue.file(
                                "res/mipmap-anydpi-v26/"
                                        + "ic_launcher_round.xml")),
                new TestTypeChunk(3, 3)
                        .put(0, TestResValue.file(
                                "res/mipmap-xxxhdpi/bg.png"))
                        .put(1, TestResValue.file(
                                "res/mipmap-xxxhdpi/fg.png"))
                        .put(2, TestResValue.file(
                                "res/mipmap-xxxhdpi/mono.png")));
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(config));
        try {
            putDeflated(zip, "AndroidManifest.xml", buildSplitManifest(
                    "com.example.app", "config.xxxhdpi", 42,
                    "Split Icon Label", Boolean.FALSE,
                    new String[] {"android.permission.INTERNET"}));
            putStored(zip, "resources.arsc", configArsc);
            putDeflated(zip, "res/mipmap-anydpi-v26/ic_launcher.xml",
                    adaptiveXml);
            putDeflated(zip,
                    "res/mipmap-anydpi-v26/ic_launcher_round.xml",
                    adaptiveXml);
            putStored(zip, "res/mipmap-xxxhdpi/ic_launcher.png",
                    pngFixture("old-split"));
            putStored(zip, "res/mipmap-xxxhdpi/ic_launcher_round.png",
                    pngFixture("old-split-round"));
            putStored(zip, "res/mipmap-xxxhdpi/bg.png",
                    pngFixture("old-split-bg"));
            putStored(zip, "res/mipmap-xxxhdpi/fg.png",
                    pngFixture("old-split-fg"));
            putStored(zip, "res/mipmap-xxxhdpi/mono.png",
                    pngFixture("old-split-mono"));
        } finally {
            zip.close();
        }

        File feature = new File(dir, "feature-input.apk");
        zip = new ZipOutputStream(new FileOutputStream(feature));
        try {
            putDeflated(zip, "AndroidManifest.xml", buildSplitManifest(
                    "com.example.app", "feature.camera", 42,
                    "Split Feature Label", Boolean.TRUE, new String[0]));
            putDeflated(zip, "classes.dex",
                    buildDex(new String[] {"com.example.app"}));
        } finally {
            zip.close();
        }

        CloneOptions options = iconOptions();
        options.harden = true;
        File outDir = new File(dir, "out");
        List<File> outputs = ApkTransformer.transformSet(
                Arrays.asList(feature, base, config), outDir, options,
                null);
        check(outputs.size() == 3, "icon split output count");
        ApkInfo outBase = ApkTransformer.inspect(outputs.get(0));
        ApkInfo outFeature = ApkTransformer.inspect(outputs.get(1));
        ApkInfo outConfig = ApkTransformer.inspect(outputs.get(2));
        checkEq("Clone App", outBase.label,
                "split set base label changed");
        checkEq("Split Icon Label", outConfig.label,
                "split application label untouched");
        checkEq("Split Feature Label", outFeature.label,
                "feature split label untouched");
        checkEq("config.xxxhdpi", outConfig.splitNames.get(0),
                "icon split name preserved");
        check(outConfig.versionCode == 42
                && outBase.versionCode == 42,
                "icon split versionCode preserved");
        check(!outConfig.permissions.contains(
                "android.permission.INTERNET"),
                "icon split hardening applied");
        checkEntryBytes(outputs.get(0),
                "res/mipmap-mdpi/ic_launcher.png",
                options.customIconPng, "base legacy icon replaced");
        checkEntryBytes(outputs.get(0),
                "res/mipmap-mdpi/ic_launcher_round.png",
                options.customIconPng, "base round icon replaced");
        check(!outBase.entryNames.contains(
                "res/mipmap-xxxhdpi/ic_launcher.png"),
                "split icon file not copied into base");
        checkEntryBytes(outputs.get(2),
                "res/mipmap-xxxhdpi/ic_launcher.png",
                options.customIconPng, "split legacy icon replaced");
        checkEntryBytes(outputs.get(2),
                "res/mipmap-xxxhdpi/ic_launcher_round.png",
                options.customIconPng, "split round icon replaced");
        checkEntryBytes(outputs.get(2), "res/mipmap-xxxhdpi/bg.png",
                options.customIconPng, "split background replaced");
        checkEntryBytes(outputs.get(2), "res/mipmap-xxxhdpi/fg.png",
                options.customIconPngPadded,
                "split foreground padded");
        checkEntryBytes(outputs.get(2), "res/mipmap-xxxhdpi/mono.png",
                options.customIconPngPadded,
                "split monochrome padded");

        // Every output signs with the same key and verifies.
        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge Icon Split", 6002L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 365L * 86400000L));
        for (int i = 0; i < outputs.size(); i++) {
            File signed = new File(dir,
                    "signed-" + outputs.get(i).getName());
            ApkSignerV2.sign(outputs.get(i), signed, pair.getPrivate(),
                    cert, "com.example.xyz");
            ApkVerifier.verifySigned(signed, cert, "com.example.xyz");
            check(true, "signed icon split output verifies " + i);
        }
        checkEntryBytes(new File(dir, "signed-split-config.xxxhdpi.apk"),
                "res/mipmap-xxxhdpi/fg.png",
                options.customIconPngPadded,
                "signed split keeps padded foreground");

        // Preflight refusal: a vector foreground in the split refuses
        // the whole set before any output is written.
        File badConfig = new File(dir, "bad-config-input.apk");
        byte[] badXml = buildAdaptiveXml(
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001), null);
        byte[] badArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 2)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/mipmap-xxxhdpi/bg.png"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg_vector.xml")));
        zip = new ZipOutputStream(new FileOutputStream(badConfig));
        try {
            putDeflated(zip, "AndroidManifest.xml", buildSplitManifest(
                    "com.example.app", "config.xxxhdpi", 42,
                    "Split Icon Label", Boolean.FALSE, new String[0]));
            putStored(zip, "resources.arsc", badArsc);
            putDeflated(zip, "res/mipmap-anydpi-v26/ic_launcher.xml",
                    badXml);
            putStored(zip, "res/mipmap-xxxhdpi/bg.png",
                    pngFixture("old-bg"));
            putDeflated(zip, "res/drawable/fg_vector.xml",
                    buildDrawableXml("vector"));
        } finally {
            zip.close();
        }
        File badOutDir = new File(dir, "bad-out");
        String message = null;
        try {
            ApkTransformer.transformSet(
                    Arrays.asList(base, badConfig), badOutDir,
                    iconOptions(), null);
        } catch (IOException e) {
            message = e.getMessage();
        }
        check(message != null && message.indexOf("vector") >= 0,
                "split vector foreground refused: " + message);
        check(!badOutDir.exists() || badOutDir.list().length == 0,
                "no partial outputs after icon preflight refusal");

        // Cross-part reference: the base resource table points at an
        // icon file that only exists in the density split, whose own
        // table does not define the icon at all.
        File crossBase = new File(dir, "cross-base-input.apk");
        writeIconApk(crossBase, buildIconManifest(0x7F020000, -1, -1),
                buildIconArsc("com.example.app", true, 0, false,
                        new TestTypeChunk(2, 1).density(640)
                                .put(0, TestResValue.file(
                                        "res/mipmap-xxxhdpi/"
                                                + "ic_launcher.png"))),
                entries("res/raw/base.txt", "base".getBytes(UTF8)),
                null);
        File crossSplit = new File(dir, "cross-split-input.apk");
        zip = new ZipOutputStream(new FileOutputStream(crossSplit));
        try {
            putDeflated(zip, "AndroidManifest.xml", buildSplitManifest(
                    "com.example.app", "config.xxxhdpi", 42,
                    "Cross Split Label", Boolean.FALSE, new String[0]));
            putStored(zip, "res/mipmap-xxxhdpi/ic_launcher.png",
                    pngFixture("old-cross"));
        } finally {
            zip.close();
        }
        CloneOptions crossOptions = iconOptions();
        List<File> crossOutputs = ApkTransformer.transformSet(
                Arrays.asList(crossBase, crossSplit),
                new File(dir, "cross-out"), crossOptions, null);
        checkEq("Clone App",
                ApkTransformer.inspect(crossOutputs.get(0)).label,
                "cross-part base label changed");
        checkEq("Cross Split Label",
                ApkTransformer.inspect(crossOutputs.get(1)).label,
                "cross-part split label untouched");
        checkEntryBytes(crossOutputs.get(1),
                "res/mipmap-xxxhdpi/ic_launcher.png",
                crossOptions.customIconPng,
                "icon file replaced in the split that contains it");
        check(!ApkTransformer.inspect(crossOutputs.get(0)).entryNames
                .contains("res/mipmap-xxxhdpi/ic_launcher.png"),
                "cross-part icon not invented in base");

        // transformSet with a single base APK also applies the icon.
        CloneOptions singleOptions = iconOptions();
        List<File> singleOutputs = ApkTransformer.transformSet(
                Arrays.asList(base), new File(dir, "single-out"),
                singleOptions, null);
        check(singleOutputs.size() == 1,
                "single-base transformSet output count");
        checkEntryBytes(singleOutputs.get(0),
                "res/mipmap-mdpi/ic_launcher.png",
                singleOptions.customIconPng,
                "single-base transformSet icon replaced");
        checkEq("Clone App",
                ApkTransformer.inspect(singleOutputs.get(0)).label,
                "single-base transformSet label changed");

        // A lone split still refuses, custom icon or not.
        File loneOutDir = new File(dir, "lone-out");
        message = null;
        try {
            ApkTransformer.transformSet(Arrays.asList(config),
                    loneOutDir, iconOptions(), null);
        } catch (IOException e) {
            message = e.getMessage();
        }
        check(message != null && message.indexOf(".apks") >= 0,
                "lone split with custom icon refused: " + message);
        check(!loneOutDir.exists() || loneOutDir.list().length == 0,
                "lone split wrote no outputs");
    }

    private static String expectIconRefusal(File input,
                                            CloneOptions options,
                                            String substring,
                                            String message)
            throws IOException {
        File output = new File(WORK, "icon-refusal-out.apk");
        if (output.exists()) {
            output.delete();
        }
        String error = null;
        try {
            ApkTransformer.transform(input, output, options, null);
        } catch (IOException e) {
            error = e.getMessage();
        }
        check(error != null, message + " refused");
        check(error != null && error.indexOf(substring) >= 0,
                message + " guidance mentions \"" + substring
                        + "\": " + error);
        check(error != null
                && error.indexOf("original icon") >= 0,
                message + " guidance offers original icon: " + error);
        check(!output.exists(), message + " wrote no output");
        return error;
    }

    /** One-icon APK whose icon entry holds {@code value}. */
    private static File simpleIconApk(File dir, String name,
                                      TestResValue value,
                                      Map<String, byte[]> entries)
            throws Exception {
        byte[] arsc = buildIconArsc("com.example.app", true, 0, false,
                new TestTypeChunk(2, 1).put(0, value));
        File file = new File(dir, name);
        writeIconApk(file, buildIconManifest(0x7F020000, -1, -1), arsc,
                entries, null);
        return file;
    }

    /** Adaptive-icon APK with the given layer elements and entries. */
    private static File adaptiveIconApk(File dir, String name,
                                        TestElement background,
                                        TestElement foreground,
                                        TestElement monochrome,
                                        TestTypeChunk drawableChunk,
                                        Map<String, byte[]> entries)
            throws Exception {
        byte[] xml = buildAdaptiveXml(background, foreground, monochrome);
        Map<String, byte[]> all = new LinkedHashMap<String, byte[]>();
        all.put("res/mipmap-anydpi-v26/ic_launcher.xml", xml);
        all.putAll(entries);
        byte[] arsc = buildIconArsc("com.example.app", true, 0, false,
                new TestTypeChunk(2, 1).put(0, TestResValue.file(
                        "res/mipmap-anydpi-v26/ic_launcher.xml")),
                drawableChunk);
        File file = new File(dir, name);
        writeIconApk(file, buildIconManifest(0x7F020000, -1, -1), arsc,
                all, null);
        return file;
    }

    private static void testCustomIconRefusals() throws Exception {
        File dir = new File(WORK, "custom-icon-refusals");
        check(dir.mkdirs(), "icon refusals dir");

        File legacy = simpleIconApk(dir, "legacy.apk",
                TestResValue.file("res/mipmap-mdpi/ic_launcher.png"),
                entries("res/mipmap-mdpi/ic_launcher.png",
                        pngFixture("old")));

        // Supplied-image validation.
        CloneOptions bad = iconOptions();
        bad.customIconPng = "not a png".getBytes(UTF8);
        expectIconRefusal(legacy, bad, "not a valid image",
                "bad PNG bytes");
        bad = iconOptions();
        bad.customIconPng = new byte[0];
        expectIconRefusal(legacy, bad, "empty", "empty PNG");
        bad = iconOptions();
        bad.customIconPng = new byte[8 * 1024 * 1024 + 1];
        expectIconRefusal(legacy, bad, "larger than",
                "oversize PNG");
        bad = iconOptions();
        bad.customIconPng = pngFixture(512, 256, "wide");
        expectIconRefusal(legacy, bad, "not square", "non-square PNG");
        bad = iconOptions();
        byte[] corrupt = pngFixture("corrupt");
        corrupt[corrupt.length - 20] ^= 0x01;
        bad.customIconPng = corrupt;
        expectIconRefusal(legacy, bad, "not a valid image",
                "corrupt PNG chunk");
        bad = iconOptions();
        bad.customIconWebp = pngFixture("png-in-webp-field");
        expectIconRefusal(legacy, bad, "not a valid image",
                "PNG bytes in WebP field");

        // No icon declared at all.
        File noIcon = new File(dir, "no-icon.apk");
        writeIconApk(noIcon, buildIconManifest(-1, -1, -1),
                buildIconArsc("com.example.app", true, 0, false,
                        new TestTypeChunk(2, 1).put(0,
                                TestResValue.file(
                                        "res/mipmap-mdpi/x.png"))),
                entries("res/mipmap-mdpi/x.png", pngFixture("old")),
                null);
        expectIconRefusal(noIcon, iconOptions(),
                "no launcher icon resource", "no icon attribute");

        // Icon attribute that is a string, not a reference.
        TestElement stringApp = new TestElement("application")
                .attr(true, "label", "Original App")
                .attr(true, "icon", "@mipmap/ic_launcher");
        TestElement stringManifest = new TestElement("manifest")
                .attr(false, "package", "com.example.app")
                .attr(true, "versionCode", Integer.valueOf(42));
        stringManifest.child(stringApp);
        File stringIcon = new File(dir, "string-icon.apk");
        writeIconApk(stringIcon, buildAxml(stringManifest, true),
                buildIconArsc("com.example.app", true, 0, false,
                        new TestTypeChunk(2, 1).put(0,
                                TestResValue.file(
                                        "res/mipmap-mdpi/x.png"))),
                entries("res/mipmap-mdpi/x.png", pngFixture("old")),
                null);
        expectIconRefusal(stringIcon, iconOptions(),
                "not a resource reference", "string icon attribute");

        // Framework icon, missing entry, missing file, no arsc.
        File framework = new File(dir, "framework.apk");
        writeIconApk(framework, buildIconManifest(0x01080000, -1, -1),
                buildIconArsc("com.example.app", true, 0, false,
                        new TestTypeChunk(2, 1).put(0,
                                TestResValue.file(
                                        "res/mipmap-mdpi/x.png"))),
                entries("res/mipmap-mdpi/x.png", pngFixture("old")),
                null);
        expectIconRefusal(framework, iconOptions(), "framework",
                "framework icon");

        File missingEntry = simpleIconApk(dir, "missing-entry.apk",
                TestResValue.file("res/mipmap-mdpi/ic_launcher.png"),
                entries("res/mipmap-mdpi/ic_launcher.png",
                        pngFixture("old")));
        // Point the manifest at an entry the table does not define.
        File undefined = new File(dir, "undefined.apk");
        writeIconApk(undefined, buildIconManifest(0x7F020009, -1, -1),
                buildIconArsc("com.example.app", true, 0, false,
                        new TestTypeChunk(2, 1).put(0,
                                TestResValue.file(
                                        "res/mipmap-mdpi/x.png"))),
                entries("res/mipmap-mdpi/x.png", pngFixture("old")),
                null);
        expectIconRefusal(undefined, iconOptions(), "not defined",
                "icon entry undefined");
        check(missingEntry.isFile(), "missing-entry fixture built");

        File missingFile = simpleIconApk(dir, "missing-file.apk",
                TestResValue.file("res/mipmap-mdpi/gone.png"),
                entries("res/raw/other.txt", "x".getBytes(UTF8)));
        expectIconRefusal(missingFile, iconOptions(), "missing from",
                "icon file missing");

        File noArsc = new File(dir, "no-arsc.apk");
        writeIconApk(noArsc, buildIconManifest(0x7F020000, -1, -1),
                null, entries("res/mipmap-mdpi/ic_launcher.png",
                        pngFixture("old")), null);
        expectIconRefusal(noArsc, iconOptions(), "resources.arsc",
                "no resources.arsc");

        // Unsupported icon values and files.
        expectIconRefusal(simpleIconApk(dir, "color.apk",
                TestResValue.color(0xFF112233), entries()),
                iconOptions(), "plain color", "color icon value");
        expectIconRefusal(simpleIconApk(dir, "complex.apk",
                TestResValue.complexBag(), entries()),
                iconOptions(), "complex", "complex icon entry");
        expectIconRefusal(simpleIconApk(dir, "nine.apk",
                TestResValue.file("res/drawable/ic_launcher.9.png"),
                entries("res/drawable/ic_launcher.9.png",
                        pngFixture("old"))),
                iconOptions(), "nine-patch", ".9.png icon");
        expectIconRefusal(simpleIconApk(dir, "nine-named.apk",
                TestResValue.file("res/drawable/ic_launcher.png"),
                entries("res/drawable/ic_launcher.png",
                        ninePatchFixture())),
                iconOptions(), "nine-patch", "npTc nine-patch icon");
        expectIconRefusal(simpleIconApk(dir, "gif.apk",
                TestResValue.file("res/drawable/ic_launcher.gif"),
                entries("res/drawable/ic_launcher.gif",
                        "GIF89a".getBytes(UTF8))),
                iconOptions(), "unsupported format", "GIF icon");
        expectIconRefusal(simpleIconApk(dir, "vector.apk",
                TestResValue.file("res/drawable/ic_launcher.xml"),
                entries("res/drawable/ic_launcher.xml",
                        buildDrawableXml("vector"))),
                iconOptions(), "vector", "vector icon");
        expectIconRefusal(simpleIconApk(dir, "plain-xml.apk",
                TestResValue.file(
                        "res/mipmap-anydpi-v26/ic_launcher.xml"),
                entries("res/mipmap-anydpi-v26/ic_launcher.xml",
                        "<adaptive-icon/>".getBytes(UTF8))),
                iconOptions(), "not compiled binary XML",
                "plain-text adaptive XML");
        expectIconRefusal(simpleIconApk(dir, "alias-cycle.apk",
                TestResValue.ref(0x7F030000), entries()),
                iconOptions(), "not defined",
                "alias to undefined drawable");

        // True alias cycle: drawable entry 0 references itself.
        byte[] cycleArsc = buildIconArsc("com.example.app", true, 0,
                false,
                new TestTypeChunk(2, 1).put(0,
                        TestResValue.ref(0x7F030000)),
                new TestTypeChunk(3, 1).put(0,
                        TestResValue.ref(0x7F030000)));
        File cycle = new File(dir, "cycle.apk");
        writeIconApk(cycle, buildIconManifest(0x7F020000, -1, -1),
                cycleArsc, entries(), null);
        expectIconRefusal(cycle, iconOptions(), "cycle",
                "alias cycle");

        // Adaptive layer refusals.
        expectIconRefusal(adaptiveIconApk(dir, "fg-vector.apk",
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.png"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.xml")),
                entries("res/drawable/bg.png", pngFixture("old"),
                        "res/drawable/fg.xml",
                        buildDrawableXml("vector"))),
                iconOptions(), "vector", "vector foreground");
        expectIconRefusal(adaptiveIconApk(dir, "fg-layerlist.apk",
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.png"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.xml")),
                entries("res/drawable/bg.png", pngFixture("old"),
                        "res/drawable/fg.xml",
                        buildDrawableXml("layer-list"))),
                iconOptions(), "layer-list", "layer-list foreground");
        expectIconRefusal(adaptiveIconApk(dir, "bg-vector.apk",
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.xml"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png")),
                entries("res/drawable/bg.xml",
                        buildDrawableXml("vector"),
                        "res/drawable/fg.png", pngFixture("old"))),
                iconOptions(), "vector", "vector background");
        expectIconRefusal(adaptiveIconApk(dir, "fg-color.apk",
                layerRef("background", 0x7F030000),
                layerColor("foreground", 0xFF445566), null,
                new TestTypeChunk(3, 1)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.png")),
                entries("res/drawable/bg.png", pngFixture("old"))),
                iconOptions(), "plain color", "color foreground");
        expectIconRefusal(adaptiveIconApk(dir, "fg-missing.apk",
                layerRef("background", 0x7F030000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.png"))
                        .put(1, TestResValue.file(
                                "res/drawable/fg_gone.png")),
                entries("res/drawable/bg.png", pngFixture("old"))),
                iconOptions(), "missing from",
                "foreground file missing");
        expectIconRefusal(adaptiveIconApk(dir, "no-fg.apk",
                layerRef("background", 0x7F030000), null, null,
                new TestTypeChunk(3, 1)
                        .put(0, TestResValue.file(
                                "res/drawable/bg.png")),
                entries("res/drawable/bg.png", pngFixture("old"))),
                iconOptions(), "missing its background or foreground",
                "adaptive icon without foreground");

        // Missing format/variant supply.
        File webpLegacy = simpleIconApk(dir, "webp.apk",
                TestResValue.file("res/mipmap-mdpi/ic_launcher.webp"),
                entries("res/mipmap-mdpi/ic_launcher.webp",
                        webpFixture("old")));
        CloneOptions noWebp = iconOptions();
        noWebp.customIconWebp = null;
        expectIconRefusal(webpLegacy, noWebp, "WebP variant",
                "WebP icon without WebP image");
        File jpegLegacy = simpleIconApk(dir, "jpeg.apk",
                TestResValue.file("res/mipmap-mdpi/ic_launcher.jpg"),
                entries("res/mipmap-mdpi/ic_launcher.jpg",
                        jpegFixture("old")));
        CloneOptions noJpeg = iconOptions();
        noJpeg.customIconJpeg = null;
        expectIconRefusal(jpegLegacy, noJpeg, "JPEG variant",
                "JPEG icon without JPEG image");

        File pngForeground = adaptiveIconApk(dir, "fg-png.apk",
                layerColor("background", 0xFF000000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(1, TestResValue.file(
                                "res/drawable/fg.png")),
                entries("res/drawable/fg.png", pngFixture("old")));
        CloneOptions noPadded = iconOptions();
        noPadded.customIconPngPadded = null;
        expectIconRefusal(pngForeground, noPadded, "padded",
                "PNG foreground without padded variant");

        File webpForeground = adaptiveIconApk(dir, "fg-webp.apk",
                layerColor("background", 0xFF000000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(1, TestResValue.file(
                                "res/drawable/fg.webp")),
                entries("res/drawable/fg.webp", webpFixture("old")));
        CloneOptions noPaddedWebp = iconOptions();
        noPaddedWebp.customIconWebpPadded = null;
        expectIconRefusal(webpForeground, noPaddedWebp, "padded",
                "WebP foreground without padded variant");

        File jpegForeground = adaptiveIconApk(dir, "fg-jpeg.apk",
                layerColor("background", 0xFF000000),
                layerRef("foreground", 0x7F030001), null,
                new TestTypeChunk(3, 2)
                        .put(1, TestResValue.file(
                                "res/drawable/fg.jpg")),
                entries("res/drawable/fg.jpg", jpegFixture("old")));
        expectIconRefusal(jpegForeground, iconOptions(),
                "transparency", "JPEG adaptive foreground");

        // Same file needed full-bleed (legacy) and padded
        // (foreground): one replacement cannot satisfy both.
        byte[] conflictXml = buildAdaptiveXml(
                layerColor("background", 0xFF000000),
                layerRef("foreground", 0x7F030001), null);
        byte[] conflictArsc = buildIconArsc("com.example.app", true,
                0, false,
                new TestTypeChunk(2, 1).density(160)
                        .put(0, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher.png")),
                new TestTypeChunk(2, 1)
                        .put(0, TestResValue.file(
                                "res/mipmap-anydpi-v26/ic_launcher.xml")),
                new TestTypeChunk(3, 2)
                        .put(1, TestResValue.file(
                                "res/mipmap-mdpi/ic_launcher.png")));
        File conflict = new File(dir, "conflict.apk");
        writeIconApk(conflict, buildIconManifest(0x7F020000, -1, -1),
                conflictArsc, entries(
                        "res/mipmap-mdpi/ic_launcher.png",
                        pngFixture("old-shared"),
                        "res/mipmap-anydpi-v26/ic_launcher.xml",
                        conflictXml),
                null);
        expectIconRefusal(conflict, iconOptions(), "both as",
                "full/padded file conflict");
    }

    /**
     * Real release APKs, when present: CloneForge itself (adaptive
     * PNG layers in five densities) and ChatForge (legacy PNG).
     * Package names are renamed same-length via suggestClone.
     */
    private static void testRealCustomIconIfPresent() throws Exception {
        String home = System.getenv("HOME");
        if (home == null || home.length() == 0) {
            home = System.getProperty("user.home");
        }
        File dir = new File(WORK, "custom-icon-real");
        check(dir.mkdirs(), "real icon dir");
        File fullFile = new File(home,
                "workspace/cloneforge/icon-512.png");
        File paddedFile = new File(home,
                "workspace/cloneforge/icon-maskable-512.png");
        byte[] full = fullFile.isFile() ? readAll(fullFile)
                : pngFixture("real-full");
        byte[] padded = paddedFile.isFile() ? readAll(paddedFile)
                : pngFixture("real-padded");
        check(!Arrays.equals(full, padded),
                "real full/padded fixtures differ");

        File cloneForge = new File(home, "workspace/cloneforge/release/"
                + "CloneForge-1.0.2-android.apk");
        if (cloneForge.isFile()) {
            ApkInfo before = ApkTransformer.inspect(cloneForge);
            CloneOptions options = new CloneOptions();
            options.clonePackage = PackageNames.suggestClone(
                    before.packageName, 0);
            check(options.clonePackage.length()
                    == before.packageName.length(),
                    "real clone package same length");
            options.label = "CloneForge Icon Clone";
            options.customIconPng = full;
            options.customIconPngPadded = padded;
            File output = new File(dir, "CloneForge-icon-clone.apk");
            ApkInfo after = ApkTransformer.transform(cloneForge,
                    output, options, null);
            checkEq(options.clonePackage, after.packageName,
                    "real CloneForge icon clone package");
            checkEq("CloneForge Icon Clone", after.label,
                    "real CloneForge icon clone label");
            int replaced = 0;
            ZipFile zip = new ZipFile(cloneForge);
            try {
                java.util.Enumeration<? extends ZipEntry> enumeration =
                        zip.entries();
                while (enumeration.hasMoreElements()) {
                    String name = enumeration.nextElement().getName();
                    if (name.indexOf("_foreground.png") >= 0
                            || name.indexOf("_monochrome.png") >= 0) {
                        checkEntryBytes(output, name, padded,
                                "real adaptive layer padded");
                        replaced++;
                    } else if (name.endsWith("/ic_launcher.png")
                            || name.endsWith("/ic_launcher_round.png")
                            || name.endsWith(
                                    "/ic_launcher_background.png")) {
                        checkEntryBytes(output, name, full,
                                "real legacy/background full");
                        replaced++;
                    }
                }
            } finally {
                zip.close();
            }
            check(replaced >= 20,
                    "real CloneForge icon entries replaced: "
                            + replaced);
            checkEntryBytes(output, "assets/icon-512.png",
                    readZipEntry(cloneForge, "assets/icon-512.png"),
                    "real non-icon asset unchanged");
            System.out.println("Real CloneForge custom icon: "
                    + replaced + " entries replaced");
        } else {
            System.out.println("Real CloneForge APK not present, "
                    + "skipping custom icon test: " + cloneForge);
        }

        File chatForge = new File(home, "workspace/chatforge/release/"
                + "ChatForge-1.1.0-android.apk");
        if (chatForge.isFile()) {
            ApkInfo before = ApkTransformer.inspect(chatForge);
            CloneOptions options = new CloneOptions();
            options.clonePackage = PackageNames.suggestClone(
                    before.packageName, 0);
            options.label = "ChatForge Icon Clone";
            options.customIconPng = full;
            options.customIconPngPadded = padded;
            File output = new File(dir, "ChatForge-icon-clone.apk");
            ApkInfo after = ApkTransformer.transform(chatForge, output,
                    options, null);
            checkEq(options.clonePackage, after.packageName,
                    "real ChatForge icon clone package");
            checkEntryBytes(output,
                    "res/mipmap-xxxhdpi-v4/ic_launcher.png", full,
                    "real ChatForge legacy icon replaced");
            System.out.println("Real ChatForge custom icon replaced");
        } else {
            System.out.println("Real ChatForge APK not present, "
                    + "skipping custom icon test: " + chatForge);
        }
    }

    private static File writeManifestOnlyApk(File dir, String name,
                                             byte[] manifest)
            throws IOException {
        File file = new File(dir, name);
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(file));
        try {
            putDeflated(zip, "AndroidManifest.xml", manifest);
        } finally {
            zip.close();
        }
        return file;
    }

    private static String expectInspectSetFails(List<File> inputs,
                                                String message) {
        try {
            ApkTransformer.inspectSet(inputs);
        } catch (IOException e) {
            check(true, message);
            return e.getMessage() == null ? "" : e.getMessage();
        }
        check(false, message);
        return "";
    }

    private static String expectExtractFails(File bundle, File outputDir,
                                             String message) {
        try {
            ApkTransformer.extractBundle(bundle, outputDir);
        } catch (IOException e) {
            check(true, message);
            return e.getMessage() == null ? "" : e.getMessage();
        }
        check(false, message);
        return "";
    }

    // ------------------------------------------------------------------
    // Certificate and signer errors
    // ------------------------------------------------------------------

    private static void testCertificateAndSignerErrors() throws Exception {
        KeyPair pair = rsaKeyPair();
        Date now = new Date();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "A.R.J CloneForge", 42L,
                new Date(now.getTime() - 1000L),
                new Date(now.getTime() + 86400000L));
        cert.verify(pair.getPublic());
        check(true, "certificate self-signature verifies");
        check(cert.getSubjectX500Principal().getName()
                .indexOf("CN=A.R.J CloneForge") >= 0,
                "certificate CN: "
                        + cert.getSubjectX500Principal().getName());
        check(cert.getBasicConstraints() == -1,
                "certificate is not a CA");
        boolean[] keyUsage = cert.getKeyUsage();
        check(keyUsage != null && keyUsage[0] && !keyUsage[5],
                "keyUsage digitalSignature only");
        cert.checkValidity(now);
        check(true, "certificate valid now");

        boolean threw = false;
        try {
            CertificateBuilder.createSelfSigned(pair, "X", 0L, now,
                    new Date(now.getTime() + 1000L));
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, "serial zero rejected");

        File garbage = new File(WORK, "garbage.apk");
        FileOutputStream out = new FileOutputStream(garbage);
        out.write("not a zip at all".getBytes(UTF8));
        out.close();
        threw = false;
        try {
            ApkSignerV2.sign(garbage, new File(WORK, "garbage-signed.apk"),
                    pair.getPrivate(), cert);
        } catch (IOException e) {
            threw = true;
        }
        check(threw, "signing garbage rejected");

        // Mismatched key/certificate pair is rejected.
        KeyPair other = rsaKeyPair();
        threw = false;
        try {
            ApkSignerV2.sign(new File(WORK, "synthetic.apk"),
                    new File(WORK, "mismatch.apk"), other.getPrivate(),
                    cert);
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, "mismatched key rejected");
    }

    private static void testTransformErrors() throws Exception {
        File input = new File(WORK, "synthetic.apk");
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xy"; // wrong length
        checkTransformFails(input, options, "wrong length clone rejected");

        options.clonePackage = "com.example.app"; // identical
        checkTransformFails(input, options, "identical clone rejected");

        options.clonePackage = "com.example.xyz";
        options.badgeText = "this badge is far too long";
        checkTransformFails(input, options, "overlong badge rejected");
        options.badgeText = null;

        options.originalPackage = "com.other.appx";
        checkTransformFails(input, options,
                "mismatched original package rejected");
        options.originalPackage = null;

        options.label = "x";
        for (int i = 0; i < 140; i++) {
            options.label += "x";
        }
        checkTransformFails(input, options, "overlong label rejected");
    }

    private static void checkTransformFails(File input,
                                            CloneOptions options,
                                            String message) {
        boolean threw = false;
        try {
            ApkTransformer.transform(input,
                    new File(WORK, "should-not-exist.apk"), options, null);
        } catch (IOException e) {
            threw = true;
        }
        check(threw, message);
    }

    private static void testMiniMaxRegressions() throws Exception {
        // H1: UI limits (label 80 + space + badge 24 = 105) must fit core.
        File input = new File(WORK, "synthetic.apk");
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        StringBuilder label = new StringBuilder();
        for (int i = 0; i < 80; i++) label.append('L');
        StringBuilder badge = new StringBuilder();
        for (int i = 0; i < 24; i++) badge.append('B');
        options.label = label.toString() + " " + badge.toString();
        options.badgeText = badge.toString();
        File out = new File(WORK, "h1-limits.apk");
        ApkInfo info = ApkTransformer.transform(input, out, options, null);
        checkEq(options.label, info.label, "H1 max UI label+badge accepted");

        // H3: dex padding beyond fileSize must not enter checksums.
        byte[] dex = buildDex(new String[] {"com.example.app"});
        byte[] padded = Arrays.copyOf(dex, dex.length + 37);
        for (int i = dex.length; i < padded.length; i++) padded[i] = 0x5A;
        int changed = DexPatcher.patch(padded, "com.example.app",
                "com.example.xyz");
        check(changed == 1, "H3 padded dex patched");
        verifyDexChecksums(padded);
        check(padded[padded.length - 1] == 0x5A, "H3 padding preserved");

        // H8: verifier accepts a good signed clone and rejects tampering.
        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge Verify", 4001L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 365L * 86400000L));
        File signed = new File(WORK, "h8-signed.apk");
        ApkSignerV2.sign(out, signed, pair.getPrivate(), cert);
        ApkVerifier.verifySigned(signed, cert, "com.example.xyz");
        check(true, "H8 verifier accepts signed clone");
        byte[] bytes = readAll(signed);
        bytes[200] ^= 0x01;
        File tampered = new File(WORK, "h8-tampered.apk");
        writeAll(tampered, bytes);
        boolean rejected = false;
        try {
            ApkVerifier.verifySigned(tampered, cert, "com.example.xyz");
        } catch (Exception expected) {
            rejected = true;
        }
        check(rejected, "H8 verifier rejects tampered APK");
    }


    // N1/N3/N4: nonstandard dex names, streaming dex verify, guidance.
    private static void testNRegressions() throws Exception {
        File input = new File(WORK, "synthetic.apk");
        // N1: classesExtra.dex garbage must not fail transform/verify.
        File extra = new File(WORK, "n1-extra.apk");
        copyApkWith(input, extra, "classesExtra.dex",
                "not a dex".getBytes(UTF8), null);
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        File extraOut = new File(WORK, "n1-extra-clone.apk");
        ApkTransformer.transform(extra, extraOut, options, null);
        check(true, "N1 classesExtra.dex does not fail clone");
        checkEq("not a dex", new String(
                readZipEntry(extraOut, "classesExtra.dex"), UTF8),
                "N1 nonstandard dex copied untouched");

        // N4: pre-invalid dex checksum fails with user guidance.
        // No patchable package string, and the header signature is
        // already invalid: patching changes nothing, so verification
        // must fail closed with guidance (N4).
        byte[] dex = buildDex(new String[] {"hello"});
        dex[20] ^= 0x01;
        File bad = new File(WORK, "n4-bad.apk");
        copyApkWith(input, bad, null, null, dex);
        String message = null;
        try {
            ApkTransformer.transform(bad,
                    new File(WORK, "n4-bad-clone.apk"), options, null);
        } catch (Exception e) {
            message = String.valueOf(e.getMessage());
        }
        check(message != null && message.contains("checksum is invalid")
                && message.contains("official source"),
                "N4 invalid dex checksum gives guidance: " + message);

        // N3: a dex larger than the stream buffer verifies streaming.
        byte[] big = buildDex(new String[] {"com.example.app"});
        byte[] bigPadded = Arrays.copyOf(big, 3 * 1024 * 1024);
        // fileSize stays at the original dex length; padding beyond it
        // is outside the checksums, exactly as in H3.
        File bigApk = new File(WORK, "n3-big.apk");
        copyApkWith(input, bigApk, null, null, bigPadded);
        ApkVerifier.verifyUnsigned(bigApk, "com.example.app");
        check(true, "N3 multi-MB dex verifies streaming");
    }

    private static void copyApkWith(File input, File output,
                                    String extraName, byte[] extraData,
                                    byte[] replacementDex) throws Exception {
        ZipFile zip = new ZipFile(input);
        ZipOutputStream out = new ZipOutputStream(
                new FileOutputStream(output));
        try {
            java.util.Enumeration<? extends ZipEntry> entries =
                    zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                byte[] data = readZipEntry(input, entry.getName());
                if (replacementDex != null
                        && "classes.dex".equals(entry.getName())) {
                    data = replacementDex;
                }
                putDeflated(out, entry.getName(), data);
            }
            if (extraName != null) {
                putDeflated(out, extraName, extraData);
            }
        } finally {
            out.close();
            zip.close();
        }
    }


    private static void writeAll(File file, byte[] data) throws IOException {
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(data);
        } finally {
            out.close();
        }
    }

    // ------------------------------------------------------------------
    // Medium core fixes: ZIP caps, no double hashing, verifier pass
    // ------------------------------------------------------------------

    private static void testMediumCoreFixes() throws Exception {
        File input = new File(WORK, "synthetic.apk");

        // Hash-free internal inspection still reads manifest facts.
        ApkInfo noHash = ApkTransformer.inspect(input, false);
        check(noHash.sha256 == null, "hash-free inspect has no digest");
        checkEq("com.example.app", noHash.packageName,
                "hash-free inspect package");

        // Verifier manifest check runs from the captured bytes.
        File unsigned = new File(WORK, "synthetic-clone-unsigned.apk");
        ApkVerifier.verifyUnsigned(unsigned, "com.example.xyz");
        check(true, "verifier accepts correct package");
        boolean threw = false;
        try {
            ApkVerifier.verifyUnsigned(unsigned, "com.example.app");
        } catch (Exception expected) {
            threw = true;
        }
        check(threw, "verifier rejects wrong package");

        // Duplicate ZIP entries are rejected at inspect time, not
        // after a full clone attempt.
        File dup = new File(WORK, "duplicate.apk");
        writeStoredZip(dup, new String[] {
            "AndroidManifest.xml", "assets/a.txt", "assets/a.txt"},
                new byte[][] {buildManifest(true, false),
                        "one".getBytes(UTF8), "two".getBytes(UTF8)});
        threw = false;
        try {
            ApkTransformer.inspect(dup);
        } catch (IOException expected) {
            threw = true;
        }
        check(threw, "duplicate entry rejected by inspect");

        // Overlong entry names are rejected.
        StringBuilder longName = new StringBuilder("assets/");
        for (int i = 0; i < 1100; i++) longName.append('a');
        longName.append(".txt");
        File longNamed = new File(WORK, "long-name.apk");
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(longNamed));
        try {
            putDeflated(zip, "AndroidManifest.xml",
                    buildManifest(true, false));
            putDeflated(zip, longName.toString(), "x".getBytes(UTF8));
        } finally {
            zip.close();
        }
        threw = false;
        try {
            ApkTransformer.inspect(longNamed);
        } catch (IOException expected) {
            threw = true;
        }
        check(threw, "overlong entry name rejected by inspect");

        // Entry-count cap (non-zip64 writer limit).
        File many = new File(WORK, "many-entries.apk");
        zip = new ZipOutputStream(new FileOutputStream(many));
        try {
            putDeflated(zip, "AndroidManifest.xml",
                    buildManifest(true, false));
            for (int i = 0; i < ApkTransformer.MAX_ENTRIES; i++) {
                zip.putNextEntry(new ZipEntry("e" + i));
                zip.closeEntry();
            }
        } finally {
            zip.close();
        }
        threw = false;
        try {
            ApkTransformer.inspect(many);
        } catch (IOException expected) {
            threw = true;
        }
        check(threw, "entry-count cap enforced by inspect");

        // A declared uncompressed size past the safety budget fails
        // in the transform pre-scan, before output is produced.
        byte[] patched = readAll(input);
        patchCentralUncompressedSize(patched, "assets/data.txt",
                2200000000L);
        File bomb = new File(WORK, "declared-bomb.apk");
        writeAll(bomb, patched);
        CloneOptions options = new CloneOptions();
        options.clonePackage = "com.example.xyz";
        File bombOut = new File(WORK, "declared-bomb-clone.apk");
        threw = false;
        try {
            ApkTransformer.transform(bomb, bombOut, options, null);
        } catch (IOException expected) {
            threw = true;
        }
        check(threw, "declared oversize entry rejected by transform");
        check(!bombOut.exists(), "no output for rejected transform");
    }

    /** Minimal stored-only zip writer (allows duplicate names). */
    private static void writeStoredZip(File file, String[] names,
                                       byte[][] datas) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        long[] offsets = new long[names.length];
        long[] crcs = new long[names.length];
        for (int i = 0; i < names.length; i++) {
            byte[] name = names[i].getBytes(UTF8);
            CRC32 crc = new CRC32();
            crc.update(datas[i]);
            crcs[i] = crc.getValue();
            offsets[i] = out.size();
            writeLe32(out, 0x04034B50);
            writeLe16(out, 10);
            writeLe16(out, 0x0800);
            writeLe16(out, ZipEntry.STORED);
            writeLe16(out, 0);
            writeLe16(out, 0x21);
            writeLe32(out, (int) crcs[i]);
            writeLe32(out, datas[i].length);
            writeLe32(out, datas[i].length);
            writeLe16(out, name.length);
            writeLe16(out, 0);
            out.write(name);
            out.write(datas[i]);
        }
        long cdStart = out.size();
        for (int i = 0; i < names.length; i++) {
            byte[] name = names[i].getBytes(UTF8);
            writeLe32(out, 0x02014B50);
            writeLe16(out, 0x0314);
            writeLe16(out, 10);
            writeLe16(out, 0x0800);
            writeLe16(out, ZipEntry.STORED);
            writeLe16(out, 0);
            writeLe16(out, 0x21);
            writeLe32(out, (int) crcs[i]);
            writeLe32(out, datas[i].length);
            writeLe32(out, datas[i].length);
            writeLe16(out, name.length);
            writeLe16(out, 0);
            writeLe16(out, 0);
            writeLe16(out, 0);
            writeLe16(out, 0);
            writeLe32(out, 0);
            writeLe32(out, (int) offsets[i]);
            out.write(name);
        }
        long cdSize = out.size() - cdStart;
        writeLe32(out, 0x06054B50);
        writeLe16(out, 0);
        writeLe16(out, 0);
        writeLe16(out, names.length);
        writeLe16(out, names.length);
        writeLe32(out, (int) cdSize);
        writeLe32(out, (int) cdStart);
        writeLe16(out, 0);
        writeAll(file, out.toByteArray());
    }

    private static void writeLe16(ByteArrayOutputStream out, int v) {
        out.write(v & 0xFF);
        out.write((v >>> 8) & 0xFF);
    }

    private static void writeLe32(ByteArrayOutputStream out, int v) {
        writeLe16(out, v);
        writeLe16(out, v >>> 16);
    }

    private static void patchCentralUncompressedSize(byte[] zip,
                                                     String name,
                                                     long size)
            throws IOException {
        byte[] nameBytes = name.getBytes(UTF8);
        for (int i = 0; i + 46 <= zip.length; i++) {
            if (Le.u32(zip, i) != 0x02014B50) continue;
            int nameLen = Le.u16(zip, i + 28);
            if (nameLen != nameBytes.length) continue;
            boolean matches = true;
            for (int j = 0; j < nameLen; j++) {
                if (zip[i + 46 + j] != nameBytes[j]) matches = false;
            }
            if (matches) {
                Le.put32(zip, i + 24, (int) size);
                return;
            }
        }
        throw new AssertionError("Central record not found for " + name);
    }

    /** Raw compressed payload bytes of one entry, via its local header. */
    private static byte[] compressedPayload(File apk, String name)
            throws IOException {
        long compressedSize;
        ZipFile zip = new ZipFile(apk);
        try {
            ZipEntry entry = zip.getEntry(name);
            check(entry != null, "payload entry present: " + name);
            compressedSize = entry.getCompressedSize();
        } finally {
            zip.close();
        }
        byte[] bytes = readAll(apk);
        byte[] nameBytes = name.getBytes(UTF8);
        for (int i = 0; i + 30 <= bytes.length; i++) {
            if (Le.u32(bytes, i) != 0x04034B50) continue;
            int nameLen = Le.u16(bytes, i + 26);
            int extraLen = Le.u16(bytes, i + 28);
            if (nameLen != nameBytes.length
                    || i + 30 + nameLen > bytes.length) {
                continue;
            }
            boolean matches = true;
            for (int j = 0; j < nameLen; j++) {
                if (bytes[i + 30 + j] != nameBytes[j]) matches = false;
            }
            if (matches) {
                int data = i + 30 + nameLen + extraLen;
                return Arrays.copyOfRange(bytes, data,
                        data + (int) compressedSize);
            }
        }
        throw new AssertionError("Local header not found for " + name);
    }

    // ------------------------------------------------------------------
    // Real APK
    // ------------------------------------------------------------------

    private static File testRealApkIfPresent() throws Exception {
        String home = System.getenv("HOME");
        if (home == null || home.length() == 0) {
            home = System.getProperty("user.home");
        }
        File real = new File(home,
                "workspace/chatforge/release/ChatForge-1.1.0-android.apk");
        if (!real.isFile()) {
            System.out.println("Real APK not present, skipping: " + real);
            return null;
        }
        ApkInfo before = ApkTransformer.inspect(real);
        System.out.println("Real APK: " + before.packageName + " "
                + before.versionName + " entries=" + before.entryCount
                + " permissions=" + before.permissions);
        CloneOptions options = new CloneOptions();
        options.clonePackage = PackageNames.suggestClone(
                before.packageName, 0);
        options.label = "ChatForge Clone";
        options.harden = true;
        options.removePermissions.add("android.permission.INTERNET");
        File unsigned = new File(WORK, "ChatForge-clone-unsigned.apk");
        ApkInfo after = ApkTransformer.transform(real, unsigned, options,
                null);
        checkEq(options.clonePackage, after.packageName,
                "real clone package");
        checkEq("ChatForge Clone", after.label, "real clone label");
        check(!after.permissions.contains("android.permission.INTERNET"),
                "real clone INTERNET removed");
        check(after.entryCount < before.entryCount,
                "real clone signature entries stripped");
        byte[] manifest = readZipEntry(unsigned, "AndroidManifest.xml");
        AxmlEditor editor = new AxmlEditor(manifest);
        checkEq(Boolean.FALSE, editor.elementAttrBoolean("application",
                "usesCleartextTraffic"), "real clone cleartext off");
        checkEq(Boolean.TRUE, editor.elementAttrBoolean("application",
                "extractNativeLibs"), "real clone extractNativeLibs on");
        checkEq(before.packageName + ".MainActivity",
                editor.elementAttrString("activity", "name"),
                "C1 real clone relative activity expanded");

        KeyPair pair = rsaKeyPair();
        X509Certificate cert = CertificateBuilder.createSelfSigned(pair,
                "CloneForge", 2001L,
                new Date(System.currentTimeMillis() - 86400000L),
                new Date(System.currentTimeMillis() + 3650L * 86400000L));
        File signed = new File(WORK, "ChatForge-clone-signed.apk");
        ApkSignerV2.sign(unsigned, signed, pair.getPrivate(), cert);
        checkSigningBlock(signed);
        System.out.println("Real clone: " + after.packageName + " -> "
                + signed.getPath() + " (" + signed.length() + " bytes)");
        return signed;
    }

    // ------------------------------------------------------------------
    // Assertions and small helpers
    // ------------------------------------------------------------------

    private static void check(boolean condition, String message) {
        assertions++;
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    private static void checkEq(Object expected, Object actual,
                                String message) {
        assertions++;
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAILED: " + message + " expected=<"
                    + expected + "> actual=<" + actual + ">");
        }
    }

    private static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static void deleteRecursively(File file) {
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (int i = 0; i < children.length; i++) {
                    deleteRecursively(children[i]);
                }
            }
        }
        file.delete();
    }

    private static byte[] readAll(File file) throws IOException {
        InputStream in = new FileInputStream(file);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static byte[] readZipEntry(File apk, String name)
            throws IOException {
        ZipFile zip = new ZipFile(apk);
        try {
            ZipEntry entry = zip.getEntry(name);
            if (entry == null) {
                throw new AssertionError("Missing entry " + name);
            }
            InputStream in = zip.getInputStream(entry);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[65536];
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    out.write(buffer, 0, read);
                }
                return out.toByteArray();
            } finally {
                in.close();
            }
        } finally {
            zip.close();
        }
    }

    private static void checkZipEntryMethod(File apk, String name,
                                            int method) throws IOException {
        ZipFile zip = new ZipFile(apk);
        try {
            ZipEntry entry = zip.getEntry(name);
            check(entry != null && entry.getMethod() == method,
                    name + " method is " + method);
        } finally {
            zip.close();
        }
    }

    private static void checkStoredAlignment(File apk, String name,
                                             int alignment)
            throws IOException {
        byte[] bytes = readAll(apk);
        byte[] nameBytes = name.getBytes(UTF8);
        for (int i = 0; i + 30 <= bytes.length; i++) {
            if (Le.u32(bytes, i) != 0x04034B50) {
                continue;
            }
            int nameLen = Le.u16(bytes, i + 26);
            int extraLen = Le.u16(bytes, i + 28);
            if (nameLen != nameBytes.length
                    || i + 30 + nameLen > bytes.length) {
                continue;
            }
            boolean matches = true;
            for (int j = 0; j < nameLen; j++) {
                if (bytes[i + 30 + j] != nameBytes[j]) {
                    matches = false;
                    break;
                }
            }
            if (matches) {
                int dataOffset = i + 30 + nameLen + extraLen;
                check(dataOffset % alignment == 0,
                        name + " data aligned to " + alignment
                                + " (offset " + dataOffset + ")");
                return;
            }
        }
        throw new AssertionError("Local header not found for " + name);
    }

    private static void checkSigningBlock(File apk) throws IOException {
        byte[] bytes = readAll(apk);
        check(bytes.length > 22, "signed apk size");
        int eocd = bytes.length - 22;
        check(Le.u32(bytes, eocd) == 0x06054B50, "EOCD signature");
        long cdOffset = Le.u32(bytes, eocd + 16) & 0xFFFFFFFFL;
        long cdSize = Le.u32(bytes, eocd + 12) & 0xFFFFFFFFL;
        check(cdOffset + cdSize == eocd, "CD ends at EOCD");
        String magic = new String(bytes, (int) cdOffset - 16, 16, UTF8);
        checkEq("APK Sig Block 42", magic, "signing block magic");
        long blockSize = Le.u64(bytes, (int) cdOffset - 24);
        long blockStart = cdOffset - (blockSize + 8);
        check(blockStart > 0, "signing block start positive");
        check(Le.u64(bytes, (int) blockStart) == blockSize,
                "signing block size fields match");
        long pairLength = Le.u64(bytes, (int) blockStart + 8);
        int pairId = Le.u32(bytes, (int) blockStart + 16);
        check(pairId == 0x7109871A, "v2 pair id");
        check(blockStart + 8 + 8 + pairLength == cdOffset - 24,
                "pair fills the block");
    }

    private static void verifyDexChecksums(byte[] dex) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        int fileSize = Le.u32(dex, 32);
        sha1.update(dex, 32, fileSize - 32);
        byte[] expected = sha1.digest();
        byte[] actual = Arrays.copyOfRange(dex, 12, 32);
        check(Arrays.equals(expected, actual), "dex SHA-1 signature");
        Adler32 adler = new Adler32();
        adler.update(dex, 12, fileSize - 12);
        check((int) adler.getValue() == Le.u32(dex, 8),
                "dex Adler-32 checksum");
    }

    private static boolean containsAscii(byte[] haystack, String needle) {
        byte[] bytes = needle.getBytes(UTF8);
        return indexOf(haystack, bytes) >= 0;
    }

    private static boolean containsUtf16(byte[] haystack, String needle) {
        byte[] bytes = new byte[needle.length() * 2];
        for (int i = 0; i < needle.length(); i++) {
            bytes[i * 2] = (byte) needle.charAt(i);
            bytes[i * 2 + 1] = (byte) (needle.charAt(i) >>> 8);
        }
        return indexOf(haystack, bytes) >= 0;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /** Decodes the pool and resource map of a manifest for assertions. */
    private static Map<String, Integer> resourceMapByName(byte[] axml)
            throws IOException {
        List<String> pool = null;
        int[] map = null;
        int off = 8;
        while (off + 8 <= axml.length) {
            int type = Le.u16(axml, off);
            int size = Le.u32(axml, off + 4);
            if (size < 8 || off + size > axml.length) {
                break;
            }
            if (type == 0x0001) {
                pool = decodePool(axml, off);
            } else if (type == 0x0180) {
                int count = (size - 8) / 4;
                map = new int[count];
                for (int i = 0; i < count; i++) {
                    map[i] = Le.u32(axml, off + 8 + i * 4);
                }
            }
            off += size;
        }
        Map<String, Integer> result = new HashMap<String, Integer>();
        if (pool != null && map != null) {
            for (int i = 0; i < Math.min(pool.size(), map.length); i++) {
                if (map[i] != 0 && !result.containsKey(pool.get(i))) {
                    result.put(pool.get(i), Integer.valueOf(map[i]));
                }
            }
        }
        return result;
    }

    private static List<String> decodePool(byte[] axml, int off)
            throws IOException {
        int headerSize = Le.u16(axml, off + 2);
        int stringCount = Le.u32(axml, off + 8);
        int flags = Le.u32(axml, off + 16);
        int stringsStart = Le.u32(axml, off + 20);
        boolean utf8 = (flags & 0x100) != 0;
        List<String> result = new ArrayList<String>();
        for (int i = 0; i < stringCount; i++) {
            int pos = off + stringsStart
                    + Le.u32(axml, off + headerSize + i * 4);
            if (utf8) {
                int[] p = new int[] {pos};
                readUtf8Len(axml, p);
                int byteLen = readUtf8Len(axml, p);
                result.add(new String(axml, p[0], byteLen, UTF8));
            } else {
                int len = Le.u16(axml, pos);
                int start = pos + 2;
                if ((len & 0x8000) != 0) {
                    len = ((len & 0x7FFF) << 16) | Le.u16(axml, pos + 2);
                    start = pos + 4;
                }
                char[] chars = new char[len];
                for (int j = 0; j < len; j++) {
                    chars[j] = (char) Le.u16(axml, start + j * 2);
                }
                result.add(new String(chars));
            }
        }
        return result;
    }

    private static int readUtf8Len(byte[] b, int[] p) {
        int b0 = b[p[0]++] & 0xFF;
        if ((b0 & 0x80) != 0) {
            return ((b0 & 0x7F) << 8) | (b[p[0]++] & 0xFF);
        }
        return b0;
    }

    // ------------------------------------------------------------------
    // Synthetic file builders
    // ------------------------------------------------------------------

    private static void writeApk(File file, byte[] manifest, byte[] dex,
                                 byte[] arsc) throws Exception {
        ZipOutputStream zip = new ZipOutputStream(new FileOutputStream(file));
        try {
            putDeflated(zip, "AndroidManifest.xml", manifest);
            putStored(zip, "resources.arsc", arsc);
            putDeflated(zip, "classes.dex", dex);
            putDeflated(zip, "assets/data.txt",
                    "hello asset".getBytes(UTF8));
            byte[] so = new byte[64];
            so[0] = 0x7F;
            so[1] = 'E';
            so[2] = 'L';
            so[3] = 'F';
            putStored(zip, "lib/arm64-v8a/libx.so", so);
            putDeflated(zip, "META-INF/MANIFEST.MF",
                    "Manifest-Version: 1.0\n".getBytes(UTF8));
            putDeflated(zip, "META-INF/CERT.SF",
                    "Signature-Version: 1.0\n".getBytes(UTF8));
            putDeflated(zip, "META-INF/CERT.RSA", new byte[] {1, 2, 3});
            putDeflated(zip, "res/layout/main.xml",
                    "<LinearLayout/>".getBytes(UTF8));
            putDeflated(zip, "classes2.dex", buildDex(new String[] {
                "com.example.app.sync.provider"
            }));
            TestElement sync = new TestElement("sync-adapter")
                    .attr(true, "contentAuthority",
                            "com.example.app.sync.provider")
                    .attr(true, "accountType", "com.example.app.account");
            putDeflated(zip, "res/xml/sync.xml", buildAxml(sync, true));
        } finally {
            zip.close();
        }
    }

    private static void putDeflated(ZipOutputStream zip, String name,
                                    byte[] data) throws IOException {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(data);
        zip.closeEntry();
    }

    private static void putStored(ZipOutputStream zip, String name,
                                  byte[] data) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(data.length);
        CRC32 crc = new CRC32();
        crc.update(data);
        entry.setCrc(crc.getValue());
        zip.putNextEntry(entry);
        zip.write(data);
        zip.closeEntry();
    }

    // --- Binary XML builder ---

    private static final class TestAttr {
        final boolean androidNs;
        final String name;
        final int type; // 3 string, 0x10 int, 0x12 bool
        final Object value;

        TestAttr(boolean androidNs, String name, int type, Object value) {
            this.androidNs = androidNs;
            this.name = name;
            this.type = type;
            this.value = value;
        }
    }

    private static final class TestElement {
        final String name;
        final List<TestAttr> attrs = new ArrayList<TestAttr>();
        final List<TestElement> children = new ArrayList<TestElement>();

        TestElement(String name) {
            this.name = name;
        }

        TestElement attr(boolean androidNs, String name, Object value) {
            int type = value instanceof Boolean ? 0x12
                    : value instanceof Integer ? 0x10 : 0x03;
            attrs.add(new TestAttr(androidNs, name, type, value));
            return this;
        }

        /** Resource-reference attribute, e.g. android:icon=@0x7f020000. */
        TestElement attrRef(String name, int resourceId) {
            attrs.add(new TestAttr(true, name, 0x01,
                    Integer.valueOf(resourceId)));
            return this;
        }

        /** Typed attribute with an explicit Res_value type and data. */
        TestElement attrTyped(String name, int type, int data) {
            attrs.add(new TestAttr(true, name, type,
                    Integer.valueOf(data)));
            return this;
        }

        TestElement child(TestElement element) {
            children.add(element);
            return this;
        }
    }

    private static final Map<String, Integer> TEST_ATTR_IDS =
            new HashMap<String, Integer>();
    static {
        TEST_ATTR_IDS.put("label", Integer.valueOf(0x01010001));
        TEST_ATTR_IDS.put("icon", Integer.valueOf(0x01010002));
        TEST_ATTR_IDS.put("roundIcon", Integer.valueOf(0x0101052C));
        TEST_ATTR_IDS.put("drawable", Integer.valueOf(0x01010199));
        TEST_ATTR_IDS.put("src", Integer.valueOf(0x0101019C));
        TEST_ATTR_IDS.put("name", Integer.valueOf(0x01010003));
        TEST_ATTR_IDS.put("permission", Integer.valueOf(0x01010006));
        TEST_ATTR_IDS.put("readPermission", Integer.valueOf(0x01010007));
        TEST_ATTR_IDS.put("sharedUserId", Integer.valueOf(0x0101000B));
        TEST_ATTR_IDS.put("exported", Integer.valueOf(0x01010010));
        TEST_ATTR_IDS.put("authorities", Integer.valueOf(0x01010018));
        TEST_ATTR_IDS.put("allowBackup", Integer.valueOf(0x01010280));
        TEST_ATTR_IDS.put("versionCode", Integer.valueOf(0x0101021B));
        TEST_ATTR_IDS.put("versionName", Integer.valueOf(0x0101021C));
        TEST_ATTR_IDS.put("extractNativeLibs",
                Integer.valueOf(0x010104EA));
        TEST_ATTR_IDS.put("minSdkVersion", Integer.valueOf(0x0101020C));
        TEST_ATTR_IDS.put("targetSdkVersion", Integer.valueOf(0x01010270));
        TEST_ATTR_IDS.put("usesCleartextTraffic",
                Integer.valueOf(0x010104EC));
        TEST_ATTR_IDS.put("hasCode", Integer.valueOf(0x0101028C));
    }

    private static byte[] buildManifest(boolean utf8,
                                        boolean minimalApplication)
            throws IOException {
        return buildManifest(utf8, minimalApplication, false);
    }

    private static byte[] buildManifest(boolean utf8,
                                        boolean minimalApplication,
                                        boolean styled)
            throws IOException {
        TestElement application = new TestElement("application")
                .attr(true, "name", ".App")
                .attr(true, "backupAgent", ".Backup")
                .attr(true, "appComponentFactory", "Factory")
                .attr(true, "process", ".app")
                .attr(true, "taskAffinity", ".affinity");
        if (!minimalApplication) {
            application.attr(true, "label", "Original App")
                    .attr(true, "allowBackup", Boolean.TRUE)
                    .attr(true, "usesCleartextTraffic", Boolean.TRUE)
                    .attr(true, "extractNativeLibs", Boolean.FALSE);
        }
        application.child(new TestElement("activity")
                .attr(true, "name", ".MainActivity")
                .attr(true, "parentActivityName", ".Parent")
                .attr(true, "process", ":remote")
                .attr(true, "taskAffinity", ".affinity")
                .attr(true, "exported", Boolean.TRUE));
        application.child(new TestElement("service")
                .attr(true, "name", "SyncService")
                .attr(true, "exported", Boolean.FALSE));
        application.child(new TestElement("receiver")
                .attr(true, "name", ".BootReceiver")
                .attr(true, "exported", Boolean.FALSE));
        application.child(new TestElement("activity-alias")
                .attr(true, "name", ".Alias")
                .attr(true, "targetActivity", ".MainActivity")
                .attr(true, "exported", Boolean.TRUE));
        application.child(new TestElement("provider")
                .attr(true, "name", "com.example.app.MyProvider")
                .attr(true, "authorities",
                        "com.example.app.provider;other.authority")
                .attr(true, "readPermission",
                        "com.example.app.permission.SEND")
                .attr(true, "exported", Boolean.FALSE));

        TestElement manifest = new TestElement("manifest")
                .attr(false, "package", "com.example.app")
                .attr(true, "versionCode", Integer.valueOf(42))
                .attr(true, "versionName", "1.2")
                .attr(true, "sharedUserId", "com.example.app.shared");
        manifest.child(new TestElement("uses-sdk")
                .attr(true, "minSdkVersion", Integer.valueOf(24))
                .attr(true, "targetSdkVersion", Integer.valueOf(35)));
        manifest.child(new TestElement("uses-permission")
                .attr(true, "name", "android.permission.INTERNET"));
        manifest.child(new TestElement("uses-permission")
                .attr(true, "name", "android.permission.CAMERA"));
        manifest.child(new TestElement("uses-permission")
                .attr(true, "name", "com.example.app.permission.SEND"));
        manifest.child(new TestElement("permission")
                .attr(true, "name", "com.example.app.permission.SEND"));
        manifest.child(application);
        manifest.child(new TestElement("instrumentation")
                .attr(true, "name", ".Runner")
                .attr(true, "targetPackage", "com.example.app"));
        return buildAxml(manifest, utf8, styled);
    }

    private static byte[] buildSplitManifest() throws IOException {
        return buildSplitManifest("com.example.app", "config.en", 42,
                "Split", null, new String[0]);
    }

    private static byte[] buildSplitManifest(String packageName,
                                             String splitName,
                                             int versionCode,
                                             String label,
                                             Boolean hasCode,
                                             String[] permissions)
            throws IOException {
        TestElement manifest = new TestElement("manifest")
                .attr(false, "package", packageName)
                .attr(false, "split", splitName)
                .attr(true, "versionCode", Integer.valueOf(versionCode));
        for (int i = 0; i < permissions.length; i++) {
            manifest.child(new TestElement("uses-permission")
                    .attr(true, "name", permissions[i]));
        }
        TestElement application = new TestElement("application");
        if (label != null) {
            application.attr(true, "label", label);
        }
        if (hasCode != null) {
            application.attr(true, "hasCode", hasCode);
        }
        manifest.child(application);
        return buildAxml(manifest, true);
    }

    private static byte[] buildAxml(TestElement root, boolean utf8)
            throws IOException {
        return buildAxml(root, utf8, false);
    }

    private static byte[] buildAxml(TestElement root, boolean utf8,
                                    boolean styled) throws IOException {
        // Intern every string first so pool indices are stable.
        List<String> pool = new ArrayList<String>();
        Map<String, Integer> index = new HashMap<String, Integer>();
        intern(pool, index, "android");
        intern(pool, index, AxmlEditor.ANDROID_NS);
        if (styled) {
            intern(pool, index, "b");
        }
        internElement(root, pool, index);

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        int styledIndex = styled && index.containsKey("Original App")
                ? index.get("Original App").intValue() : -1;
        int spanName = styled ? index.get("b").intValue() : -1;
        body.write(buildPoolChunk(pool, utf8, styledIndex, spanName));
        body.write(buildResourceMapChunk(pool));
        // Start namespace.
        ByteArrayOutputStream ns = new ByteArrayOutputStream();
        writeChunkHeader(ns, 0x0100, 16, 24);
        write32(ns, 1); // line
        write32(ns, -1); // comment
        write32(ns, index.get("android").intValue());
        write32(ns, index.get(AxmlEditor.ANDROID_NS).intValue());
        body.write(ns.toByteArray());
        writeElement(body, root, index);
        // End namespace.
        ByteArrayOutputStream endNs = new ByteArrayOutputStream();
        writeChunkHeader(endNs, 0x0101, 16, 24);
        write32(endNs, 1);
        write32(endNs, -1);
        write32(endNs, index.get("android").intValue());
        write32(endNs, index.get(AxmlEditor.ANDROID_NS).intValue());
        body.write(endNs.toByteArray());

        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeChunkHeader(out, 0x0003, 8, 8 + bodyBytes.length);
        out.write(bodyBytes);
        return out.toByteArray();
    }

    private static void internElement(TestElement element,
                                      List<String> pool,
                                      Map<String, Integer> index) {
        intern(pool, index, element.name);
        for (int i = 0; i < element.attrs.size(); i++) {
            TestAttr attr = element.attrs.get(i);
            intern(pool, index, attr.name);
            if (attr.type == 0x03) {
                intern(pool, index, (String) attr.value);
            }
        }
        for (int i = 0; i < element.children.size(); i++) {
            internElement(element.children.get(i), pool, index);
        }
    }

    private static int intern(List<String> pool,
                              Map<String, Integer> index, String value) {
        Integer existing = index.get(value);
        if (existing != null) {
            return existing.intValue();
        }
        int id = pool.size();
        pool.add(value);
        index.put(value, Integer.valueOf(id));
        return id;
    }

    private static byte[] buildPoolChunk(List<String> pool, boolean utf8,
                                         Map<String, Integer> index)
            throws IOException {
        return buildPoolChunk(pool, utf8, -1, -1);
    }

    private static byte[] buildPoolChunk(List<String> pool, boolean utf8,
                                         int styledIndex, int spanName)
            throws IOException {
        ByteArrayOutputStream stringData = new ByteArrayOutputStream();
        int[] offsets = new int[pool.size()];
        for (int i = 0; i < pool.size(); i++) {
            offsets[i] = stringData.size();
            stringData.write(encodePoolString(pool.get(i), utf8));
        }
        byte[] data = stringData.toByteArray();
        int headerSize = 28;
        boolean styled = styledIndex >= 0;
        int styleCount = styled ? pool.size() : 0;
        int stringsStart = headerSize + (pool.size() + styleCount) * 4;
        int stylesStart = styled
                ? align4(stringsStart + data.length) : 0;
        int total = styled ? stylesStart + 24
                : align4(stringsStart + data.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeChunkHeader(out, 0x0001, headerSize, total);
        write32(out, pool.size());
        write32(out, styleCount);
        write32(out, utf8 ? 0x100 : 0);
        write32(out, stringsStart);
        write32(out, stylesStart);
        for (int i = 0; i < offsets.length; i++) {
            write32(out, offsets[i]);
        }
        for (int i = 0; i < styleCount; i++) {
            write32(out, i == styledIndex ? 0 : -1);
        }
        out.write(data);
        while (out.size() < (styled ? stylesStart : total)) {
            out.write(0);
        }
        if (styled) {
            write32(out, spanName);
            write32(out, 0); // first char
            write32(out, 7); // last char
            write32(out, -1); // span terminator
            write32(out, 0);
            write32(out, 0);
        }
        return out.toByteArray();
    }

    private static byte[] encodePoolString(String value, boolean utf8)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (utf8) {
            byte[] bytes = value.getBytes(UTF8);
            writeUtf8Len(out, value.length());
            writeUtf8Len(out, bytes.length);
            out.write(bytes);
            out.write(0);
        } else {
            write16(out, value.length());
            for (int i = 0; i < value.length(); i++) {
                write16(out, value.charAt(i));
            }
            write16(out, 0);
        }
        return out.toByteArray();
    }

    private static void writeUtf8Len(ByteArrayOutputStream out, int len) {
        if (len >= 0x80) {
            out.write(((len >>> 8) & 0x7F) | 0x80);
            out.write(len & 0xFF);
        } else {
            out.write(len);
        }
    }

    private static byte[] buildResourceMapChunk(List<String> pool)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeChunkHeader(out, 0x0180, 8, 8 + pool.size() * 4);
        for (int i = 0; i < pool.size(); i++) {
            Integer id = TEST_ATTR_IDS.get(pool.get(i));
            write32(out, id == null ? 0 : id.intValue());
        }
        return out.toByteArray();
    }

    private static void writeElement(ByteArrayOutputStream out,
                                     TestElement element,
                                     Map<String, Integer> index)
            throws IOException {
        int attrCount = element.attrs.size();
        int chunkSize = 36 + attrCount * 20;
        ByteArrayOutputStream chunk = new ByteArrayOutputStream();
        writeChunkHeader(chunk, 0x0102, 16, chunkSize);
        write32(chunk, 1); // line
        write32(chunk, -1); // comment
        write32(chunk, -1); // namespace
        write32(chunk, index.get(element.name).intValue());
        write16(chunk, 20); // attribute start
        write16(chunk, 20); // attribute size
        write16(chunk, attrCount);
        write16(chunk, 0); // id index
        write16(chunk, 0); // class index
        write16(chunk, 0); // style index
        for (int i = 0; i < attrCount; i++) {
            TestAttr attr = element.attrs.get(i);
            write32(chunk, attr.androidNs
                    ? index.get(AxmlEditor.ANDROID_NS).intValue() : -1);
            write32(chunk, index.get(attr.name).intValue());
            if (attr.type == 0x03) {
                int valueIndex = index.get((String) attr.value).intValue();
                write32(chunk, valueIndex);
                write16(chunk, 8);
                chunk.write(0);
                chunk.write(0x03);
                write32(chunk, valueIndex);
            } else if (attr.type == 0x12) {
                write32(chunk, -1);
                write16(chunk, 8);
                chunk.write(0);
                chunk.write(0x12);
                write32(chunk, ((Boolean) attr.value).booleanValue()
                        ? -1 : 0);
            } else {
                // Integer, reference, color and other typed values.
                write32(chunk, -1);
                write16(chunk, 8);
                chunk.write(0);
                chunk.write(attr.type);
                write32(chunk, ((Integer) attr.value).intValue());
            }
        }
        out.write(chunk.toByteArray());
        for (int i = 0; i < element.children.size(); i++) {
            writeElement(out, element.children.get(i), index);
        }
        ByteArrayOutputStream end = new ByteArrayOutputStream();
        writeChunkHeader(end, 0x0103, 16, 24);
        write32(end, 1);
        write32(end, -1);
        write32(end, -1);
        write32(end, index.get(element.name).intValue());
        out.write(end.toByteArray());
    }

    // --- Dex builder ---

    private static byte[] buildDex(String[] strings) throws Exception {
        int headerSize = 112;
        int idsOff = headerSize;
        int dataOff = idsOff + strings.length * 4;
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int[] offsets = new int[strings.length];
        for (int i = 0; i < strings.length; i++) {
            offsets[i] = dataOff + data.size();
            writeUleb128(data, strings[i].length());
            data.write(strings[i].getBytes(UTF8));
            data.write(0);
        }
        byte[] dataBytes = data.toByteArray();
        byte[] dex = new byte[dataOff + dataBytes.length];
        dex[0] = 'd';
        dex[1] = 'e';
        dex[2] = 'x';
        dex[3] = '\n';
        dex[4] = '0';
        dex[5] = '3';
        dex[6] = '5';
        dex[7] = 0;
        Le.put32(dex, 32, dex.length);
        Le.put32(dex, 36, headerSize);
        Le.put32(dex, 40, 0x12345678);
        Le.put32(dex, 56, strings.length);
        Le.put32(dex, 60, idsOff);
        for (int i = 0; i < strings.length; i++) {
            Le.put32(dex, idsOff + i * 4, offsets[i]);
        }
        System.arraycopy(dataBytes, 0, dex, dataOff, dataBytes.length);
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(dex, 32, dex.length - 32);
        System.arraycopy(sha1.digest(), 0, dex, 12, 20);
        Adler32 adler = new Adler32();
        adler.update(dex, 12, dex.length - 12);
        Le.put32(dex, 8, (int) adler.getValue());
        return dex;
    }

    private static void writeUleb128(ByteArrayOutputStream out, int value) {
        int remaining = value;
        do {
            int b = remaining & 0x7F;
            remaining >>>= 7;
            if (remaining != 0) {
                b |= 0x80;
            }
            out.write(b);
        } while (remaining != 0);
    }

    // --- Arsc builder ---

    private static byte[] buildArsc(String packageName) throws IOException {
        List<String> pool = new ArrayList<String>();
        pool.add(packageName + ".provider");
        pool.add(packageName + ".MainActivity");
        pool.add("app_name");
        Map<String, Integer> index = new HashMap<String, Integer>();
        for (int i = 0; i < pool.size(); i++) {
            index.put(pool.get(i), Integer.valueOf(i));
        }
        byte[] poolChunk = buildPoolChunk(pool, true, index);

        int packageHeader = 288;
        int packageSize = packageHeader + poolChunk.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeChunkHeader(out, 0x0002, 12, 12 + packageSize);
        write32(out, 1); // package count
        // Package chunk.
        ByteArrayOutputStream pkg = new ByteArrayOutputStream();
        writeChunkHeader(pkg, 0x0200, packageHeader, packageSize);
        write32(pkg, 0x7F); // package id
        for (int i = 0; i < 128; i++) {
            write16(pkg, i < packageName.length()
                    ? packageName.charAt(i) : 0);
        }
        write32(pkg, packageHeader); // type strings offset
        write32(pkg, 0); // last public type
        write32(pkg, 0); // key strings offset
        write32(pkg, 0); // last public key
        write32(pkg, 0); // type id offset
        while (pkg.size() < packageHeader) {
            pkg.write(0);
        }
        pkg.write(poolChunk);
        out.write(pkg.toByteArray());
        return out.toByteArray();
    }

    // --- Custom icon fixture builders ---

    private static Map<String, byte[]> entries(Object... pairs) {
        Map<String, byte[]> map = new LinkedHashMap<String, byte[]>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            map.put((String) pairs[i], (byte[]) pairs[i + 1]);
        }
        return map;
    }

    private static java.util.Set<String> storedSet(String... names) {
        java.util.Set<String> set = new java.util.HashSet<String>();
        for (int i = 0; i < names.length; i++) {
            set.add(names[i]);
        }
        return set;
    }

    private static void writeIconApk(File file, byte[] manifest,
                                     byte[] arsc,
                                     Map<String, byte[]> entries,
                                     java.util.Set<String> storedNames)
            throws Exception {
        ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(file));
        try {
            putDeflated(zip, "AndroidManifest.xml", manifest);
            if (arsc != null) {
                putStored(zip, "resources.arsc", arsc);
            }
            putDeflated(zip, "classes.dex",
                    buildDex(new String[] {"com.example.app"}));
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                if (storedNames != null
                        && storedNames.contains(e.getKey())) {
                    putStored(zip, e.getKey(), e.getValue());
                } else {
                    putDeflated(zip, e.getKey(), e.getValue());
                }
            }
        } finally {
            zip.close();
        }
    }

    /** Manifest with optional icon/roundIcon/activity icon refs. */
    private static byte[] buildIconManifest(int iconId, int roundId,
                                            int activityIconId)
            throws IOException {
        TestElement application = new TestElement("application")
                .attr(true, "label", "Original App");
        if (iconId >= 0) {
            application.attrRef("icon", iconId);
        }
        if (roundId >= 0) {
            application.attrRef("roundIcon", roundId);
        }
        TestElement activity = new TestElement("activity")
                .attr(true, "name", ".MainActivity")
                .attr(true, "exported", Boolean.TRUE);
        if (activityIconId >= 0) {
            activity.attrRef("icon", activityIconId);
        }
        application.child(activity);
        TestElement alias = new TestElement("activity-alias")
                .attr(true, "name", ".Alias")
                .attr(true, "targetActivity", ".MainActivity")
                .attr(true, "exported", Boolean.TRUE);
        if (roundId >= 0) {
            alias.attrRef("icon", roundId);
        }
        application.child(alias);
        TestElement manifest = new TestElement("manifest")
                .attr(false, "package", "com.example.app")
                .attr(true, "versionCode", Integer.valueOf(42))
                .attr(true, "versionName", "1.2");
        manifest.child(new TestElement("uses-permission")
                .attr(true, "name", "android.permission.INTERNET"));
        manifest.child(application);
        return buildAxml(manifest, true);
    }

    private static TestElement layerRef(String name, int resourceId) {
        return new TestElement(name).attrRef("drawable", resourceId);
    }

    private static TestElement layerColor(String name, int argb) {
        return new TestElement(name).attrTyped("drawable", 0x1C, argb);
    }

    private static byte[] buildAdaptiveXml(TestElement background,
                                           TestElement foreground,
                                           TestElement monochrome)
            throws IOException {
        TestElement root = new TestElement("adaptive-icon");
        if (background != null) {
            root.child(background);
        }
        if (foreground != null) {
            root.child(foreground);
        }
        if (monochrome != null) {
            root.child(monochrome);
        }
        return buildAxml(root, true);
    }

    private static byte[] buildDrawableXml(String rootName)
            throws IOException {
        return buildAxml(new TestElement(rootName), true);
    }

    // Image fixtures: structurally valid containers (the core checks
    // magic/structure, never decodes), each with a distinct tag.

    private static byte[] pngFixture(String tag) throws IOException {
        return pngFixture(512, 512, tag);
    }

    private static byte[] pngFixture(int width, int height, String tag)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A,
                0x1A, 0x0A});
        ByteArrayOutputStream ihdr = new ByteArrayOutputStream();
        writeBe32(ihdr, width);
        writeBe32(ihdr, height);
        ihdr.write(8); // bit depth
        ihdr.write(6); // RGBA
        ihdr.write(0);
        ihdr.write(0);
        ihdr.write(0);
        writePngChunk(out, "IHDR", ihdr.toByteArray());
        writePngChunk(out, "IDAT", tag.getBytes(UTF8));
        writePngChunk(out, "IEND", new byte[0]);
        return out.toByteArray();
    }

    private static byte[] ninePatchFixture() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A,
                0x1A, 0x0A});
        ByteArrayOutputStream ihdr = new ByteArrayOutputStream();
        writeBe32(ihdr, 512);
        writeBe32(ihdr, 512);
        ihdr.write(8);
        ihdr.write(6);
        ihdr.write(0);
        ihdr.write(0);
        ihdr.write(0);
        writePngChunk(out, "IHDR", ihdr.toByteArray());
        writePngChunk(out, "npTc", new byte[84]);
        writePngChunk(out, "IDAT", "nine".getBytes(UTF8));
        writePngChunk(out, "IEND", new byte[0]);
        return out.toByteArray();
    }

    private static void writePngChunk(ByteArrayOutputStream out,
                                      String type, byte[] data)
            throws IOException {
        writeBe32(out, data.length);
        byte[] typeBytes = type.getBytes(UTF8);
        out.write(typeBytes);
        out.write(data);
        CRC32 crc = new CRC32();
        crc.update(typeBytes);
        crc.update(data);
        writeBe32(out, (int) crc.getValue());
    }

    private static void writeBe32(ByteArrayOutputStream out, int value) {
        out.write((value >>> 24) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static byte[] webpFixture(String tag) throws IOException {
        byte[] payload = tag.getBytes(UTF8);
        int chunkSize = payload.length;
        int padded = chunkSize + (chunkSize & 1);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write("RIFF".getBytes(UTF8));
        write32(out, 4 + 8 + padded);
        out.write("WEBP".getBytes(UTF8));
        out.write("VP8L".getBytes(UTF8));
        write32(out, chunkSize);
        out.write(payload);
        if ((chunkSize & 1) != 0) {
            out.write(0);
        }
        return out.toByteArray();
    }

    private static byte[] jpegFixture(String tag) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xFF);
        out.write(0xD8); // SOI
        out.write(0xFF);
        out.write(0xE0); // APP0
        out.write(0);
        out.write(16);
        out.write("JFIF\0".getBytes(UTF8));
        out.write(new byte[9]);
        out.write(0xFF);
        out.write(0xC0); // SOF0
        out.write(0);
        out.write(17);
        out.write(8); // precision
        out.write(512 >>> 8);
        out.write(512 & 0xFF); // height
        out.write(512 >>> 8);
        out.write(512 & 0xFF); // width
        out.write(3); // components
        out.write(new byte[9]);
        out.write(0xFF);
        out.write(0xDA); // SOS
        out.write(0);
        out.write(12);
        out.write(new byte[10]);
        out.write(tag.getBytes(UTF8));
        out.write(0xFF);
        out.write(0xD9); // EOI
        return out.toByteArray();
    }

    // --- ResTable builder with real type entries ---

    private static final class TestResValue {
        int type;
        int data;
        String string;
        boolean complex;
        boolean compact;

        static TestResValue file(String path) {
            TestResValue value = new TestResValue();
            value.type = 0x03;
            value.string = path;
            return value;
        }

        static TestResValue ref(int resourceId) {
            TestResValue value = new TestResValue();
            value.type = 0x01;
            value.data = resourceId;
            return value;
        }

        static TestResValue color(int argb) {
            TestResValue value = new TestResValue();
            value.type = 0x1C;
            value.data = argb;
            return value;
        }

        static TestResValue complexBag() {
            TestResValue value = new TestResValue();
            value.complex = true;
            return value;
        }

        TestResValue compact() {
            compact = true;
            return this;
        }
    }

    private static final class TestTypeChunk {
        final int typeId;
        final int entryCount;
        int flags;
        int density;
        final Map<Integer, TestResValue> entries =
                new LinkedHashMap<Integer, TestResValue>();

        TestTypeChunk(int typeId, int entryCount) {
            this.typeId = typeId;
            this.entryCount = entryCount;
        }

        TestTypeChunk put(int index, TestResValue value) {
            entries.put(Integer.valueOf(index), value);
            return this;
        }

        TestTypeChunk sparse() {
            flags |= 0x01;
            return this;
        }

        TestTypeChunk offset16() {
            flags |= 0x02;
            return this;
        }

        TestTypeChunk density(int value) {
            density = value;
            return this;
        }
    }

    /**
     * Proper ResTable: global string pool (file paths), one package
     * (id 0x7F) with type/key string pools, a type spec per type, and
     * the given type chunks (one config each). Optionally a second
     * library package and a non-zero typeIdOffset.
     */
    private static byte[] buildIconArsc(String packageName,
                                        boolean utf8Pool,
                                        int typeIdOffset,
                                        boolean extraPackage,
                                        TestTypeChunk... chunks)
            throws IOException {
        List<String> pool = new ArrayList<String>();
        Map<String, Integer> poolIndex = new HashMap<String, Integer>();
        intern(pool, poolIndex, packageName + ".provider");
        for (int i = 0; i < chunks.length; i++) {
            for (TestResValue value : chunks[i].entries.values()) {
                if (value.string != null) {
                    intern(pool, poolIndex, value.string);
                }
            }
        }
        if (extraPackage) {
            intern(pool, poolIndex, "res/mipmap-mdpi/lib_icon.png");
        }
        byte[] globalPool = buildPoolChunk(pool, utf8Pool, poolIndex);
        byte[] mainPackage = buildPackageChunk(0x7F, packageName,
                typeIdOffset, chunks, poolIndex);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(globalPool);
        body.write(mainPackage);
        int packageCount = 1;
        if (extraPackage) {
            TestTypeChunk libChunk = new TestTypeChunk(2, 1)
                    .put(0, TestResValue.file(
                            "res/mipmap-mdpi/lib_icon.png"));
            body.write(buildPackageChunk(0x02, "com.example.lib", 0,
                    new TestTypeChunk[] {libChunk}, poolIndex));
            packageCount = 2;
        }
        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeChunkHeader(out, 0x0002, 12, 12 + bodyBytes.length);
        write32(out, packageCount);
        out.write(bodyBytes);
        return out.toByteArray();
    }

    private static byte[] buildPackageChunk(int packageId,
                                            String packageName,
                                            int typeIdOffset,
                                            TestTypeChunk[] chunks,
                                            Map<String, Integer> poolIndex)
            throws IOException {
        List<String> typeNames = Arrays.asList("mipmap", "drawable",
                "color", "string", "style");
        byte[] typePool = buildPoolChunk(typeNames, true,
                new HashMap<String, Integer>());
        List<String> keyNames = new ArrayList<String>();
        for (int i = 0; i < 64; i++) {
            keyNames.add("entry" + i);
        }
        byte[] keyPool = buildPoolChunk(keyNames, true,
                new HashMap<String, Integer>());

        ByteArrayOutputStream sub = new ByteArrayOutputStream();
        sub.write(typePool);
        sub.write(keyPool);
        // One type spec per distinct type.
        Map<Integer, Integer> specCounts =
                new LinkedHashMap<Integer, Integer>();
        for (int i = 0; i < chunks.length; i++) {
            int count = chunks[i].entryCount;
            for (Integer index : chunks[i].entries.keySet()) {
                count = Math.max(count, index.intValue() + 1);
            }
            Integer existing = specCounts.get(
                    Integer.valueOf(chunks[i].typeId));
            specCounts.put(Integer.valueOf(chunks[i].typeId),
                    Integer.valueOf(existing == null ? count
                            : Math.max(existing.intValue(), count)));
        }
        for (Map.Entry<Integer, Integer> spec : specCounts.entrySet()) {
            int count = spec.getValue().intValue();
            writeChunkHeader(sub, 0x0202, 16, 16 + count * 4);
            sub.write(spec.getKey().intValue() - typeIdOffset);
            sub.write(0);
            write16(sub, 0);
            write32(sub, count);
            for (int i = 0; i < count; i++) {
                write32(sub, 0);
            }
        }
        for (int i = 0; i < chunks.length; i++) {
            sub.write(buildTypeChunk(chunks[i], typeIdOffset, poolIndex));
        }
        byte[] subBytes = sub.toByteArray();

        int headerSize = 288;
        ByteArrayOutputStream pkg = new ByteArrayOutputStream();
        writeChunkHeader(pkg, 0x0200, headerSize,
                headerSize + subBytes.length);
        write32(pkg, packageId);
        for (int i = 0; i < 128; i++) {
            write16(pkg, i < packageName.length()
                    ? packageName.charAt(i) : 0);
        }
        write32(pkg, headerSize); // type strings offset
        write32(pkg, 0); // last public type
        write32(pkg, headerSize + typePool.length); // key strings
        write32(pkg, 0); // last public key
        write32(pkg, typeIdOffset);
        while (pkg.size() < headerSize) {
            pkg.write(0);
        }
        pkg.write(subBytes);
        return pkg.toByteArray();
    }

    private static byte[] buildTypeChunk(TestTypeChunk chunk,
                                         int typeIdOffset,
                                         Map<String, Integer> poolIndex)
            throws IOException {
        // Entry data first, so offsets are known.
        List<Integer> indices =
                new ArrayList<Integer>(chunk.entries.keySet());
        java.util.Collections.sort(indices);
        ByteArrayOutputStream entryData = new ByteArrayOutputStream();
        Map<Integer, Integer> offsets = new HashMap<Integer, Integer>();
        for (int i = 0; i < indices.size(); i++) {
            int index = indices.get(i).intValue();
            while ((entryData.size() & 3) != 0) {
                entryData.write(0);
            }
            offsets.put(Integer.valueOf(index),
                    Integer.valueOf(entryData.size()));
            entryData.write(buildResEntry(index,
                    chunk.entries.get(Integer.valueOf(index)),
                    poolIndex));
        }
        byte[] entryBytes = entryData.toByteArray();

        boolean sparse = (chunk.flags & 0x01) != 0;
        boolean offset16 = (chunk.flags & 0x02) != 0;
        int entryCountField = sparse ? indices.size()
                : chunk.entryCount;
        ByteArrayOutputStream offsetTable = new ByteArrayOutputStream();
        if (sparse) {
            for (int i = 0; i < indices.size(); i++) {
                int index = indices.get(i).intValue();
                write16(offsetTable, index);
                write16(offsetTable,
                        offsets.get(Integer.valueOf(index)).intValue()
                                / 4);
            }
        } else if (offset16) {
            for (int i = 0; i < chunk.entryCount; i++) {
                Integer offset = offsets.get(Integer.valueOf(i));
                write16(offsetTable, offset == null ? 0xFFFF
                        : offset.intValue() / 4);
            }
        } else {
            for (int i = 0; i < chunk.entryCount; i++) {
                Integer offset = offsets.get(Integer.valueOf(i));
                write32(offsetTable,
                        offset == null ? -1 : offset.intValue());
            }
        }
        byte[] offsetBytes = offsetTable.toByteArray();

        int configSize = 64;
        int headerSize = 20 + configSize;
        int entriesStart = align4(headerSize + offsetBytes.length);
        int chunkSize = entriesStart + entryBytes.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeChunkHeader(out, 0x0201, headerSize, chunkSize);
        out.write(chunk.typeId - typeIdOffset);
        out.write(chunk.flags);
        write16(out, 0);
        write32(out, entryCountField);
        write32(out, entriesStart);
        byte[] config = new byte[configSize];
        Le.put32(config, 0, configSize);
        Le.put16(config, 14, chunk.density);
        out.write(config);
        out.write(offsetBytes);
        while (out.size() < entriesStart) {
            out.write(0);
        }
        out.write(entryBytes);
        return out.toByteArray();
    }

    private static byte[] buildResEntry(int keyIndex, TestResValue value,
                                        Map<String, Integer> poolIndex)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int data = value.string != null
                ? poolIndex.get(value.string).intValue() : value.data;
        if (value.compact) {
            write16(out, keyIndex);
            write16(out, (value.type << 8) | 0x0008);
            write32(out, data);
        } else if (value.complex) {
            write16(out, 16); // map entry header size
            write16(out, 0x0001); // FLAG_COMPLEX
            write32(out, keyIndex);
            write32(out, 0); // parent
            write32(out, 1); // count
            write32(out, 0x01010000); // map name
            write16(out, 8);
            out.write(0);
            out.write(0x10);
            write32(out, 0);
        } else {
            write16(out, 8); // entry header size
            write16(out, 0); // flags
            write32(out, keyIndex);
            write16(out, 8); // Res_value size
            out.write(0);
            out.write(value.type);
            write32(out, data);
        }
        return out.toByteArray();
    }

    // --- Little-endian writers ---

    private static void writeChunkHeader(ByteArrayOutputStream out,
                                         int type, int headerSize,
                                         int size) {
        write16(out, type);
        write16(out, headerSize);
        write32(out, size);
    }

    private static void write16(ByteArrayOutputStream out, int value) {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
    }

    private static void write32(ByteArrayOutputStream out, int value) {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 24) & 0xFF);
    }

    private static int align4(int value) {
        return (value + 3) & ~3;
    }
}
