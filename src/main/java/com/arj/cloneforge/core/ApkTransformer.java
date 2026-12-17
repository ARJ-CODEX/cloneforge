// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Inspects APKs and produces unsigned clones with a new package identity.
 *
 * <p>The clone is a fresh zip archive: old v1 signature files are dropped
 * (the v2 signing block disappears with the rewrite), the binary manifest
 * is edited, resources.arsc and dex string tables get same-length package
 * replacements, and every other entry is copied through unchanged —
 * still-compressed, byte for byte, when the central directory checks
 * out — preserving STORED vs DEFLATED. Stored entries are
 * aligned (resources.arsc to 4 bytes, native libraries to 4096) the way
 * Android expects. Sign the result with {@link ApkSignerV2}.</p>
 *
 * <p>Split APKs are never merged (merging resource tables would corrupt
 * them). Instead {@link #transformSet} rewrites the base and every
 * split with the same clone package identity, preserving each split
 * name, so the whole set can be signed with one key and installed
 * together in a single multi-APK PackageInstaller session.
 * {@link #extractBundle} unpacks a {@code .apks} bundle into such a
 * set.</p>
 */
public final class ApkTransformer {

    private static final int MAX_MANIFEST_BYTES = 32 * 1024 * 1024;
    private static final int MAX_ARSC_BYTES = 64 * 1024 * 1024;
    private static final int MAX_DEX_BYTES = 128 * 1024 * 1024;
    private static final int MAX_RES_XML_BYTES = 16 * 1024 * 1024;
    private static final int MAX_LABEL_CHARS = 128;
    private static final int MAX_BADGE_CHARS = 24;
    // ZIP safety caps, aligned with ApkVerifier: the writer emits a
    // non-zip64 archive (0xFFFF is the zip64 entry-count sentinel), and
    // the total uncompressed budget bounds zip-bomb expansion on disk.
    static final int MAX_ENTRIES = 65534;
    static final int MAX_ENTRY_NAME_CHARS = 1024;
    static final long MAX_TOTAL_UNCOMPRESSED = 2L * 1024 * 1024 * 1024;
    // Split-set caps: one base plus at most 64 splits, and a .apks
    // bundle may hold at most that many APKs totalling 1.5 GiB. The
    // per-APK uncompressed budget above still applies to every file
    // when it is transformed.
    static final int MAX_SPLITS = 64;
    static final int MAX_BUNDLE_APKS = MAX_SPLITS + 1;
    static final int MAX_BUNDLE_ENTRIES = 10000;
    static final long MAX_BUNDLE_TOTAL_BYTES =
            3L * 512L * 1024L * 1024L; // 1.5 GiB

    private static final String[] HARDEN_PERMISSIONS = {
        "android.permission.INTERNET",
        "android.permission.QUERY_ALL_PACKAGES",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.REQUEST_DELETE_PACKAGES"
    };

    private ApkTransformer() {
    }

    // ------------------------------------------------------------------
    // Inspection
    // ------------------------------------------------------------------

    public static ApkInfo inspect(File apk) throws IOException {
        return inspect(apk, true);
    }

    /**
     * Inspection without the whole-file SHA-256 for internal callers
     * that only need manifest/entry facts; hashing a large APK again
     * on every transform/verify pass is wasted I/O and CPU. The
     * returned {@code sha256} is null when {@code computeHash} is false.
     */
    static ApkInfo inspect(File apk, boolean computeHash)
            throws IOException {
        if (apk == null || !apk.isFile()) {
            throw new IOException("APK file does not exist: " + apk);
        }
        ApkInfo info = new ApkInfo();
        info.sizeBytes = apk.length();
        if (computeHash) {
            info.sha256 = sha256Hex(apk);
        }

        ZipFile zip = new ZipFile(apk);
        try {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            ZipEntry manifestEntry = null;
            Set<String> abis = new LinkedHashSet<String>();
            Set<String> seen = new HashSet<String>();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                checkEntryName(name);
                if (info.entryNames.size() >= MAX_ENTRIES) {
                    throw new IOException("APK has more than " + MAX_ENTRIES
                            + " entries, more than CloneForge can "
                            + "rewrite safely.");
                }
                if (!seen.add(name)) {
                    throw new IOException(
                            "APK has a duplicate ZIP entry: " + name);
                }
                info.entryNames.add(name);
                if ("AndroidManifest.xml".equals(name)
                        && manifestEntry == null) {
                    manifestEntry = entry;
                }
                if (name.startsWith("lib/") && name.endsWith(".so")) {
                    String rest = name.substring(4);
                    int slash = rest.indexOf('/');
                    if (slash > 0) {
                        abis.add(rest.substring(0, slash));
                        info.hasNativeCode = true;
                    }
                }
            }
            info.entryCount = info.entryNames.size();
            info.nativeAbis.addAll(abis);
            if (manifestEntry == null) {
                throw new IOException(
                        "APK has no AndroidManifest.xml entry.");
            }
            byte[] manifestBytes = readEntry(zip, manifestEntry,
                    MAX_MANIFEST_BYTES, "AndroidManifest.xml");
            AxmlEditor editor = new AxmlEditor(manifestBytes);
            AxmlEditor.ManifestInfo manifest = editor.inspectManifest();
            info.packageName = manifest.packageName;
            info.label = manifest.label;
            info.versionName = manifest.versionName;
            info.versionCode = manifest.versionCode;
            info.permissions.addAll(manifest.permissions);
            if (manifest.splitName != null
                    && manifest.splitName.length() > 0) {
                info.splitNames.add(manifest.splitName);
            }
        } finally {
            zip.close();
        }
        return info;
    }

    // ------------------------------------------------------------------
    // Split sets: inspect, transform, and .apks bundles
    //
    // A split set is one base APK (no split name) plus its split APKs
    // (one split name each), all with the same package name and
    // versionCode. The set is cloned file by file with the same clone
    // identity and installed together; splits are never merged.
    // ------------------------------------------------------------------

    /** One validated member of a split set. */
    private static final class SetEntry {
        final File file;
        final ApkInfo info;

        SetEntry(File file, ApkInfo info) {
            this.file = file;
            this.info = info;
        }

        boolean isBase() {
            return info.splitNames.isEmpty();
        }

        String splitName() {
            return isBase() ? null : info.splitNames.get(0);
        }
    }

    /**
     * Validates a split set and returns its facts, base first, then
     * splits in input order. A single base APK is a valid set of one.
     * Anything else fails closed: no base (a lone split can never be
     * cloned on its own), more than one base, duplicate split names,
     * mismatched package names or versionCodes, or more than
     * {@link #MAX_SPLITS} splits.
     */
    public static List<ApkInfo> inspectSet(List<File> inputs)
            throws IOException {
        List<SetEntry> entries = inspectSetEntries(inputs, true);
        List<ApkInfo> infos = new ArrayList<ApkInfo>(entries.size());
        for (int i = 0; i < entries.size(); i++) {
            infos.add(entries.get(i).info);
        }
        return infos;
    }

    private static List<SetEntry> inspectSetEntries(List<File> inputs,
                                                    boolean computeHash)
            throws IOException {
        if (inputs == null || inputs.isEmpty()) {
            throw new IOException("No APK files were provided. Provide "
                    + "the base APK, plus every split APK when the app "
                    + "is installed as splits.");
        }
        if (inputs.size() > MAX_BUNDLE_APKS) {
            throw new IOException("A split set can contain at most "
                    + MAX_SPLITS + " splits plus the base APK ("
                    + MAX_BUNDLE_APKS + " files); " + inputs.size()
                    + " files were provided.");
        }
        List<SetEntry> entries = new ArrayList<SetEntry>();
        SetEntry base = null;
        int baseCount = 0;
        Set<String> splitNames = new HashSet<String>();
        for (int i = 0; i < inputs.size(); i++) {
            File file = inputs.get(i);
            if (file == null) {
                throw new IOException("APK file " + (i + 1)
                        + " of the split set is missing.");
            }
            ApkInfo info = inspect(file, computeHash);
            if (info.packageName == null
                    || info.packageName.length() == 0) {
                throw new IOException("Could not read a package name "
                        + "from " + file.getName()
                        + "; it is not a valid APK.");
            }
            if (info.splitNames.size() > 1) {
                throw new IOException(file.getName()
                        + " declares more than one split name ("
                        + joinNames(info.splitNames)
                        + "); CloneForge cannot clone it safely.");
            }
            if (info.splitNames.size() == 1
                    && (info.splitNames.get(0) == null
                        || info.splitNames.get(0).length() == 0)) {
                throw new IOException(file.getName()
                        + " declares an empty split name; CloneForge "
                        + "cannot clone it safely.");
            }
            SetEntry entry = new SetEntry(file, info);
            entries.add(entry);
            if (entry.isBase()) {
                baseCount++;
                if (base == null) {
                    base = entry;
                }
            } else if (!splitNames.add(entry.splitName())) {
                throw new IOException("Duplicate split name \""
                        + entry.splitName() + "\" in this set ("
                        + file.getName() + "). Each split name may "
                        + "appear only once; provide the base APK plus "
                        + "each split exactly once.");
            }
        }
        if (baseCount == 0) {
            if (entries.size() == 1) {
                throw new IOException("This file is a split APK (\""
                        + entries.get(0).splitName()
                        + "\") without its base APK, so it cannot be "
                        + "cloned on its own. Clone the installed app "
                        + "instead (CloneForge clones its full split "
                        + "set and installs it together), or provide "
                        + "the full .apks bundle containing the base "
                        + "APK and every split.");
            }
            throw new IOException("None of these " + entries.size()
                    + " files is the base APK; they are all splits, so "
                    + "the set cannot be cloned. Clone the installed "
                    + "app instead (CloneForge clones its full split "
                    + "set and installs it together), or provide the "
                    + "full .apks bundle containing the base APK and "
                    + "every split.");
        }
        if (baseCount > 1) {
            StringBuilder names = new StringBuilder();
            for (int i = 0; i < entries.size(); i++) {
                if (entries.get(i).isBase()) {
                    if (names.length() > 0) {
                        names.append(", ");
                    }
                    names.append(entries.get(i).file.getName());
                }
            }
            throw new IOException("This set contains " + baseCount
                    + " base APKs (" + names + "); a split set must "
                    + "contain exactly one base APK plus its splits.");
        }
        if (entries.size() - 1 > MAX_SPLITS) {
            throw new IOException("A split set can contain at most "
                    + MAX_SPLITS + " splits; this set has "
                    + (entries.size() - 1) + ".");
        }
        for (int i = 0; i < entries.size(); i++) {
            SetEntry entry = entries.get(i);
            if (entry == base) {
                continue;
            }
            if (!base.info.packageName.equals(entry.info.packageName)) {
                throw new IOException("Split \"" + entry.splitName()
                        + "\" (" + entry.file.getName() + ") has package "
                        + entry.info.packageName
                        + ", but the base APK has package "
                        + base.info.packageName + ". All files in a "
                        + "split set must belong to the same app.");
            }
            if (entry.info.versionCode != base.info.versionCode) {
                throw new IOException("Split \"" + entry.splitName()
                        + "\" (" + entry.file.getName()
                        + ") has versionCode " + entry.info.versionCode
                        + ", but the base APK has versionCode "
                        + base.info.versionCode + ". All files in a "
                        + "split set must be from the same app version.");
            }
        }
        List<SetEntry> ordered = new ArrayList<SetEntry>(entries.size());
        ordered.add(base);
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i) != base) {
                ordered.add(entries.get(i));
            }
        }
        return ordered;
    }

    /**
     * Clones a whole split set into {@code outputDir} as unsigned APKs:
     * {@code base.apk} first, then {@code split-<name>.apk} per split
     * (split name sanitized to {@code [A-Za-z0-9._-]}, collisions
     * suffixed). The label/badge applies to the base only; permission
     * removal and hardening apply to every file. A custom icon (see
     * {@link CloneOptions#customIconPng}) is planned across the whole
     * set before any output is written — icon files may live in the
     * base or in density/feature splits — and an icon structure that
     * cannot be replaced safely refuses the whole set with guidance.
     * Each output is
     * re-inspected and must carry the clone package, its exact original
     * split name, and the original versionCode, or the whole set fails
     * and partial outputs are deleted. Sign every output with the same
     * key and install them together in one session.
     */
    public static List<File> transformSet(List<File> inputs,
                                          File outputDir,
                                          CloneOptions options,
                                          ProgressListener progress)
            throws IOException {
        if (outputDir == null) {
            throw new IOException("Output directory is missing.");
        }
        if (options == null) {
            throw new IOException("Clone options are missing.");
        }
        List<SetEntry> entries = inspectSetEntries(inputs, false);
        SetEntry base = entries.get(0);
        String original = options.originalPackage;
        if (original == null || original.length() == 0) {
            original = base.info.packageName;
        }
        if (!original.equals(base.info.packageName)) {
            throw new IOException("Original package name " + original
                    + " does not match the split set package "
                    + base.info.packageName + ".");
        }
        String error = PackageNames.validateClone(original,
                options.clonePackage);
        if (error != null) {
            throw new IOException(error);
        }
        if (options.badgeText != null
                && options.badgeText.length() > MAX_BADGE_CHARS) {
            throw new IOException("Badge text must be at most "
                    + MAX_BADGE_CHARS + " characters.");
        }
        if (options.label != null
                && options.label.length() > MAX_LABEL_CHARS) {
            throw new IOException("Label must be at most "
                    + MAX_LABEL_CHARS + " characters.");
        }
        // Custom icon preflight for the whole set, before the output
        // directory is even created: a refusal here writes nothing.
        // The per-file transforms below receive their slice of the
        // plan, so a split whose manifest declares no icon (the
        // normal case) is never asked to resolve one on its own.
        List<Map<String, byte[]>> iconPlan = null;
        if (CustomIconEngine.requested(options)) {
            List<File> orderedFiles = new ArrayList<File>();
            for (int i = 0; i < entries.size(); i++) {
                orderedFiles.add(entries.get(i).file);
            }
            iconPlan = CustomIconEngine.plan(orderedFiles, options);
        }
        if (!outputDir.isDirectory() && !outputDir.mkdirs()) {
            throw new IOException("Could not create output directory "
                    + outputDir + ".");
        }
        List<File> outputs = new ArrayList<File>(entries.size());
        Set<String> usedNames = new HashSet<String>();
        usedNames.add("base.apk");
        for (int i = 0; i < entries.size(); i++) {
            SetEntry entry = entries.get(i);
            String name = entry.isBase() ? "base.apk"
                    : uniqueSplitOutputName(entry.splitName(), usedNames);
            outputs.add(new File(outputDir, name));
        }
        for (int i = 0; i < outputs.size(); i++) {
            for (int j = 0; j < entries.size(); j++) {
                if (outputs.get(i).getCanonicalFile().equals(
                        entries.get(j).file.getCanonicalFile())) {
                    throw new IOException("Output file " + outputs.get(i)
                            + " would overwrite an input APK. Choose a "
                            + "different output directory.");
                }
            }
        }
        final ProgressListener listener = progress;
        report(listener, 0, entries.size() == 1
                ? "Cloning base APK"
                : "Cloning split set: base APK plus "
                        + (entries.size() - 1) + " split(s)");
        List<File> planned = new ArrayList<File>();
        try {
            for (int i = 0; i < entries.size(); i++) {
                SetEntry entry = entries.get(i);
                File output = outputs.get(i);
                planned.add(output);
                CloneOptions perFile = new CloneOptions();
                perFile.originalPackage = original;
                perFile.clonePackage = options.clonePackage;
                perFile.harden = options.harden;
                if (options.removePermissions != null) {
                    perFile.removePermissions.addAll(
                            options.removePermissions);
                }
                if (entry.isBase()) {
                    // Label and badge belong to the base only; splits
                    // keep their declared <application> element.
                    perFile.label = options.label;
                    perFile.badgeText = options.badgeText;
                }
                final int index = i;
                final int total = entries.size();
                final String prefix = entry.isBase() ? "Base APK: "
                        : "Split \"" + entry.splitName() + "\": ";
                // perFile carries no custom-icon fields: the icon
                // was planned once for the whole set above and this
                // file's replacements are passed in directly.
                ApkInfo result = transformInternal(entry.file, output,
                        perFile, new ProgressListener() {
                            public void onProgress(int percent,
                                                   String message) {
                                int clamped = Math.max(0,
                                        Math.min(100, percent));
                                report(listener,
                                        (index * 100 + clamped) / total,
                                        prefix + message);
                            }
                        }, iconPlan == null ? null : iconPlan.get(index));
                verifySetOutput(entry, result, options.clonePackage);
            }
        } catch (IOException e) {
            deleteQuietly(planned);
            throw e;
        } catch (RuntimeException e) {
            deleteQuietly(planned);
            throw e;
        }
        report(listener, 100, entries.size() == 1
                ? "Clone ready to sign"
                : "Split set ready to sign and install together");
        return outputs;
    }

    private static void verifySetOutput(SetEntry entry, ApkInfo result,
                                        String clonePackage)
            throws IOException {
        String what = entry.isBase() ? "Base APK"
                : "Split \"" + entry.splitName() + "\"";
        if (result == null
                || !clonePackage.equals(result.packageName)) {
            throw new IOException(what + " clone verification failed: "
                    + "package is "
                    + (result == null ? null : result.packageName)
                    + ", expected " + clonePackage + ".");
        }
        if (entry.isBase()) {
            if (!result.splitNames.isEmpty()) {
                throw new IOException(what + " clone verification "
                        + "failed: the base APK now declares split "
                        + "name(s) " + joinNames(result.splitNames)
                        + ", but a base APK must declare none.");
            }
        } else if (result.splitNames.size() != 1
                || !entry.splitName().equals(result.splitNames.get(0))) {
            throw new IOException(what + " clone verification failed: "
                    + "the split name was not preserved exactly "
                    + "(found " + joinNames(result.splitNames) + ").");
        }
        if (result.versionCode != entry.info.versionCode) {
            throw new IOException(what + " clone verification failed: "
                    + "versionCode changed from "
                    + entry.info.versionCode + " to "
                    + result.versionCode + ".");
        }
    }

    private static String uniqueSplitOutputName(String splitName,
                                                Set<String> usedNames) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < splitName.length(); i++) {
            char c = splitName.charAt(i);
            boolean safe = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            sb.append(safe ? c : '_');
        }
        String sanitized = sb.toString();
        if (sanitized.length() > 100) {
            sanitized = sanitized.substring(0, 100);
        }
        if (sanitized.length() == 0) {
            sanitized = "split";
        }
        String candidate = "split-" + sanitized + ".apk";
        int suffix = 2;
        while (!usedNames.add(
                candidate.toLowerCase(java.util.Locale.US))) {
            candidate = "split-" + sanitized + "-" + suffix + ".apk";
            suffix++;
        }
        return candidate;
    }

    /**
     * Unpacks a {@code .apks} bundle into {@code outputDir} and returns
     * the extracted APK files, base first, splits in bundle order. Only
     * top-level {@code .apk} entries are extracted (metadata.json and
     * other entries are ignored); entry names must be plain file names
     * with no path separators or {@code ..}, duplicates are refused,
     * and the bundle is capped at {@link #MAX_BUNDLE_APKS} APKs
     * totalling 1.5 GiB. The extracted files are validated as a split
     * set before returning; partial extractions are deleted on any
     * failure.
     */
    public static List<File> extractBundle(File bundle, File outputDir)
            throws IOException {
        if (bundle == null || !bundle.isFile()) {
            throw new IOException("Bundle file does not exist: " + bundle);
        }
        if (outputDir == null) {
            throw new IOException("Output directory is missing.");
        }
        if (!outputDir.isDirectory() && !outputDir.mkdirs()) {
            throw new IOException("Could not create output directory "
                    + outputDir + ".");
        }
        ZipFile zip = new ZipFile(bundle);
        try {
            // Pre-scan every entry before writing anything, so a bad
            // bundle fails without touching the output directory.
            List<String> apkNames = new ArrayList<String>();
            Set<String> seen = new HashSet<String>();
            long totalDeclared = 0;
            int entryCount = 0;
            Enumeration<? extends ZipEntry> enumeration = zip.entries();
            while (enumeration.hasMoreElements()) {
                ZipEntry entry = enumeration.nextElement();
                if (++entryCount > MAX_BUNDLE_ENTRIES) {
                    throw new IOException("This bundle contains more "
                            + "than " + MAX_BUNDLE_ENTRIES + " entries; "
                            + "CloneForge cannot unpack it safely.");
                }
                String name = entry.getName();
                if (entry.isDirectory() || !isApkEntryName(name)) {
                    continue; // metadata.json, icons, toc, and so on
                }
                checkBundleEntryName(name);
                if (!seen.add(name)) {
                    throw new IOException("This bundle contains the APK "
                            + "entry \"" + name + "\" more than once; "
                            + "refusing to unpack it.");
                }
                if (apkNames.size() >= MAX_BUNDLE_APKS) {
                    throw new IOException("This bundle contains more "
                            + "than " + MAX_BUNDLE_APKS + " APK files "
                            + "(base plus " + MAX_SPLITS + " splits); "
                            + "refusing to unpack it.");
                }
                long size = entry.getSize();
                if (size > MAX_BUNDLE_TOTAL_BYTES) {
                    throw new IOException("Bundle entry \"" + name
                            + "\" is " + size + " bytes, larger than "
                            + "the " + MAX_BUNDLE_TOTAL_BYTES
                            + " byte (1.5 GiB) bundle safety limit.");
                }
                if (size > 0) {
                    if (size > MAX_BUNDLE_TOTAL_BYTES - totalDeclared) {
                        throw new IOException("This bundle's APK files "
                                + "total more than the "
                                + MAX_BUNDLE_TOTAL_BYTES
                                + " byte (1.5 GiB) safety limit; "
                                + "refusing to unpack it.");
                    }
                    totalDeclared += size;
                }
                apkNames.add(name);
            }
            if (apkNames.isEmpty()) {
                throw new IOException("This bundle contains no .apk "
                        + "files. Provide a full .apks bundle containing "
                        + "the base APK and every split, or clone the "
                        + "installed app instead.");
            }
            List<File> extracted = new ArrayList<File>();
            for (int i = 0; i < apkNames.size(); i++) {
                File out = new File(outputDir, apkNames.get(i));
                if (out.getCanonicalFile().equals(
                        bundle.getCanonicalFile())) {
                    throw new IOException("Extracting \""
                            + apkNames.get(i) + "\" would overwrite "
                            + "the bundle file itself. Choose a "
                            + "different output directory.");
                }
                extracted.add(out);
            }
            List<File> planned = new ArrayList<File>();
            try {
                long totalWritten = 0;
                for (int i = 0; i < apkNames.size(); i++) {
                    String name = apkNames.get(i);
                    File out = extracted.get(i);
                    planned.add(out);
                    ZipEntry entry = zip.getEntry(name);
                    InputStream in = entry == null ? null
                            : zip.getInputStream(entry);
                    if (in == null) {
                        throw new IOException(
                                "Could not read bundle entry \"" + name
                                        + "\".");
                    }
                    try {
                        OutputStream outStream =
                                new FileOutputStream(out);
                        try {
                            byte[] buffer = new byte[65536];
                            long written = 0;
                            int read;
                            while ((read = in.read(buffer)) >= 0) {
                                written += read;
                                totalWritten += read;
                                // Declared sizes were checked in the
                                // pre-scan; enforce the same caps on
                                // actual bytes in case a header lied.
                                if (written > MAX_BUNDLE_TOTAL_BYTES
                                        || totalWritten
                                                > MAX_BUNDLE_TOTAL_BYTES) {
                                    throw new IOException("This "
                                            + "bundle expands past the "
                                            + MAX_BUNDLE_TOTAL_BYTES
                                            + " byte (1.5 GiB) safety "
                                            + "limit; refusing to "
                                            + "unpack it.");
                                }
                                outStream.write(buffer, 0, read);
                            }
                        } finally {
                            outStream.close();
                        }
                    } finally {
                        in.close();
                    }
                }
                List<SetEntry> entries;
                try {
                    entries = inspectSetEntries(extracted, false);
                } catch (IOException e) {
                    throw new IOException("This .apks bundle is not a "
                            + "complete split set: " + e.getMessage(), e);
                }
                List<File> ordered = new ArrayList<File>(entries.size());
                for (int i = 0; i < entries.size(); i++) {
                    ordered.add(entries.get(i).file);
                }
                return ordered;
            } catch (IOException e) {
                deleteQuietly(planned);
                throw e;
            } catch (RuntimeException e) {
                deleteQuietly(planned);
                throw e;
            }
        } finally {
            zip.close();
        }
    }

    private static boolean isApkEntryName(String name) {
        return name != null
                && name.toLowerCase(java.util.Locale.US).endsWith(".apk");
    }

    private static void checkBundleEntryName(String name)
            throws IOException {
        // Zip-slip guard: only plain top-level file names are unpacked.
        // A path-like entry (../evil.apk, splits/base.apk, C:\evil.apk)
        // refuses the whole bundle instead of being silently skipped,
        // because a bundle shaped like that is not a flat .apks set.
        if (name == null || name.length() <= 4
                || name.indexOf('/') >= 0
                || name.indexOf('\\') >= 0
                || name.indexOf("..") >= 0) {
            throw new IOException("Bundle entry \"" + name + "\" is not "
                    + "a plain APK file name. CloneForge only unpacks "
                    + "flat .apks bundles (base.apk plus split APKs at "
                    + "the top level) and refuses entries with paths.");
        }
    }

    private static void deleteQuietly(List<File> files) {
        for (int i = 0; i < files.size(); i++) {
            File file = files.get(i);
            if (file != null && file.isFile()) {
                file.delete();
            }
        }
    }

    private static String joinNames(List<String> names) {
        if (names == null || names.isEmpty()) {
            return "none";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < names.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(names.get(i));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Transformation
    // ------------------------------------------------------------------

    /**
     * Clones one APK. When {@link CloneOptions#customIconPng} is set,
     * the custom icon is planned (and refused with guidance when the
     * icon structure cannot be replaced safely) before any output is
     * written; when it is null the original icon is kept exactly.
     * Split sets belong in {@link #transformSet}, which plans the
     * icon across the base and every split together.
     */
    public static ApkInfo transform(File input, File outputUnsigned,
                                    CloneOptions options,
                                    ProgressListener progress)
            throws IOException {
        return transformInternal(input, outputUnsigned, options,
                progress, null);
    }

    /**
     * @param iconReplacements pre-planned custom-icon replacements
     *        for this file (from a whole-set plan), or null to plan
     *        from {@code options} for this file alone
     */
    private static ApkInfo transformInternal(File input,
                                             File outputUnsigned,
                                             CloneOptions options,
                                             ProgressListener progress,
                                             Map<String, byte[]>
                                                     iconReplacements)
            throws IOException {
        if (input == null || !input.isFile()) {
            throw new IOException("Input APK does not exist: " + input);
        }
        if (outputUnsigned == null) {
            throw new IOException("Output file is missing.");
        }
        if (options == null) {
            throw new IOException("Clone options are missing.");
        }
        if (input.getCanonicalFile().equals(
                outputUnsigned.getCanonicalFile())) {
            throw new IOException(
                    "Output file must differ from the input APK.");
        }
        if (options.badgeText != null
                && options.badgeText.length() > MAX_BADGE_CHARS) {
            throw new IOException("Badge text must be at most "
                    + MAX_BADGE_CHARS + " characters.");
        }
        if (options.label != null
                && options.label.length() > MAX_LABEL_CHARS) {
            throw new IOException("Label must be at most "
                    + MAX_LABEL_CHARS + " characters.");
        }
        report(progress, 1, "Reading APK");

        // Only the source package identity is needed here; the caller
        // already hashed the input for display if it wanted the digest.
        ApkInfo source = inspect(input, false);
        String original = options.originalPackage;
        if (original == null || original.length() == 0) {
            original = source.packageName;
        }
        if (original == null) {
            throw new IOException(
                    "Could not read the package name from the manifest.");
        }
        if (source.packageName != null
                && !original.equals(source.packageName)) {
            throw new IOException("Original package name " + original
                    + " does not match the APK manifest package "
                    + source.packageName + ".");
        }
        String error = PackageNames.validateClone(original,
                options.clonePackage);
        if (error != null) {
            throw new IOException(error);
        }
        String clone = options.clonePackage;

        // Custom icon preflight, before any output is written. A
        // whole-set plan arrives as iconReplacements; a single-APK
        // clone plans here from its own manifest and resource table.
        Map<String, byte[]> replacements = iconReplacements;
        if (replacements == null
                && CustomIconEngine.requested(options)) {
            List<File> single = new ArrayList<File>();
            single.add(input);
            replacements = CustomIconEngine.plan(single, options)
                    .get(0);
        }

        Set<String> removePermissions = new HashSet<String>();
        if (options.removePermissions != null) {
            removePermissions.addAll(options.removePermissions);
        }
        if (options.harden) {
            for (int i = 0; i < HARDEN_PERMISSIONS.length; i++) {
                removePermissions.add(HARDEN_PERMISSIONS[i]);
            }
        }

        // A split input is detected here so every caller is safe: its
        // <application> element stays exactly as declared (hasCode and
        // friends) and the clone label/badge belongs to the base only.
        boolean splitInput = source.splitNames != null
                && !source.splitNames.isEmpty();
        AxmlEditor.EditSpec manifestSpec = new AxmlEditor.EditSpec();
        manifestSpec.originalPackage = original;
        manifestSpec.clonePackage = clone;
        manifestSpec.label = splitInput ? null : options.label;
        manifestSpec.removePermissions = removePermissions;
        manifestSpec.harden = options.harden;
        manifestSpec.manifestMode = true;
        manifestSpec.splitManifest = splitInput;

        AxmlEditor.EditSpec resXmlSpec = new AxmlEditor.EditSpec();
        resXmlSpec.originalPackage = original;
        resXmlSpec.clonePackage = clone;
        resXmlSpec.manifestMode = false;

        File parent = outputUnsigned.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.isDirectory()) {
            if (!parent.mkdirs()) {
                throw new IOException("Could not create output directory "
                        + parent + ".");
            }
        }
        File temp = File.createTempFile("cloneforge-", ".tmp", parent);
        boolean success = false;
        try {
            copyAndPatch(input, temp, manifestSpec, resXmlSpec, original,
                    clone, progress, replacements);
            moveIntoPlace(temp, outputUnsigned);
            success = true;
        } finally {
            if (!success && temp.exists()) {
                temp.delete();
            }
        }
        report(progress, 99, "Verifying clone");
        try {
            ApkVerifier.verifyUnsigned(outputUnsigned, clone);
            if (replacements != null && !replacements.isEmpty()) {
                verifyIconReplacements(outputUnsigned, replacements);
            }
        } catch (Exception e) {
            if (replacements != null && !replacements.isEmpty()) {
                // A clone whose custom icon did not land exactly as
                // planned must not be handed over as ready to sign.
                outputUnsigned.delete();
            }
            throw new IOException("Clone verification failed: "
                    + e.getMessage(), e);
        }
        ApkInfo result = inspect(outputUnsigned, false);
        report(progress, 100, "Clone ready to sign");
        return result;
    }

    /** Every planned icon entry must be present byte for byte. */
    private static void verifyIconReplacements(
            File output, Map<String, byte[]> replacements)
            throws IOException {
        ZipFile zip = new ZipFile(output);
        try {
            for (Map.Entry<String, byte[]> e
                    : replacements.entrySet()) {
                ZipEntry entry = zip.getEntry(e.getKey());
                if (entry == null) {
                    throw new IOException("custom icon entry "
                            + e.getKey() + " is missing from the "
                            + "clone");
                }
                byte[] actual = readEntry(zip, entry,
                        e.getValue().length, e.getKey());
                if (!Arrays.equals(actual, e.getValue())) {
                    throw new IOException("custom icon entry "
                            + e.getKey() + " does not match the "
                            + "planned image");
                }
            }
        } finally {
            zip.close();
        }
    }

    private static void copyAndPatch(File input, File temp,
                                     AxmlEditor.EditSpec manifestSpec,
                                     AxmlEditor.EditSpec resXmlSpec,
                                     String original, String clone,
                                     ProgressListener progress,
                                     Map<String, byte[]> replacements)
            throws IOException {
        ZipFile zip = new ZipFile(input);
        RandomAccessFile raf = new RandomAccessFile(temp, "rw");
        RandomAccessFile source = new RandomAccessFile(input, "r");
        try {
            raf.setLength(0);
            List<ZipEntry> entries = new ArrayList<ZipEntry>();
            Set<String> seen = new HashSet<String>();
            long totalBytes = 0;
            Enumeration<? extends ZipEntry> enumeration = zip.entries();
            while (enumeration.hasMoreElements()) {
                ZipEntry entry = enumeration.nextElement();
                String name = entry.getName();
                checkEntryName(name);
                if (entries.size() >= MAX_ENTRIES) {
                    throw new IOException("APK has more than " + MAX_ENTRIES
                            + " entries, more than CloneForge can "
                            + "rewrite safely.");
                }
                if (!seen.add(name)) {
                    throw new IOException(
                            "APK has a duplicate ZIP entry: " + name);
                }
                long size = entry.getSize();
                long compressed = entry.getCompressedSize();
                if (size >= 0xFFFFFFFFL || compressed >= 0xFFFFFFFFL) {
                    throw new IOException("Entry " + name
                            + " is too large for a non-zip64 APK.");
                }
                if (size > 0) {
                    // Declared sizes are checked up front so a zip bomb
                    // fails before any output is written; the writer
                    // also enforces the budget on actual bytes, in
                    // case a header understates its entry.
                    if (size > MAX_TOTAL_UNCOMPRESSED - totalBytes) {
                        throw new IOException("APK uncompressed size "
                                + "exceeds the "
                                + MAX_TOTAL_UNCOMPRESSED
                                + " byte safety limit.");
                    }
                    totalBytes += size;
                }
                entries.add(entry);
            }
            // Index of raw (still-compressed) entry payloads so
            // unmodified entries can be copied byte for byte instead
            // of decompressed and recompressed. Empty when the
            // central directory cannot be trusted; writeEntry then
            // falls back to streaming through ZipFile.
            Map<String, RawEntry> rawIndex = indexRawEntries(source);
            ZipWriter writer = new ZipWriter(raf);
            long doneBytes = 0;
            int lastPercent = 2;
            for (int i = 0; i < entries.size(); i++) {
                ZipEntry entry = entries.get(i);
                String name = entry.getName();
                if (isSignatureFile(name)) {
                    continue;
                }
                if (entry.isDirectory()) {
                    writer.writeStored(name, new byte[0], entry.getTime(),
                            1);
                    continue;
                }
                writeEntry(zip, entry, writer, manifestSpec, resXmlSpec,
                        original, clone, source,
                        rawIndex.get(name),
                        replacements == null ? null
                                : replacements.get(name));
                if (entry.getSize() > 0) {
                    doneBytes += entry.getSize();
                }
                if (totalBytes > 0) {
                    int percent = 2 + (int) (doneBytes * 93L / totalBytes);
                    if (percent > lastPercent) {
                        lastPercent = percent;
                        report(progress, Math.min(percent, 95),
                                "Copying " + name);
                    }
                }
            }
            writer.finish();
        } finally {
            try {
                raf.close();
            } finally {
                try {
                    source.close();
                } finally {
                    zip.close();
                }
            }
        }
    }

    private static void writeEntry(ZipFile zip, ZipEntry entry,
                                   ZipWriter writer,
                                   AxmlEditor.EditSpec manifestSpec,
                                   AxmlEditor.EditSpec resXmlSpec,
                                   String original, String clone,
                                   RandomAccessFile source, RawEntry raw,
                                   byte[] iconReplacement)
            throws IOException {
        String name = entry.getName();
        boolean stored = entry.getMethod() == ZipEntry.STORED;
        int alignment = 1;
        if (name.endsWith(".so")) {
            alignment = 4096;
        } else if (stored) {
            alignment = 4;
        }

        byte[] modified = null;
        if (iconReplacement != null) {
            // Planned custom-icon file. The entry keeps its original
            // compression: stored raster entries (the usual aapt2
            // output for PNG/WebP) stay stored and 4-byte aligned,
            // deflated entries stay deflated. Either is valid for
            // Android; preserving the method preserves every
            // alignment assumption the original APK was built with.
            modified = iconReplacement;
        } else if ("AndroidManifest.xml".equals(name)) {
            byte[] bytes = readEntry(zip, entry, MAX_MANIFEST_BYTES, name);
            modified = new AxmlEditor(bytes).transform(manifestSpec);
        } else if ("resources.arsc".equals(name)) {
            byte[] bytes = readEntry(zip, entry, MAX_ARSC_BYTES, name);
            ArscPatcher.patch(bytes, original, clone);
            modified = bytes;
            stored = true; // Android requires a stored resource table
            alignment = 4;
        } else if (isDexEntry(name)) {
            byte[] bytes = readEntry(zip, entry, MAX_DEX_BYTES, name);
            DexPatcher.patch(bytes, original, clone);
            modified = bytes;
        } else if (name.startsWith("res/") && name.endsWith(".xml")
                && entry.getSize() >= 0
                && entry.getSize() <= MAX_RES_XML_BYTES) {
            byte[] bytes = readEntry(zip, entry, MAX_RES_XML_BYTES, name);
            if (isBinaryXml(bytes)) {
                try {
                    modified = new AxmlEditor(bytes).transform(resXmlSpec);
                } catch (IOException e) {
                    // Best effort only: an unusual compiled resource is
                    // copied unchanged rather than failing the clone.
                    modified = bytes;
                }
            } else {
                modified = bytes;
            }
        }

        if (modified != null) {
            if (stored) {
                writer.writeStored(name, modified, entry.getTime(),
                        alignment);
            } else {
                // Stream the deflate instead of materialising the whole
                // compressed copy of a (possibly 128 MiB) dex in memory.
                writer.writeDeflatedStream(name,
                        new ByteArrayInputStream(modified),
                        modified.length, -1, entry.getTime());
            }
            return;
        }
        // Unmodified entry: copy the still-compressed payload byte for
        // byte when the central directory entry checks out, instead of
        // decompressing and recompressing it. Integrity is not lost:
        // ApkVerifier streams every output entry and checks CRC/size
        // before the clone is accepted. Stored entries are realigned.
        if (raw != null && raw.matches(entry)
                && (entry.getMethod() == ZipEntry.STORED
                    || entry.getMethod() == ZipEntry.DEFLATED)) {
            long dataOffset = raw.dataOffset(source);
            if (dataOffset >= 0) {
                writer.writeRawCopy(name, entry.getMethod(),
                        entry.getCrc(), entry.getCompressedSize(),
                        entry.getSize(), entry.getTime(),
                        stored ? alignment : 1, source, dataOffset);
                return;
            }
        }
        // Fall back to streaming through ZipFile (recompressing
        // deflated entries) for archives whose layout is unusual.
        InputStream in = zip.getInputStream(entry);
        if (in == null) {
            throw new IOException("Could not read entry " + name + ".");
        }
        try {
            if (stored) {
                writer.writeStoredStream(name, in, entry.getSize(),
                        entry.getCrc(), entry.getTime(), alignment);
            } else {
                writer.writeDeflatedStream(name, in, entry.getSize(),
                        entry.getCrc(), entry.getTime());
            }
        } finally {
            in.close();
        }
    }

    // ------------------------------------------------------------------
    // Raw entry index (central directory) for compressed-byte copies
    // ------------------------------------------------------------------

    /** Central-directory facts needed to copy an entry still-compressed. */
    private static final class RawEntry {
        byte[] nameBytes;
        int flags;
        int method;
        long crc;
        long compressedSize;
        long size;
        long localOffset;
        long cdOffset;

        boolean matches(ZipEntry entry) {
            return (flags & 0x1) == 0 // not encrypted
                    && method == entry.getMethod()
                    && crc == entry.getCrc()
                    && compressedSize == entry.getCompressedSize()
                    && size == entry.getSize()
                    && crc >= 0 && compressedSize >= 0 && size >= 0;
        }

        /**
         * Offset of the compressed payload, or -1 when the local
         * header does not agree with the central directory (caller
         * then falls back to streaming). A data descriptor after the
         * payload is fine: the central compressed size is exact.
         */
        long dataOffset(RandomAccessFile source) throws IOException {
            if (localOffset < 0 || localOffset + 30 > cdOffset) {
                return -1;
            }
            byte[] header = new byte[30];
            source.seek(localOffset);
            source.readFully(header);
            if (Le.u32(header, 0) != 0x04034B50
                    || (Le.u16(header, 6) & 0x1) != 0
                    || Le.u16(header, 8) != method) {
                return -1;
            }
            int nameLen = Le.u16(header, 26);
            int extraLen = Le.u16(header, 28);
            if (nameLen != nameBytes.length) {
                return -1;
            }
            byte[] localName = new byte[nameLen];
            source.readFully(localName);
            for (int i = 0; i < nameLen; i++) {
                if (localName[i] != nameBytes[i]) {
                    return -1;
                }
            }
            long data = localOffset + 30 + nameLen + extraLen;
            if (data < 0 || data > cdOffset
                    || compressedSize > cdOffset - data) {
                return -1;
            }
            return data;
        }
    }

    /**
     * Parses the central directory into name -&gt; RawEntry. Returns an
     * empty map (never throws for layout oddities) when the archive is
     * zip64, commented in a way that cannot be located, truncated, or
     * otherwise not safely indexable; streaming remains available.
     */
    private static Map<String, RawEntry> indexRawEntries(
            RandomAccessFile source) throws IOException {
        Map<String, RawEntry> index = new HashMap<String, RawEntry>();
        long fileLength = source.length();
        if (fileLength < 22) {
            return index;
        }
        int searchLength = (int) Math.min(fileLength, 22 + 65535);
        byte[] tail = new byte[searchLength];
        source.seek(fileLength - searchLength);
        source.readFully(tail);
        int eocdPos = -1;
        for (int i = searchLength - 22; i >= 0; i--) {
            if (Le.u32(tail, i) == 0x06054B50
                    && i + 22 + Le.u16(tail, i + 20) == searchLength) {
                eocdPos = i;
                break;
            }
        }
        if (eocdPos < 0) {
            return index;
        }
        long eocdOffset = fileLength - searchLength + eocdPos;
        int totalEntries = Le.u16(tail, eocdPos + 10);
        long cdSize = Le.u32(tail, eocdPos + 12) & 0xFFFFFFFFL;
        long cdOffset = Le.u32(tail, eocdPos + 16) & 0xFFFFFFFFL;
        if (totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFL
                || cdOffset == 0xFFFFFFFFL
                || cdOffset + cdSize != eocdOffset
                || totalEntries > MAX_ENTRIES) {
            return index;
        }
        // Read the central directory in one bounded pass; an outsized
        // directory simply disables raw copies (streaming fallback).
        if (cdSize > 32L * 1024 * 1024) {
            return index;
        }
        byte[] cd = new byte[(int) cdSize];
        source.seek(cdOffset);
        source.readFully(cd);
        int pos = 0;
        for (int i = 0; i < totalEntries; i++) {
            if (pos + 46 > cd.length
                    || Le.u32(cd, pos) != 0x02014B50) {
                return new HashMap<String, RawEntry>();
            }
            RawEntry raw = new RawEntry();
            raw.flags = Le.u16(cd, pos + 8);
            raw.method = Le.u16(cd, pos + 10);
            raw.crc = Le.u32(cd, pos + 16) & 0xFFFFFFFFL;
            raw.compressedSize = Le.u32(cd, pos + 20) & 0xFFFFFFFFL;
            raw.size = Le.u32(cd, pos + 24) & 0xFFFFFFFFL;
            int nameLen = Le.u16(cd, pos + 28);
            int extraLen = Le.u16(cd, pos + 30);
            int commentLen = Le.u16(cd, pos + 32);
            raw.localOffset = Le.u32(cd, pos + 42) & 0xFFFFFFFFL;
            raw.cdOffset = cdOffset;
            int recordLen = 46 + nameLen + extraLen + commentLen;
            if (pos + recordLen > cd.length) {
                return new HashMap<String, RawEntry>();
            }
            raw.nameBytes = new byte[nameLen];
            System.arraycopy(cd, pos + 46, raw.nameBytes, 0, nameLen);
            String name = new String(raw.nameBytes,
                    Charset.forName("UTF-8"));
            // Duplicates are rejected by the pre-scan; keep the first
            // and let matches()/dataOffset() guard the copy anyway.
            if (!index.containsKey(name)) {
                index.put(name, raw);
            }
            pos += recordLen;
        }
        if (pos != cd.length) {
            return new HashMap<String, RawEntry>();
        }
        return index;
    }

    static void checkEntryName(String name) throws IOException {
        if (name == null || name.length() == 0
                || name.length() > MAX_ENTRY_NAME_CHARS) {
            throw new IOException("APK has a ZIP entry with an empty or "
                    + "overlong name (limit " + MAX_ENTRY_NAME_CHARS
                    + " characters).");
        }
    }

    static boolean isDexEntry(String name) {
        if (name.indexOf('/') >= 0 || !name.endsWith(".dex")) {
            return false;
        }
        if ("classes.dex".equals(name)) {
            return true;
        }
        if (!name.startsWith("classes")) {
            return false;
        }
        String middle = name.substring(7, name.length() - 4);
        if (middle.length() == 0) {
            return false;
        }
        for (int i = 0; i < middle.length(); i++) {
            char c = middle.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isBinaryXml(byte[] bytes) {
        return bytes.length >= 4
                && (bytes[0] & 0xFF) == 0x03 && bytes[1] == 0
                && (bytes[2] & 0xFF) == 0x08 && bytes[3] == 0;
    }

    private static boolean isSignatureFile(String name) {
        String upper = name.toUpperCase(java.util.Locale.US);
        if (!upper.startsWith("META-INF/")) {
            return false;
        }
        String rest = upper.substring(9);
        if (rest.indexOf('/') >= 0) {
            return false;
        }
        return rest.equals("MANIFEST.MF")
                || rest.endsWith(".SF")
                || rest.endsWith(".RSA")
                || rest.endsWith(".DSA")
                || rest.endsWith(".EC");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static byte[] readEntry(ZipFile zip, ZipEntry entry, int cap,
                                    String name) throws IOException {
        long size = entry.getSize();
        if (size > cap) {
            throw new IOException(name + " is " + size + " bytes, larger "
                    + "than the " + cap + " byte limit CloneForge can "
                    + "rewrite safely.");
        }
        InputStream in = zip.getInputStream(entry);
        if (in == null) {
            throw new IOException("Could not read entry " + name + ".");
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(
                    size > 0 ? (int) Math.min(size, cap) : 8192);
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                if (out.size() + read > cap) {
                    throw new IOException(name + " is larger than the "
                            + cap + " byte limit CloneForge can rewrite "
                            + "safely.");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static String sha256Hex(File file) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 is not available.", e);
        }
        InputStream in = new FileInputStream(file);
        try {
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                digest.update(buffer, 0, read);
            }
        } finally {
            in.close();
        }
        byte[] hash = digest.digest();
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (int i = 0; i < hash.length; i++) {
            sb.append(Character.forDigit((hash[i] >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(hash[i] & 0xF, 16));
        }
        return sb.toString();
    }

    private static void moveIntoPlace(File temp, File output)
            throws IOException {
        if (output.exists() && !output.delete()) {
            throw new IOException("Could not replace " + output + ".");
        }
        if (temp.renameTo(output)) {
            return;
        }
        InputStream in = new FileInputStream(temp);
        try {
            OutputStream out = new FileOutputStream(output);
            try {
                byte[] buffer = new byte[65536];
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    out.write(buffer, 0, read);
                }
            } finally {
                out.close();
            }
        } finally {
            in.close();
        }
        temp.delete();
    }

    private static void report(ProgressListener progress, int percent,
                               String message) {
        if (progress != null) {
            progress.onProgress(percent, message);
        }
    }

    // ------------------------------------------------------------------
    // Minimal zip writer: stored/deflated, alignment padding, no zip64.
    // ------------------------------------------------------------------

    private static final class CentralRecord {
        byte[] nameBytes;
        int method;
        int dosTime;
        int dosDate;
        long crc;
        long compressedSize;
        long size;
        long localOffset;
    }

    private static final class ZipWriter {
        private final RandomAccessFile raf;
        private final List<CentralRecord> records =
                new ArrayList<CentralRecord>();
        private long totalUncompressed;

        ZipWriter(RandomAccessFile raf) {
            this.raf = raf;
        }

        /**
         * Charges actual uncompressed bytes against the safety budget
         * as they are written, so an entry whose header understates
         * its size is stopped mid-stream instead of filling the disk.
         */
        private void account(String name, long bytes) throws IOException {
            if (bytes < 0
                    || bytes > MAX_TOTAL_UNCOMPRESSED - totalUncompressed) {
                throw new IOException("Entry " + name
                        + " pushes the APK past the "
                        + MAX_TOTAL_UNCOMPRESSED
                        + " byte uncompressed safety limit.");
            }
            totalUncompressed += bytes;
        }

        void writeStored(String name, byte[] data, long time,
                         int alignment) throws IOException {
            account(name, data.length);
            CRC32 crc = new CRC32();
            crc.update(data, 0, data.length);
            long offset = writeLocalHeader(name, ZipEntry.STORED,
                    crc.getValue(), data.length, data.length, time,
                    alignment);
            raf.write(data);
            addRecord(name, ZipEntry.STORED, crc.getValue(), data.length,
                    data.length, time, offset);
        }

        void writeStoredStream(String name, InputStream in, long size,
                               long expectedCrc, long time, int alignment)
                throws IOException {
            if (size < 0) {
                throw new IOException("Entry " + name
                        + " has an unknown size and cannot be stored.");
            }
            long offset = writeLocalHeader(name, ZipEntry.STORED,
                    expectedCrc, size, size, time, alignment);
            CRC32 crc = new CRC32();
            long copied = copy(name, in, crc);
            verify(name, copied, size, crc.getValue(), expectedCrc);
            if (expectedCrc < 0) {
                long end = raf.getFilePointer();
                raf.seek(offset + 14);
                writeInt((int) crc.getValue());
                raf.seek(end);
            }
            addRecord(name, ZipEntry.STORED, crc.getValue(), size, size,
                    time, offset);
        }

        /**
         * Copies an unmodified entry's compressed payload verbatim
         * from the source archive; only the local header (and stored
         * alignment padding) is rewritten.
         */
        void writeRawCopy(String name, int method, long crc,
                          long compressedSize, long size, long time,
                          int alignment, RandomAccessFile source,
                          long dataOffset) throws IOException {
            account(name, size);
            long offset = writeLocalHeader(name, method, crc,
                    compressedSize, size, time, alignment);
            source.seek(dataOffset);
            byte[] buffer = new byte[65536];
            long remaining = compressedSize;
            while (remaining > 0) {
                int read = source.read(buffer, 0,
                        (int) Math.min(buffer.length, remaining));
                if (read < 0) {
                    throw new IOException("Entry " + name
                            + " is truncated in the source APK.");
                }
                raf.write(buffer, 0, read);
                remaining -= read;
            }
            addRecord(name, method, crc, compressedSize, size, time,
                    offset);
        }

        void writeDeflatedStream(String name, InputStream in, long size,
                                 long expectedCrc, long time)
                throws IOException {
            // Local header sizes are patched after streaming, using the
            // random-access output file.
            long offset = writeLocalHeader(name, ZipEntry.DEFLATED, 0, 0,
                    Math.max(size, 0), time, 1);
            CRC32 crc = new CRC32();
            Deflater deflater = new Deflater(
                    Deflater.DEFAULT_COMPRESSION, true);
            long compressed = 0;
            long copied = 0;
            try {
                byte[] inBuffer = new byte[65536];
                byte[] outBuffer = new byte[65536];
                int read;
                while ((read = in.read(inBuffer)) >= 0) {
                    account(name, read);
                    crc.update(inBuffer, 0, read);
                    copied += read;
                    deflater.setInput(inBuffer, 0, read);
                    while (!deflater.needsInput()) {
                        int produced = deflater.deflate(outBuffer);
                        if (produced > 0) {
                            raf.write(outBuffer, 0, produced);
                            compressed += produced;
                        }
                    }
                }
                deflater.finish();
                while (!deflater.finished()) {
                    int produced = deflater.deflate(outBuffer);
                    if (produced > 0) {
                        raf.write(outBuffer, 0, produced);
                        compressed += produced;
                    }
                }
            } finally {
                deflater.end();
            }
            verify(name, copied, size, crc.getValue(), expectedCrc);
            if (compressed >= 0xFFFFFFFFL || copied >= 0xFFFFFFFFL) {
                throw new IOException("Entry " + name
                        + " is too large for a non-zip64 APK.");
            }
            long end = raf.getFilePointer();
            raf.seek(offset + 14);
            writeInt((int) crc.getValue());
            writeInt((int) compressed);
            writeInt((int) copied);
            raf.seek(end);
            addRecord(name, ZipEntry.DEFLATED, crc.getValue(), compressed,
                    copied, time, offset);
        }

        void finish() throws IOException {
            if (records.size() > MAX_ENTRIES) {
                throw new IOException("Too many entries for a non-zip64 "
                        + "archive.");
            }
            long cdStart = raf.getFilePointer();
            for (int i = 0; i < records.size(); i++) {
                CentralRecord r = records.get(i);
                writeInt(0x02014B50);
                writeShort(0x0314); // version made by: Unix, 2.0
                writeShort(r.method == ZipEntry.STORED ? 10 : 20);
                writeShort(0x0800); // UTF-8 names
                writeShort(r.method);
                writeShort(r.dosTime);
                writeShort(r.dosDate);
                writeInt((int) r.crc);
                writeInt((int) r.compressedSize);
                writeInt((int) r.size);
                writeShort(r.nameBytes.length);
                writeShort(0); // extra
                writeShort(0); // comment
                writeShort(0); // disk
                writeShort(0); // internal attributes
                writeInt(0);   // external attributes
                writeInt((int) r.localOffset);
                raf.write(r.nameBytes);
            }
            long cdSize = raf.getFilePointer() - cdStart;
            if (cdStart >= 0xFFFFFFFFL || cdSize >= 0xFFFFFFFFL) {
                throw new IOException(
                        "Archive is too large for a non-zip64 APK.");
            }
            writeInt(0x06054B50);
            writeShort(0);
            writeShort(0);
            writeShort(records.size());
            writeShort(records.size());
            writeInt((int) cdSize);
            writeInt((int) cdStart);
            writeShort(0); // no comment
        }

        private long writeLocalHeader(String name, int method, long crc,
                                      long compressedSize, long size,
                                      long time, int alignment)
                throws IOException {
            if (crc >= 0x100000000L || compressedSize >= 0xFFFFFFFFL
                    || size >= 0xFFFFFFFFL) {
                throw new IOException("Entry " + name
                        + " is too large for a non-zip64 APK.");
            }
            byte[] nameBytes = name.getBytes(Charset.forName("UTF-8"));
            if (nameBytes.length > 0xFFFF) {
                throw new IOException("Entry name is too long: " + name);
            }
            long offset = raf.getFilePointer();
            if (offset >= 0xFFFFFFFFL) {
                throw new IOException(
                        "Archive is too large for a non-zip64 APK.");
            }
            int extraLen = 0;
            if (alignment > 1) {
                long dataOffset = offset + 30 + nameBytes.length;
                long pad = (alignment - (dataOffset % alignment))
                        % alignment;
                if (pad > 0 && pad < 4) {
                    pad += alignment;
                }
                extraLen = (int) pad;
            }
            writeInt(0x04034B50);
            writeShort(method == ZipEntry.STORED ? 10 : 20);
            writeShort(0x0800);
            writeShort(method);
            writeShort(dosTime(time));
            writeShort(dosDate(time));
            writeInt((int) crc);
            writeInt((int) compressedSize);
            writeInt((int) size);
            writeShort(nameBytes.length);
            writeShort(extraLen);
            raf.write(nameBytes);
            if (extraLen > 0) {
                byte[] extra = new byte[extraLen];
                // Android alignment extra field; content is padding.
                extra[0] = 0x35;
                extra[1] = (byte) 0xD9;
                extra[2] = (byte) (extraLen - 4);
                extra[3] = (byte) ((extraLen - 4) >>> 8);
                if (extraLen >= 6) {
                    extra[4] = (byte) alignment;
                    extra[5] = (byte) (alignment >>> 8);
                }
                raf.write(extra);
            }
            return offset;
        }

        private void addRecord(String name, int method, long crc,
                               long compressedSize, long size, long time,
                               long offset) {
            CentralRecord r = new CentralRecord();
            r.nameBytes = name.getBytes(Charset.forName("UTF-8"));
            r.method = method;
            r.dosTime = dosTime(time);
            r.dosDate = dosDate(time);
            r.crc = crc;
            r.compressedSize = compressedSize;
            r.size = size;
            r.localOffset = offset;
            records.add(r);
        }

        private long copy(String name, InputStream in, CRC32 crc)
                throws IOException {
            byte[] buffer = new byte[65536];
            long copied = 0;
            int read;
            while ((read = in.read(buffer)) >= 0) {
                account(name, read);
                crc.update(buffer, 0, read);
                raf.write(buffer, 0, read);
                copied += read;
            }
            return copied;
        }

        private static void verify(String name, long copied, long size,
                                   long crc, long expectedCrc)
                throws IOException {
            if (size >= 0 && copied != size) {
                throw new IOException("Entry " + name + " size mismatch: "
                        + copied + " copied, " + size + " expected.");
            }
            if (expectedCrc >= 0 && crc != expectedCrc) {
                throw new IOException("Entry " + name
                        + " failed its CRC check.");
            }
        }

        private void writeShort(int v) throws IOException {
            raf.write(v & 0xFF);
            raf.write((v >>> 8) & 0xFF);
        }

        private void writeInt(int v) throws IOException {
            raf.write(v & 0xFF);
            raf.write((v >>> 8) & 0xFF);
            raf.write((v >>> 16) & 0xFF);
            raf.write((v >>> 24) & 0xFF);
        }

        private static int dosTime(long time) {
            Calendar cal = calendar(time);
            return (cal.get(Calendar.HOUR_OF_DAY) << 11)
                    | (cal.get(Calendar.MINUTE) << 5)
                    | (cal.get(Calendar.SECOND) / 2);
        }

        private static int dosDate(long time) {
            Calendar cal = calendar(time);
            int year = cal.get(Calendar.YEAR);
            if (year < 1980) {
                return (1 << 5) | 1; // 1980-01-01
            }
            if (year > 2107) {
                year = 2107;
            }
            return ((year - 1980) << 9)
                    | ((cal.get(Calendar.MONTH) + 1) << 5)
                    | cal.get(Calendar.DAY_OF_MONTH);
        }

        private static Calendar calendar(long time) {
            Calendar cal = Calendar.getInstance();
            cal.setTimeInMillis(time > 0 ? time : 315532800000L);
            return cal;
        }
    }
}
