// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Plans a custom launcher icon replacement for one APK or a whole
 * split set, before any output file is written.
 *
 * <p>The engine resolves the launcher icon resource IDs declared in
 * the base manifest ({@code android:icon} / {@code android:roundIcon}
 * on the application, activities and activity aliases) through the
 * {@code resources.arsc} of every part of the set, so icon files in
 * density or feature splits are found as well as files in the base.
 * Every configuration value is followed: legacy raster files
 * (PNG/WebP/JPEG), adaptive-icon XML layers, and drawable alias
 * references (recursively, with cycle and depth guards).</p>
 *
 * <p>Fail-closed contract: anything the engine cannot prove it can
 * replace correctly refuses the custom icon with plain-English
 * guidance and no output is produced; cloning with the original icon
 * always remains available. In particular vector/layer-list/shape
 * drawables, nine-patch and GIF files, color/complex/theme-attribute
 * icon values, missing files, framework ({@code @android:}) icons,
 * and a file that would need both the full-bleed and the padded
 * variant all refuse. The two deliberate exceptions, where keeping
 * the original layer is provably safe, are an adaptive background
 * that is a color (kept, the custom foreground draws over it) and an
 * adaptive monochrome layer that cannot be replaced (kept as the
 * original monochrome; see {@link #processAdaptiveIcon}).</p>
 *
 * <p>The result is one replacement map per input APK (entry name to
 * new bytes). The transformer applies the maps while copying, so
 * package rename, hardening, split handling and signing are
 * untouched.</p>
 */
final class CustomIconEngine {

    private static final int MAX_ICON_BYTES = 8 * 1024 * 1024;
    private static final int MAX_ICON_DIMENSION = 4096;
    private static final int MAX_MANIFEST_BYTES = 32 * 1024 * 1024;
    private static final int MAX_ARSC_BYTES = 64 * 1024 * 1024;
    private static final int MAX_XML_BYTES = 16 * 1024 * 1024;
    private static final int MAX_ALIAS_DEPTH = 16;

    private static final int FORMAT_PNG = 1;
    private static final int FORMAT_WEBP = 2;
    private static final int FORMAT_JPEG = 3;

    private static final int VARIANT_FULL = 1;
    private static final int VARIANT_PADDED = 2;

    // What a resolved drawable means in context.
    private static final int MODE_ICON = 1;       // legacy or adaptive
    private static final int MODE_FOREGROUND = 2; // padded raster only
    private static final int MODE_BACKGROUND = 3; // full raster or color
    private static final int MODE_MONOCHROME = 4; // padded, else keep

    static boolean requested(CloneOptions options) {
        return options != null && options.customIconPng != null;
    }

    /** A refusal that must surface even inside a monochrome layer. */
    private static final class ConflictException extends IOException {
        ConflictException(String message) {
            super(message);
        }
    }

    // ------------------------------------------------------------------
    // Supplied image validation
    // ------------------------------------------------------------------

    /**
     * Validates every supplied custom-icon image. The core never
     * decodes pictures; it checks magic bytes, container structure,
     * dimensions where the format exposes them cheaply, and size
     * caps, so a corrupt or mislabelled image refuses here instead of
     * producing a clone with a broken icon.
     */
    static void validateImages(CloneOptions options) throws IOException {
        if (!requested(options)) {
            return;
        }
        validateImage(options.customIconPng, FORMAT_PNG,
                "custom icon PNG");
        if (options.customIconPngPadded != null) {
            validateImage(options.customIconPngPadded, FORMAT_PNG,
                    "padded custom icon PNG");
        }
        if (options.customIconWebp != null) {
            validateImage(options.customIconWebp, FORMAT_WEBP,
                    "custom icon WebP");
        }
        if (options.customIconWebpPadded != null) {
            validateImage(options.customIconWebpPadded, FORMAT_WEBP,
                    "padded custom icon WebP");
        }
        if (options.customIconJpeg != null) {
            validateImage(options.customIconJpeg, FORMAT_JPEG,
                    "custom icon JPEG");
        }
    }

    private static void validateImage(byte[] bytes, int format,
                                      String what) throws IOException {
        if (bytes.length == 0) {
            throw new IOException("The " + what + " is empty. Pick the "
                    + "icon image again, or clone with the original "
                    + "icon.");
        }
        if (bytes.length > MAX_ICON_BYTES) {
            throw new IOException("The " + what + " is "
                    + bytes.length + " bytes, larger than the "
                    + MAX_ICON_BYTES + " byte custom icon limit. Use "
                    + "a smaller square image (512x512 or 1024x1024 is "
                    + "plenty), or clone with the original icon.");
        }
        if (format == FORMAT_PNG) {
            validatePng(bytes, what);
        } else if (format == FORMAT_WEBP) {
            validateWebp(bytes, what);
        } else {
            validateJpeg(bytes, what);
        }
    }

    private static IOException badImage(String what, String detail) {
        return new IOException("The " + what + " is not a valid image ("
                + detail + "). Pick the icon image again, or clone "
                + "with the original icon.");
    }

    private static void validatePng(byte[] b, String what)
            throws IOException {
        int[] signature = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A,
                0x0A};
        if (b.length < 8 + 12 + 13) {
            throw badImage(what, "too small for a PNG");
        }
        for (int i = 0; i < signature.length; i++) {
            if ((b[i] & 0xFF) != signature[i]) {
                throw badImage(what, "missing PNG signature");
            }
        }
        // Walk the chunk list: IHDR first, IEND last and exactly at
        // the end, every chunk length and CRC correct.
        int pos = 8;
        boolean first = true;
        boolean sawIend = false;
        int chunks = 0;
        while (pos + 8 <= b.length) {
            if (++chunks > 10000) {
                throw badImage(what, "too many PNG chunks");
            }
            long chunkLength = be32(b, pos);
            String type = ascii(b, pos + 4, 4);
            if (chunkLength < 0 || chunkLength > MAX_ICON_BYTES
                    || pos + 12 + chunkLength > b.length) {
                throw badImage(what, "truncated PNG chunk " + type);
            }
            CRC32 crc = new CRC32();
            crc.update(b, pos + 4, 4 + (int) chunkLength);
            if (crc.getValue() != be32(b, pos + 8 + (int) chunkLength)) {
                throw badImage(what, "PNG chunk " + type
                        + " checksum mismatch");
            }
            if (first) {
                if (!"IHDR".equals(type) || chunkLength != 13) {
                    throw badImage(what, "first PNG chunk is not IHDR");
                }
                long width = be32(b, pos + 8);
                long height = be32(b, pos + 12);
                checkDimensions(width, height, what);
                first = false;
            }
            pos += 12 + (int) chunkLength;
            if ("IEND".equals(type)) {
                sawIend = pos == b.length;
                break;
            }
        }
        if (!sawIend) {
            throw badImage(what, "missing PNG IEND chunk");
        }
    }

    private static void validateWebp(byte[] b, String what)
            throws IOException {
        if (b.length < 21
                || !"RIFF".equals(ascii(b, 0, 4))
                || !"WEBP".equals(ascii(b, 8, 4))) {
            throw badImage(what, "missing RIFF/WEBP signature");
        }
        long riffSize = Le.u32(b, 4) & 0xFFFFFFFFL;
        if (riffSize != b.length - 8L) {
            throw badImage(what, "WebP RIFF size does not match the "
                    + "file size");
        }
        String chunk = ascii(b, 12, 4);
        if (!"VP8 ".equals(chunk) && !"VP8L".equals(chunk)
                && !"VP8X".equals(chunk)) {
            throw badImage(what, "unknown WebP chunk " + chunk);
        }
    }

    private static void validateJpeg(byte[] b, String what)
            throws IOException {
        if (b.length < 4
                || (b[0] & 0xFF) != 0xFF || (b[1] & 0xFF) != 0xD8
                || (b[b.length - 2] & 0xFF) != 0xFF
                || (b[b.length - 1] & 0xFF) != 0xD9) {
            throw badImage(what, "missing JPEG start/end markers");
        }
        // Walk header segments until the scan data; a start-of-frame
        // segment gives the dimensions.
        int pos = 2;
        boolean sawFrame = false;
        while (pos + 4 <= b.length) {
            if ((b[pos] & 0xFF) != 0xFF) {
                throw badImage(what, "corrupt JPEG segment");
            }
            int marker = b[pos + 1] & 0xFF;
            while (marker == 0xFF && pos + 2 < b.length) {
                pos++;
                marker = b[pos + 1] & 0xFF;
            }
            if (marker == 0xDA) {
                break; // start of scan; entropy data follows
            }
            if (marker == 0xD9 || marker == 0x01
                    || (marker >= 0xD0 && marker <= 0xD8)) {
                pos += 2;
                continue;
            }
            int segmentLength = ((b[pos + 2] & 0xFF) << 8)
                    | (b[pos + 3] & 0xFF);
            if (segmentLength < 2
                    || pos + 2 + segmentLength > b.length) {
                throw badImage(what, "truncated JPEG segment");
            }
            if (marker == 0xC0 || marker == 0xC1 || marker == 0xC2) {
                if (segmentLength < 7) {
                    throw badImage(what, "short JPEG frame segment");
                }
                int height = ((b[pos + 5] & 0xFF) << 8)
                        | (b[pos + 6] & 0xFF);
                int width = ((b[pos + 7] & 0xFF) << 8)
                        | (b[pos + 8] & 0xFF);
                checkDimensions(width, height, what);
                sawFrame = true;
            }
            pos += 2 + segmentLength;
        }
        if (!sawFrame) {
            throw badImage(what, "no JPEG frame segment");
        }
    }

    private static void checkDimensions(long width, long height,
                                        String what) throws IOException {
        if (width <= 0 || height <= 0
                || width > MAX_ICON_DIMENSION
                || height > MAX_ICON_DIMENSION) {
            throw badImage(what, "dimensions " + width + "x" + height
                    + " are outside 1.." + MAX_ICON_DIMENSION);
        }
        if (width != height) {
            throw new IOException("The " + what + " is " + width + "x"
                    + height + ", not square. A launcher icon must be "
                    + "square; pick a square image or clone with the "
                    + "original icon.");
        }
    }

    private static long be32(byte[] b, int off) {
        return ((b[off] & 0xFFL) << 24) | ((b[off + 1] & 0xFFL) << 16)
                | ((b[off + 2] & 0xFFL) << 8) | (b[off + 3] & 0xFFL);
    }

    private static String ascii(byte[] b, int off, int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append((char) (b[off + i] & 0xFF));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Planning
    // ------------------------------------------------------------------

    /** One APK of the set while planning. */
    private static final class Part {
        File file;
        ZipFile zip;
        final Map<String, ZipEntry> entries =
                new HashMap<String, ZipEntry>();
        ResourceTable table; // null when the part has no resources.arsc
    }

    /** One entry that must receive a given image variant. */
    private static final class Requirement {
        int format;
        int variant;
        String source;
    }

    private final CloneOptions options;
    private final List<Part> parts = new ArrayList<Part>();
    private final Map<String, Requirement> requirements =
            new LinkedHashMap<String, Requirement>();
    private final Set<String> aliasStack = new HashSet<String>();
    private final Set<String> processedXml = new HashSet<String>();
    private int requirementAdds;

    private CustomIconEngine(CloneOptions options) {
        this.options = options;
    }

    /**
     * Preflights the whole set and returns one replacement map per
     * input APK (base first, same order as {@code apks}). Throws with
     * guidance before anything is written when the icon structure
     * cannot be replaced safely.
     */
    static List<Map<String, byte[]>> plan(List<File> apks,
                                          CloneOptions options)
            throws IOException {
        validateImages(options);
        if (!requested(options)) {
            throw new IOException("No custom icon image was supplied.");
        }
        CustomIconEngine engine = new CustomIconEngine(options);
        try {
            engine.openParts(apks);
            List<Integer> iconIds = engine.launcherIconIds();
            List<String> contexts = engine.launcherIconContexts;
            for (int i = 0; i < iconIds.size(); i++) {
                engine.resolveResource(iconIds.get(i).intValue(),
                        MODE_ICON, contexts.get(i));
            }
            if (engine.requirements.isEmpty()) {
                throw refuse("the launcher icon resolves to no "
                        + "replaceable icon file");
            }
            List<Map<String, byte[]>> perFile =
                    new ArrayList<Map<String, byte[]>>();
            int total = 0;
            for (int i = 0; i < engine.parts.size(); i++) {
                perFile.add(new LinkedHashMap<String, byte[]>());
            }
            for (Map.Entry<String, Requirement> e
                    : engine.requirements.entrySet()) {
                byte[] image = engine.imageFor(e.getValue().format,
                        e.getValue().variant, e.getKey(),
                        e.getValue().source);
                for (int i = 0; i < engine.parts.size(); i++) {
                    if (engine.parts.get(i).entries
                            .containsKey(e.getKey())) {
                        perFile.get(i).put(e.getKey(), image);
                        total++;
                    }
                }
            }
            if (total == 0) {
                throw refuse("no icon file was found in the base APK "
                        + "or any split");
            }
            return perFile;
        } finally {
            engine.closeParts();
        }
    }

    private final List<String> launcherIconContexts =
            new ArrayList<String>();

    private void openParts(List<File> apks) throws IOException {
        boolean anyTable = false;
        for (int i = 0; i < apks.size(); i++) {
            Part part = new Part();
            part.file = apks.get(i);
            part.zip = new ZipFile(part.file);
            parts.add(part);
            java.util.Enumeration<? extends ZipEntry> enumeration =
                    part.zip.entries();
            while (enumeration.hasMoreElements()) {
                ZipEntry entry = enumeration.nextElement();
                String name = entry.getName();
                ApkTransformer.checkEntryName(name);
                if (part.entries.put(name, entry) != null) {
                    throw new IOException("APK " + part.file.getName()
                            + " has a duplicate ZIP entry: " + name);
                }
            }
            ZipEntry arsc = part.entries.get("resources.arsc");
            if (arsc != null && !arsc.isDirectory()) {
                byte[] bytes = readEntry(part, arsc, MAX_ARSC_BYTES);
                try {
                    part.table = ResourceTable.parse(bytes);
                } catch (IOException e) {
                    throw new IOException("Could not read "
                            + "resources.arsc in " + part.file.getName()
                            + " to locate the launcher icon ("
                            + e.getMessage() + "). Clone with the "
                            + "original icon instead.", e);
                }
                anyTable = true;
            }
        }
        if (!anyTable) {
            throw refuse("neither the base APK nor any split contains "
                    + "resources.arsc, so the launcher icon resource "
                    + "cannot be located");
        }
    }

    private void closeParts() {
        for (int i = 0; i < parts.size(); i++) {
            try {
                parts.get(i).zip.close();
            } catch (IOException ignored) {
                // Closing a read-only zip cannot change the plan.
            }
        }
        parts.clear();
    }

    private byte[] readEntry(Part part, ZipEntry entry, int cap)
            throws IOException {
        if (entry.getSize() > cap) {
            throw new IOException("Entry " + entry.getName() + " in "
                    + part.file.getName() + " is larger than the "
                    + cap + " byte safety limit.");
        }
        InputStream in = part.zip.getInputStream(entry);
        if (in == null) {
            throw new IOException("Could not read entry "
                    + entry.getName() + " in " + part.file.getName()
                    + ".");
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                if (out.size() + read > cap) {
                    throw new IOException("Entry " + entry.getName()
                            + " in " + part.file.getName()
                            + " expands past the " + cap
                            + " byte safety limit.");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private Part partContaining(String name) {
        for (int i = 0; i < parts.size(); i++) {
            ZipEntry entry = parts.get(i).entries.get(name);
            if (entry != null && !entry.isDirectory()) {
                return parts.get(i);
            }
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Manifest icon declarations
    // ------------------------------------------------------------------

    private List<Integer> launcherIconIds() throws IOException {
        Part base = parts.get(0);
        ZipEntry manifest = base.entries.get("AndroidManifest.xml");
        if (manifest == null || manifest.isDirectory()) {
            throw refuse("the base APK has no AndroidManifest.xml, so "
                    + "its launcher icon cannot be located");
        }
        byte[] bytes = readEntry(base, manifest, MAX_MANIFEST_BYTES);
        List<AxmlEditor.ElementSnapshot> elements;
        try {
            elements = new AxmlEditor(bytes).elements();
        } catch (IOException e) {
            throw new IOException("Could not read the base manifest "
                    + "to locate the launcher icon (" + e.getMessage()
                    + "). Clone with the original icon instead.", e);
        }
        List<Integer> ids = new ArrayList<Integer>();
        String[] elementNames = {"application", "activity",
                "activity-alias"};
        String[] attrNames = {"icon", "roundIcon"};
        for (int i = 0; i < elements.size(); i++) {
            AxmlEditor.ElementSnapshot element = elements.get(i);
            boolean wanted = false;
            for (int j = 0; j < elementNames.length; j++) {
                if (elementNames[j].equals(element.name)) {
                    wanted = true;
                }
            }
            if (!wanted) {
                continue;
            }
            for (int j = 0; j < attrNames.length; j++) {
                AxmlEditor.AttrSnapshot attr =
                        element.attr(attrNames[j], true);
                if (attr == null) {
                    continue;
                }
                String context = element.name + " android:"
                        + attrNames[j];
                if (attr.dataType != ResourceTable.TYPE_REFERENCE
                        && attr.dataType
                                != ResourceTable.TYPE_DYNAMIC_REFERENCE) {
                    throw refuse("the " + context + " is not a "
                            + "resource reference (value type 0x"
                            + Integer.toHexString(attr.dataType)
                            + "), so there is no icon file to replace");
                }
                if (attr.data == 0) {
                    throw refuse("the " + context + " references no "
                            + "resource");
                }
                Integer id = Integer.valueOf(attr.data);
                if (!ids.contains(id)) {
                    ids.add(id);
                    launcherIconContexts.add(context);
                }
            }
        }
        if (ids.isEmpty()) {
            throw refuse("this app declares no launcher icon resource "
                    + "(no android:icon or android:roundIcon on its "
                    + "application or activities), so there is no "
                    + "icon file to replace");
        }
        return ids;
    }

    // ------------------------------------------------------------------
    // Resource resolution
    // ------------------------------------------------------------------

    private static IOException refuse(String detail) {
        return new IOException("Custom icon not applied: " + detail
                + ". Clone with the original icon instead.");
    }

    private static String hexId(int id) {
        String hex = Integer.toHexString(id);
        StringBuilder sb = new StringBuilder("@0x");
        for (int i = hex.length(); i < 8; i++) {
            sb.append('0');
        }
        return sb.append(hex).toString();
    }

    private void resolveResource(int resourceId, int mode,
                                 String context) throws IOException {
        if (resourceId == 0) {
            throw refuse("the " + context + " references no resource");
        }
        int packageId = (resourceId >>> 24) & 0xFF;
        if (packageId == 0x01) {
            // Framework resource (@android:...). A background layer
            // pointing at a framework color/drawable is kept as-is,
            // exactly like an app color background; anything that
            // would have to become the custom artwork refuses.
            if (mode == MODE_BACKGROUND) {
                return;
            }
            throw refuse("the " + context + " is the Android "
                    + "framework resource " + hexId(resourceId)
                    + ", which cannot be replaced");
        }
        String stackKey = resourceId + ":" + mode;
        if (!aliasStack.add(stackKey)) {
            throw refuse("the " + context + " drawable references "
                    + "form a cycle at " + hexId(resourceId));
        }
        try {
            if (aliasStack.size() > MAX_ALIAS_DEPTH) {
                throw refuse("the " + context + " drawable alias "
                        + "chain is deeper than " + MAX_ALIAS_DEPTH
                        + " references");
            }
            List<ResourceTable.Value> values =
                    new ArrayList<ResourceTable.Value>();
            for (int i = 0; i < parts.size(); i++) {
                if (parts.get(i).table != null) {
                    values.addAll(parts.get(i).table
                            .valuesFor(resourceId));
                }
            }
            if (values.isEmpty()) {
                throw refuse("the " + context + " resource "
                        + hexId(resourceId) + " is not defined in "
                        + "the base APK or any split (a split that "
                        + "contains it may be missing from the set)");
            }
            int addsBefore = requirementAdds;
            boolean sawUsable = false;
            for (int i = 0; i < values.size(); i++) {
                ResourceTable.Value value = values.get(i);
                if (value.dataType == ResourceTable.TYPE_NULL) {
                    continue; // undefined in that configuration
                }
                sawUsable = true;
                if (value.dataType
                        == ResourceTable.Value.TYPE_COMPLEX) {
                    throw refuse("the " + context + " resource "
                            + hexId(resourceId) + " is a complex "
                            + "(bag/style) resource, not an icon file");
                } else if (value.isReference()) {
                    resolveResource(value.data, mode, context
                            + " alias " + hexId(resourceId));
                } else if (value.dataType
                        == ResourceTable.TYPE_STRING) {
                    processFilePath(value.string, mode, context);
                } else if (value.isColor()) {
                    colorLayer(mode, context);
                } else if (value.dataType
                        == ResourceTable.TYPE_ATTRIBUTE
                        || value.dataType
                                == ResourceTable.TYPE_DYNAMIC_ATTRIBUTE) {
                    throw refuse("the " + context + " resource "
                            + hexId(resourceId) + " is a theme "
                            + "attribute reference, whose icon file "
                            + "cannot be known before install");
                } else {
                    throw refuse("the " + context + " resource "
                            + hexId(resourceId) + " has unsupported "
                            + "value type 0x"
                            + Integer.toHexString(value.dataType)
                            + ", not an icon file");
                }
            }
            if (!sawUsable) {
                throw refuse("the " + context + " resource "
                        + hexId(resourceId) + " has no value in any "
                        + "configuration");
            }
            if (mode == MODE_FOREGROUND
                    && requirementAdds == addsBefore) {
                throw refuse("the " + context + " resolves to no "
                        + "replaceable foreground file");
            }
        } finally {
            aliasStack.remove(stackKey);
        }
    }

    /**
     * A color where a drawable was expected. Allowed (kept) only as
     * an adaptive background; a foreground or whole icon that is a
     * plain color has no artwork to replace. Monochrome reaches this
     * through the keep-original path in
     * {@link #processAdaptiveIcon}.
     */
    private void colorLayer(int mode, String context)
            throws IOException {
        if (mode == MODE_BACKGROUND) {
            return;
        }
        throw refuse("the " + context + " is a plain color, not an "
                + "icon image file");
    }

    // ------------------------------------------------------------------
    // Icon files and drawable XML
    // ------------------------------------------------------------------

    private void processFilePath(String path, int mode, String context)
            throws IOException {
        checkIconPath(path, context);
        Part owner = partContaining(path);
        if (owner == null) {
            throw refuse("the " + context + " icon file " + path
                    + " is missing from the base APK and every split "
                    + "(a split that contains it may be missing from "
                    + "the set)");
        }
        String lower = path.toLowerCase(java.util.Locale.US);
        if (lower.endsWith(".9.png")) {
            throw refuse("the " + context + " icon file " + path
                    + " is a nine-patch (.9.png) image, whose stretch "
                    + "regions a plain replacement would destroy");
        }
        int format = 0;
        if (lower.endsWith(".png")) {
            format = FORMAT_PNG;
        } else if (lower.endsWith(".webp")) {
            format = FORMAT_WEBP;
        } else if (lower.endsWith(".jpg")
                || lower.endsWith(".jpeg")) {
            format = FORMAT_JPEG;
        }
        if (format != 0) {
            if (format == FORMAT_PNG && isNinePatch(owner, path)) {
                throw refuse("the " + context + " icon file " + path
                        + " is a nine-patch PNG (it carries stretch "
                        + "regions), which a plain replacement would "
                        + "destroy");
            }
            int variant = mode == MODE_FOREGROUND
                    || mode == MODE_MONOCHROME
                    ? VARIANT_PADDED : VARIANT_FULL;
            // Resolve the image now so a missing format/variant
            // refuses during preflight, not while writing outputs.
            imageFor(format, variant, path, context);
            addRequirement(path, format, variant, context);
            return;
        }
        if (lower.endsWith(".xml")) {
            processDrawableXml(owner, path, mode, context);
            return;
        }
        throw refuse("the " + context + " icon file " + path
                + " has an unsupported format; only PNG, WebP, JPEG "
                + "and adaptive-icon XML icons can be replaced");
    }

    private void checkIconPath(String path, String context)
            throws IOException {
        boolean bad = path == null || path.length() == 0
                || path.length() > 1024
                || path.startsWith("/") || path.indexOf('\\') >= 0
                || path.indexOf("//") >= 0;
        if (!bad) {
            String[] segments = path.split("/", -1);
            for (int i = 0; i < segments.length; i++) {
                if (segments[i].length() == 0
                        || ".".equals(segments[i])
                        || "..".equals(segments[i])) {
                    bad = true;
                }
            }
            for (int i = 0; i < path.length(); i++) {
                if (path.charAt(i) < 0x20) {
                    bad = true;
                }
            }
        }
        if (bad) {
            throw refuse("the " + context + " resource points at an "
                    + "invalid file path \"" + path + "\"");
        }
        if ("AndroidManifest.xml".equals(path)
                || "resources.arsc".equals(path)
                || ApkTransformer.isDexEntry(path)
                || path.startsWith("META-INF/")) {
            throw refuse("the " + context + " resource points at "
                    + path + ", which is not an icon file");
        }
    }

    /** Streams the PNG chunk headers looking for the npTc chunk. */
    private boolean isNinePatch(Part owner, String path)
            throws IOException {
        ZipEntry entry = owner.entries.get(path);
        InputStream in = owner.zip.getInputStream(entry);
        if (in == null) {
            throw new IOException("Could not read entry " + path
                    + " in " + owner.file.getName() + ".");
        }
        try {
            byte[] header = new byte[8];
            if (!readFully(in, header)) {
                return false; // not a PNG at all; replacement still
                              // writes valid PNG bytes over it
            }
            if ((header[0] & 0xFF) != 0x89
                    || header[1] != 'P' || header[2] != 'N'
                    || header[3] != 'G') {
                return false;
            }
            for (int chunks = 0; chunks < 10000; chunks++) {
                byte[] chunkHeader = new byte[8];
                if (!readFully(in, chunkHeader)) {
                    return false;
                }
                long length = be32(chunkHeader, 0);
                String type = ascii(chunkHeader, 4, 4);
                if ("npTc".equals(type)) {
                    return true;
                }
                if (length > 64L * 1024 * 1024
                        || !skipFully(in, length + 4)) {
                    return false;
                }
                if ("IEND".equals(type)) {
                    return false;
                }
            }
            return false;
        } finally {
            in.close();
        }
    }

    private static boolean readFully(InputStream in, byte[] buffer)
            throws IOException {
        int done = 0;
        while (done < buffer.length) {
            int read = in.read(buffer, done, buffer.length - done);
            if (read < 0) {
                return false;
            }
            done += read;
        }
        return true;
    }

    private static boolean skipFully(InputStream in, long bytes)
            throws IOException {
        long remaining = bytes;
        byte[] scratch = new byte[8192];
        while (remaining > 0) {
            long skipped = in.skip(remaining);
            if (skipped <= 0) {
                int read = in.read(scratch, 0,
                        (int) Math.min(scratch.length, remaining));
                if (read < 0) {
                    return false;
                }
                skipped = read;
            }
            remaining -= skipped;
        }
        return true;
    }

    private void processDrawableXml(Part owner, String path, int mode,
                                    String context) throws IOException {
        String cacheKey = path + ":" + mode;
        if (!processedXml.add(cacheKey)) {
            return; // icon and roundIcon often share one adaptive XML
        }
        byte[] bytes = readEntry(owner, owner.entries.get(path),
                MAX_XML_BYTES);
        if (bytes.length < 8 || Le.u16(bytes, 0) != 0x0003) {
            throw refuse("the " + context + " icon file " + path
                    + " is not compiled binary XML, so its drawable "
                    + "structure cannot be read safely");
        }
        List<AxmlEditor.ElementSnapshot> elements;
        try {
            elements = new AxmlEditor(bytes).elements();
        } catch (IOException e) {
            throw refuse("the " + context + " icon file " + path
                    + " could not be read (" + e.getMessage() + ")");
        }
        if (elements.isEmpty()) {
            throw refuse("the " + context + " icon file " + path
                    + " contains no drawable element");
        }
        String root = elements.get(0).name;
        if ("adaptive-icon".equals(root)) {
            if (mode != MODE_ICON) {
                throw refuse("the " + context + " is a nested "
                        + "adaptive-icon (" + path + "), which cannot "
                        + "be replaced safely");
            }
            processAdaptiveIcon(elements, path, context);
            return;
        }
        if ("bitmap".equals(root)) {
            AxmlEditor.AttrSnapshot src =
                    elements.get(0).attr("src", true);
            if (src == null || (src.dataType
                            != ResourceTable.TYPE_REFERENCE
                    && src.dataType
                            != ResourceTable.TYPE_DYNAMIC_REFERENCE)) {
                throw refuse("the " + context + " bitmap drawable "
                        + path + " has no android:src image reference");
            }
            resolveResource(src.data, mode, context + " bitmap "
                    + path);
            return;
        }
        // vector, layer-list, inset, selector, shape, animated-*
        // and every other drawable XML: replacing the artwork inside
        // them is not provably correct, so refuse (a monochrome
        // layer is kept original instead by the caller).
        throw refuse("the " + context + " icon is a <" + root
                + "> drawable (" + path + "), not a raster image or "
                + "adaptive icon; vector and layered drawables cannot "
                + "be replaced with a picture safely");
    }

    private void processAdaptiveIcon(
            List<AxmlEditor.ElementSnapshot> elements, String path,
            String context) throws IOException {
        Map<String, Integer> layers = new HashMap<String, Integer>();
        for (int i = 1; i < elements.size(); i++) {
            AxmlEditor.ElementSnapshot element = elements.get(i);
            if (element.depth != 1) {
                continue;
            }
            if (!"background".equals(element.name)
                    && !"foreground".equals(element.name)
                    && !"monochrome".equals(element.name)) {
                throw refuse("the adaptive icon " + path + " contains "
                        + "an unknown <" + element.name + "> layer");
            }
            if (layers.put(element.name, Integer.valueOf(i)) != null) {
                throw refuse("the adaptive icon " + path + " declares "
                        + "the <" + element.name + "> layer twice");
            }
        }
        if (!layers.containsKey("background")
                || !layers.containsKey("foreground")) {
            throw refuse("the adaptive icon " + path + " is missing "
                    + "its background or foreground layer");
        }
        processLayer(elements, layers.get("background").intValue(),
                MODE_BACKGROUND, path, context + " adaptive "
                        + "background");
        processLayer(elements, layers.get("foreground").intValue(),
                MODE_FOREGROUND, path, context + " adaptive "
                        + "foreground");
        Integer monochrome = layers.get("monochrome");
        if (monochrome != null) {
            // Monochrome is only the themed-icon tint layer. When it
            // is a raster file it gets the padded custom artwork;
            // when it is a vector, a color, a missing file, a format
            // variant that was not supplied, or anything else that
            // cannot be replaced provably correctly, the original
            // monochrome layer is kept unchanged rather than
            // refusing the whole custom icon. Keeping it can never
            // break the clone: the layer stays exactly as the
            // original app shipped it. A genuine full/padded
            // conflict on the same file still refuses.
            Map<String, Requirement> snapshot =
                    new LinkedHashMap<String, Requirement>(requirements);
            int addsBefore = requirementAdds;
            try {
                processLayer(elements, monochrome.intValue(),
                        MODE_MONOCHROME, path, context + " adaptive "
                                + "monochrome");
            } catch (ConflictException e) {
                throw e;
            } catch (IOException keepOriginal) {
                requirements.clear();
                requirements.putAll(snapshot);
                requirementAdds = addsBefore;
            }
        }
    }

    private void processLayer(
            List<AxmlEditor.ElementSnapshot> elements, int layerIndex,
            int mode, String path, String context) throws IOException {
        AxmlEditor.ElementSnapshot layer = elements.get(layerIndex);
        AxmlEditor.AttrSnapshot drawable = layer.attr("drawable", true);
        if (drawable != null) {
            layerAttrValue(drawable, mode, context);
            return;
        }
        // Inline layer content: <background><color .../></background>,
        // <foreground><bitmap android:src="..."/></foreground>, ...
        List<AxmlEditor.ElementSnapshot> children =
                new ArrayList<AxmlEditor.ElementSnapshot>();
        for (int i = layerIndex + 1; i < elements.size(); i++) {
            AxmlEditor.ElementSnapshot element = elements.get(i);
            if (element.depth <= 1) {
                break;
            }
            if (element.depth == 2) {
                children.add(element);
            }
        }
        if (children.isEmpty()) {
            throw refuse("the " + context + " layer in " + path
                    + " declares no drawable");
        }
        if (children.size() > 1) {
            throw refuse("the " + context + " layer in " + path
                    + " contains " + children.size() + " inline "
                    + "drawables, which cannot be replaced safely");
        }
        AxmlEditor.ElementSnapshot child = children.get(0);
        if ("color".equals(child.name)) {
            colorLayer(mode, context);
            return;
        }
        if ("bitmap".equals(child.name)) {
            AxmlEditor.AttrSnapshot src = child.attr("src", true);
            if (src == null || (src.dataType
                            != ResourceTable.TYPE_REFERENCE
                    && src.dataType
                            != ResourceTable.TYPE_DYNAMIC_REFERENCE)) {
                throw refuse("the " + context + " bitmap layer in "
                        + path + " has no android:src image reference");
            }
            resolveResource(src.data, mode, context);
            return;
        }
        throw refuse("the " + context + " layer in " + path + " is a <"
                + child.name + "> drawable, not a raster image; "
                + "vector and layered drawables cannot be replaced "
                + "with a picture safely");
    }

    private void layerAttrValue(AxmlEditor.AttrSnapshot attr, int mode,
                                String context) throws IOException {
        if (attr.dataType == ResourceTable.TYPE_REFERENCE
                || attr.dataType
                        == ResourceTable.TYPE_DYNAMIC_REFERENCE) {
            resolveResource(attr.data, mode, context);
            return;
        }
        if (attr.dataType >= ResourceTable.TYPE_COLOR_ARGB8
                && attr.dataType <= ResourceTable.TYPE_COLOR_RGB4) {
            colorLayer(mode, context);
            return;
        }
        throw refuse("the " + context + " drawable is not a resource "
                + "reference or color (value type 0x"
                + Integer.toHexString(attr.dataType) + ")");
    }

    // ------------------------------------------------------------------
    // Requirements and image selection
    // ------------------------------------------------------------------

    private void addRequirement(String path, int format, int variant,
                                String context) throws IOException {
        Requirement existing = requirements.get(path);
        if (existing != null
                && (existing.format != format
                    || existing.variant != variant)) {
            throw new ConflictException("Custom icon not applied: "
                    + "the icon file " + path + " is used both as "
                    + describe(existing) + " (" + existing.source
                    + ") and as " + variantName(variant) + " "
                    + formatName(format) + " (" + context + "), so "
                    + "one replacement cannot satisfy both. Clone "
                    + "with the original icon instead.");
        }
        if (existing == null) {
            Requirement requirement = new Requirement();
            requirement.format = format;
            requirement.variant = variant;
            requirement.source = context;
            requirements.put(path, requirement);
        }
        requirementAdds++;
    }

    private static String describe(Requirement requirement) {
        return variantName(requirement.variant) + " "
                + formatName(requirement.format);
    }

    private static String variantName(int variant) {
        return variant == VARIANT_PADDED
                ? "padded adaptive-foreground" : "full-bleed";
    }

    private static String formatName(int format) {
        return format == FORMAT_PNG ? "PNG"
                : format == FORMAT_WEBP ? "WebP" : "JPEG";
    }

    /**
     * The supplied image for one target file. A missing format or
     * variant refuses with guidance: putting PNG bytes into a
     * {@code .webp} entry, or the full-bleed image into an adaptive
     * foreground that launchers mask and zoom, is not provably
     * correct across launchers.
     */
    private byte[] imageFor(int format, int variant, String path,
                            String context) throws IOException {
        byte[] image = null;
        if (format == FORMAT_PNG) {
            image = variant == VARIANT_PADDED
                    ? options.customIconPngPadded
                    : options.customIconPng;
        } else if (format == FORMAT_WEBP) {
            image = variant == VARIANT_PADDED
                    ? options.customIconWebpPadded
                    : options.customIconWebp;
        } else if (variant == VARIANT_FULL) {
            image = options.customIconJpeg;
        }
        if (image != null) {
            return image;
        }
        if (format == FORMAT_JPEG && variant == VARIANT_PADDED) {
            throw refuse("the " + context + " icon file " + path
                    + " is a JPEG adaptive foreground; JPEG has no "
                    + "transparency, so it cannot hold the padded "
                    + "foreground artwork");
        }
        throw refuse("the " + context + " icon file " + path
                + " needs the " + variantName(variant) + " "
                + formatName(format) + " variant of the custom icon, "
                + "which was not supplied");
    }
}
