// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reader and editor for binary Android XML (AXML), as used by
 * AndroidManifest.xml and compiled res/*.xml files.
 *
 * <p>Design notes:</p>
 * <ul>
 *   <li>Existing string-pool entries keep their indices. New strings are
 *   appended, so every untouched chunk stays valid byte for byte.</li>
 *   <li>Only identity-bearing attribute values are rewritten (package,
 *   provider authorities, custom permission names and references).
 *   Component class names such as "com.example.MainActivity" are left
 *   alone, because the classes themselves do not move.</li>
 *   <li>Attributes added to the application element get proper entries in
 *   the resource map, otherwise Android would not recognise them.</li>
 *   <li>Strings that stop being referenced after an edit (the old package
 *   name, a removed permission) are scrubbed from the pool.</li>
 * </ul>
 */
final class AxmlEditor {

    static final String ANDROID_NS =
            "http://schemas.android.com/apk/res/android";

    private static final int CHUNK_STRING_POOL = 0x0001;
    private static final int CHUNK_XML = 0x0003;
    private static final int CHUNK_START_NAMESPACE = 0x0100;
    private static final int CHUNK_END_NAMESPACE = 0x0101;
    private static final int CHUNK_START_ELEMENT = 0x0102;
    private static final int CHUNK_END_ELEMENT = 0x0103;
    private static final int CHUNK_CDATA = 0x0104;
    private static final int CHUNK_RESOURCE_MAP = 0x0180;

    private static final int TYPE_STRING = 0x03;
    private static final int TYPE_INT_DEC = 0x10;
    private static final int TYPE_BOOLEAN = 0x12;
    private static final int NO_INDEX = -1;

    // android.R.attr resource IDs for attributes we may add or repair.
    private static final Map<String, Integer> ATTR_IDS =
            new HashMap<String, Integer>();
    static {
        ATTR_IDS.put("label", Integer.valueOf(0x01010001));
        ATTR_IDS.put("name", Integer.valueOf(0x01010003));
        ATTR_IDS.put("permission", Integer.valueOf(0x01010006));
        ATTR_IDS.put("readPermission", Integer.valueOf(0x01010007));
        ATTR_IDS.put("writePermission", Integer.valueOf(0x01010008));
        ATTR_IDS.put("sharedUserId", Integer.valueOf(0x0101000B));
        ATTR_IDS.put("authorities", Integer.valueOf(0x01010018));
        ATTR_IDS.put("targetPackage", Integer.valueOf(0x01010021));
        ATTR_IDS.put("allowBackup", Integer.valueOf(0x01010280));
        ATTR_IDS.put("extractNativeLibs", Integer.valueOf(0x010104EA));
        ATTR_IDS.put("usesCleartextTraffic", Integer.valueOf(0x010104EC));
    }

    /** Attribute names whose values carry package identity. */
    private static final Set<String> IDENTITY_ATTRS = new HashSet<String>();
    static {
        IDENTITY_ATTRS.add("authorities");
        IDENTITY_ATTRS.add("authority");
        IDENTITY_ATTRS.add("contentAuthority");
        IDENTITY_ATTRS.add("accountType");
        IDENTITY_ATTRS.add("permission");
        IDENTITY_ATTRS.add("readPermission");
        IDENTITY_ATTRS.add("writePermission");
    }

    /** What the transformer asks the editor to do. */
    static final class EditSpec {
        String originalPackage;
        String clonePackage;
        String label;                 // null keeps the original label
        Set<String> removePermissions; // null/empty removes nothing
        boolean harden;
        boolean manifestMode;          // full manifest rules vs res/xml
        /**
         * True when editing a split APK's manifest. The split
         * {@code <application>} element must stay exactly as declared
         * (for example {@code hasCode=false} on a config split), so the
         * label change and the extractNativeLibs / allowBackup /
         * usesCleartextTraffic hardening flags are skipped; package
         * rename, identity attributes, component expansion, and
         * permission removal still apply.
         */
        boolean splitManifest;
    }

    /** Manifest facts extracted for inspection. */
    static final class ManifestInfo {
        String packageName;
        String label;
        String versionName;
        String splitName;
        long versionCode;
        final List<String> permissions = new ArrayList<String>();
    }

    private static final class Attr {
        int ns;
        int name;
        int rawValue;
        int dataType;
        int data;
        byte[] record; // full attributeSize bytes, kept for preservation
    }

    private final List<byte[]> chunks = new ArrayList<byte[]>();
    private int poolChunkIndex = -1;
    private int resourceMapChunkIndex = -1;

    // String pool state.
    private boolean poolUtf8;
    private int poolHeaderSize;
    private int poolFlags;
    private int poolStyleCount;
    private int poolStringsStart;
    private int poolStylesStart;
    private int[] poolOffsets;
    private int[] poolStyleOffsets;
    private final List<String> strings = new ArrayList<String>();
    private final Map<String, Integer> stringIndex =
            new HashMap<String, Integer>();
    private final List<String> appendedStrings = new ArrayList<String>();
    private final Map<Integer, Integer> resourceIdsToSet =
            new LinkedHashMap<Integer, Integer>();
    private final Set<Integer> scrubIndices = new HashSet<Integer>();

    AxmlEditor(byte[] data) throws IOException {
        if (data == null || data.length < 8) {
            throw new IOException("Binary XML file is too small.");
        }
        int type = Le.u16(data, 0);
        int headerSize = Le.u16(data, 2);
        int size = Le.u32(data, 4);
        if (type != CHUNK_XML || headerSize < 8) {
            throw new IOException("Not a binary Android XML file.");
        }
        if (size < 8 || size > data.length) {
            throw new IOException("Binary XML size field is invalid.");
        }
        int off = headerSize;
        while (off + 8 <= size) {
            int chunkSize = Le.u32(data, off + 4);
            if (chunkSize < 8 || off + chunkSize > size) {
                throw new IOException("Binary XML chunk at offset " + off
                        + " has an invalid size.");
            }
            byte[] chunk = new byte[chunkSize];
            System.arraycopy(data, off, chunk, 0, chunkSize);
            int chunkType = Le.u16(chunk, 0);
            if (chunkType == CHUNK_STRING_POOL && poolChunkIndex < 0) {
                poolChunkIndex = chunks.size();
                parseStringPool(chunk);
            } else if (chunkType == CHUNK_RESOURCE_MAP
                    && resourceMapChunkIndex < 0) {
                resourceMapChunkIndex = chunks.size();
            }
            chunks.add(chunk);
            off += chunkSize;
        }
        if (poolChunkIndex < 0) {
            throw new IOException("Binary XML has no string pool.");
        }
    }

    // ------------------------------------------------------------------
    // String pool
    // ------------------------------------------------------------------

    private void parseStringPool(byte[] chunk) throws IOException {
        if (chunk.length < 28) {
            throw new IOException("String pool chunk is too small.");
        }
        poolHeaderSize = Le.u16(chunk, 2);
        int stringCount = Le.u32(chunk, 8);
        poolStyleCount = Le.u32(chunk, 12);
        poolFlags = Le.u32(chunk, 16);
        poolStringsStart = Le.u32(chunk, 20);
        poolStylesStart = Le.u32(chunk, 24);
        poolUtf8 = (poolFlags & 0x100) != 0;
        if (stringCount < 0 || stringCount > 1000000
                || poolStyleCount < 0 || poolStyleCount > 1000000) {
            throw new IOException("String pool counts are invalid.");
        }
        int offsetsEnd = poolHeaderSize + (stringCount + poolStyleCount) * 4;
        if (poolHeaderSize < 28 || offsetsEnd > chunk.length
                || poolStringsStart < offsetsEnd
                || poolStringsStart > chunk.length) {
            throw new IOException("String pool layout is invalid.");
        }
        poolOffsets = new int[stringCount];
        for (int i = 0; i < stringCount; i++) {
            poolOffsets[i] = Le.u32(chunk, poolHeaderSize + i * 4);
        }
        poolStyleOffsets = new int[poolStyleCount];
        for (int i = 0; i < poolStyleCount; i++) {
            poolStyleOffsets[i] = Le.u32(chunk,
                    poolHeaderSize + (stringCount + i) * 4);
        }
        for (int i = 0; i < stringCount; i++) {
            String s = decodePoolString(chunk, poolStringsStart
                    + poolOffsets[i]);
            strings.add(s);
            if (!stringIndex.containsKey(s)) {
                stringIndex.put(s, Integer.valueOf(i));
            }
        }
    }

    private String decodePoolString(byte[] chunk, int pos)
            throws IOException {
        if (poolUtf8) {
            int[] p = new int[] {pos};
            readUtf8Length(chunk, p); // character length, not needed
            int byteLen = readUtf8Length(chunk, p);
            Le.check(chunk, p[0], byteLen);
            return new String(chunk, p[0], byteLen,
                    Charset.forName("UTF-8"));
        }
        int first = Le.u16(chunk, pos);
        int len;
        int start;
        if ((first & 0x8000) != 0) {
            len = ((first & 0x7FFF) << 16) | Le.u16(chunk, pos + 2);
            start = pos + 4;
        } else {
            len = first;
            start = pos + 2;
        }
        if (len < 0 || len > 1000000) {
            throw new IOException("String pool entry length is invalid.");
        }
        Le.check(chunk, start, len * 2);
        char[] chars = new char[len];
        for (int i = 0; i < len; i++) {
            chars[i] = (char) Le.u16(chunk, start + i * 2);
        }
        return new String(chars);
    }

    private static int readUtf8Length(byte[] chunk, int[] p)
            throws IOException {
        Le.check(chunk, p[0], 1);
        int b0 = chunk[p[0]++] & 0xFF;
        if ((b0 & 0x80) != 0) {
            Le.check(chunk, p[0], 1);
            int b1 = chunk[p[0]++] & 0xFF;
            return ((b0 & 0x7F) << 8) | b1;
        }
        return b0;
    }

    private byte[] encodePoolString(String s) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (poolUtf8) {
            byte[] bytes = s.getBytes(Charset.forName("UTF-8"));
            if (s.length() >= 0x8000 || bytes.length >= 0x8000) {
                throw new IOException("String is too long for the pool.");
            }
            writeUtf8Length(out, s.length());
            writeUtf8Length(out, bytes.length);
            out.write(bytes, 0, bytes.length);
            out.write(0);
        } else {
            int len = s.length();
            if (len >= 0x8000) {
                int first = 0x8000 | (len >>> 16);
                out.write(first & 0xFF);
                out.write((first >>> 8) & 0xFF);
                out.write(len & 0xFF);
                out.write((len >>> 8) & 0xFF);
            } else {
                out.write(len & 0xFF);
                out.write((len >>> 8) & 0xFF);
            }
            for (int i = 0; i < len; i++) {
                char c = s.charAt(i);
                out.write(c & 0xFF);
                out.write((c >>> 8) & 0xFF);
            }
            out.write(0);
            out.write(0);
        }
        return out.toByteArray();
    }

    private static void writeUtf8Length(ByteArrayOutputStream out, int len) {
        if (len >= 0x80) {
            out.write(((len >>> 8) & 0x7F) | 0x80);
            out.write(len & 0xFF);
        } else {
            out.write(len);
        }
    }

    /** Returns the pool index for a string, appending it when new. */
    private int intern(String s) {
        Integer existing = stringIndex.get(s);
        if (existing != null) {
            return existing.intValue();
        }
        int index = strings.size() + appendedStrings.size();
        appendedStrings.add(s);
        stringIndex.put(s, Integer.valueOf(index));
        return index;
    }

    private String stringAt(int index) {
        if (index < 0) {
            return null;
        }
        if (index < strings.size()) {
            return strings.get(index);
        }
        int appended = index - strings.size();
        if (appended < appendedStrings.size()) {
            return appendedStrings.get(appended);
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Element / attribute access
    // ------------------------------------------------------------------

    private List<Attr> readAttrs(byte[] chunk) throws IOException {
        List<Attr> attrs = new ArrayList<Attr>();
        if (chunk.length < 36) {
            throw new IOException("Start element chunk is too small.");
        }
        int attributeStart = Le.u16(chunk, 24);
        int attributeSize = Le.u16(chunk, 26);
        int attributeCount = Le.u16(chunk, 28);
        if (attributeSize < 20) {
            throw new IOException("Attribute record size is invalid.");
        }
        int base = 16 + attributeStart;
        for (int i = 0; i < attributeCount; i++) {
            int off = base + i * attributeSize;
            Le.check(chunk, off, attributeSize);
            Attr a = new Attr();
            a.ns = Le.u32(chunk, off);
            a.name = Le.u32(chunk, off + 4);
            a.rawValue = Le.u32(chunk, off + 8);
            a.dataType = chunk[off + 15] & 0xFF;
            a.data = Le.u32(chunk, off + 16);
            a.record = new byte[attributeSize];
            System.arraycopy(chunk, off, a.record, 0, attributeSize);
            attrs.add(a);
        }
        return attrs;
    }

    private byte[] writeElement(byte[] chunk, List<Attr> attrs,
                                List<Integer> removedPositions)
            throws IOException {
        int attributeStart = Le.u16(chunk, 24);
        int attributeSize = Le.u16(chunk, 26);
        int oldCount = Le.u16(chunk, 28);
        int base = 16 + attributeStart;
        int tailStart = base + oldCount * attributeSize;
        if (tailStart > chunk.length) {
            throw new IOException("Element chunk is truncated.");
        }
        int newSize = base + attrs.size() * attributeSize
                + (chunk.length - tailStart);
        int padded = Le.align4(newSize);
        byte[] out = new byte[padded];
        System.arraycopy(chunk, 0, out, 0, base);
        for (int i = 0; i < attrs.size(); i++) {
            Attr a = attrs.get(i);
            int off = base + i * attributeSize;
            System.arraycopy(a.record, 0, out, off,
                    Math.min(a.record.length, attributeSize));
            Le.put32(out, off, a.ns);
            Le.put32(out, off + 4, a.name);
            Le.put32(out, off + 8, a.rawValue);
            Le.put16(out, off + 12, 8);       // typed value size
            out[off + 14] = 0;                // reserved
            out[off + 15] = (byte) a.dataType;
            Le.put32(out, off + 16, a.data);
        }
        System.arraycopy(chunk, tailStart, out,
                base + attrs.size() * attributeSize,
                chunk.length - tailStart);
        Le.put32(out, 4, padded);
        Le.put16(out, 28, attrs.size());
        // idIndex/classIndex/styleIndex are 1-based attribute positions;
        // shift them when an earlier attribute was removed.
        int[] indexFields = new int[] {30, 32, 34};
        for (int f = 0; f < indexFields.length; f++) {
            int value = Le.u16(chunk, indexFields[f]);
            if (value == 0) {
                continue;
            }
            int removedBefore = 0;
            boolean removedItself = false;
            for (int i = 0; i < removedPositions.size(); i++) {
                int pos = removedPositions.get(i).intValue(); // 0-based
                if (pos < value - 1) {
                    removedBefore++;
                } else if (pos == value - 1) {
                    removedItself = true;
                }
            }
            Le.put16(out, indexFields[f],
                    removedItself ? 0 : value - removedBefore);
        }
        return out;
    }

    private Attr findAttr(List<Attr> attrs, String name, boolean androidNs) {
        for (int i = 0; i < attrs.size(); i++) {
            Attr a = attrs.get(i);
            if (!name.equals(stringAt(a.name))) {
                continue;
            }
            String ns = stringAt(a.ns);
            if (androidNs) {
                if (a.ns == NO_INDEX || ANDROID_NS.equals(ns)) {
                    return a;
                }
            } else if (a.ns == NO_INDEX) {
                return a;
            }
        }
        return null;
    }

    private String attrStringValue(Attr a) {
        if (a == null) {
            return null;
        }
        if (a.dataType == TYPE_STRING) {
            return stringAt(a.data);
        }
        if (a.rawValue != NO_INDEX) {
            return stringAt(a.rawValue);
        }
        return null;
    }

    private void setStringAttr(Attr a, String value) {
        if (a.rawValue != NO_INDEX) {
            scrubIndices.add(Integer.valueOf(a.rawValue));
        }
        if (a.dataType == TYPE_STRING && a.data >= 0) {
            scrubIndices.add(Integer.valueOf(a.data));
        }
        int index = intern(value);
        a.rawValue = index;
        a.dataType = TYPE_STRING;
        a.data = index;
    }

    private void setBooleanAttr(Attr a, boolean value) {
        if (a.rawValue != NO_INDEX) {
            scrubIndices.add(Integer.valueOf(a.rawValue));
        }
        a.rawValue = NO_INDEX;
        a.dataType = TYPE_BOOLEAN;
        a.data = value ? -1 : 0;
    }

    private Attr newAttr(String name, int attributeSize) {
        Attr a = new Attr();
        a.ns = intern(ANDROID_NS);
        a.name = intern(name);
        a.rawValue = NO_INDEX;
        a.record = new byte[Math.max(20, attributeSize)];
        Integer resId = ATTR_IDS.get(name);
        if (resId != null) {
            resourceIdsToSet.put(Integer.valueOf(a.name), resId);
        }
        return a;
    }

    private void ensureBoolean(List<Attr> attrs, String name, boolean value,
                               int attributeSize) {
        Attr a = findAttr(attrs, name, true);
        if (a == null) {
            a = newAttr(name, attributeSize);
            attrs.add(a);
        }
        setBooleanAttr(a, value);
    }

    // ------------------------------------------------------------------
    // Inspection
    // ------------------------------------------------------------------

    ManifestInfo inspectManifest() throws IOException {
        ManifestInfo info = new ManifestInfo();
        long versionCode = 0;
        long versionCodeMajor = 0;
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            if (Le.u16(chunk, 0) != CHUNK_START_ELEMENT) {
                continue;
            }
            String element = stringAt(Le.u32(chunk, 20));
            List<Attr> attrs = readAttrs(chunk);
            if ("manifest".equals(element)) {
                info.packageName = attrStringValue(
                        findAttr(attrs, "package", false));
                info.splitName = attrStringValue(
                        findAttr(attrs, "split", false));
                Attr code = findAttr(attrs, "versionCode", true);
                if (code != null && code.dataType == TYPE_INT_DEC) {
                    versionCode = code.data & 0xFFFFFFFFL;
                }
                Attr major = findAttr(attrs, "versionCodeMajor", true);
                if (major != null && major.dataType == TYPE_INT_DEC) {
                    versionCodeMajor = major.data & 0xFFFFFFFFL;
                }
                info.versionName = attrStringValue(
                        findAttr(attrs, "versionName", true));
            } else if ("application".equals(element)) {
                Attr label = findAttr(attrs, "label", true);
                if (label != null && label.dataType == TYPE_STRING) {
                    info.label = stringAt(label.data);
                }
            } else if ("uses-permission".equals(element)
                    || "uses-permission-sdk-23".equals(element)
                    || "uses-permission-sdk-m".equals(element)) {
                String name = attrStringValue(findAttr(attrs, "name", true));
                if (name != null && !info.permissions.contains(name)) {
                    info.permissions.add(name);
                }
            }
        }
        info.versionCode = (versionCodeMajor << 32) | versionCode;
        return info;
    }

    /** Test/inspection helper: string value of an attribute, or null. */
    String elementAttrString(String element, String attrName)
            throws IOException {
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            if (Le.u16(chunk, 0) != CHUNK_START_ELEMENT) {
                continue;
            }
            if (!element.equals(stringAt(Le.u32(chunk, 20)))) {
                continue;
            }
            List<Attr> attrs = readAttrs(chunk);
            for (int j = 0; j < attrs.size(); j++) {
                if (attrName.equals(stringAt(attrs.get(j).name))) {
                    return attrStringValue(attrs.get(j));
                }
            }
            return null;
        }
        return null;
    }

    /** Test/inspection helper: boolean attribute value, or null. */
    Boolean elementAttrBoolean(String element, String attrName)
            throws IOException {
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            if (Le.u16(chunk, 0) != CHUNK_START_ELEMENT) {
                continue;
            }
            if (!element.equals(stringAt(Le.u32(chunk, 20)))) {
                continue;
            }
            List<Attr> attrs = readAttrs(chunk);
            for (int j = 0; j < attrs.size(); j++) {
                Attr a = attrs.get(j);
                if (attrName.equals(stringAt(a.name))) {
                    if (a.dataType == TYPE_BOOLEAN) {
                        return Boolean.valueOf(a.data != 0);
                    }
                    return null;
                }
            }
            return null;
        }
        return null;
    }

    boolean hasElement(String element) throws IOException {
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            if (Le.u16(chunk, 0) == CHUNK_START_ELEMENT
                    && element.equals(stringAt(Le.u32(chunk, 20)))) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Read-only element snapshots (custom icon engine)
    // ------------------------------------------------------------------

    /** One attribute of an {@link ElementSnapshot}. */
    static final class AttrSnapshot {
        String namespace;   // null when the attribute has no namespace
        String name;
        int dataType;       // Res_value type, e.g. 0x01 reference
        int data;           // Res_value data (resource ID for references)
        String stringValue; // decoded value for string attributes
    }

    /** One start element, with its nesting depth (root is 0). */
    static final class ElementSnapshot {
        String name;
        int depth;
        final List<AttrSnapshot> attrs = new ArrayList<AttrSnapshot>();

        /**
         * Finds an attribute by name. With {@code androidNs} the
         * attribute must be in the android namespace or carry no
         * namespace (the same tolerance as the manifest editor);
         * otherwise it must carry no namespace.
         */
        AttrSnapshot attr(String attrName, boolean androidNs) {
            for (int i = 0; i < attrs.size(); i++) {
                AttrSnapshot a = attrs.get(i);
                if (!attrName.equals(a.name)) {
                    continue;
                }
                if (androidNs) {
                    if (a.namespace == null
                            || ANDROID_NS.equals(a.namespace)) {
                        return a;
                    }
                } else if (a.namespace == null) {
                    return a;
                }
            }
            return null;
        }
    }

    /**
     * Every start element in document order with nesting depth, so
     * callers can walk a manifest (application/activity icons) or an
     * adaptive-icon drawable (background/foreground/monochrome layers)
     * without editing anything.
     */
    List<ElementSnapshot> elements() throws IOException {
        List<ElementSnapshot> result = new ArrayList<ElementSnapshot>();
        int depth = 0;
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            int type = Le.u16(chunk, 0);
            if (type == CHUNK_START_ELEMENT) {
                ElementSnapshot element = new ElementSnapshot();
                element.name = stringAt(Le.u32(chunk, 20));
                element.depth = depth;
                List<Attr> attrs = readAttrs(chunk);
                for (int j = 0; j < attrs.size(); j++) {
                    Attr a = attrs.get(j);
                    AttrSnapshot snapshot = new AttrSnapshot();
                    snapshot.namespace = stringAt(a.ns);
                    snapshot.name = stringAt(a.name);
                    snapshot.dataType = a.dataType;
                    snapshot.data = a.data;
                    snapshot.stringValue = attrStringValue(a);
                    element.attrs.add(snapshot);
                }
                result.add(element);
                depth++;
            } else if (type == CHUNK_END_ELEMENT) {
                if (depth > 0) {
                    depth--;
                }
            }
        }
        return result;
    }

    // ------------------------------------------------------------------
    // Editing
    // ------------------------------------------------------------------

    /**
     * Replaces the package prefix of an identity value. Returns the new
     * value, or null when the value does not carry the original package.
     * Semicolon-separated authority lists are handled part by part.
     */
    static String replaceIdentity(String value, String original,
                                  String clone) {
        if (value == null || original == null) {
            return null;
        }
        if (value.indexOf(';') >= 0) {
            String[] parts = value.split(";", -1);
            boolean changed = false;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < parts.length; i++) {
                String replaced = replaceIdentity(parts[i], original, clone);
                if (replaced != null) {
                    changed = true;
                    sb.append(replaced);
                } else {
                    sb.append(parts[i]);
                }
                if (i < parts.length - 1) {
                    sb.append(';');
                }
            }
            return changed ? sb.toString() : null;
        }
        if (value.equals(original)) {
            return clone;
        }
        if (value.startsWith(original + ".")
                || value.startsWith(original + ":")) {
            return clone + value.substring(original.length());
        }
        return null;
    }

    byte[] transform(EditSpec spec) throws IOException {
        List<byte[]> outChunks = new ArrayList<byte[]>();
        int skipDepth = 0;
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            int type = Le.u16(chunk, 0);
            if (skipDepth > 0) {
                if (type == CHUNK_START_ELEMENT) {
                    skipDepth++;
                } else if (type == CHUNK_END_ELEMENT) {
                    skipDepth--;
                }
                continue;
            }
            if (type != CHUNK_START_ELEMENT) {
                outChunks.add(chunk);
                continue;
            }
            String element = stringAt(Le.u32(chunk, 20));
            List<Attr> attrs = readAttrs(chunk);
            int attributeSize = Le.u16(chunk, 26);

            if (spec.manifestMode && shouldRemoveElement(element, attrs,
                    spec)) {
                skipDepth = 1;
                continue;
            }

            List<Integer> removedPositions = new ArrayList<Integer>();
            boolean changed = editElement(element, attrs, spec,
                    attributeSize, removedPositions);
            if (changed) {
                outChunks.add(writeElement(chunk, attrs, removedPositions));
            } else {
                outChunks.add(chunk);
            }
        }
        // Swap in the edited chunk list, then rebuild pool/resource map.
        chunks.clear();
        chunks.addAll(outChunks);
        // Pool and resource map indices may have shifted only if chunks
        // before them were removed; they are normally first, but recompute.
        poolChunkIndex = -1;
        resourceMapChunkIndex = -1;
        for (int i = 0; i < chunks.size(); i++) {
            int type = Le.u16(chunks.get(i), 0);
            if (type == CHUNK_STRING_POOL && poolChunkIndex < 0) {
                poolChunkIndex = i;
            } else if (type == CHUNK_RESOURCE_MAP
                    && resourceMapChunkIndex < 0) {
                resourceMapChunkIndex = i;
            }
        }
        rebuildPoolAndResourceMap(spec);
        return serialize();
    }

    private boolean shouldRemoveElement(String element, List<Attr> attrs,
                                        EditSpec spec) {
        if ("original-package".equals(element)) {
            return true;
        }
        if ("uses-permission".equals(element)
                || "uses-permission-sdk-23".equals(element)
                || "uses-permission-sdk-m".equals(element)) {
            String name = attrStringValue(findAttr(attrs, "name", true));
            if (name != null && spec.removePermissions != null
                    && spec.removePermissions.contains(name)) {
                Attr nameAttr = findAttr(attrs, "name", true);
                if (nameAttr != null) {
                    if (nameAttr.rawValue != NO_INDEX) {
                        scrubIndices.add(
                                Integer.valueOf(nameAttr.rawValue));
                    }
                    if (nameAttr.dataType == TYPE_STRING) {
                        scrubIndices.add(Integer.valueOf(nameAttr.data));
                    }
                }
                return true;
            }
        }
        return false;
    }

    private boolean editElement(String element, List<Attr> attrs,
                                EditSpec spec, int attributeSize,
                                List<Integer> removedPositions) {
        boolean changed = false;

        // Generic identity attributes on any element.
        for (int i = 0; i < attrs.size(); i++) {
            Attr a = attrs.get(i);
            String attrName = stringAt(a.name);
            if (attrName != null && IDENTITY_ATTRS.contains(attrName)) {
                String value = attrStringValue(a);
                String replaced = replaceIdentity(value,
                        spec.originalPackage, spec.clonePackage);
                if (replaced != null) {
                    setStringAttr(a, replaced);
                    changed = true;
                }
            }
        }

        if (!spec.manifestMode) {
            return changed;
        }

        // C1: relative component class names must be expanded against the
        // ORIGINAL package before the manifest package changes. Otherwise
        // Android resolves ".MainActivity" under the clone package, where
        // no such class exists, and the clone crashes on launch.
        changed |= expandComponentNames(element, attrs, spec);

        if ("manifest".equals(element)) {
            Attr pkg = findAttr(attrs, "package", false);
            if (pkg != null) {
                setStringAttr(pkg, spec.clonePackage);
                changed = true;
            }
            // Remove sharedUserId: a clone must not share the original
            // app's user id (and Android would reject the mismatch).
            for (int i = attrs.size() - 1; i >= 0; i--) {
                Attr a = attrs.get(i);
                if ("sharedUserId".equals(stringAt(a.name))) {
                    if (a.rawValue != NO_INDEX) {
                        scrubIndices.add(Integer.valueOf(a.rawValue));
                    }
                    if (a.dataType == TYPE_STRING) {
                        scrubIndices.add(Integer.valueOf(a.data));
                    }
                    attrs.remove(i);
                    removedPositions.add(Integer.valueOf(i));
                    changed = true;
                }
            }
        } else if ("application".equals(element) && !spec.splitManifest) {
            // Split manifests skip this whole block: their <application>
            // element (label, hasCode, and every other flag) must remain
            // exactly as the split declares it. The clone label/badge
            // belongs to the base APK only, and forcing
            // extractNativeLibs/allowBackup/usesCleartextTraffic onto a
            // split can make Android reject the split set.
            if (spec.label != null && spec.label.length() > 0) {
                Attr label = findAttr(attrs, "label", true);
                if (label == null) {
                    label = newAttr("label", attributeSize);
                    attrs.add(label);
                }
                setStringAttr(label, spec.label);
                changed = true;
            }
            // Native libraries must be extractable so the clone installs
            // even when library alignment in the rewritten zip differs.
            ensureBoolean(attrs, "extractNativeLibs", true, attributeSize);
            changed = true;
            if (spec.harden) {
                ensureBoolean(attrs, "allowBackup", false, attributeSize);
                ensureBoolean(attrs, "usesCleartextTraffic", false,
                        attributeSize);
            }
        } else if ("permission".equals(element)
                || "permission-group".equals(element)
                || "permission-tree".equals(element)
                || "uses-permission".equals(element)
                || "uses-permission-sdk-23".equals(element)
                || "uses-permission-sdk-m".equals(element)
                || "package".equals(element)) {
            // Custom permission definitions and requests, and package
            // queries, follow the clone identity. (For "package" this is
            // the <queries><package android:name="..."/> form; only an
            // exact match with the original is rewritten.)
            Attr name = findAttr(attrs, "name", true);
            if (name != null) {
                String value = attrStringValue(name);
                String replaced = null;
                if ("package".equals(element)) {
                    if (spec.originalPackage.equals(value)) {
                        replaced = spec.clonePackage;
                    }
                } else {
                    replaced = replaceIdentity(value, spec.originalPackage,
                            spec.clonePackage);
                }
                if (replaced != null) {
                    setStringAttr(name, replaced);
                    changed = true;
                }
            }
        } else if ("instrumentation".equals(element)) {
            Attr target = findAttr(attrs, "targetPackage", true);
            if (target != null
                    && spec.originalPackage.equals(attrStringValue(target))) {
                setStringAttr(target, spec.clonePackage);
                changed = true;
            }
        }
        return changed;
    }

    private boolean expandComponentNames(String element, List<Attr> attrs,
                                         EditSpec spec) {
        boolean changed = false;
        String[] classAttrs = null;
        if ("application".equals(element)) {
            classAttrs = new String[] {"name", "backupAgent",
                    "appComponentFactory", "manageSpaceActivity",
                    "zygotePreloadName"};
        } else if ("activity".equals(element)
                || "service".equals(element)
                || "receiver".equals(element)
                || "provider".equals(element)
                || "instrumentation".equals(element)) {
            classAttrs = new String[] {"name", "parentActivityName"};
        } else if ("activity-alias".equals(element)) {
            // The alias name itself stays relative so it resolves under
            // the clone package; only its target class is expanded.
            classAttrs = new String[] {"targetActivity"};
        }
        if (classAttrs != null) {
            for (int i = 0; i < classAttrs.length; i++) {
                Attr a = findAttr(attrs, classAttrs[i], true);
                if (a == null) continue;
                String expanded = expandClassName(attrStringValue(a),
                        spec.originalPackage);
                if (expanded != null) {
                    setStringAttr(a, expanded);
                    changed = true;
                }
            }
        }
        if ("application".equals(element)
                || "activity".equals(element)
                || "activity-alias".equals(element)
                || "service".equals(element)
                || "receiver".equals(element)
                || "provider".equals(element)) {
            String[] affinityAttrs = {"process", "taskAffinity"};
            for (int i = 0; i < affinityAttrs.length; i++) {
                Attr a = findAttr(attrs, affinityAttrs[i], true);
                if (a == null) continue;
                String value = attrStringValue(a);
                // ":remote" private processes stay as-is; a leading dot
                // is package-relative and must keep pointing at the
                // original identity the classes were built with.
                if (value != null && value.startsWith(".")) {
                    setStringAttr(a, spec.originalPackage + value);
                    changed = true;
                }
            }
        }
        return changed;
    }

    private static String expandClassName(String value, String pkg) {
        if (value == null || value.length() == 0 || pkg == null) {
            return null;
        }
        if (value.startsWith(".")) {
            return pkg + value;
        }
        if (value.indexOf('.') < 0) {
            return pkg + "." + value;
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Pool / resource map rebuild and serialization
    // ------------------------------------------------------------------

    private Set<Integer> referencedStringIndices() throws IOException {
        Set<Integer> refs = new HashSet<Integer>();
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            int type = Le.u16(chunk, 0);
            if (type == CHUNK_START_ELEMENT
                    || type == CHUNK_END_ELEMENT) {
                addRef(refs, Le.u32(chunk, 12)); // comment
                addRef(refs, Le.u32(chunk, 16)); // namespace
                addRef(refs, Le.u32(chunk, 20)); // name
                if (type == CHUNK_START_ELEMENT) {
                    List<Attr> attrs = readAttrs(chunk);
                    for (int j = 0; j < attrs.size(); j++) {
                        Attr a = attrs.get(j);
                        addRef(refs, a.ns);
                        addRef(refs, a.name);
                        addRef(refs, a.rawValue);
                        if (a.dataType == TYPE_STRING) {
                            addRef(refs, a.data);
                        }
                    }
                }
            } else if (type == CHUNK_START_NAMESPACE
                    || type == CHUNK_END_NAMESPACE) {
                addRef(refs, Le.u32(chunk, 12));
                addRef(refs, Le.u32(chunk, 16)); // prefix
                addRef(refs, Le.u32(chunk, 20)); // uri
            } else if (type == CHUNK_CDATA) {
                addRef(refs, Le.u32(chunk, 12));
                addRef(refs, Le.u32(chunk, 16)); // data string
                if ((chunk[23] & 0xFF) == TYPE_STRING) {
                    addRef(refs, Le.u32(chunk, 24));
                }
            }
        }
        return refs;
    }

    private static void addRef(Set<Integer> refs, int index) {
        if (index >= 0) {
            refs.add(Integer.valueOf(index));
        }
    }

    private void rebuildPoolAndResourceMap(EditSpec spec)
            throws IOException {
        Set<Integer> refs = referencedStringIndices();
        // Decide which original strings can be scrubbed: recorded during
        // edits and no longer referenced anywhere.
        List<Integer> scrub = new ArrayList<Integer>();
        for (Integer index : scrubIndices) {
            int i = index.intValue();
            if (i >= 0 && i < strings.size() && !refs.contains(index)) {
                scrub.add(index);
            }
        }
        if (!appendedStrings.isEmpty() || !scrub.isEmpty()) {
            chunks.set(poolChunkIndex, rebuildPool(scrub, spec));
        }
        if (!resourceIdsToSet.isEmpty()) {
            byte[] map = rebuildResourceMap();
            if (resourceMapChunkIndex >= 0) {
                chunks.set(resourceMapChunkIndex, map);
            } else {
                chunks.add(poolChunkIndex + 1, map);
                resourceMapChunkIndex = poolChunkIndex + 1;
            }
        }
    }

    private byte[] rebuildPool(List<Integer> scrub, EditSpec spec)
            throws IOException {
        byte[] old = chunks.get(poolChunkIndex);
        int oldStringCount = strings.size();
        int newStringCount = oldStringCount + appendedStrings.size();
        int stringDataEnd = (poolStyleCount > 0 && poolStylesStart > 0)
                ? poolStylesStart : old.length;
        int stringDataLen = stringDataEnd - poolStringsStart;
        if (stringDataLen < 0) {
            throw new IOException("String pool data range is invalid.");
        }
        byte[] stringData = new byte[stringDataLen];
        System.arraycopy(old, poolStringsStart, stringData, 0,
                stringDataLen);
        for (int i = 0; i < scrub.size(); i++) {
            scrubPoolString(stringData, scrub.get(i).intValue(), spec);
        }

        ByteArrayOutputStream appended = new ByteArrayOutputStream();
        int[] appendedOffsets = new int[appendedStrings.size()];
        for (int i = 0; i < appendedStrings.size(); i++) {
            appendedOffsets[i] = stringDataLen + appended.size();
            byte[] encoded = encodePoolString(appendedStrings.get(i));
            appended.write(encoded, 0, encoded.length);
        }
        byte[] appendedBytes = appended.toByteArray();

        int newStringsStart = poolHeaderSize
                + (newStringCount + poolStyleCount) * 4;
        int afterStrings = newStringsStart + stringDataLen
                + appendedBytes.length;
        int newStylesStart = 0;
        int stylesLen = 0;
        if (poolStyleCount > 0) {
            if (poolStylesStart <= 0 || poolStylesStart > old.length) {
                throw new IOException("String pool styles are invalid.");
            }
            stylesLen = old.length - poolStylesStart;
            newStylesStart = Le.align4(afterStrings);
        }
        int total = Le.align4(afterStrings
                + (poolStyleCount > 0
                        ? (newStylesStart - afterStrings) + stylesLen : 0));
        byte[] out = new byte[total];
        // Header: copy the original (preserving any extension bytes),
        // then update the fields that changed.
        System.arraycopy(old, 0, out, 0,
                Math.min(poolHeaderSize, old.length));
        Le.put16(out, 0, CHUNK_STRING_POOL);
        Le.put16(out, 2, poolHeaderSize);
        Le.put32(out, 4, total);
        Le.put32(out, 8, newStringCount);
        Le.put32(out, 12, poolStyleCount);
        int flags = poolFlags;
        if (!appendedStrings.isEmpty()) {
            flags &= ~1; // appended strings break sorted order
        }
        Le.put32(out, 16, flags);
        Le.put32(out, 20, newStringsStart);
        Le.put32(out, 24, newStylesStart);
        for (int i = 0; i < oldStringCount; i++) {
            Le.put32(out, poolHeaderSize + i * 4, poolOffsets[i]);
        }
        for (int i = 0; i < appendedOffsets.length; i++) {
            Le.put32(out, poolHeaderSize + (oldStringCount + i) * 4,
                    appendedOffsets[i]);
        }
        for (int i = 0; i < poolStyleCount; i++) {
            Le.put32(out, poolHeaderSize + (newStringCount + i) * 4,
                    poolStyleOffsets[i]);
        }
        System.arraycopy(stringData, 0, out, newStringsStart, stringDataLen);
        System.arraycopy(appendedBytes, 0, out,
                newStringsStart + stringDataLen, appendedBytes.length);
        if (poolStyleCount > 0) {
            System.arraycopy(old, poolStylesStart, out, newStylesStart,
                    stylesLen);
        }
        return out;
    }

    /**
     * Erases an unreferenced original string in place. Package-identity
     * strings are overwritten with the clone prefix (same length, stays a
     * valid string); other strings have their content zeroed.
     */
    private void scrubPoolString(byte[] stringData, int index,
                                 EditSpec spec) throws IOException {
        if (index < poolStyleCount && poolStyleOffsets[index] != -1) {
            // A styled string; leave its bytes alone.
            return;
        }
        String value = strings.get(index);
        int pos = poolOffsets[index];
        if (pos < 0 || pos >= stringData.length) {
            return;
        }
        String replaced = replaceIdentity(value, spec.originalPackage,
                spec.clonePackage);
        if (replaced != null && replaced.length() == value.length()) {
            writePoolStringContent(stringData, pos, replaced);
            return;
        }
        // Zero the content bytes, keeping the length prefixes.
        if (poolUtf8) {
            int[] p = new int[] {pos};
            readUtf8Length(stringData, p);
            int byteLen = readUtf8Length(stringData, p);
            for (int i = 0; i < byteLen && p[0] + i < stringData.length;
                    i++) {
                stringData[p[0] + i] = 0;
            }
        } else {
            int first = Le.u16(stringData, pos);
            int len;
            int start;
            if ((first & 0x8000) != 0) {
                len = ((first & 0x7FFF) << 16)
                        | Le.u16(stringData, pos + 2);
                start = pos + 4;
            } else {
                len = first;
                start = pos + 2;
            }
            for (int i = 0; i < len * 2 && start + i < stringData.length;
                    i++) {
                stringData[start + i] = 0;
            }
        }
    }

    /** Overwrites string content in place; lengths must match. */
    private void writePoolStringContent(byte[] stringData, int pos,
                                        String value) throws IOException {
        if (poolUtf8) {
            int[] p = new int[] {pos};
            readUtf8Length(stringData, p);
            int byteLen = readUtf8Length(stringData, p);
            byte[] bytes = value.getBytes(Charset.forName("UTF-8"));
            if (bytes.length != byteLen) {
                return;
            }
            System.arraycopy(bytes, 0, stringData, p[0], byteLen);
        } else {
            int first = Le.u16(stringData, pos);
            int start = ((first & 0x8000) != 0) ? pos + 4 : pos + 2;
            for (int i = 0; i < value.length(); i++) {
                int off = start + i * 2;
                if (off + 1 >= stringData.length) {
                    return;
                }
                Le.put16(stringData, off, value.charAt(i));
            }
        }
    }

    private byte[] rebuildResourceMap() throws IOException {
        int[] ids = new int[0];
        if (resourceMapChunkIndex >= 0) {
            byte[] old = chunks.get(resourceMapChunkIndex);
            int headerSize = Le.u16(old, 2);
            int count = Math.max(0, (old.length - headerSize) / 4);
            ids = new int[count];
            for (int i = 0; i < count; i++) {
                ids[i] = Le.u32(old, headerSize + i * 4);
            }
        }
        int needed = ids.length;
        for (Integer index : resourceIdsToSet.keySet()) {
            needed = Math.max(needed, index.intValue() + 1);
        }
        int[] outIds = new int[needed];
        System.arraycopy(ids, 0, outIds, 0, ids.length);
        for (Map.Entry<Integer, Integer> e : resourceIdsToSet.entrySet()) {
            outIds[e.getKey().intValue()] = e.getValue().intValue();
        }
        byte[] out = new byte[8 + needed * 4];
        Le.put16(out, 0, CHUNK_RESOURCE_MAP);
        Le.put16(out, 2, 8);
        Le.put32(out, 4, out.length);
        for (int i = 0; i < needed; i++) {
            Le.put32(out, 8 + i * 4, outIds[i]);
        }
        return out;
    }

    private byte[] serialize() {
        int total = 8;
        for (int i = 0; i < chunks.size(); i++) {
            total += chunks.get(i).length;
        }
        byte[] out = new byte[total];
        Le.put16(out, 0, CHUNK_XML);
        Le.put16(out, 2, 8);
        Le.put32(out, 4, total);
        int off = 8;
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            System.arraycopy(chunk, 0, out, off, chunk.length);
            off += chunk.length;
        }
        return out;
    }
}
