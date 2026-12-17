// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.IOException;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;

/**
 * Read-only parser for {@code resources.arsc} (ResTable), just deep
 * enough to resolve a resource ID to its per-configuration values.
 * The custom icon engine uses it to find every file an icon resource
 * points at (each density, the anydpi adaptive-icon XML, and so on)
 * in the base APK and in every split.
 *
 * <p>Understood layout: the global string pool, package chunks
 * (including several packages and a non-zero typeIdOffset), type
 * chunks with normal, sparse ({@code FLAG_SPARSE}) and 16-bit
 * ({@code FLAG_OFFSET16}) entry offset tables, and simple, compact
 * ({@code FLAG_COMPACT}) and complex ({@code FLAG_COMPLEX}) entries.
 * Complex entries are reported with {@link Value#TYPE_COMPLEX} so the
 * caller can refuse them; their bag contents are never interpreted.
 * Unknown chunks (type specs, library, overlayable, ...) are skipped
 * by size. Anything structurally inconsistent raises
 * {@link IOException}; the caller fails closed.</p>
 *
 * <p>Configuration matching is deliberately not done: an icon must be
 * replaced in <em>every</em> configuration, so all values of the
 * resource across all type chunks are returned.</p>
 */
final class ResourceTable {

    // Res_value data types (androidfw ResourceTypes.h).
    static final int TYPE_NULL = 0x00;
    static final int TYPE_REFERENCE = 0x01;
    static final int TYPE_ATTRIBUTE = 0x02;
    static final int TYPE_STRING = 0x03;
    static final int TYPE_DYNAMIC_REFERENCE = 0x07;
    static final int TYPE_DYNAMIC_ATTRIBUTE = 0x08;
    static final int TYPE_COLOR_ARGB8 = 0x1C;
    static final int TYPE_COLOR_RGB8 = 0x1D;
    static final int TYPE_COLOR_ARGB4 = 0x1E;
    static final int TYPE_COLOR_RGB4 = 0x1F;

    private static final int CHUNK_STRING_POOL = 0x0001;
    private static final int CHUNK_TABLE = 0x0002;
    private static final int CHUNK_PACKAGE = 0x0200;
    private static final int CHUNK_TYPE = 0x0201;

    private static final int TYPE_FLAG_SPARSE = 0x01;
    private static final int TYPE_FLAG_OFFSET16 = 0x02;

    private static final int ENTRY_FLAG_COMPLEX = 0x0001;
    private static final int ENTRY_FLAG_COMPACT = 0x0008;

    private static final int NO_ENTRY = -1;          // 0xFFFFFFFF
    private static final int NO_ENTRY_OFFSET16 = 0xFFFF;

    private static final int MAX_STRINGS = 1000000;
    private static final int MAX_TYPE_CHUNKS = 100000;
    private static final int MAX_ENTRY_COUNT = 1000000;

    /** One per-configuration value of a resource. */
    static final class Value {
        /** Sentinel dataType for a complex (bag) entry. */
        static final int TYPE_COMPLEX = -1;

        int dataType;
        int data;
        /** Decoded global-pool string when dataType is TYPE_STRING. */
        String string;

        boolean isColor() {
            return dataType >= TYPE_COLOR_ARGB8
                    && dataType <= TYPE_COLOR_RGB4;
        }

        boolean isReference() {
            return dataType == TYPE_REFERENCE
                    || dataType == TYPE_DYNAMIC_REFERENCE;
        }
    }

    /** One ResTable_type chunk: one configuration of one type. */
    private static final class TypeChunk {
        int packageId;
        int typeId;        // effective ID (chunk id + typeIdOffset)
        int flags;
        int entryCount;    // entries present (sparse) or total slots
        int chunkOffset;
        int chunkSize;
        int headerSize;
        int entriesStart;  // relative to chunkOffset
    }

    private final byte[] arsc;
    private final List<TypeChunk> typeChunks =
            new ArrayList<TypeChunk>();

    // Global string pool, decoded lazily (a large table can hold a
    // hundred thousand strings; an icon lookup needs a handful).
    private int poolOffset = -1;
    private int poolSize;
    private int poolHeaderSize;
    private int poolStringCount;
    private int poolStringsStart;
    private boolean poolUtf8;
    private String[] poolCache;

    private ResourceTable(byte[] arsc) {
        this.arsc = arsc;
    }

    static ResourceTable parse(byte[] arsc) throws IOException {
        if (arsc == null || arsc.length < 12
                || Le.u16(arsc, 0) != CHUNK_TABLE) {
            throw new IOException("Not a resources.arsc file.");
        }
        int headerSize = Le.u16(arsc, 2);
        int size = Le.u32(arsc, 4);
        if (headerSize < 12 || size < headerSize || size > arsc.length) {
            throw new IOException("resources.arsc header is invalid.");
        }
        ResourceTable table = new ResourceTable(arsc);
        int off = headerSize;
        while (off + 8 <= size) {
            int type = Le.u16(arsc, off);
            int chunkHeader = Le.u16(arsc, off + 2);
            int chunkSize = Le.u32(arsc, off + 4);
            if (chunkSize < 8 || chunkHeader < 8
                    || chunkHeader > chunkSize
                    || off + chunkSize > size) {
                throw new IOException("resources.arsc chunk at offset "
                        + off + " has an invalid size.");
            }
            if (type == CHUNK_STRING_POOL && table.poolOffset < 0) {
                table.parseGlobalPool(off, chunkSize);
            } else if (type == CHUNK_PACKAGE) {
                table.parsePackage(off, chunkHeader, chunkSize);
            }
            // Other top-level chunks are skipped by size.
            off += chunkSize;
        }
        return table;
    }

    private void parseGlobalPool(int off, int chunkSize)
            throws IOException {
        if (chunkSize < 28) {
            throw new IOException(
                    "Resource string pool chunk is too small.");
        }
        poolHeaderSize = Le.u16(arsc, off + 2);
        poolStringCount = Le.u32(arsc, off + 8);
        int styleCount = Le.u32(arsc, off + 12);
        int flags = Le.u32(arsc, off + 16);
        poolStringsStart = Le.u32(arsc, off + 20);
        poolUtf8 = (flags & 0x100) != 0;
        if (poolStringCount < 0 || poolStringCount > MAX_STRINGS
                || styleCount < 0 || styleCount > MAX_STRINGS
                || poolHeaderSize < 28
                || (long) poolHeaderSize
                        + (long) (poolStringCount + styleCount) * 4L
                        > chunkSize
                || poolStringsStart < poolHeaderSize
                || poolStringsStart > chunkSize) {
            throw new IOException(
                    "Resource string pool layout is invalid.");
        }
        poolOffset = off;
        poolSize = chunkSize;
        poolCache = new String[poolStringCount];
    }

    private void parsePackage(int off, int headerSize, int chunkSize)
            throws IOException {
        if (headerSize < 12) {
            throw new IOException(
                    "resources.arsc package chunk is too small.");
        }
        int packageId = Le.u32(arsc, off + 8);
        // typeIdOffset sits after the fixed 128-char name and the
        // type/key string pool fields; older headers may omit it.
        int typeIdOffset = 0;
        if (headerSize >= 288) {
            typeIdOffset = Le.u32(arsc, off + 284);
            if (typeIdOffset < 0 || typeIdOffset > 255) {
                throw new IOException("resources.arsc package at offset "
                        + off + " has an invalid type ID offset.");
            }
        }
        int sub = off + headerSize;
        int end = off + chunkSize;
        while (sub + 8 <= end) {
            int type = Le.u16(arsc, sub);
            int subHeader = Le.u16(arsc, sub + 2);
            int subSize = Le.u32(arsc, sub + 4);
            if (subSize < 8 || subHeader < 8 || subHeader > subSize
                    || sub + subSize > end) {
                throw new IOException("resources.arsc package chunk at "
                        + "offset " + sub + " has an invalid size.");
            }
            if (type == CHUNK_TYPE) {
                parseTypeChunk(sub, subHeader, subSize, packageId,
                        typeIdOffset);
            }
            // Type/key string pools, type specs, library and
            // overlayable chunks need no interpretation here.
            sub += subSize;
        }
    }

    private void parseTypeChunk(int off, int headerSize, int chunkSize,
                                int packageId, int typeIdOffset)
            throws IOException {
        if (typeChunks.size() >= MAX_TYPE_CHUNKS) {
            throw new IOException(
                    "resources.arsc has too many type chunks.");
        }
        // ResTable_type: header(8) + id/flags/reserved(4)
        // + entryCount(4) + entriesStart(4) + config.
        if (headerSize < 20 || chunkSize < headerSize) {
            throw new IOException(
                    "resources.arsc type chunk is too small.");
        }
        TypeChunk chunk = new TypeChunk();
        chunk.packageId = packageId;
        chunk.typeId = (arsc[off + 8] & 0xFF) + typeIdOffset;
        chunk.flags = arsc[off + 9] & 0xFF;
        chunk.entryCount = Le.u32(arsc, off + 12);
        chunk.entriesStart = Le.u32(arsc, off + 16);
        chunk.chunkOffset = off;
        chunk.chunkSize = chunkSize;
        chunk.headerSize = headerSize;
        if (chunk.entryCount < 0
                || chunk.entryCount > MAX_ENTRY_COUNT) {
            throw new IOException("resources.arsc type chunk has an "
                    + "invalid entry count.");
        }
        if ((chunk.flags & TYPE_FLAG_SPARSE) != 0
                && (chunk.flags & TYPE_FLAG_OFFSET16) != 0) {
            throw new IOException("resources.arsc type chunk is both "
                    + "sparse and offset16, which is not valid.");
        }
        // Sparse entries are 4 bytes each ({idx, offset}), offset16
        // entries 2 bytes each, normal entries 4 bytes each. The
        // offset table must fit inside the chunk.
        int offsetBytes = (chunk.flags & TYPE_FLAG_OFFSET16) != 0
                ? chunk.entryCount * 2 : chunk.entryCount * 4;
        if (chunk.entriesStart < headerSize
                || chunk.entriesStart > chunkSize
                || (long) headerSize + offsetBytes > chunkSize
                || chunk.entriesStart < headerSize + offsetBytes) {
            throw new IOException("resources.arsc type chunk layout "
                    + "is invalid.");
        }
        typeChunks.add(chunk);
    }

    /**
     * Every value of {@code resourceId} across all configurations in
     * this table, in chunk order. Empty when the resource is not
     * defined here at all (it may live in another split). Null-typed
     * values are included; the caller decides what they mean.
     */
    List<Value> valuesFor(int resourceId) throws IOException {
        int packageId = (resourceId >>> 24) & 0xFF;
        int typeId = (resourceId >>> 16) & 0xFF;
        int entryIndex = resourceId & 0xFFFF;
        List<Value> values = new ArrayList<Value>();
        for (int i = 0; i < typeChunks.size(); i++) {
            TypeChunk chunk = typeChunks.get(i);
            if (chunk.packageId != packageId
                    || chunk.typeId != typeId) {
                continue;
            }
            int offset = entryOffset(chunk, entryIndex);
            if (offset < 0) {
                continue; // not defined in this configuration
            }
            values.add(readEntry(chunk, offset));
        }
        return values;
    }

    /** Offset from entriesStart, or -1 when the entry is absent. */
    private int entryOffset(TypeChunk chunk, int entryIndex)
            throws IOException {
        int tableStart = chunk.chunkOffset + chunk.headerSize;
        if ((chunk.flags & TYPE_FLAG_SPARSE) != 0) {
            // entryCount counts only the entries present; each is
            // {uint16 idx, uint16 offset divided by 4}, sorted by idx.
            int lo = 0;
            int hi = chunk.entryCount - 1;
            while (lo <= hi) {
                int mid = (lo + hi) >>> 1;
                int idx = Le.u16(arsc, tableStart + mid * 4);
                if (idx < entryIndex) {
                    lo = mid + 1;
                } else if (idx > entryIndex) {
                    hi = mid - 1;
                } else {
                    return Le.u16(arsc, tableStart + mid * 4 + 2) * 4;
                }
            }
            return -1;
        }
        if (entryIndex >= chunk.entryCount) {
            return -1;
        }
        if ((chunk.flags & TYPE_FLAG_OFFSET16) != 0) {
            int offset = Le.u16(arsc, tableStart + entryIndex * 2);
            return offset == NO_ENTRY_OFFSET16 ? -1 : offset * 4;
        }
        int offset = Le.u32(arsc, tableStart + entryIndex * 4);
        return offset == NO_ENTRY ? -1 : offset;
    }

    private Value readEntry(TypeChunk chunk, int offset)
            throws IOException {
        int pos = chunk.chunkOffset + chunk.entriesStart + offset;
        int chunkEnd = chunk.chunkOffset + chunk.chunkSize;
        if (offset < 0 || pos < chunk.chunkOffset
                || pos + 8 > chunkEnd) {
            throw new IOException("resources.arsc entry offset points "
                    + "outside its type chunk.");
        }
        int size = Le.u16(arsc, pos);
        int flags = Le.u16(arsc, pos + 2);
        Value value = new Value();
        if ((flags & ENTRY_FLAG_COMPACT) != 0) {
            // Compact entry (8 bytes total): the size field holds the
            // key index, the high byte of flags holds the Res_value
            // data type, and the following uint32 is the data itself.
            value.dataType = (flags >>> 8) & 0xFF;
            value.data = Le.u32(arsc, pos + 4);
        } else if ((flags & ENTRY_FLAG_COMPLEX) != 0) {
            value.dataType = Value.TYPE_COMPLEX;
            value.data = 0;
            return value;
        } else {
            if (size < 8 || pos + size + 8 > chunkEnd) {
                throw new IOException(
                        "resources.arsc entry is truncated.");
            }
            // Res_value follows the entry header.
            value.dataType = arsc[pos + size + 3] & 0xFF;
            value.data = Le.u32(arsc, pos + size + 4);
        }
        if (value.dataType == TYPE_STRING) {
            value.string = poolString(value.data);
        }
        return value;
    }

    private String poolString(int index) throws IOException {
        if (poolOffset < 0) {
            throw new IOException("resources.arsc has no global string "
                    + "pool for a string resource value.");
        }
        if (index < 0 || index >= poolStringCount) {
            throw new IOException("resources.arsc string index "
                    + index + " is out of range.");
        }
        if (poolCache[index] != null) {
            return poolCache[index];
        }
        int rel = Le.u32(arsc,
                poolOffset + poolHeaderSize + index * 4);
        int pos = poolOffset + poolStringsStart + rel;
        int poolEnd = poolOffset + poolSize;
        if (rel < 0 || pos < poolOffset || pos >= poolEnd) {
            throw new IOException(
                    "resources.arsc string offset is out of range.");
        }
        String result;
        if (poolUtf8) {
            int[] p = new int[] {pos};
            readUtf8Length(p, poolEnd); // character length, not needed
            int byteLen = readUtf8Length(p, poolEnd);
            if (byteLen < 0 || p[0] + byteLen > poolEnd) {
                throw new IOException(
                        "resources.arsc string is truncated.");
            }
            result = new String(arsc, p[0], byteLen,
                    Charset.forName("UTF-8"));
        } else {
            int first = Le.u16(arsc, pos);
            int len;
            int start;
            if ((first & 0x8000) != 0) {
                len = ((first & 0x7FFF) << 16) | Le.u16(arsc, pos + 2);
                start = pos + 4;
            } else {
                len = first;
                start = pos + 2;
            }
            if (len < 0 || len > MAX_STRINGS
                    || start + len * 2 > poolEnd) {
                throw new IOException(
                        "resources.arsc string is truncated.");
            }
            char[] chars = new char[len];
            for (int i = 0; i < len; i++) {
                chars[i] = (char) Le.u16(arsc, start + i * 2);
            }
            result = new String(chars);
        }
        poolCache[index] = result;
        return result;
    }

    private int readUtf8Length(int[] p, int limit) throws IOException {
        if (p[0] >= limit) {
            throw new IOException(
                    "resources.arsc string is truncated.");
        }
        int b0 = arsc[p[0]++] & 0xFF;
        if ((b0 & 0x80) != 0) {
            if (p[0] >= limit) {
                throw new IOException(
                        "resources.arsc string is truncated.");
            }
            int b1 = arsc[p[0]++] & 0xFF;
            return ((b0 & 0x7F) << 8) | b1;
        }
        return b0;
    }
}
