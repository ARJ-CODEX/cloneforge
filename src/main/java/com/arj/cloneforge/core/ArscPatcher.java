// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.IOException;
import java.nio.charset.Charset;

/**
 * Same-length package-name rewriting inside resources.arsc.
 *
 * <p>Two places carry the package name: the ResTable_package name field
 * (UTF-16, fixed 128 characters) and string-pool values such as an
 * authority defined in strings.xml and referenced from the manifest.
 * String values use the same identity heuristic as the dex patcher, so
 * dotted class names stored as resources are left alone.</p>
 */
final class ArscPatcher {

    private static final int CHUNK_STRING_POOL = 0x0001;
    private static final int CHUNK_TABLE = 0x0002;
    private static final int CHUNK_PACKAGE = 0x0200;

    private ArscPatcher() {
    }

    /** Patches arsc bytes in place; returns how many values changed. */
    static int patch(byte[] arsc, String original, String clone)
            throws IOException {
        if (arsc.length < 12 || Le.u16(arsc, 0) != CHUNK_TABLE) {
            throw new IOException("Not a resources.arsc file.");
        }
        int headerSize = Le.u16(arsc, 2);
        int size = Le.u32(arsc, 4);
        if (headerSize < 12 || size > arsc.length) {
            throw new IOException("resources.arsc header is invalid.");
        }
        int changed = 0;
        int off = headerSize;
        while (off + 8 <= size) {
            int type = Le.u16(arsc, off);
            int chunkHeader = Le.u16(arsc, off + 2);
            int chunkSize = Le.u32(arsc, off + 4);
            if (chunkSize < 8 || off + chunkSize > size) {
                throw new IOException("resources.arsc chunk at offset "
                        + off + " has an invalid size.");
            }
            if (type == CHUNK_STRING_POOL) {
                changed += patchStringPool(arsc, off, chunkSize, original,
                        clone);
            } else if (type == CHUNK_PACKAGE) {
                changed += patchPackage(arsc, off, chunkHeader, chunkSize,
                        original, clone);
            }
            off += chunkSize;
        }
        return changed;
    }

    private static int patchPackage(byte[] arsc, int off, int headerSize,
                                    int chunkSize, String original,
                                    String clone) throws IOException {
        int changed = 0;
        // ResTable_package: header(8) + id(4) + name char16[128].
        if (headerSize >= 268 && off + 268 <= arsc.length) {
            String name = readUtf16Fixed(arsc, off + 12, 128);
            if (original.equals(name)) {
                writeUtf16Fixed(arsc, off + 12, clone);
                changed++;
            }
        }
        // Sub-chunks (type/key string pools, type specs, entries) follow
        // the package header.
        int sub = off + headerSize;
        int end = off + chunkSize;
        while (sub + 8 <= end) {
            int type = Le.u16(arsc, sub);
            int subSize = Le.u32(arsc, sub + 4);
            if (subSize < 8 || sub + subSize > end) {
                break; // tolerate unknown trailing layout
            }
            if (type == CHUNK_STRING_POOL) {
                changed += patchStringPool(arsc, sub, subSize, original,
                        clone);
            }
            sub += subSize;
        }
        return changed;
    }

    private static String readUtf16Fixed(byte[] b, int off, int maxChars)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < maxChars; i++) {
            int c = Le.u16(b, off + i * 2);
            if (c == 0) {
                break;
            }
            sb.append((char) c);
        }
        return sb.toString();
    }

    private static void writeUtf16Fixed(byte[] b, int off, String value) {
        for (int i = 0; i < value.length(); i++) {
            Le.put16(b, off + i * 2, value.charAt(i));
        }
    }

    private static int patchStringPool(byte[] arsc, int off, int chunkSize,
                                       String original, String clone)
            throws IOException {
        if (chunkSize < 28) {
            return 0;
        }
        int headerSize = Le.u16(arsc, off + 2);
        int stringCount = Le.u32(arsc, off + 8);
        int styleCount = Le.u32(arsc, off + 12);
        int flags = Le.u32(arsc, off + 16);
        int stringsStart = Le.u32(arsc, off + 20);
        boolean utf8 = (flags & 0x100) != 0;
        if (stringCount < 0 || stringCount > 1000000
                || headerSize < 28
                || (long) headerSize + (long) (stringCount + styleCount) * 4L
                        > chunkSize
                || stringsStart < 0 || stringsStart > chunkSize) {
            throw new IOException("Resource string pool layout is invalid.");
        }
        int changed = 0;
        for (int i = 0; i < stringCount; i++) {
            int rel = Le.u32(arsc, off + headerSize + i * 4);
            int pos = off + stringsStart + rel;
            if (pos < off || pos >= off + chunkSize) {
                continue;
            }
            String value;
            int contentStart;
            if (utf8) {
                int[] p = new int[] {pos};
                readUtf8Length(arsc, p);
                int byteLen = readUtf8Length(arsc, p);
                if (byteLen < 0 || p[0] + byteLen > off + chunkSize) {
                    continue;
                }
                contentStart = p[0];
                value = new String(arsc, contentStart, byteLen,
                        Charset.forName("UTF-8"));
            } else {
                int first = Le.u16(arsc, pos);
                int len;
                if ((first & 0x8000) != 0) {
                    len = ((first & 0x7FFF) << 16)
                            | Le.u16(arsc, pos + 2);
                    contentStart = pos + 4;
                } else {
                    len = first;
                    contentStart = pos + 2;
                }
                if (len < 0 || contentStart + len * 2 > off + chunkSize) {
                    continue;
                }
                char[] chars = new char[len];
                for (int j = 0; j < len; j++) {
                    chars[j] = (char) Le.u16(arsc, contentStart + j * 2);
                }
                value = new String(chars);
            }
            String rewritten = DexPatcher.rewriteIdentityString(value,
                    original, clone);
            if (rewritten == null
                    || rewritten.length() != value.length()) {
                continue;
            }
            if (utf8) {
                for (int j = 0; j < clone.length(); j++) {
                    arsc[contentStart + j] = (byte) clone.charAt(j);
                }
            } else {
                for (int j = 0; j < clone.length(); j++) {
                    Le.put16(arsc, contentStart + j * 2, clone.charAt(j));
                }
            }
            changed++;
        }
        return changed;
    }

    private static int readUtf8Length(byte[] b, int[] p) throws IOException {
        Le.check(b, p[0], 1);
        int b0 = b[p[0]++] & 0xFF;
        if ((b0 & 0x80) != 0) {
            Le.check(b, p[0], 1);
            int b1 = b[p[0]++] & 0xFF;
            return ((b0 & 0x7F) << 8) | b1;
        }
        return b0;
    }
}
