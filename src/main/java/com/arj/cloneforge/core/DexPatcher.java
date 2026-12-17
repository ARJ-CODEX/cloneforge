// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.zip.Adler32;

/**
 * Same-length package-name rewriting inside a dex file's string table.
 *
 * <p>Only strings that carry package identity are rewritten: the exact
 * package name, and package-prefixed values that look like authorities,
 * permission names, or similar lowercase identifiers. A dotted value
 * whose first segment after the package starts with an uppercase letter
 * (for example "com.example.MainActivity") is treated as a class name
 * and left alone, because the classes do not move. Class descriptors use
 * slashes ("Lcom/example/MainActivity;") and never match.</p>
 *
 * <p>After patching, the dex SHA-1 signature and Adler-32 checksum in
 * the header are recomputed, as the runtime verifies both.</p>
 */
final class DexPatcher {

    private DexPatcher() {
    }

    /**
     * Decides whether a string value should follow the clone identity,
     * and returns the rewritten value or null. Shared with the resource
     * table patcher.
     */
    static String rewriteIdentityString(String value, String original,
                                        String clone) {
        if (value == null || original == null) {
            return null;
        }
        if (value.equals(original)) {
            return clone;
        }
        if (value.startsWith(original + ":")) {
            return clone + value.substring(original.length());
        }
        if (!value.startsWith(original + ".")) {
            return null;
        }
        String rest = value.substring(original.length() + 1);
        if (rest.length() == 0) {
            return null;
        }
        String lower = rest.toLowerCase(java.util.Locale.US);
        boolean identityKeyword = lower.indexOf("provider") >= 0
                || lower.indexOf("permission") >= 0
                || lower.indexOf("authority") >= 0
                || lower.indexOf("authorities") >= 0;
        char first = rest.charAt(0);
        boolean startsLowercase = first >= 'a' && first <= 'z';
        // Authorities and custom permissions are lowercase identifiers or
        // contain an identity keyword; "com.example.MainActivity" style
        // class names start with an uppercase segment and stay untouched.
        if (identityKeyword || startsLowercase) {
            return clone + value.substring(original.length());
        }
        return null;
    }

    /** Patches dex bytes in place; returns how many strings changed. */
    static int patch(byte[] dex, String original, String clone)
            throws IOException {
        if (dex.length < 112) {
            throw new IOException("Dex file is too small.");
        }
        if (dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x'
                || dex[3] != '\n') {
            throw new IOException("Not a dex file.");
        }
        int fileSize = Le.u32(dex, 32);
        if (fileSize < 112 || fileSize > dex.length) {
            throw new IOException("Dex file size field is invalid.");
        }
        int endian = Le.u32(dex, 40);
        if (endian != 0x12345678) {
            throw new IOException("Reverse-endian dex files are not "
                    + "supported.");
        }
        int stringCount = Le.u32(dex, 56);
        int stringIdsOff = Le.u32(dex, 60);
        if (stringCount < 0 || stringCount > 4000000
                || stringIdsOff < 0
                || (long) stringIdsOff + (long) stringCount * 4L
                        > fileSize) {
            throw new IOException("Dex string table is invalid.");
        }
        int changed = 0;
        for (int i = 0; i < stringCount; i++) {
            int dataOff = Le.u32(dex, stringIdsOff + i * 4);
            if (dataOff < 0 || dataOff >= fileSize) {
                throw new IOException("Dex string offset is invalid.");
            }
            int[] p = new int[] {dataOff};
            readUleb128(dex, p); // UTF-16 length, not needed
            int bytesStart = p[0];
            int bytesEnd = bytesStart;
            while (bytesEnd < fileSize && dex[bytesEnd] != 0) {
                bytesEnd++;
            }
            if (bytesEnd >= fileSize) {
                throw new IOException("Dex string is not terminated.");
            }
            // Package names are ASCII, so a byte-level prefix test is
            // exact; only decode strings that could possibly match.
            if (!startsWithAscii(dex, bytesStart, bytesEnd, original)) {
                continue;
            }
            String value = decodeMutf8(dex, bytesStart, bytesEnd);
            String rewritten = rewriteIdentityString(value, original,
                    clone);
            if (rewritten == null
                    || rewritten.length() != value.length()) {
                continue;
            }
            // The replacement differs only in the package prefix, which
            // is ASCII and the same length, so bytes can be overwritten.
            for (int j = 0; j < clone.length(); j++) {
                dex[bytesStart + j] = (byte) clone.charAt(j);
            }
            changed++;
        }
        if (changed > 0) {
            updateHeaderChecksums(dex, fileSize);
        }
        return changed;
    }

    private static boolean startsWithAscii(byte[] dex, int start, int end,
                                           String prefix) {
        if (end - start < prefix.length()) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            if (dex[start + i] != (byte) prefix.charAt(i)) {
                return false;
            }
        }
        // Must be exact, or followed by '.' or ':'.
        int after = start + prefix.length();
        return after == end || dex[after] == '.' || dex[after] == ':';
    }

    private static int readUleb128(byte[] dex, int[] p) throws IOException {
        int result = 0;
        int shift = 0;
        for (int i = 0; i < 5; i++) {
            if (p[0] >= dex.length) {
                throw new IOException("Dex ULEB128 is truncated.");
            }
            int b = dex[p[0]++] & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
        throw new IOException("Dex ULEB128 is too long.");
    }

    /** Decodes modified UTF-8 (dex string data encoding). */
    private static String decodeMutf8(byte[] dex, int start, int end)
            throws IOException {
        StringBuilder sb = new StringBuilder(end - start);
        int i = start;
        while (i < end) {
            int b = dex[i] & 0xFF;
            if (b < 0x80) {
                sb.append((char) b);
                i += 1;
            } else if ((b & 0xE0) == 0xC0) {
                if (i + 1 >= end) {
                    throw new IOException("Dex string encoding is invalid.");
                }
                int b2 = dex[i + 1] & 0xFF;
                sb.append((char) (((b & 0x1F) << 6) | (b2 & 0x3F)));
                i += 2;
            } else if ((b & 0xF0) == 0xE0) {
                if (i + 2 >= end) {
                    throw new IOException("Dex string encoding is invalid.");
                }
                int b2 = dex[i + 1] & 0xFF;
                int b3 = dex[i + 2] & 0xFF;
                sb.append((char) (((b & 0x0F) << 12)
                        | ((b2 & 0x3F) << 6) | (b3 & 0x3F)));
                i += 3;
            } else {
                throw new IOException("Dex string encoding is invalid.");
            }
        }
        return sb.toString();
    }

    private static void updateHeaderChecksums(byte[] dex, int fileSize)
            throws IOException {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(dex, 32, fileSize - 32);
            byte[] signature = sha1.digest();
            System.arraycopy(signature, 0, dex, 12, 20);
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-1 is not available.", e);
        }
        Adler32 adler = new Adler32();
        adler.update(dex, 12, fileSize - 12);
        Le.put32(dex, 8, (int) adler.getValue());
    }
}
