// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.IOException;
import java.io.OutputStream;

/** Little-endian primitive helpers shared by the binary format code. */
final class Le {

    private Le() {
    }

    static int u16(byte[] b, int off) throws IOException {
        check(b, off, 2);
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    static int u32(byte[] b, int off) throws IOException {
        check(b, off, 4);
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    static long u64(byte[] b, int off) throws IOException {
        check(b, off, 8);
        long v = 0;
        for (int i = 7; i >= 0; i--) {
            v = (v << 8) | (b[off + i] & 0xFFL);
        }
        return v;
    }

    static void put16(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
    }

    static void put32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    static void put64(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) (v >>> (8 * i));
        }
    }

    static void write32(OutputStream out, int v) throws IOException {
        out.write(v & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 24) & 0xFF);
    }

    static void write64(OutputStream out, long v) throws IOException {
        for (int i = 0; i < 8; i++) {
            out.write((int) (v >>> (8 * i)) & 0xFF);
        }
    }

    static void check(byte[] b, int off, int len) throws IOException {
        if (b == null || off < 0 || len < 0 || off > b.length - len) {
            throw new IOException("Unexpected end of binary data at offset "
                    + off + " (length " + (b == null ? 0 : b.length) + ").");
        }
    }

    static int align4(int v) {
        return (v + 3) & ~3;
    }
}
