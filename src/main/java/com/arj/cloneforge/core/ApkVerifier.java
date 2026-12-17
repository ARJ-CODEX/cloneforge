// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Independent post-build verification (MiniMax H8).
 *
 * This verifier deliberately does not trust the transformer's own
 * inspection result. It re-reads the finished APK from disk and checks:
 * duplicate ZIP entries, every entry's CRC and size while streaming it,
 * the manifest package identity, dex header checksums over the declared
 * fileSize, and — for signed clones — the APK Signature Scheme v2 block:
 * content digest recomputation, signer certificate match, and RSA
 * signature verification over the signed-data record.
 *
 * External apksigner/aapt2 verification still runs in the test and
 * release pipelines; this is the on-device equivalent gate before the
 * installer is ever invoked.
 */
public final class ApkVerifier {
    private static final int V2_BLOCK_ID = 0x7109871A;
    private static final int SIG_ALGORITHM_SHA256_RSA_PKCS1 = 0x0103;
    private static final int CHUNK_SIZE = 1024 * 1024;
    private static final int MAX_MANIFEST_BYTES = 32 * 1024 * 1024;
    private static final byte[] MAGIC = {
        'A', 'P', 'K', ' ', 'S', 'i', 'g', ' ',
        'B', 'l', 'o', 'c', 'k', ' ', '4', '2'
    };

    private ApkVerifier() {
    }

    public static void verifyUnsigned(File apk, String expectedPackage)
            throws Exception {
        verifyZipAndManifest(apk, expectedPackage);
    }

    public static void verifySigned(File apk, X509Certificate expectedCert,
                                    String expectedPackage) throws Exception {
        verifyZipAndManifest(apk, expectedPackage);
        verifyV2(apk, expectedCert);
    }

    private static void verifyZipAndManifest(File apk,
                                             String expectedPackage)
            throws Exception {
        if (apk == null || !apk.isFile() || apk.length() == 0) {
            throw new IOException("Verification failed: APK is missing or empty.");
        }
        byte[] manifestBytes = null;
        ZipFile zip = new ZipFile(apk);
        try {
            Set<String> seen = new HashSet<String>();
            long total = 0;
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int count = 0;
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                count++;
                if (count > ApkTransformer.MAX_ENTRIES) {
                    throw new IOException("Verification failed: too many ZIP entries.");
                }
                String name = entry.getName();
                if (name == null || name.length() == 0
                        || name.length()
                                > ApkTransformer.MAX_ENTRY_NAME_CHARS) {
                    throw new IOException("Verification failed: ZIP entry "
                            + "with an empty or overlong name.");
                }
                if (!seen.add(name)) {
                    throw new IOException(
                            "Verification failed: duplicate ZIP entry " + name + ".");
                }
                if (entry.isDirectory()) continue;
                long declared = entry.getSize();
                if (declared > ApkTransformer.MAX_TOTAL_UNCOMPRESSED) {
                    throw new IOException("Verification failed: entry "
                            + name + " exceeds the uncompressed safety "
                            + "limit.");
                }
                boolean isManifest = "AndroidManifest.xml".equals(name);
                // N1: use the transformer's exact dex-name rule, so a
                // nonstandard entry the transformer copies untouched
                // (e.g. classesExtra.dex) is not rejected here.
                boolean isDex = ApkTransformer.isDexEntry(name);
                // Dex and (when its package must be checked) manifest
                // bytes are captured during this single pass, so their
                // header/manifest checks need no second decompression
                // and no re-inspection (which used to re-hash the
                // whole file) afterwards.
                byte[] captured = null;
                if (isManifest && expectedPackage != null) {
                    captured = readEntry(zip, entry, MAX_MANIFEST_BYTES,
                            name);
                    manifestBytes = captured;
                } else if (isManifest) {
                    manifestBytes = new byte[0]; // presence marker
                }
                CRC32 crc = new CRC32();
                long size = 0;
                DexStream dexStream = isDex ? new DexStream(name) : null;
                if (captured != null) {
                    crc.update(captured, 0, captured.length);
                    size = captured.length;
                    total += size;
                    if (total > ApkTransformer.MAX_TOTAL_UNCOMPRESSED) {
                        throw new IOException("Verification failed: "
                                + "uncompressed size exceeds the safety limit.");
                    }
                } else {
                    InputStream in = zip.getInputStream(entry);
                    if (in == null) {
                        throw new IOException(
                                "Verification failed: cannot read entry " + name + ".");
                    }
                    try {
                        byte[] buffer = new byte[65536];
                        int read;
                        while ((read = in.read(buffer)) >= 0) {
                            crc.update(buffer, 0, read);
                            if (dexStream != null) {
                                dexStream.feed(buffer, 0, read);
                            }
                            size += read;
                            total += read;
                            if (total
                                    > ApkTransformer.MAX_TOTAL_UNCOMPRESSED) {
                                throw new IOException("Verification failed: "
                                        + "uncompressed size exceeds the safety limit.");
                            }
                        }
                    } finally {
                        in.close();
                    }
                }
                if (declared >= 0 && size != declared) {
                    throw new IOException("Verification failed: entry " + name
                            + " size mismatch.");
                }
                if (entry.getCrc() >= 0 && crc.getValue() != entry.getCrc()) {
                    throw new IOException("Verification failed: entry " + name
                            + " CRC mismatch.");
                }
                if (dexStream != null) {
                    dexStream.finish(size);
                }
            }
            if (manifestBytes == null) {
                throw new IOException(
                        "Verification failed: AndroidManifest.xml is missing.");
            }
            // A dex entry is not required: resource/native-only packages
            // are still verifiable and installable.
        } finally {
            zip.close();
        }
        if (expectedPackage != null) {
            String actual = new AxmlEditor(manifestBytes)
                    .inspectManifest().packageName;
            if (!expectedPackage.equals(actual)) {
                throw new IOException("Verification failed: manifest package is "
                        + actual + ", expected " + expectedPackage + ".");
            }
        }
    }

    /**
     * Streaming dex header verification (N3): SHA-1 over [32, fileSize)
     * and Adler-32 over [12, fileSize) are updated chunk by chunk, so a
     * large dex is never held in memory. Only the 112-byte header is
     * buffered, to learn fileSize and the expected signature/checksum.
     */
    private static final class DexStream {
        private final String name;
        private final byte[] header = new byte[112];
        private int headerLen = 0;
        private long pos = 0;
        private int fileSize = -1;
        private MessageDigest sha1;
        private final java.util.zip.Adler32 adler =
                new java.util.zip.Adler32();

        DexStream(String name) throws Exception {
            this.name = name;
            this.sha1 = MessageDigest.getInstance("SHA-1");
        }

        void feed(byte[] buf, int off, int len) throws IOException {
            int i = off;
            int end = off + len;
            if (headerLen < header.length) {
                int take = Math.min(header.length - headerLen, len);
                System.arraycopy(buf, off, header, headerLen, take);
                headerLen += take;
                i += take;
                if (headerLen == header.length) {
                    parseHeader();
                    feedRange(header, 0, header.length, 0);
                }
                pos += take;
            }
            if (i < end) {
                feedRange(buf, i, end - i, pos);
                pos += end - i;
            }
        }

        private void parseHeader() throws IOException {
            if (header[0] != 'd' || header[1] != 'e' || header[2] != 'x'
                    || header[3] != '\n') {
                throw new IOException("Verification failed: " + name
                        + " is not dex.");
            }
            fileSize = Le.u32(header, 32);
            if (fileSize < 112) {
                throw new IOException("Verification failed: " + name
                        + " fileSize field is invalid.");
            }
        }

        private void feedRange(byte[] buf, int off, int len, long startPos) {
            long shaFrom = Math.max(startPos, 32L);
            long shaTo = Math.min(startPos + len, (long) fileSize);
            if (shaTo > shaFrom) {
                sha1.update(buf, off + (int) (shaFrom - startPos),
                        (int) (shaTo - shaFrom));
            }
            long adFrom = Math.max(startPos, 12L);
            long adTo = Math.min(startPos + len, (long) fileSize);
            if (adTo > adFrom) {
                adler.update(buf, off + (int) (adFrom - startPos),
                        (int) (adTo - adFrom));
            }
        }

        void finish(long size) throws IOException {
            if (size < 112 || headerLen < header.length) {
                throw new IOException("Verification failed: dex entry "
                        + name + " has an invalid size.");
            }
            if (fileSize > size) {
                throw new IOException("Verification failed: " + name
                        + " fileSize field is invalid.");
            }
            byte[] actualSig = Arrays.copyOfRange(header, 12, 32);
            if (!Arrays.equals(sha1.digest(), actualSig)
                    || (int) adler.getValue() != Le.u32(header, 8)) {
                // N4: fail closed, but tell the user what to do. A dex
                // whose own header checksum is already invalid in the
                // source was not produced by a normal build.
                throw new IOException("The source app's " + name
                        + " checksum is invalid, so CloneForge stopped "
                        + "instead of building a broken clone. The app "
                        + "file may be corrupted or modified; reinstall "
                        + "the original app from its official source and "
                        + "try again, or use the sandbox for this app.");
            }
        }
    }

    /** Reads one entry fully, enforcing a hard byte cap while reading. */
    private static byte[] readEntry(ZipFile zip, ZipEntry entry, int cap,
                                    String name) throws IOException {
        if (entry.getSize() > cap) {
            throw new IOException("Verification failed: entry " + name
                    + " exceeds the " + cap + " byte safety limit.");
        }
        InputStream in = zip.getInputStream(entry);
        if (in == null) {
            throw new IOException(
                    "Verification failed: cannot read entry " + name + ".");
        }
        try {
            java.io.ByteArrayOutputStream out =
                    new java.io.ByteArrayOutputStream(
                            entry.getSize() > 0
                                    ? (int) Math.min(entry.getSize(), cap)
                                    : 8192);
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                if (out.size() + read > cap) {
                    throw new IOException("Verification failed: entry "
                            + name + " exceeds the " + cap
                            + " byte safety limit.");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    // ------------------------------------------------------------ v2 verify

    private static void verifyV2(File apk, X509Certificate expectedCert)
            throws Exception {
        RandomAccessFile raf = new RandomAccessFile(apk, "r");
        try {
            long fileLength = raf.length();
            if (fileLength < 22 + 32) {
                throw new IOException("Verification failed: APK too small for v2.");
            }
            byte[] eocd = new byte[22];
            raf.seek(fileLength - 22);
            raf.readFully(eocd);
            if (Le.u32(eocd, 0) != 0x06054B50 || Le.u16(eocd, 20) != 0) {
                throw new IOException(
                        "Verification failed: zip end record invalid or commented.");
            }
            long cdSize = Le.u32(eocd, 12) & 0xFFFFFFFFL;
            long cdOffset = Le.u32(eocd, 16) & 0xFFFFFFFFL;
            if (cdOffset + cdSize != fileLength - 22 || cdOffset < 32) {
                throw new IOException(
                        "Verification failed: central directory layout invalid.");
            }
            byte[] footer = new byte[24];
            raf.seek(cdOffset - 24);
            raf.readFully(footer);
            for (int i = 0; i < 16; i++) {
                if (footer[8 + i] != MAGIC[i]) {
                    throw new IOException("Verification failed: "
                            + "APK signing block magic missing.");
                }
            }
            long blockSize = Le.u64(footer, 0);
            if (blockSize < 24 || blockSize + 8 > cdOffset
                    || blockSize > 16L * 1024 * 1024) {
                throw new IOException(
                        "Verification failed: signing block size invalid.");
            }
            long blockStart = cdOffset - (blockSize + 8);
            byte[] block = new byte[(int) (blockSize + 8)];
            raf.seek(blockStart);
            raf.readFully(block);
            if (Le.u64(block, 0) != blockSize) {
                throw new IOException(
                        "Verification failed: signing block header mismatch.");
            }
            byte[] v2Value = null;
            int pos = 8;
            int pairsEnd = block.length - 24;
            while (pos + 12 <= pairsEnd) {
                long pairLength = Le.u64(block, pos);
                if (pairLength < 4 || pos + 8 + pairLength > pairsEnd) {
                    throw new IOException("Verification failed: "
                            + "signing block pair length invalid.");
                }
                int id = Le.u32(block, pos + 8);
                if (id == V2_BLOCK_ID) {
                    v2Value = Arrays.copyOfRange(block, pos + 12,
                            (int) (pos + 8 + pairLength));
                }
                pos += 8 + (int) pairLength;
            }
            if (v2Value == null) {
                throw new IOException(
                        "Verification failed: no v2 signer block present.");
            }
            byte[] contentDigest = contentDigest(raf, blockStart, cdOffset,
                    cdSize, eocd);
            verifySigner(v2Value, contentDigest, expectedCert);
        } finally {
            raf.close();
        }
    }

    private static byte[] contentDigest(RandomAccessFile raf, long contentsEnd,
                                        long cdOffset, long cdSize, byte[] eocd)
            throws Exception {
        List<byte[]> chunkDigests = new ArrayList<byte[]>();
        addSection(raf, 0, contentsEnd, chunkDigests);
        addSection(raf, cdOffset, cdSize, chunkDigests);
        byte[] eocdCopy = eocd.clone();
        Le.put32(eocdCopy, 16, (int) contentsEnd);
        addSection(eocdCopy, chunkDigests);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update((byte) 0x5A);
        byte[] count = new byte[4];
        Le.put32(count, 0, chunkDigests.size());
        digest.update(count);
        for (byte[] chunk : chunkDigests) digest.update(chunk);
        return digest.digest();
    }

    private static void addSection(RandomAccessFile raf, long offset,
                                   long length, List<byte[]> out)
            throws Exception {
        raf.seek(offset);
        long remaining = length;
        byte[] buffer = new byte[65536];
        while (remaining > 0) {
            int chunkLength = (int) Math.min(CHUNK_SIZE, remaining);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update((byte) 0xA5);
            byte[] len = new byte[4];
            Le.put32(len, 0, chunkLength);
            digest.update(len);
            int left = chunkLength;
            while (left > 0) {
                int read = raf.read(buffer, 0, Math.min(buffer.length, left));
                if (read < 0) throw new IOException("Unexpected end of APK.");
                digest.update(buffer, 0, read);
                left -= read;
            }
            out.add(digest.digest());
            remaining -= chunkLength;
        }
    }

    private static void addSection(byte[] data, List<byte[]> out)
            throws Exception {
        int offset = 0;
        while (offset < data.length) {
            int chunkLength = Math.min(CHUNK_SIZE, data.length - offset);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update((byte) 0xA5);
            byte[] len = new byte[4];
            Le.put32(len, 0, chunkLength);
            digest.update(len);
            digest.update(data, offset, chunkLength);
            out.add(digest.digest());
            offset += chunkLength;
        }
    }

    private static void verifySigner(byte[] v2Value, byte[] contentDigest,
                                     X509Certificate expectedCert)
            throws Exception {
        Cursor signers = new Cursor(readLengthPrefixed(v2Value, 0).data);
        boolean verified = false;
        while (signers.hasMore()) {
            byte[] signerBlock = signers.nextLengthPrefixed();
            Cursor signer = new Cursor(signerBlock);
            byte[] signedData = signer.nextLengthPrefixed();
            byte[] signatures = signer.nextLengthPrefixed();
            byte[] publicKey = signer.nextLengthPrefixed();

            Cursor sd = new Cursor(signedData);
            byte[] digests = sd.nextLengthPrefixed();
            byte[] certificates = sd.nextLengthPrefixed();
            sd.nextLengthPrefixed(); // additional attributes

            boolean digestOk = false;
            Cursor digestCursor = new Cursor(digests);
            while (digestCursor.hasMore()) {
                byte[] record = digestCursor.nextLengthPrefixed();
                if (record.length >= 4
                        && Le.u32(record, 0) == SIG_ALGORITHM_SHA256_RSA_PKCS1) {
                    byte[] digest = readLengthPrefixed(record, 4).data;
                    if (Arrays.equals(digest, contentDigest)) digestOk = true;
                }
            }
            if (!digestOk) {
                throw new IOException("Verification failed: v2 content "
                        + "digest does not match the APK contents.");
            }

            Cursor certCursor = new Cursor(certificates);
            if (!certCursor.hasMore()) {
                throw new IOException(
                        "Verification failed: v2 signer has no certificate.");
            }
            byte[] certDer = certCursor.nextLengthPrefixed();
            X509Certificate cert = (X509Certificate) CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(certDer));
            if (expectedCert != null
                    && !Arrays.equals(cert.getEncoded(), expectedCert.getEncoded())) {
                throw new IOException("Verification failed: v2 signer "
                        + "certificate does not match the clone key.");
            }
            if (!Arrays.equals(publicKey, cert.getPublicKey().getEncoded())) {
                throw new IOException("Verification failed: v2 public key "
                        + "does not match the signer certificate.");
            }

            boolean signatureOk = false;
            Cursor sigCursor = new Cursor(signatures);
            while (sigCursor.hasMore()) {
                byte[] record = sigCursor.nextLengthPrefixed();
                if (record.length >= 4
                        && Le.u32(record, 0) == SIG_ALGORITHM_SHA256_RSA_PKCS1) {
                    byte[] signatureBytes = readLengthPrefixed(record, 4).data;
                    Signature verifier = Signature.getInstance("SHA256withRSA");
                    verifier.initVerify(cert.getPublicKey());
                    verifier.update(signedData);
                    if (verifier.verify(signatureBytes)) signatureOk = true;
                }
            }
            if (!signatureOk) {
                throw new IOException("Verification failed: v2 RSA signature "
                        + "does not verify.");
            }
            verified = true;
        }
        if (!verified) {
            throw new IOException("Verification failed: no v2 signer verified.");
        }
    }

    private static final class Slice {
        final byte[] data;
        final int next;
        Slice(byte[] data, int next) {
            this.data = data;
            this.next = next;
        }
    }

    private static Slice readLengthPrefixed(byte[] data, int offset)
            throws IOException {
        if (offset < 0 || offset + 4 > data.length) {
            throw new IOException("Verification failed: truncated v2 record.");
        }
        int length = Le.u32(data, offset);
        if (length < 0 || length > data.length
                || offset + 4 + length > data.length) {
            throw new IOException("Verification failed: v2 record length invalid.");
        }
        return new Slice(Arrays.copyOfRange(data, offset + 4,
                offset + 4 + length), offset + 4 + length);
    }

    private static final class Cursor {
        private final byte[] data;
        private int pos;
        Cursor(byte[] data) {
            this.data = data;
        }
        boolean hasMore() {
            return pos < data.length;
        }
        byte[] nextLengthPrefixed() throws IOException {
            Slice slice = readLengthPrefixed(data, pos);
            pos = slice.next;
            return slice.data;
        }
    }
}
