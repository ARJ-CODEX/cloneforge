// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

/**
 * APK Signature Scheme v2 signer (single RSA signer, SHA-256).
 *
 * <p>Implemented from the scheme specification: the APK is split into
 * three sections (entries, central directory, end-of-central-directory
 * with the signing-block offset substituted), each section is digested in
 * 1 MiB chunks, and the resulting content digest is signed inside a
 * signing block inserted between the entries and the central directory.
 * ZIP64 archives and zip comments are rejected rather than mishandled.
 * An existing signing block, if present, is replaced.</p>
 */
public final class ApkSignerV2 {

    private static final int V2_BLOCK_ID = 0x7109871A;
    private static final int SIG_ALGORITHM_SHA256_RSA_PKCS1 = 0x0103;
    private static final int CHUNK_SIZE = 1024 * 1024;
    private static final byte[] MAGIC = {
        'A', 'P', 'K', ' ', 'S', 'i', 'g', ' ',
        'B', 'l', 'o', 'c', 'k', ' ', '4', '2'
    };

    private ApkSignerV2() {
    }

    public static void sign(File unsigned, File signed, PrivateKey key,
                            X509Certificate cert) throws Exception {
        sign(unsigned, signed, key, cert, null);
    }

    /**
     * Signs and independently verifies the signed bytes exactly once
     * (N2), including the expected manifest package when given, so
     * callers must not run a second full verifySigned afterwards.
     */
    public static void sign(File unsigned, File signed, PrivateKey key,
                            X509Certificate cert, String expectedPackage)
            throws Exception {
        if (unsigned == null || !unsigned.isFile()) {
            throw new IOException("Unsigned APK does not exist: " + unsigned);
        }
        if (signed == null) {
            throw new IOException("Signed output file is missing.");
        }
        if (unsigned.getCanonicalFile().equals(signed.getCanonicalFile())) {
            throw new IOException(
                    "Signed output must differ from the unsigned APK.");
        }
        if (!(key instanceof RSAPrivateKey)) {
            throw new IllegalArgumentException(
                    "APK v2 signing here requires an RSA private key.");
        }
        if (cert == null) {
            throw new IllegalArgumentException("A certificate is required.");
        }
        if (cert.getPublicKey() instanceof RSAPublicKey) {
            RSAPublicKey pub = (RSAPublicKey) cert.getPublicKey();
            RSAPrivateKey priv = (RSAPrivateKey) key;
            if (!pub.getModulus().equals(priv.getModulus())) {
                throw new IllegalArgumentException(
                        "Certificate public key does not match the "
                                + "private key.");
            }
        } else {
            throw new IllegalArgumentException(
                    "Certificate must contain an RSA public key.");
        }
        if (unsigned.length() >= 0xFFFFFFFFL) {
            throw new IOException(
                    "APK is too large for non-zip64 v2 signing.");
        }

        RandomAccessFile raf = new RandomAccessFile(unsigned, "r");
        try {
            ZipLayout layout = readLayout(raf);
            byte[] contentDigest = contentDigest(raf, layout);
            byte[] signingBlock = buildSigningBlock(contentDigest, key,
                    cert);
            writeSigned(raf, layout, signingBlock, signed, cert,
                    expectedPackage);
        } finally {
            raf.close();
        }
    }

    // ------------------------------------------------------------------
    // Zip layout
    // ------------------------------------------------------------------

    private static final class ZipLayout {
        long contentsEnd;   // end of entries, start of signing block
        long cdOffset;
        long cdSize;
        byte[] eocd;        // 22 bytes, comment rejected earlier
    }

    private static ZipLayout readLayout(RandomAccessFile raf)
            throws IOException {
        long fileLength = raf.length();
        if (fileLength < 22) {
            throw new IOException("File is too small to be an APK.");
        }
        int searchLength = (int) Math.min(fileLength, 22 + 65535);
        byte[] tail = new byte[searchLength];
        raf.seek(fileLength - searchLength);
        raf.readFully(tail);
        int eocdPos = -1;
        for (int i = searchLength - 22; i >= 0; i--) {
            if (Le.u32(tail, i) == 0x06054B50) {
                int commentLength = Le.u16(tail, i + 20);
                if (i + 22 + commentLength == searchLength) {
                    eocdPos = i;
                    break;
                }
            }
        }
        if (eocdPos < 0) {
            throw new IOException(
                    "No zip end-of-central-directory record found.");
        }
        byte[] eocd = new byte[22];
        System.arraycopy(tail, eocdPos, eocd, 0, 22);
        int commentLength = Le.u16(eocd, 20);
        if (commentLength != 0) {
            throw new IOException("APKs with a zip comment are not "
                    + "supported by this signer.");
        }
        int diskEntries = Le.u16(eocd, 8);
        int totalEntries = Le.u16(eocd, 10);
        long cdSize = Le.u32(eocd, 12) & 0xFFFFFFFFL;
        long cdOffset = Le.u32(eocd, 16) & 0xFFFFFFFFL;
        if (diskEntries == 0xFFFF || totalEntries == 0xFFFF
                || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
            throw new IOException("ZIP64 APKs are not supported.");
        }
        long eocdOffset = fileLength - 22;
        if (cdOffset + cdSize != eocdOffset) {
            throw new IOException("Central directory does not end where "
                    + "the end record begins; the APK may be corrupt or "
                    + "use ZIP64.");
        }
        // Reject a ZIP64 locator immediately before the EOCD.
        if (eocdOffset >= 20) {
            byte[] locator = new byte[4];
            raf.seek(eocdOffset - 20);
            raf.readFully(locator);
            if (Le.u32(locator, 0) == 0x07064B50) {
                throw new IOException("ZIP64 APKs are not supported.");
            }
        }

        ZipLayout layout = new ZipLayout();
        layout.cdOffset = cdOffset;
        layout.cdSize = cdSize;
        layout.eocd = eocd;
        layout.contentsEnd = cdOffset;

        // Strip an existing signing block, if present, so re-signing
        // replaces it instead of stacking blocks.
        if (cdOffset >= 32) {
            byte[] footer = new byte[24];
            raf.seek(cdOffset - 24);
            raf.readFully(footer);
            boolean magicMatches = true;
            for (int i = 0; i < 16; i++) {
                if (footer[8 + i] != MAGIC[i]) {
                    magicMatches = false;
                    break;
                }
            }
            if (magicMatches) {
                long blockSize = Le.u64(footer, 0);
                if (blockSize < 24 || blockSize + 8 > cdOffset) {
                    throw new IOException(
                            "Existing signing block size is invalid.");
                }
                long blockStart = cdOffset - (blockSize + 8);
                byte[] head = new byte[8];
                raf.seek(blockStart);
                raf.readFully(head);
                if (Le.u64(head, 0) != blockSize) {
                    throw new IOException(
                            "Existing signing block is corrupt.");
                }
                layout.contentsEnd = blockStart;
            }
        }
        return layout;
    }

    // ------------------------------------------------------------------
    // Content digest
    // ------------------------------------------------------------------

    private static byte[] contentDigest(RandomAccessFile raf,
                                        ZipLayout layout) throws Exception {
        ChunkDigester digester = new ChunkDigester();
        digester.addSection(raf, 0, layout.contentsEnd);
        digester.addSection(raf, layout.cdOffset, layout.cdSize);
        byte[] eocd = new byte[22];
        System.arraycopy(layout.eocd, 0, eocd, 0, 22);
        // The EOCD is digested with the central directory offset pointing
        // at the signing block, which is where it will sit after signing.
        Le.put32(eocd, 16, (int) layout.contentsEnd);
        digester.addSection(eocd);
        return digester.finish();
    }

    /**
     * Section-wise chunked digest: each 1 MiB chunk is hashed with a 0xA5
     * prefix and its length; the top-level digest hashes 0x5A, the chunk
     * count, and all chunk digests.
     */
    private static final class ChunkDigester {
        private final ByteArrayOutputStream chunkDigests =
                new ByteArrayOutputStream();
        private int chunkCount;

        void addSection(RandomAccessFile raf, long offset, long length)
                throws Exception {
            raf.seek(offset);
            long remaining = length;
            byte[] buffer = new byte[65536];
            while (remaining > 0) {
                int chunkLength = (int) Math.min(CHUNK_SIZE, remaining);
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                digest.update((byte) 0xA5);
                digest.update(le32(chunkLength));
                int left = chunkLength;
                while (left > 0) {
                    int read = raf.read(buffer, 0,
                            Math.min(buffer.length, left));
                    if (read < 0) {
                        throw new IOException(
                                "Unexpected end of APK while signing.");
                    }
                    digest.update(buffer, 0, read);
                    left -= read;
                }
                byte[] chunkDigest = digest.digest();
                chunkDigests.write(chunkDigest, 0, chunkDigest.length);
                chunkCount++;
                remaining -= chunkLength;
            }
            // An empty section contributes no chunks.
        }

        void addSection(byte[] data) throws Exception {
            int offset = 0;
            while (offset < data.length) {
                int chunkLength = Math.min(CHUNK_SIZE, data.length - offset);
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                digest.update((byte) 0xA5);
                digest.update(le32(chunkLength));
                digest.update(data, offset, chunkLength);
                byte[] chunkDigest = digest.digest();
                chunkDigests.write(chunkDigest, 0, chunkDigest.length);
                chunkCount++;
                offset += chunkLength;
            }
        }

        byte[] finish() throws Exception {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update((byte) 0x5A);
            digest.update(le32(chunkCount));
            byte[] all = chunkDigests.toByteArray();
            digest.update(all, 0, all.length);
            return digest.digest();
        }
    }

    private static byte[] le32(int value) {
        byte[] out = new byte[4];
        Le.put32(out, 0, value);
        return out;
    }

    // ------------------------------------------------------------------
    // Signing block construction
    // ------------------------------------------------------------------

    private static byte[] buildSigningBlock(byte[] contentDigest,
                                            PrivateKey key,
                                            X509Certificate cert)
            throws Exception {
        // Signed data: digests, certificates, additional attributes.
        ByteArrayOutputStream digestRecord = new ByteArrayOutputStream();
        Le.write32(digestRecord, SIG_ALGORITHM_SHA256_RSA_PKCS1);
        writeLengthPrefixed(digestRecord, contentDigest);
        ByteArrayOutputStream digests = new ByteArrayOutputStream();
        writeLengthPrefixed(digests, digestRecord.toByteArray());

        ByteArrayOutputStream certificates = new ByteArrayOutputStream();
        writeLengthPrefixed(certificates, cert.getEncoded());

        ByteArrayOutputStream signedData = new ByteArrayOutputStream();
        writeLengthPrefixed(signedData, digests.toByteArray());
        writeLengthPrefixed(signedData, certificates.toByteArray());
        writeLengthPrefixed(signedData, new byte[0]); // no attributes
        byte[] signedDataBytes = signedData.toByteArray();

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key);
        signer.update(signedDataBytes);
        byte[] signature = signer.sign();

        ByteArrayOutputStream signatureRecord = new ByteArrayOutputStream();
        Le.write32(signatureRecord, SIG_ALGORITHM_SHA256_RSA_PKCS1);
        writeLengthPrefixed(signatureRecord, signature);
        ByteArrayOutputStream signatures = new ByteArrayOutputStream();
        writeLengthPrefixed(signatures, signatureRecord.toByteArray());

        ByteArrayOutputStream signerBlock = new ByteArrayOutputStream();
        writeLengthPrefixed(signerBlock, signedDataBytes);
        writeLengthPrefixed(signerBlock, signatures.toByteArray());
        writeLengthPrefixed(signerBlock, cert.getPublicKey().getEncoded());

        ByteArrayOutputStream signers = new ByteArrayOutputStream();
        writeLengthPrefixed(signers, signerBlock.toByteArray());
        // The block value is a length-prefixed sequence of signers.
        ByteArrayOutputStream value = new ByteArrayOutputStream();
        writeLengthPrefixed(value, signers.toByteArray());
        byte[] signersBytes = value.toByteArray();

        // One ID-value pair inside the signing block.
        long pairLength = 4L + signersBytes.length;
        long blockSize = 8 + pairLength + 8 + 16; // excludes first field
        ByteArrayOutputStream block = new ByteArrayOutputStream();
        Le.write64(block, blockSize);
        Le.write64(block, pairLength);
        Le.write32(block, V2_BLOCK_ID);
        block.write(signersBytes, 0, signersBytes.length);
        Le.write64(block, blockSize);
        block.write(MAGIC, 0, MAGIC.length);
        return block.toByteArray();
    }

    private static void writeLengthPrefixed(OutputStream out, byte[] data)
            throws IOException {
        Le.write32(out, data.length);
        out.write(data, 0, data.length);
    }

    // ------------------------------------------------------------------
    // Output
    // ------------------------------------------------------------------

    private static void writeSigned(RandomAccessFile raf, ZipLayout layout,
                                    byte[] signingBlock, File signed,
                                    X509Certificate cert,
                                    String expectedPackage)
            throws Exception {
        File parent = signed.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.isDirectory()) {
            if (!parent.mkdirs()) {
                throw new IOException("Could not create output directory "
                        + parent + ".");
            }
        }
        File temp = File.createTempFile("cloneforge-sign-", ".tmp", parent);
        boolean success = false;
        try {
            OutputStream out = new java.io.BufferedOutputStream(
                    new FileOutputStream(temp));
            try {
                copyRange(raf, 0, layout.contentsEnd, out);
                out.write(signingBlock, 0, signingBlock.length);
                copyRange(raf, layout.cdOffset, layout.cdSize, out);
                byte[] eocd = new byte[22];
                System.arraycopy(layout.eocd, 0, eocd, 0, 22);
                long newCdOffset = layout.contentsEnd + signingBlock.length;
                if (newCdOffset >= 0xFFFFFFFFL) {
                    throw new IOException(
                            "Signed APK is too large for non-zip64.");
                }
                Le.put32(eocd, 16, (int) newCdOffset);
                out.write(eocd, 0, eocd.length);
            } finally {
                out.close();
            }
            // H8: independently verify the signed bytes before they are
            // moved into place; a bad signature must never be installed.
            ApkVerifier.verifySigned(temp, cert, expectedPackage);
            if (signed.exists() && !signed.delete()) {
                throw new IOException("Could not replace " + signed + ".");
            }
            if (!temp.renameTo(signed)) {
                copyFile(temp, signed);
                temp.delete();
            }
            success = true;
        } finally {
            if (!success && temp.exists()) {
                temp.delete();
            }
        }
    }

    private static void copyRange(RandomAccessFile raf, long offset,
                                  long length, OutputStream out)
            throws IOException {
        raf.seek(offset);
        byte[] buffer = new byte[65536];
        long remaining = length;
        while (remaining > 0) {
            int read = raf.read(buffer, 0,
                    (int) Math.min(buffer.length, remaining));
            if (read < 0) {
                throw new IOException("Unexpected end of APK.");
            }
            out.write(buffer, 0, read);
            remaining -= read;
        }
    }

    private static void copyFile(File from, File to) throws IOException {
        InputStream in = new java.io.FileInputStream(from);
        try {
            OutputStream out = new FileOutputStream(to);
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
    }
}
