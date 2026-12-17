// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Builds a self-signed X.509 v3 certificate for APK signing, encoding the
 * DER by hand so no platform-internal certificate APIs are needed.
 *
 * <p>The certificate has a single CN in subject and issuer, is not a CA
 * (basicConstraints CA:false, critical), and allows digital signatures
 * only (keyUsage digitalSignature, critical). That is exactly what APK
 * Signature Scheme v2 needs.</p>
 */
public final class CertificateBuilder {

    // sha256WithRSAEncryption
    private static final int[] OID_SHA256_WITH_RSA =
            {1, 2, 840, 113549, 1, 1, 11};
    private static final int[] OID_COMMON_NAME = {2, 5, 4, 3};
    private static final int[] OID_BASIC_CONSTRAINTS = {2, 5, 29, 19};
    private static final int[] OID_KEY_USAGE = {2, 5, 29, 15};
    private static final int[] OID_SUBJECT_KEY_ID = {2, 5, 29, 14};

    private CertificateBuilder() {
    }

    public static X509Certificate createSelfSigned(KeyPair pair,
                                                   String commonName,
                                                   long serial,
                                                   Date notBefore,
                                                   Date notAfter)
            throws Exception {
        if (pair == null || pair.getPublic() == null
                || pair.getPrivate() == null) {
            throw new IllegalArgumentException("A key pair is required.");
        }
        if (!(pair.getPublic() instanceof RSAPublicKey)
                || !(pair.getPrivate() instanceof RSAPrivateKey)) {
            throw new IllegalArgumentException(
                    "Only RSA key pairs are supported.");
        }
        if (commonName == null || commonName.trim().length() == 0) {
            throw new IllegalArgumentException(
                    "A common name is required.");
        }
        if (commonName.length() > 128) {
            throw new IllegalArgumentException(
                    "Common name must be at most 128 characters.");
        }
        if (serial <= 0) {
            throw new IllegalArgumentException(
                    "Serial number must be positive.");
        }
        if (notBefore == null || notAfter == null
                || !notAfter.after(notBefore)) {
            throw new IllegalArgumentException(
                    "Validity end must be after validity start.");
        }

        byte[] algorithmId = sequence(concat(
                oid(OID_SHA256_WITH_RSA), der(0x05, new byte[0])));
        byte[] name = distinguishedName(commonName.trim());
        byte[] validity = sequence(concat(
                time(notBefore), time(notAfter)));
        byte[] publicKeyInfo = pair.getPublic().getEncoded();
        if (publicKeyInfo == null) {
            throw new IllegalArgumentException(
                    "Public key has no X.509 encoding.");
        }

        ByteArrayOutputStream tbs = new ByteArrayOutputStream();
        // [0] explicit version: v3 = 2
        tbs.write(der(0xA0, der(0x02, new byte[] {2})));
        tbs.write(der(0x02, BigInteger.valueOf(serial).toByteArray()));
        tbs.write(algorithmId);
        tbs.write(name);      // issuer
        tbs.write(validity);
        tbs.write(name);      // subject
        tbs.write(publicKeyInfo);
        tbs.write(der(0xA3, sequence(extensions(publicKeyInfo))));
        byte[] tbsBytes = sequence(tbs.toByteArray());

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(tbsBytes);
        byte[] signature = signer.sign();

        byte[] bitString = new byte[signature.length + 1];
        bitString[0] = 0; // no unused bits
        System.arraycopy(signature, 0, bitString, 1, signature.length);
        byte[] certificate = sequence(concat(tbsBytes, algorithmId,
                der(0x03, bitString)));

        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return (X509Certificate) factory.generateCertificate(
                new ByteArrayInputStream(certificate));
    }

    private static byte[] extensions(byte[] publicKeyInfo)
            throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // basicConstraints, critical, CA defaults to false: empty SEQUENCE.
        out.write(extension(OID_BASIC_CONSTRAINTS, true,
                sequence(new byte[0])));
        // keyUsage, critical, digitalSignature (bit 0).
        out.write(extension(OID_KEY_USAGE, true,
                der(0x03, new byte[] {7, (byte) 0x80})));
        // subjectKeyIdentifier: SHA-1 of the public key bits.
        byte[] keyId = subjectKeyIdentifier(publicKeyInfo);
        if (keyId != null) {
            out.write(extension(OID_SUBJECT_KEY_ID, false,
                    der(0x04, keyId)));
        }
        return out.toByteArray();
    }

    private static byte[] extension(int[] oid, boolean critical,
                                    byte[] value) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(oid(oid));
        if (critical) {
            body.write(der(0x01, new byte[] {(byte) 0xFF}));
        }
        body.write(der(0x04, value));
        return sequence(body.toByteArray());
    }

    private static byte[] subjectKeyIdentifier(byte[] spki)
            throws Exception {
        // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, BIT STRING key }
        int[] pos = new int[] {0};
        if (!readTag(spki, pos, 0x30)) {
            return null;
        }
        readLength(spki, pos);
        if (!readTag(spki, pos, 0x30)) {
            return null;
        }
        int algLen = readLength(spki, pos);
        pos[0] += algLen;
        if (!readTag(spki, pos, 0x03)) {
            return null;
        }
        int keyLen = readLength(spki, pos);
        if (keyLen < 1 || pos[0] + keyLen > spki.length) {
            return null;
        }
        // Skip the unused-bits byte; hash the key bytes themselves.
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(spki, pos[0] + 1, keyLen - 1);
        return sha1.digest();
    }

    private static byte[] distinguishedName(String commonName)
            throws IOException {
        byte[] value = der(0x0C,
                commonName.getBytes(java.nio.charset.Charset
                        .forName("UTF-8")));
        byte[] attribute = sequence(concat(oid(OID_COMMON_NAME), value));
        byte[] rdn = der(0x31, attribute); // SET OF one attribute
        return sequence(rdn);
    }

    private static byte[] time(Date date) throws IOException {
        CalendarYear year = new CalendarYear(date);
        if (year.value >= 1950 && year.value <= 2049) {
            SimpleDateFormat format = new SimpleDateFormat(
                    "yyMMddHHmmss'Z'", Locale.US);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            return der(0x17, format.format(date)
                    .getBytes(java.nio.charset.Charset.forName("US-ASCII")));
        }
        SimpleDateFormat format = new SimpleDateFormat(
                "yyyyMMddHHmmss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return der(0x18, format.format(date)
                .getBytes(java.nio.charset.Charset.forName("US-ASCII")));
    }

    /** Tiny holder so the year check stays explicit and readable. */
    private static final class CalendarYear {
        final int value;

        CalendarYear(Date date) {
            java.util.Calendar cal = java.util.Calendar.getInstance(
                    TimeZone.getTimeZone("UTC"));
            cal.setTime(date);
            value = cal.get(java.util.Calendar.YEAR);
        }
    }

    // ------------------------------------------------------------------
    // Minimal DER encoding
    // ------------------------------------------------------------------

    private static byte[] der(int tag, byte[] content) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeLength(out, content.length);
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static byte[] sequence(byte[] content) throws IOException {
        return der(0x30, content);
    }

    private static void writeLength(ByteArrayOutputStream out, int length) {
        if (length < 0x80) {
            out.write(length);
            return;
        }
        int bytes = 0;
        int temp = length;
        while (temp > 0) {
            bytes++;
            temp >>>= 8;
        }
        out.write(0x80 | bytes);
        for (int i = bytes - 1; i >= 0; i--) {
            out.write((length >>> (8 * i)) & 0xFF);
        }
    }

    private static byte[] oid(int[] arcs) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int value = arcs[i];
            if (value == 0) {
                body.write(0);
                continue;
            }
            int groups = 0;
            int temp = value;
            while (temp > 0) {
                groups++;
                temp >>>= 7;
            }
            for (int g = groups - 1; g >= 0; g--) {
                int b = (value >>> (7 * g)) & 0x7F;
                if (g > 0) {
                    b |= 0x80;
                }
                body.write(b);
            }
        }
        return der(0x06, body.toByteArray());
    }

    private static byte[] concat(byte[]... parts) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < parts.length; i++) {
            out.write(parts[i], 0, parts[i].length);
        }
        return out.toByteArray();
    }

    private static boolean readTag(byte[] data, int[] pos, int expected) {
        if (pos[0] >= data.length || (data[pos[0]] & 0xFF) != expected) {
            return false;
        }
        pos[0]++;
        return true;
    }

    private static int readLength(byte[] data, int[] pos)
            throws IOException {
        if (pos[0] >= data.length) {
            throw new IOException("DER length is truncated.");
        }
        int first = data[pos[0]++] & 0xFF;
        if ((first & 0x80) == 0) {
            return first;
        }
        int bytes = first & 0x7F;
        if (bytes == 0 || bytes > 4 || pos[0] + bytes > data.length) {
            throw new IOException("DER length is invalid.");
        }
        int length = 0;
        for (int i = 0; i < bytes; i++) {
            length = (length << 8) | (data[pos[0]++] & 0xFF);
        }
        return length;
    }
}
