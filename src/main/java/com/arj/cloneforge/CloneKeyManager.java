package com.arj.cloneforge;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import com.arj.cloneforge.core.CertificateBuilder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Date;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Per-clone signing keys. Each clone package gets its own RSA-2048 key pair and
 * self-signed certificate so updates of that clone keep a stable signature.
 * The PKCS#8 private key + certificate DER are encrypted with AES-256-GCM;
 * the wrapping key lives in AndroidKeyStore and never leaves the device.
 * Key material is never exported, logged, or included in registry export.
 */
final class CloneKeyManager {
    private static final int MAGIC = 0x43464B31; // "CFK1"
    private static final int GCM_TAG_BITS = 128;
    private static final long CERT_VALIDITY_MS = 25L * 365L * 24L * 60L * 60L * 1000L;

    static final class KeyMaterial {
        final PrivateKey privateKey;
        final X509Certificate certificate;
        KeyMaterial(PrivateKey privateKey, X509Certificate certificate) {
            this.privateKey = privateKey;
            this.certificate = certificate;
        }
    }

    private final File dir;

    CloneKeyManager(Context context) {
        dir = new File(context.getFilesDir(), "keys");
        if (!dir.exists()) dir.mkdirs();
    }

    boolean exists(String clonePackage) {
        return keyFile(clonePackage).isFile();
    }

    long storageBytes() {
        long total = 0;
        File[] files = dir.listFiles();
        if (files != null) for (File f : files) total += f.length();
        return total;
    }

    synchronized KeyMaterial getOrCreate(String clonePackage) throws Exception {
        File f = keyFile(clonePackage);
        if (f.isFile()) {
            try {
                return load(clonePackage, f);
            } catch (Exception corrupt) {
                // Fail closed: never silently replace a clone signing key.
                // A new key would make every installed clone permanently
                // un-updatable. Preserve the file for recovery/diagnosis.
                throw new IOException("The stored signing key for this clone "
                        + "could not be read. CloneForge will not replace it "
                        + "silently, because that would break clone updates. "
                        + "Delete the clone record explicitly if you want "
                        + "to start over with a new key.", corrupt);
            }
        }
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048, new SecureRandom());
        KeyPair pair = gen.generateKeyPair();
        long serial = new BigInteger(63, new SecureRandom()).longValue();
        if (serial <= 0) serial = 1L;
        Date notBefore = new Date(System.currentTimeMillis() - 24L * 60L * 60L * 1000L);
        Date notAfter = new Date(System.currentTimeMillis() + CERT_VALIDITY_MS);
        X509Certificate cert = CertificateBuilder.createSelfSigned(
                pair, "CN=CloneForge Clone, O=A.R.J", serial, notBefore, notAfter);
        store(clonePackage, f, pair.getPrivate(), cert);
        return new KeyMaterial(pair.getPrivate(), cert);
    }

    /** True only when the key file is gone; callers must not claim the
     *  key was deleted (and a rebuild would start fresh) otherwise. */
    synchronized boolean delete(String clonePackage) {
        File f = keyFile(clonePackage);
        boolean fileGone = !f.exists() || f.delete();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            String alias = alias(clonePackage);
            if (ks.containsAlias(alias)) ks.deleteEntry(alias);
        } catch (Exception ignored) {
            // Best effort; an orphaned wrapping key holds no clone data by itself.
        }
        return fileGone && !f.exists();
    }

    private File keyFile(String clonePackage) {
        return new File(dir, hash(clonePackage) + ".bin");
    }

    private String alias(String clonePackage) {
        return "cloneforge_wrap_" + hash(clonePackage);
    }

    private static String hash(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) sb.append(String.format("%02x", d[i] & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(s.hashCode());
        }
    }

    private SecretKey wrappingKey(String clonePackage, boolean create) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        String alias = alias(clonePackage);
        if (ks.containsAlias(alias)) {
            return (SecretKey) ks.getKey(alias, null);
        }
        if (!create) throw new IOException("Wrapping key is missing for this clone.");
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build());
        return kg.generateKey();
    }

    private void store(String clonePackage, File f, PrivateKey key, X509Certificate cert)
            throws Exception {
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        DataOutputStream pd = new DataOutputStream(plain);
        byte[] pkcs8 = key.getEncoded();
        byte[] certDer = cert.getEncoded();
        pd.writeInt(pkcs8.length);
        pd.write(pkcs8);
        pd.writeInt(certDer.length);
        pd.write(certDer);
        pd.flush();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey(clonePackage, true));
        byte[] iv = cipher.getIV();
        byte[] ciphertext = cipher.doFinal(plain.toByteArray());

        File tmp = new File(dir, f.getName() + ".tmp");
        try {
            FileOutputStream fos = new FileOutputStream(tmp);
            DataOutputStream out = new DataOutputStream(fos);
            try {
                out.writeInt(MAGIC);
                out.writeInt(iv.length);
                out.write(iv);
                out.writeInt(ciphertext.length);
                out.write(ciphertext);
                out.flush();
                fos.getFD().sync();
            } finally {
                out.close();
            }
        } catch (Exception e) {
            tmp.delete();
            throw e;
        }
        if (!tmp.renameTo(f)) {
            tmp.delete();
            throw new IOException("Could not store the clone signing key.");
        }
    }

    private KeyMaterial load(String clonePackage, File f) throws Exception {
        DataInputStream in = new DataInputStream(new FileInputStream(f));
        byte[] iv;
        byte[] ciphertext;
        try {
            if (in.readInt() != MAGIC) throw new IOException("Unknown key file format.");
            int ivLen = in.readInt();
            if (ivLen < 12 || ivLen > 64) throw new IOException("Invalid IV length.");
            iv = new byte[ivLen];
            in.readFully(iv);
            int ctLen = in.readInt();
            if (ctLen <= 0 || ctLen > 1024 * 1024) throw new IOException("Invalid key file size.");
            ciphertext = new byte[ctLen];
            in.readFully(ciphertext);
        } finally {
            in.close();
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey(clonePackage, false),
                new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] plain = cipher.doFinal(ciphertext);
        DataInputStream pd = new DataInputStream(new ByteArrayInputStream(plain));
        int keyLen = pd.readInt();
        if (keyLen <= 0 || keyLen > plain.length) throw new IOException("Corrupt key material.");
        byte[] pkcs8 = new byte[keyLen];
        pd.readFully(pkcs8);
        int certLen = pd.readInt();
        if (certLen <= 0 || certLen > plain.length) throw new IOException("Corrupt certificate.");
        byte[] certDer = new byte[certLen];
        pd.readFully(certDer);
        PrivateKey key = KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));
        return new KeyMaterial(key, cert);
    }
}
