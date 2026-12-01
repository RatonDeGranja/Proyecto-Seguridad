package com.example.interfazfx;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

final class PrivateKeyStorage {
    private static final int SALT_SIZE = 16;
    private static final int IV_SIZE = 12;
    private static final int KEY_SIZE = 256;
    private static final int ITERATIONS = 310_000;

    private PrivateKeyStorage() {
    }

    static void save(PrivateKey privateKey, char[] password, Path path)
            throws GeneralSecurityException, IOException {
        byte[] protectedKey = encryptPrivateKey(privateKey, password);
        Path parent = path.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.write(path, protectedKey);
        Arrays.fill(protectedKey, (byte) 0);
    }

    static byte[] encryptPrivateKey(PrivateKey privateKey, char[] password)
            throws GeneralSecurityException {
        byte[] salt = new byte[SALT_SIZE];
        byte[] iv = new byte[IV_SIZE];
        SecureRandom random = new SecureRandom();
        random.nextBytes(salt);
        random.nextBytes(iv);

        byte[] encodedKey = privateKey.getEncoded();
        byte[] ciphertext;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, deriveKey(password, salt), new GCMParameterSpec(128, iv));
            ciphertext = cipher.doFinal(encodedKey);
        } finally {
            Arrays.fill(encodedKey, (byte) 0);
        }

        try {
            ByteBuffer output = ByteBuffer.allocate(salt.length + iv.length + ciphertext.length);
            output.put(salt).put(iv).put(ciphertext);
            return output.array();
        } finally {
            Arrays.fill(ciphertext, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }

    static PrivateKey load(char[] password, Path path)
            throws GeneralSecurityException, IOException {
        return decryptPrivateKey(Files.readAllBytes(path), password);
    }

    static PrivateKey decryptPrivateKey(byte[] content, char[] password)
            throws GeneralSecurityException {
        if (content.length <= SALT_SIZE + IV_SIZE) {
            throw new GeneralSecurityException("El archivo de clave privada está incompleto.");
        }

        byte[] salt = Arrays.copyOfRange(content, 0, SALT_SIZE);
        byte[] iv = Arrays.copyOfRange(content, SALT_SIZE, SALT_SIZE + IV_SIZE);
        byte[] ciphertext = Arrays.copyOfRange(content, SALT_SIZE + IV_SIZE, content.length);
        byte[] encodedKey = null;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(password, salt), new GCMParameterSpec(128, iv));
            encodedKey = cipher.doFinal(ciphertext);
            return java.security.KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(encodedKey));
        } finally {
            Arrays.fill(content, (byte) 0);
            Arrays.fill(ciphertext, (byte) 0);
            if (encodedKey != null) {
                Arrays.fill(encodedKey, (byte) 0);
            }
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }

    private static SecretKey deriveKey(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, ITERATIONS, KEY_SIZE);
        try {
            byte[] keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(keySpec).getEncoded();
            try {
                return new SecretKeySpec(keyBytes, "AES");
            } finally {
                Arrays.fill(keyBytes, (byte) 0);
            }
        } finally {
            keySpec.clearPassword();
        }
    }
}
