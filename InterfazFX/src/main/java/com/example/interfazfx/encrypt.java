package com.example.interfazfx;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.PublicKey;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class encrypt {

    private static final String ALGORITHM = "AES/GCM/NoPadding";

    public static byte[] encryptFlow(File archivoOriginal, PublicKey clavePublicaUsuario) throws Exception {
        File carpeta = new File(System.getProperty("user.home"), "CarpetaSegura");
        return encryptFlow(archivoOriginal, clavePublicaUsuario, carpeta);
    }

    public static byte[] encryptFlow(File archivoOriginal, PublicKey clavePublicaUsuario, File carpetaDestino) throws Exception {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        SecretKey key = keyGenerator.generateKey();

        byte[] ivBytes = new byte[12];
        new SecureRandom().nextBytes(ivBytes);
        GCMParameterSpec iv = new GCMParameterSpec(128, ivBytes);

        if (carpetaDestino == null) {
            throw new IllegalArgumentException("El directorio de salida no puede ser nulo.");
        }
        if (!carpetaDestino.exists()) {
            carpetaDestino.mkdirs();
        }

        File archivoCifrado = new File(carpetaDestino, archivoOriginal.getName() + ".enc");
        encryptFile(ALGORITHM, archivoOriginal, archivoCifrado, key, iv, ivBytes);

        Cipher wrapCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        wrapCipher.init(Cipher.WRAP_MODE, clavePublicaUsuario);
        return wrapCipher.wrap(key);
    }

    public static void encryptFile(String algorithm, File inputFile, File outputFile, SecretKey key, GCMParameterSpec iv, byte[] ivBytes) throws Exception {
        Cipher cipher = Cipher.getInstance(algorithm);
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        try (FileInputStream inputStream = new FileInputStream(inputFile);
             FileOutputStream outputStream = new FileOutputStream(outputFile)) {

            outputStream.write(ivBytes);

            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = inputStream.read(buffer)) != -1) {
                byte[] output = cipher.update(buffer, 0, bytesRead);
                if (output != null) {
                    outputStream.write(output);
                }
            }
            byte[] outputBytes = cipher.doFinal();
            if (outputBytes != null) {
                outputStream.write(outputBytes);
            }
        }
    }
}