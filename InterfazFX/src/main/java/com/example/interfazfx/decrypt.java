package com.example.interfazfx;

import java.awt.Desktop;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.PrivateKey;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class decrypt {

    private static final String ALGORITHM = "AES/GCM/NoPadding";

    public static File decryptFlow(File archivoCifrado, String claveAesEnvueltaBase64, PrivateKey clavePrivadaUsuario, File archivoDescifrado) throws Exception {
        byte[] claveAesProtegida = Base64.getDecoder().decode(claveAesEnvueltaBase64);

        Cipher unwrapCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        unwrapCipher.init(Cipher.UNWRAP_MODE, clavePrivadaUsuario);
        SecretKey claveAesRecuperada = (SecretKey) unwrapCipher.unwrap(claveAesProtegida, "AES", Cipher.SECRET_KEY);

        decryptFile(ALGORITHM, archivoCifrado, archivoDescifrado, claveAesRecuperada);
        abrirArchivoAutomaticamente(archivoDescifrado);

        return archivoDescifrado;
    }

    public static void decryptFile(String algorithm, File inputFile, File outputFile, SecretKey key) throws Exception {
        try (FileInputStream inputStream = new FileInputStream(inputFile);
             FileOutputStream outputStream = new FileOutputStream(outputFile)) {

            byte[] ivBytes = new byte[12];
            int leidos = inputStream.read(ivBytes);
            if (leidos < 12) {
                throw new Exception("El archivo cifrado está corrupto o es demasiado corto.");
            }
            GCMParameterSpec iv = new GCMParameterSpec(128, ivBytes);

            Cipher cipher = Cipher.getInstance(algorithm);
            cipher.init(Cipher.DECRYPT_MODE, key, iv);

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

    private static void abrirArchivoAutomaticamente(File archivo) {
        if (archivo != null && archivo.exists() && Desktop.isDesktopSupported()) {
            try {
                Desktop.getDesktop().open(archivo);
            } catch (Exception ignored) {
            }
        }
    }
}