package com.example.interfazfx;

import java.io.File;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

public class MainPrueba {

    public static void main(String[] args) {
        try {
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            KeyPair parClavesPrueba = keyGen.generateKeyPair();

            File archivoPrueba = new File("archivo_original.txt");
            if (!archivoPrueba.exists()) {
                Files.writeString(archivoPrueba.toPath(), "Contenido de prueba para Fase 2.");
            }

            byte[] claveAesEnvuelta = encrypt.encryptFlow(archivoPrueba, parClavesPrueba.getPublic());
            File archivoCifrado = new File(System.getProperty("user.home"), "CarpetaSegura/archivo_original.txt.enc");

            boolean subidaOk = RedManager.subirArchivo(archivoCifrado, claveAesEnvuelta);
            System.out.println("Subida al mock server: " + subidaOk);

            String claveB64 = Base64.getEncoder().encodeToString(claveAesEnvuelta);
            boolean compartidoOk = RedManager.compartirArchivo(1, "usuario2", claveB64, parClavesPrueba.getPrivate());
            System.out.println("Compartir con mock server: " + compartidoOk);

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}