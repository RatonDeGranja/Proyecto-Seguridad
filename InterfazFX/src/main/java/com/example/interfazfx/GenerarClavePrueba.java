package com.example.interfazfx;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

public class GenerarClavePrueba {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair parClaves = keyGen.generateKeyPair();

        String clavePublicaBase64 = Base64.getEncoder().encodeToString(parClaves.getPublic().getEncoded());
        System.out.println("Copia esta clave pública en Postman:");
        System.out.println(clavePublicaBase64);
    }
}