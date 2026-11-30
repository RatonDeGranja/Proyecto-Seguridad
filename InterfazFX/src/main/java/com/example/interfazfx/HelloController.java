package com.example.interfazfx;

import java.io.File;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

public class HelloController {

    @FXML
    private Label welcomeText;

    @FXML
    private TextField passwordField;

    private File archivoSeleccionado;
    private KeyPair parClavesTemporal;

    private KeyPair getParClavesTemporal() throws Exception {
        if (parClavesTemporal == null) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            parClavesTemporal = gen.generateKeyPair();
        }
        return parClavesTemporal;
    }

    @FXML
    protected void onSeleccionarArchivo() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Selecciona un archivo");
        archivoSeleccionado = fileChooser.showOpenDialog(new Stage());
        if (archivoSeleccionado != null) {
            welcomeText.setText("Archivo cargado: " + archivoSeleccionado.getName());
        }
    }

    @FXML
    protected void onEncrypt() {
        if (archivoSeleccionado == null) {
            welcomeText.setText("Error: Selecciona un archivo primero.");
            return;
        }
        try {
            KeyPair claves = getParClavesTemporal();
            byte[] claveEnvuelta = encrypt.encryptFlow(archivoSeleccionado, claves.getPublic());

            File carpeta = new File(System.getProperty("user.home"), "CarpetaSegura");
            File archivoCifrado = new File(carpeta, archivoSeleccionado.getName() + ".enc");

            boolean subido = RedManager.subirArchivo(archivoCifrado, claveEnvuelta);
            if (subido) {
                welcomeText.setText("Cifrado y subido OK: " + archivoCifrado.getName());
            } else {
                welcomeText.setText("Cifrado local OK, pero falló la subida al servidor.");
            }
        } catch (Exception e) {
            welcomeText.setText("Error: " + e.getMessage());
        }
    }

    @FXML
    protected void onDecrypt() {
        if (archivoSeleccionado == null) {
            welcomeText.setText("Error: Selecciona el archivo .enc.");
            return;
        }
        try {
            KeyPair claves = getParClavesTemporal();
            byte[] claveEnvueltaPrueba = encrypt.encryptFlow(archivoSeleccionado, claves.getPublic());
            String claveEnvueltaB64 = java.util.Base64.getEncoder().encodeToString(claveEnvueltaPrueba);

            File carpeta = new File(System.getProperty("user.home"), "CarpetaSegura");
            if (!carpeta.exists()) {
                carpeta.mkdirs();
            }

            String nombreLimpio = archivoSeleccionado.getName().replace(".enc", "");
            File archivoDescifrado = new File(carpeta, "recuperado_" + nombreLimpio);

            decrypt.decryptFlow(archivoSeleccionado, claveEnvueltaB64, claves.getPrivate(), archivoDescifrado);
            welcomeText.setText("Descifrado OK: " + archivoDescifrado.getName());
        } catch (Exception e) {
            welcomeText.setText("Error al descifrar: " + e.getMessage());
        }
    }
}