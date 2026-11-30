package com.example.interfazfx;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class RedManager {

    private static final String SERVER_URL = "https://59441cd3-8875-4724-a6c6-2a929da5f4a3.mock.pstmn.io";
    private static final HttpClient client = HttpClient.newHttpClient();

    public static String getTokenActual() {
        return "TOKEN_DE_PRUEBA";
    }

    public static boolean subirArchivo(File archivoCifrado, byte[] claveAesEnvuelta) throws Exception {
        String boundary = "----WebKitFormBoundary" + System.currentTimeMillis();
        String claveB64 = Base64.getEncoder().encodeToString(claveAesEnvuelta);

        String headerClave = "--" + boundary + "\r\n" +
                "Content-Disposition: form-data; name=\"clave_aes_envuelta\"\r\n\r\n" +
                claveB64 + "\r\n";

        String headerArchivo = "--" + boundary + "\r\n" +
                "Content-Disposition: form-data; name=\"archivo_cifrado\"; filename=\"" + archivoCifrado.getName() + "\"\r\n" +
                "Content-Type: application/octet-stream\r\n\r\n";

        String footer = "\r\n--" + boundary + "--\r\n";

        ByteArrayOutputStream bodyStream = new ByteArrayOutputStream();
        bodyStream.write(headerClave.getBytes());
        bodyStream.write(headerArchivo.getBytes());
        bodyStream.write(Files.readAllBytes(archivoCifrado.toPath()));
        bodyStream.write(footer.getBytes());

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/subir"))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .header("Authorization", "Bearer " + getTokenActual())
                .POST(HttpRequest.BodyPublishers.ofByteArray(bodyStream.toByteArray()))
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        return response.statusCode() == 201 || response.statusCode() == 200;
    }

    public static String[] obtenerDatosBajada(int idArchivo) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/bajar/" + idArchivo))
                .header("Authorization", "Bearer " + getTokenActual())
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new Exception("Error al consultar /bajar/" + idArchivo + ": " + response.body());
        }

        String rutaDescarga = extraerCampoJson(response.body(), "ruta_descarga");
        String claveAesEnvuelta = extraerCampoJson(response.body(), "clave_aes_envuelta");
        return new String[]{rutaDescarga, claveAesEnvuelta};
    }

    public static PublicKey obtenerClavePublicaUsuario(String username) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/usuarios/" + username + "/clave_publica"))
                .header("Authorization", "Bearer " + getTokenActual())
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new Exception("Error al obtener clave pública de " + username + ": " + response.body());
        }

        String clavePubB64 = extraerCampoJson(response.body(), "clave_publica_rsa");
        byte[] keyBytes = Base64.getDecoder().decode(clavePubB64);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    public static boolean compartirArchivo(int idArchivo, String usernameDestino, String miClaveAesEnvueltaB64, PrivateKey miClavePrivada) throws Exception {
        PublicKey clavePublicaDestino = obtenerClavePublicaUsuario(usernameDestino);

        byte[] claveEnvueltaBytes = Base64.getDecoder().decode(miClaveAesEnvueltaB64);
        Cipher unwrapCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        unwrapCipher.init(Cipher.UNWRAP_MODE, miClavePrivada);
        SecretKey claveAesEnClaro = (SecretKey) unwrapCipher.unwrap(claveEnvueltaBytes, "AES", Cipher.SECRET_KEY);

        Cipher wrapCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        wrapCipher.init(Cipher.WRAP_MODE, clavePublicaDestino);
        byte[] nuevaClaveEnvuelta = wrapCipher.wrap(claveAesEnClaro);
        String nuevaClaveB64 = Base64.getEncoder().encodeToString(nuevaClaveEnvuelta);

        String jsonBody = String.format(
                "{\"id_archivo\":%d,\"username_destino\":\"%s\",\"nueva_clave_aes_envuelta\":\"%s\"}",
                idArchivo, usernameDestino, nuevaClaveB64
        );

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/compartir"))
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + getTokenActual())
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        return response.statusCode() == 200 || response.statusCode() == 201;
    }

    private static String extraerCampoJson(String json, String campo) {
        Pattern pattern = Pattern.compile("\"" + campo + "\"\\s*:\\s*\"([^\"]+)\"");
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        throw new RuntimeException("No se encontró el campo '" + campo + "' en la respuesta JSON: " + json);
    }
}