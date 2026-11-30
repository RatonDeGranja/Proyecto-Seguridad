package com.example.interfazfx;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.Gson;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class HelloController {
    private static final URI SERVER_URI = URI.create("http://localhost:8000");
    private static final Path SECURE_DIRECTORY =
            Path.of(System.getProperty("user.home"), "CarpetaSegura");
    private static final Path PRIVATE_KEY_FILE = SECURE_DIRECTORY.resolve("privada.enc");
    private static final Path PUBLIC_KEY_FILE = SECURE_DIRECTORY.resolve("publica.key");
    private static final HttpClient HTTP_CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    private static final Gson GSON = new Gson();

    @FXML private VBox authenticationPane;
    @FXML private VBox sessionPane;
    @FXML private TextField usernameField;
    @FXML private PasswordField accessPasswordField;
    @FXML private PasswordField dataPasswordField;
    @FXML private Button registerButton;
    @FXML private Button loginButton;
    @FXML private Label statusLabel;
    @FXML private ListView<String> uploadedFilesList;

    private String jwtToken;
    private PrivateKey privateKey;

    @FXML
    private void initialize() {
        showAuthenticationPane();
    }

    @FXML
    private void onRegister() {
        authenticate(true);
    }

    @FXML
    private void onLogin() {
        authenticate(false);
    }

    private void authenticate(boolean registering) {
        String username = usernameField.getText().trim();
        String accessPassword = accessPasswordField.getText();
        char[] dataPassword = dataPasswordField.getText().toCharArray();

        if (username.isEmpty() || accessPassword.isEmpty() || dataPassword.length == 0) {
            Arrays.fill(dataPassword, '\0');
            statusLabel.setText("Introduce usuario y ambas contraseñas.");
            return;
        }

        accessPasswordField.clear();
        dataPasswordField.clear();
        setAuthenticationBusy(true);
        statusLabel.setText(registering ? "Registrando usuario..." : "Iniciando sesión...");

        Task<AuthResult> task = new Task<>() {
            @Override
            protected AuthResult call() throws Exception {
                if (registering) {
                    register(username, accessPassword, dataPassword);
                    return new AuthResult(true, null, List.of(), null, null);
                }
                return login(username, accessPassword, dataPassword);
            }
        };
        task.setOnSucceeded(event -> {
            Arrays.fill(dataPassword, '\0');
            setAuthenticationBusy(false);
            AuthResult result = task.getValue();
            if (result.registered) {
                statusLabel.setText("Registro correcto. Ya puedes iniciar sesión.");
                return;
            }

            jwtToken = result.token;
            privateKey = result.privateKey;
            uploadedFilesList.getItems().setAll(result.uploadedFiles);
            authenticationPane.setVisible(false);
            authenticationPane.setManaged(false);
            sessionPane.setVisible(true);
            sessionPane.setManaged(true);
            statusLabel.setText(result.localKeyMessage == null
                    ? "Sesión iniciada."
                    : "Sesión iniciada. " + result.localKeyMessage);
        });
        task.setOnFailed(event -> {
            Arrays.fill(dataPassword, '\0');
            setAuthenticationBusy(false);
            Throwable error = task.getException();
            statusLabel.setText("Error: " + (error == null ? "operación fallida" : error.getMessage()));
        });
        Thread worker = new Thread(task, registering ? "registration-request" : "login-request");
        worker.setDaemon(true);
        worker.start();
    }

    private static void register(String username, String accessPassword, char[] dataPassword)
            throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();

        post("/registrar", username, accessPassword);

        PrivateKeyStorage.save(keyPair.getPrivate(), dataPassword, PRIVATE_KEY_FILE);
        Files.createDirectories(SECURE_DIRECTORY);
        Files.write(PUBLIC_KEY_FILE, keyPair.getPublic().getEncoded());
    }

    private static AuthResult login(String username, String accessPassword, char[] dataPassword)
            throws Exception {
        JsonObject response = parseObject(post("/login", username, accessPassword));
        String token = firstString(response, "token", "access_token");
        if (token == null || token.isBlank()) {
            throw new IOException("La respuesta de /login no contiene un token JWT.");
        }

        List<String> uploadedFiles = extractUploadedFiles(response);
        PrivateKey localPrivateKey = null;
        String localKeyMessage = null;
        if (Files.exists(PRIVATE_KEY_FILE)) {
            try {
                localPrivateKey = PrivateKeyStorage.load(dataPassword, PRIVATE_KEY_FILE);
            } catch (GeneralSecurityException | IOException e) {
                localKeyMessage = "no se pudo desbloquear la clave privada local: " + e.getMessage();
            }
        } else {
            localKeyMessage = "no hay una clave privada local registrada en este dispositivo.";
        }

        return new AuthResult(false, token, uploadedFiles, localPrivateKey, localKeyMessage);
    }

    private static String post(String path, String username, String accessPassword) throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty("username", username);
        body.addProperty("password", accessPassword);

        HttpRequest request = HttpRequest.newBuilder(SERVER_URI.resolve(path))
                .timeout(Duration.ofSeconds(20))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body)))
                .build();
        HttpResponse<String> response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            String message = responseMessage(response.body());
            throw new IOException("El servidor respondió HTTP " + response.statusCode()
                    + (message.isBlank() ? "." : ": " + message));
        }
        return response.body();
    }

    private static JsonObject parseObject(String json) throws IOException {
        try {
            JsonElement parsed = JsonParser.parseString(json);
            if (parsed.isJsonObject()) {
                return parsed.getAsJsonObject();
            }
        } catch (RuntimeException e) {
            throw new IOException("El servidor devolvió una respuesta JSON no válida.", e);
        }
        throw new IOException("El servidor devolvió una respuesta JSON con formato inesperado.");
    }

    private static List<String> extractUploadedFiles(JsonObject response) throws IOException {
        JsonElement filesElement = response.get("archivos_subidos");
        if (filesElement == null || filesElement.isJsonNull()) {
            return List.of();
        }
        if (!filesElement.isJsonArray()) {
            throw new IOException("El campo archivos_subidos no es un array.");
        }

        List<String> fileNames = new ArrayList<>();
        JsonArray files = filesElement.getAsJsonArray();
        for (JsonElement file : files) {
            String name = null;
            if (file.isJsonPrimitive() && file.getAsJsonPrimitive().isString()) {
                name = file.getAsString();
            } else if (file.isJsonObject()) {
                name = firstString(file.getAsJsonObject(), "nombre", "name");
            }
            if (name != null && !name.isBlank()) {
                fileNames.add(name);
            }
        }
        return fileNames;
    }

    private static String firstString(JsonObject object, String... names) {
        for (String name : names) {
            JsonElement value = object.get(name);
            if (value != null && value.isJsonPrimitive()) {
                JsonPrimitive primitive = value.getAsJsonPrimitive();
                if (primitive.isString()) {
                    return primitive.getAsString();
                }
            }
        }
        return null;
    }

    private static String responseMessage(String body) {
        try {
            JsonObject response = parseObject(body);
            String message = firstString(response, "detail", "message", "error");
            return message == null ? "" : message;
        } catch (IOException e) {
            return "";
        }
    }

    @FXML
    private void onLogout() {
        jwtToken = null;
        privateKey = null;
        uploadedFilesList.getItems().clear();
        usernameField.clear();
        accessPasswordField.clear();
        dataPasswordField.clear();
        showAuthenticationPane();
        statusLabel.setText("Sesión cerrada.");
    }

    private void showAuthenticationPane() {
        authenticationPane.setVisible(true);
        authenticationPane.setManaged(true);
        sessionPane.setVisible(false);
        sessionPane.setManaged(false);
    }

    private void setAuthenticationBusy(boolean busy) {
        registerButton.setDisable(busy);
        loginButton.setDisable(busy);
    }

    private static final class AuthResult {
        private final boolean registered;
        private final String token;
        private final List<String> uploadedFiles;
        private final PrivateKey privateKey;
        private final String localKeyMessage;

        private AuthResult(boolean registered, String token, List<String> uploadedFiles,
                           PrivateKey privateKey, String localKeyMessage) {
            this.registered = registered;
            this.token = token;
            this.uploadedFiles = uploadedFiles;
            this.privateKey = privateKey;
            this.localKeyMessage = localKeyMessage;
        }
    }
}
