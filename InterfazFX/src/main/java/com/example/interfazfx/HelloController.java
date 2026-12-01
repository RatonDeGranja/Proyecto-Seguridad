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
import javafx.stage.FileChooser;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class HelloController {
    private static final URI SERVER_URI = URI.create("http://localhost:8080/");
    private static final Path SECURE_DIRECTORY =
            Path.of(System.getProperty("user.home"), "CarpetaSegura");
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
    @FXML private Label selectedFileLabel;
    @FXML private TextField shareWithField;
    @FXML private Button chooseFileButton;
    @FXML private Button encryptUploadButton;
    @FXML private Button decryptButton;
    @FXML private Button shareButton;

    private String jwtToken;
    private PrivateKey privateKey;
    private PublicKey publicKey;
    private Path currentUserSecureDirectory;
    private File localFileToUpload;
    private final List<UploadedFileItem> uploadedFiles = new ArrayList<>();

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
                    return new AuthResult(true, null, List.of(), null, null, null);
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

            try {
                initializeCurrentUserPaths(username);
                purgeSecureDirectoryExcept(currentUserSecureDirectory);
            } catch (IOException e) {
                statusLabel.setText("Sesión iniciada, pero no se pudo limpiar CarpetaSegura: " + e.getMessage());
            }

            jwtToken = result.token;
            privateKey = result.privateKey;
            publicKey = result.publicKey;
            localFileToUpload = null;
            selectedFileLabel.setText("Ningún archivo seleccionado.");
            uploadedFiles.clear();
            uploadedFiles.addAll(result.uploadedFiles);
            refreshUploadedFilesList();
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

        byte[] encryptedPrivateKey = PrivateKeyStorage.encryptPrivateKey(keyPair.getPrivate(), dataPassword);
        String encryptedPrivateKeyB64 = Base64.getEncoder().encodeToString(encryptedPrivateKey);
        Arrays.fill(encryptedPrivateKey, (byte) 0);

        String publicKeyB64 = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());

        JsonObject body = new JsonObject();
        body.addProperty("username", username);
        body.addProperty("password_login", accessPassword);
        body.addProperty("clave_publica_rsa", publicKeyB64);
        body.addProperty("clave_privada_cifrada", encryptedPrivateKeyB64);

        postJson("registrar", body, null);

        Path userPrivateKeyPath = userPrivateKeyFile(username);
        Path userPublicKeyPath = userPublicKeyFile(username);
        Files.createDirectories(userPrivateKeyPath.getParent());
        PrivateKeyStorage.save(keyPair.getPrivate(), dataPassword, userPrivateKeyPath);
        Files.write(userPublicKeyPath, keyPair.getPublic().getEncoded());
    }

    private static AuthResult login(String username, String accessPassword, char[] dataPassword)
            throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty("username", username);
        body.addProperty("password_login", accessPassword);
        JsonObject response = postJson("login", body, null);

        String token = firstString(response, "token", "access_token");
        if (token == null || token.isBlank()) {
            throw new IOException("La respuesta de /login no contiene un token JWT.");
        }

        PublicKey sessionPublicKey = decodePublicKey(firstString(response, "k_pub", "clave_publica_rsa"));
        List<UploadedFileItem> uploadedFiles = extractUploadedFiles(response);

        String encryptedPrivateKeyB64 = firstString(response, "k_priv_cifrada", "clave_privada_cifrada");
        PrivateKey localPrivateKey = null;
        String localKeyMessage = null;

        Path userPrivateKeyPath = userPrivateKeyFile(username);
        Path userPublicKeyPath = userPublicKeyFile(username);

        if (Files.exists(userPrivateKeyPath)) {
            try {
                localPrivateKey = PrivateKeyStorage.load(dataPassword, userPrivateKeyPath);
            } catch (GeneralSecurityException | IOException e) {
                localKeyMessage = "no se pudo desbloquear la clave privada local: " + e.getMessage();
            }
        }

        if (localPrivateKey == null && encryptedPrivateKeyB64 != null && !encryptedPrivateKeyB64.isBlank()) {
            try {
                byte[] encryptedPrivate = Base64.getDecoder().decode(encryptedPrivateKeyB64);
                localPrivateKey = PrivateKeyStorage.decryptPrivateKey(encryptedPrivate, dataPassword);
                Files.createDirectories(userPrivateKeyPath.getParent());
                Files.write(userPublicKeyPath, sessionPublicKey.getEncoded());
                Files.write(userPrivateKeyPath, Base64.getDecoder().decode(encryptedPrivateKeyB64));
                localKeyMessage = "clave privada recuperada desde el servidor.";
            } catch (Exception e) {
                localKeyMessage = "no se pudo desbloquear la clave privada del servidor: " + e.getMessage();
            }
        }

        if (localPrivateKey == null && (encryptedPrivateKeyB64 == null || encryptedPrivateKeyB64.isBlank())) {
            localKeyMessage = "no hay clave privada disponible en este dispositivo ni en servidor.";
        }

        return new AuthResult(false, token, uploadedFiles, localPrivateKey, sessionPublicKey, localKeyMessage);
    }

    private static JsonObject postJson(String path, JsonObject body, String token) throws Exception {
        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder(resolvePath(path))
                .timeout(Duration.ofSeconds(20))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body)))
                ;

        if (token != null && !token.isBlank()) {
            requestBuilder.header("Authorization", "Bearer " + token);
        }

        HttpRequest request = requestBuilder.build();
        HttpResponse<String> response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            String message = responseMessage(response.body());
            throw new IOException("El servidor respondió HTTP " + response.statusCode()
                    + (message.isBlank() ? "." : ": " + message));
        }
        return parseObject(response.body());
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

    private static List<UploadedFileItem> extractUploadedFiles(JsonObject response) throws IOException {
        JsonObject userData = response.getAsJsonObject("datos_usuario");
        JsonElement filesElement = userData == null ? null : userData.get("archivos_subidos");
        if (filesElement == null || filesElement.isJsonNull()) {
            return List.of();
        }
        if (!filesElement.isJsonArray()) {
            throw new IOException("El campo archivos_subidos no es un array.");
        }

        List<UploadedFileItem> filesList = new ArrayList<>();
        JsonArray files = filesElement.getAsJsonArray();
        for (JsonElement file : files) {
            if (file.isJsonObject()) {
                JsonObject item = file.getAsJsonObject();
                JsonElement idEl = item.get("id_archivo");
                String name = firstString(item, "nombre_archivo", "nombre", "name");
                String fecha = firstString(item, "fecha_subida");
                if (idEl != null && idEl.isJsonPrimitive() && idEl.getAsJsonPrimitive().isNumber()
                        && name != null && !name.isBlank()) {
                    filesList.add(new UploadedFileItem(idEl.getAsInt(), name, fecha));
                }
            }
        }
        return filesList;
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
        publicKey = null;
        currentUserSecureDirectory = null;
        localFileToUpload = null;
        selectedFileLabel.setText("Ningún archivo seleccionado.");
        shareWithField.clear();
        uploadedFiles.clear();
        uploadedFilesList.getItems().clear();
        usernameField.clear();
        accessPasswordField.clear();
        dataPasswordField.clear();
        showAuthenticationPane();
        statusLabel.setText("Sesión cerrada.");
    }

    @FXML
    private void onChooseFile() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar archivo multimedia");
        File selected = chooser.showOpenDialog(statusLabel.getScene().getWindow());
        if (selected == null) {
            return;
        }
        localFileToUpload = selected;
        selectedFileLabel.setText(selected.getAbsolutePath());
    }

    @FXML
    private void onEncryptAndUpload() {
        if (jwtToken == null || jwtToken.isBlank()) {
            statusLabel.setText("Debes iniciar sesión antes de subir archivos.");
            return;
        }
        if (localFileToUpload == null) {
            statusLabel.setText("Selecciona un archivo para cifrar y subir.");
            return;
        }
        if (publicKey == null) {
            statusLabel.setText("No hay clave pública de sesión disponible.");
            return;
        }
        if (currentUserSecureDirectory == null) {
            statusLabel.setText("No se ha inicializado el directorio seguro del usuario.");
            return;
        }

        setSessionBusy(true);
        statusLabel.setText("Cifrando y subiendo archivo...");

        Task<UploadedFileItem> task = new Task<>() {
            @Override
            protected UploadedFileItem call() throws Exception {
                byte[] wrappedKey = encrypt.encryptFlow(localFileToUpload, publicKey, currentUserSecureDirectory.toFile());
                String wrappedKeyB64 = Base64.getEncoder().encodeToString(wrappedKey);
                Arrays.fill(wrappedKey, (byte) 0);

                File encryptedFile = currentUserSecureDirectory.resolve(localFileToUpload.getName() + ".enc").toFile();
                JsonObject response = uploadEncryptedFile(encryptedFile, wrappedKeyB64, jwtToken);

                JsonElement idEl = response.get("id_archivo");
                String name = firstString(response, "nombre_archivo");
                if (idEl == null || !idEl.isJsonPrimitive() || !idEl.getAsJsonPrimitive().isNumber()
                        || name == null || name.isBlank()) {
                    throw new IOException("Respuesta inesperada al subir el archivo.");
                }
                return new UploadedFileItem(idEl.getAsInt(), name, null);
            }
        };

        task.setOnSucceeded(event -> {
            setSessionBusy(false);
            UploadedFileItem added = task.getValue();
            uploadedFiles.add(0, added);
            refreshUploadedFilesList();
            statusLabel.setText("Archivo cifrado y subido correctamente.");
        });
        task.setOnFailed(event -> {
            setSessionBusy(false);
            Throwable error = task.getException();
            statusLabel.setText("Error al subir: " + (error == null ? "operación fallida" : error.getMessage()));
        });
        Thread worker = new Thread(task, "encrypt-upload-request");
        worker.setDaemon(true);
        worker.start();
    }

    @FXML
    private void onDecryptSelected() {
        UploadedFileItem selected = selectedUploadedFile();
        if (selected == null) {
            statusLabel.setText("Selecciona un archivo de la lista para descifrar.");
            return;
        }
        if (privateKey == null) {
            statusLabel.setText("No hay clave privada desbloqueada en esta sesión.");
            return;
        }
        if (currentUserSecureDirectory == null) {
            statusLabel.setText("No se ha inicializado el directorio seguro del usuario.");
            return;
        }

        setSessionBusy(true);
        statusLabel.setText("Descargando y descifrando archivo...");

        Task<File> task = new Task<>() {
            @Override
            protected File call() throws Exception {
                JsonObject downloadInfo = getJson("bajar/" + selected.idArchivo, jwtToken);
                String downloadUrl = firstString(downloadInfo, "ruta_descarga");
                String wrappedKey = firstString(downloadInfo, "clave_aes_envuelta");
                if (downloadUrl == null || wrappedKey == null) {
                    throw new IOException("Respuesta inválida de /bajar: faltan ruta o clave.");
                }

                Files.createDirectories(currentUserSecureDirectory);
                String encryptedName = selected.nombreArchivo.endsWith(".enc")
                        ? selected.nombreArchivo
                        : selected.nombreArchivo + ".enc";
                Path encryptedPath = currentUserSecureDirectory.resolve(encryptedName);
                downloadBinary(downloadUrl, encryptedPath, jwtToken);

                String outputName = selected.nombreArchivo.endsWith(".enc")
                        ? selected.nombreArchivo.substring(0, selected.nombreArchivo.length() - 4)
                        : "descifrado_" + selected.nombreArchivo;
                File outputFile = currentUserSecureDirectory.resolve(outputName).toFile();

                return decrypt.decryptFlow(encryptedPath.toFile(), wrappedKey, privateKey, outputFile);
            }
        };

        task.setOnSucceeded(event -> {
            setSessionBusy(false);
            File output = task.getValue();
            statusLabel.setText("Archivo descifrado en: " + output.getAbsolutePath());
        });
        task.setOnFailed(event -> {
            setSessionBusy(false);
            Throwable error = task.getException();
            statusLabel.setText("Error al descifrar: " + (error == null ? "operación fallida" : error.getMessage()));
        });
        Thread worker = new Thread(task, "decrypt-selected-request");
        worker.setDaemon(true);
        worker.start();
    }

    @FXML
    private void onShareSelected() {
        UploadedFileItem selected = selectedUploadedFile();
        String destinationUser = shareWithField.getText().trim();

        if (selected == null) {
            statusLabel.setText("Selecciona un archivo de la lista para compartir.");
            return;
        }
        if (destinationUser.isEmpty()) {
            statusLabel.setText("Introduce el usuario destino.");
            return;
        }
        if (privateKey == null) {
            statusLabel.setText("No hay clave privada desbloqueada para compartir.");
            return;
        }

        setSessionBusy(true);
        statusLabel.setText("Compartiendo archivo...");

        Task<Void> task = new Task<>() {
            @Override
            protected Void call() throws Exception {
                JsonObject downloadInfo = getJson("bajar/" + selected.idArchivo, jwtToken);
                String wrappedKeyForMe = firstString(downloadInfo, "clave_aes_envuelta");
                if (wrappedKeyForMe == null || wrappedKeyForMe.isBlank()) {
                    throw new IOException("No se pudo obtener la clave envuelta del archivo.");
                }

                JsonObject recipientResponse = getJson(
                        "usuarios/" + URLEncoder.encode(destinationUser, StandardCharsets.UTF_8) + "/clave_publica",
                        jwtToken);
                String recipientPubB64 = firstString(recipientResponse, "clave_publica_rsa");
                PublicKey recipientPublicKey = decodePublicKey(recipientPubB64);

                String rewrappedKey = rewrapAesKey(wrappedKeyForMe, privateKey, recipientPublicKey);

                JsonObject body = new JsonObject();
                body.addProperty("id_archivo", selected.idArchivo);
                body.addProperty("username_destino", destinationUser);
                body.addProperty("nueva_clave_aes_envuelta", rewrappedKey);
                postJson("compartir", body, jwtToken);
                return null;
            }
        };

        task.setOnSucceeded(event -> {
            setSessionBusy(false);
            statusLabel.setText("Archivo compartido con " + destinationUser + ".");
        });
        task.setOnFailed(event -> {
            setSessionBusy(false);
            Throwable error = task.getException();
            statusLabel.setText("Error al compartir: " + (error == null ? "operación fallida" : error.getMessage()));
        });
        Thread worker = new Thread(task, "share-selected-request");
        worker.setDaemon(true);
        worker.start();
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

    private void setSessionBusy(boolean busy) {
        chooseFileButton.setDisable(busy);
        encryptUploadButton.setDisable(busy);
        decryptButton.setDisable(busy);
        shareButton.setDisable(busy);
    }

    private void refreshUploadedFilesList() {
        List<String> display = new ArrayList<>();
        for (UploadedFileItem item : uploadedFiles) {
            display.add(item.fechaSubida == null || item.fechaSubida.isBlank()
                    ? (item.idArchivo + " - " + item.nombreArchivo)
                    : (item.idArchivo + " - " + item.nombreArchivo + " (" + item.fechaSubida + ")"));
        }
        uploadedFilesList.getItems().setAll(display);
    }

    private UploadedFileItem selectedUploadedFile() {
        int index = uploadedFilesList.getSelectionModel().getSelectedIndex();
        if (index < 0 || index >= uploadedFiles.size()) {
            return null;
        }
        return uploadedFiles.get(index);
    }

    private static URI resolvePath(String path) {
        String normalized = path.startsWith("/") ? path.substring(1) : path;
        return SERVER_URI.resolve(normalized);
    }

    private static String sanitizeUsername(String username) {
        String normalized = username == null ? "" : username.trim();
        if (normalized.isEmpty()) {
            return "anonimo";
        }
        return normalized.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    private static Path userSecureDirectory(String username) {
        return SECURE_DIRECTORY.resolve(sanitizeUsername(username));
    }

    private static Path userPrivateKeyFile(String username) {
        return userSecureDirectory(username).resolve("privada.enc");
    }

    private static Path userPublicKeyFile(String username) {
        return userSecureDirectory(username).resolve("publica.key");
    }

    private void initializeCurrentUserPaths(String username) {
        currentUserSecureDirectory = userSecureDirectory(username);
    }

    private static void purgeSecureDirectoryExcept(Path directoryToKeep) throws IOException {
        Files.createDirectories(SECURE_DIRECTORY);
        try (Stream<Path> entries = Files.list(SECURE_DIRECTORY)) {
            for (Path entry : entries.toList()) {
                if (directoryToKeep != null && entry.equals(directoryToKeep)) {
                    continue;
                }
                deleteRecursively(entry);
            }
        }
        if (directoryToKeep != null) {
            Files.createDirectories(directoryToKeep);
        }
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (!Files.exists(path)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(path)) {
            walk.sorted(Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    });
        } catch (RuntimeException e) {
            if (e.getCause() instanceof IOException ioException) {
                throw ioException;
            }
            throw e;
        }
    }

    private static JsonObject getJson(String path, String token) throws Exception {
        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder(resolvePath(path))
                .timeout(Duration.ofSeconds(20))
                .GET();
        if (token != null && !token.isBlank()) {
            requestBuilder.header("Authorization", "Bearer " + token);
        }

        HttpResponse<String> response = HTTP_CLIENT.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            String message = responseMessage(response.body());
            throw new IOException("El servidor respondió HTTP " + response.statusCode()
                    + (message.isBlank() ? "." : ": " + message));
        }
        return parseObject(response.body());
    }

    private static JsonObject uploadEncryptedFile(File encryptedFile, String wrappedKeyB64, String token) throws Exception {
        String boundary = "----CySBoundary" + System.currentTimeMillis();
        byte[] fileBytes = Files.readAllBytes(encryptedFile.toPath());

        String keyPart = "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"clave_aes_envuelta\"\r\n\r\n"
                + wrappedKeyB64 + "\r\n";
        String fileHeader = "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"archivo_cifrado\"; filename=\""
                + encryptedFile.getName() + "\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n";
        String footer = "\r\n--" + boundary + "--\r\n";

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(keyPart.getBytes(StandardCharsets.UTF_8));
        body.write(fileHeader.getBytes(StandardCharsets.UTF_8));
        body.write(fileBytes);
        body.write(footer.getBytes(StandardCharsets.UTF_8));

        HttpRequest request = HttpRequest.newBuilder(resolvePath("subir"))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray()))
                .build();

        HttpResponse<String> response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            String message = responseMessage(response.body());
            throw new IOException("Error en subida HTTP " + response.statusCode()
                    + (message.isBlank() ? "." : ": " + message));
        }
        return parseObject(response.body());
    }

    private static void downloadBinary(String url, Path outputPath, String token) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .GET();
        if (token != null && !token.isBlank()) {
            builder.header("Authorization", "Bearer " + token);
        }

        HttpResponse<byte[]> response = HTTP_CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("No se pudo descargar el archivo cifrado. HTTP " + response.statusCode());
        }
        Files.write(outputPath, response.body());
    }

    private static PublicKey decodePublicKey(String publicKeyB64) throws Exception {
        if (publicKeyB64 == null || publicKeyB64.isBlank()) {
            throw new IOException("No se recibió la clave pública del usuario.");
        }
        byte[] keyBytes = Base64.getDecoder().decode(publicKeyB64);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    private static String rewrapAesKey(String wrappedKeyForCurrentUserB64,
                                       PrivateKey currentUserPrivateKey,
                                       PublicKey destinationPublicKey) throws Exception {
        byte[] wrapped = Base64.getDecoder().decode(wrappedKeyForCurrentUserB64);
        Cipher unwrapCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        unwrapCipher.init(Cipher.UNWRAP_MODE, currentUserPrivateKey);
        SecretKey aesKey = (SecretKey) unwrapCipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY);

        Cipher wrapCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        wrapCipher.init(Cipher.WRAP_MODE, destinationPublicKey);
        byte[] rewrapped = wrapCipher.wrap(aesKey);
        return Base64.getEncoder().encodeToString(rewrapped);
    }

    private static final class UploadedFileItem {
        private final int idArchivo;
        private final String nombreArchivo;
        private final String fechaSubida;

        private UploadedFileItem(int idArchivo, String nombreArchivo, String fechaSubida) {
            this.idArchivo = idArchivo;
            this.nombreArchivo = nombreArchivo;
            this.fechaSubida = fechaSubida;
        }
    }

    private static final class AuthResult {
        private final boolean registered;
        private final String token;
        private final List<UploadedFileItem> uploadedFiles;
        private final PrivateKey privateKey;
        private final PublicKey publicKey;
        private final String localKeyMessage;

        private AuthResult(boolean registered, String token, List<UploadedFileItem> uploadedFiles,
                           PrivateKey privateKey, PublicKey publicKey, String localKeyMessage) {
            this.registered = registered;
            this.token = token;
            this.uploadedFiles = uploadedFiles;
            this.privateKey = privateKey;
            this.publicKey = publicKey;
            this.localKeyMessage = localKeyMessage;
        }
    }
}
