# Memoria técnica del proyecto

Este documento describe cómo está organizada e implementada la aplicación de
Compresión y Seguridad. El cliente gráfico está en `InterfazFX/` y está escrito
en Java 17 con JavaFX.

## Inicio de la aplicación y pantalla

- `HelloApplication.java` es el punto de entrada JavaFX. Carga
  `hello-view.fxml`, crea la ventana y muestra la escena.
- `hello-view.fxml` define los controles de la pantalla: usuario, contraseña de
  acceso, contraseña de datos, botones de registro e inicio de sesión, estado,
  lista de archivos y botón para cerrar sesión. Los `fx:id` enlazan los
  controles con `HelloController`.
- `HelloController.java` coordina la interfaz, las llamadas HTTP y el estado de
  la sesión. Las peticiones se ejecutan en un `Task` separado para no bloquear
  la interfaz. Los botones de acceso se desactivan mientras se procesa la
  petición, y los errores se muestran en la etiqueta de estado.

## Dos contraseñas y autenticación

La pantalla distingue dos credenciales con propósitos diferentes:

1. **Contraseña de acceso:** se incluye en el cuerpo JSON que el cliente envía
   al servidor para registrarse o iniciar sesión. No se usa para cifrar la
   clave privada local.
2. **Contraseña de datos:** no se incluye en las peticiones HTTP. Se usa solo
   localmente para derivar una clave AES que protege la clave privada RSA.

El cliente usa `java.net.http.HttpClient` y envía `POST` con
`Content-Type: application/json` a:

- `http://localhost:8000/registrar`
- `http://localhost:8000/login`

El cuerpo esperado usa `username` y `password`. Un estado HTTP fuera del rango
2xx se trata como error. Tras un login correcto, se espera un token en el campo
`token` o `access_token`, y un array opcional `archivos_subidos`. Ese array
puede contener nombres como texto o elementos objeto con el campo `nombre` o
`name`; los nombres extraídos se muestran en la `ListView`.

El JWT y la clave privada descifrada se guardan en los campos de instancia
`jwtToken` y `privateKey` mientras dura la sesión. Al cerrar sesión, ambos se
asignan a `null`, se vacía la lista y se muestra de nuevo el formulario. Las
contraseñas de los campos se limpian tras iniciar cada operación, y la copia
`char[]` de la contraseña de datos se sobrescribe al terminar el trabajo.
La contraseña de acceso se captura como `String` para construir el JSON HTTP;
Java no permite sobrescribir el contenido de ese objeto inmutable.

## Registro y almacenamiento local de claves

Al registrar, el cliente genera un par RSA de 2048 bits. Envía al servidor el
usuario y la contraseña de acceso; después del éxito guarda localmente:

- `privada.enc`: clave privada cifrada.
- `publica.key`: clave pública codificada en formato X.509.

`PrivateKeyStorage.java` protege la clave privada con AES-GCM. La clave AES se
deriva de la contraseña de datos con PBKDF2-HMAC-SHA256 (310 000 iteraciones,
256 bits) y una sal aleatoria de 16 bytes. Cada cifrado usa también un IV
aleatorio de 12 bytes. El archivo `privada.enc` contiene, en orden, la sal, el
IV y el texto cifrado con su etiqueta de autenticación. Una contraseña
incorrecta o una modificación del archivo hace que la autenticación GCM falle.

Al iniciar sesión, si existe `privada.enc`, se intenta descifrar con la
contraseña de datos introducida. La clave privada resultante se conserva en
memoria durante la sesión. Si la clave no existe o la contraseña de datos no
permite abrirla, el inicio de sesión del servidor sigue disponible y la
interfaz informa del problema local. El archivo cifrado permanece en disco
después del cierre de sesión.

## Cifrado y descifrado de archivos

`encrypt.java` y `decrypt.java` son herramientas criptográficas de línea de
comandos; sus operaciones todavía no están conectadas a botones de la interfaz
ni a una transferencia de archivos al servidor. La lista que se ve tras el
login contiene únicamente los nombres recibidos en `archivos_subidos`; no
descarga ni cifra archivos.

El flujo de `encrypt` genera una clave AES de 128 bits y un IV de 12 bytes,
cifra el archivo con AES-GCM por bloques y envuelve la clave AES usando RSA y
la clave pública. Produce:

- `c1.enc`: contenido cifrado.
- `c1.key`: clave AES envuelta con RSA.
- `c1.iv`: IV utilizado para AES-GCM.

Si no existen `publica.key` y `privada.enc`, la herramienta crea un par RSA y
protege la clave privada con `PrivateKeyStorage`. `decrypt.java` lee el IV,
descifra la clave privada local usando la contraseña de datos, desenvuelve
`c1.key` y descifra `c1.enc` al archivo de salida indicado.

Uso previsto desde el directorio con las clases compiladas:

```text
java com.example.interfazfx.encrypt archivo.ext contraseñaDeDatos
java com.example.interfazfx.decrypt c1.enc contraseñaDeDatos salida.ext
```

## Configuración y límites actuales

- El host y puerto del servicio están definidos como constantes en
  `HelloController.java`. Se asumió `localhost:8000` porque no se encontró
  `CyS_Server.yaml` en el repositorio; hay que cotejar rutas y nombres de
  campos con la especificación real del servidor.
- La contraseña de acceso se envía mediante HTTP sin TLS en la configuración
  local actual. En un entorno real debe usarse HTTPS.
- El cliente genera `publica.key` localmente, pero el flujo HTTP de registro
  actual no envía la clave pública al servidor. Si el servidor debe asociar la
  clave pública con la cuenta, hay que añadir ese campo según su contrato.
- El JWT se conserva en memoria durante la sesión, pero todavía no hay
  operaciones posteriores que lo adjunten como token Bearer. La carga y
  descarga de archivos, así como el uso de la clave privada desde la interfaz,
  aún no están implementados.
- `InterfazFX/pom.xml` configura Java 17, JavaFX, FXML y Gson. Desde la carpeta
  `InterfazFX`, se puede compilar y probar con `mvnw.cmd package` y
  `mvnw.cmd test`.
