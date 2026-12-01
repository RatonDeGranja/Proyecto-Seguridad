# Auditoria tecnica Fase II

## Cambios aplicados en esta revision

1. Flujo de registro/login alineado con el backend OpenAPI.
- Registro ahora envia: username, password_login, clave_publica_rsa, clave_privada_cifrada.
- Login ahora envia: username, password_login.

2. Flujo completo de Fase II en la interfaz JavaFX.
- Seleccionar archivo local.
- Cifrar archivo con AES-GCM y envolver clave AES con clave publica RSA del usuario.
- Subir archivo cifrado y clave envuelta al endpoint /subir.
- Listar archivos del servidor con id_archivo y nombre.
- Descargar y descifrar archivo seleccionado desde /bajar/{id_archivo}.
- Compartir archivo: reenvoltura de clave AES para el destinatario con su clave publica y llamada a /compartir.

3. Gestion robusta de clave privada.
- Se mantiene proteccion local con PBKDF2 + AES-GCM.
- Se permite recuperar y desbloquear la clave privada cifrada que devuelve el servidor en login.

4. Interfaz actualizada.
- Se anadieron controles para elegir archivo, cifrar/subir, descifrar y compartir.
- Se mantiene cierre de sesion y estado visible de operaciones.

5. Compatibilidad de compilacion.
- pom.xml ajustado a Java 17 para alinear con requisitos de ejecucion.

## Estado frente a la guia

### Requisitos nucleares
- Cifrado por archivo con AES de 128 bits: CUMPLIDO.
- Clave distinta por archivo: CUMPLIDO.
- Clave AES protegida con RSA publica del usuario: CUMPLIDO.
- Clave privada protegida por password del usuario con cifrado simetrico: CUMPLIDO.
- Alta/autenticacion de usuarios: CUMPLIDO (backend + frontend).
- Subir archivos cifrados: CUMPLIDO.
- Compartir archivos de forma segura reenvolviendo clave AES para destinatario: CUMPLIDO.

### Mejoras recomendadas por profesor
- Sal + derivacion de clave robusta: CUMPLIDO (PBKDF2 con sal en PrivateKeyStorage).
- Hash de password de login: CUMPLIDO en backend (bcrypt).
- Listado de lo disponible en servidor para descifrar: CUMPLIDO.
- Al descifrar abrir/guardar salida accesible en CarpetaSegura: CUMPLIDO.

## Pendientes para entrega final

1. Documentacion/memoria
- Revisar y alinear memoria con flujo real implementado en esta version.
- Incluir diagramas de flujo criptografico (fase I y fase II) coherentes con endpoints.
- Justificar formalmente el uso de AES-GCM frente a otros modos.
- Anadir capturas de interfaz y evidencias de pruebas reales.

2. Seguridad avanzada (opcionales/puntuables)
- HTTPS/TLS para envio de credenciales en red.
- Migrar RSA/PKCS1Padding a RSA-OAEP para mejor seguridad.
- Firma digital de archivos y verificacion de integridad extremo a extremo.
- 2FA (si se decide implementarlo para subir nota).

3. Limpieza tecnica
- El repositorio contiene codigo historico de pruebas y clases antiguas no conectadas al flujo final.
- Conviene consolidar una unica ruta de ejecucion para evitar confusion durante la defensa.

## Nota operativa

Compilacion del frontend validada localmente con Maven Wrapper: BUILD SUCCESS.
