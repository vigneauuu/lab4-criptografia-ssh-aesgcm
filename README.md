# Laboratorio 4 - Criptografía y Seguridad en Redes (CIT2113)

**Autor:** Matías Nicolás Primero Vigneau Andrades (Sección 4)  
**Universidad Diego Portales**

## Objetivo y resultado

Laboratorio de análisis de protocolos y criptografía aplicada: configuración de un servidor OpenSSH en un contenedor Debian, observación de la negociación mediante Wireshark y verificación de autenticidad de 40 transacciones de laboratorio. El análisis de SSH y el ejercicio de cifrado de transacciones son actividades distintas.

**Herramientas:** Docker, Debian/Linux, OpenSSH, Wireshark, Python, RSA-OAEP, Scrypt, AES-GCM y LaTeX.

## Contenido del repositorio

- `docker/Dockerfile` y `docker/sshd_config`: Configuración del servidor SSH en Docker restringido a `curve25519-sha256`, `aes256-ctr`, `hmac-sha2-256` y `ssh-ed25519`.
- `scripts/descifrar_transacciones.py`: Script en Python que extrae la salt y el PIN cifrado del paquete `RSA_PIN|`, recupera el PIN mediante RSA-OAEP (SHA-256), deriva la clave AES-256 con Scrypt (`n=2^14`, `r=8`, `p=1`) y descifra verificando la autenticidad (`try/except InvalidTag`) de las 40 transacciones en AES-256-GCM.
- `scripts/transacciones_original.txt` y `resultados/transacciones_recuperadas.txt`: Salida completa de las 40 transacciones recuperadas en formato original y verificación de autenticidad GCM.
- `figuras/`: Todas las capturas de pantalla y acercamientos de evidencia utilizados en el informe (`fig01a` a `fig09`).
- `actividades/`: Imagen de ejemplo incluida en el template oficial del curso.
- `main.tex`: Código fuente LaTeX del informe final.

## Alcance y seguridad

El Dockerfile incluye una credencial de prueba conocida. No se debe exponer el contenedor a Internet ni reutilizar esa contraseña en otros servicios. El informe y las capturas son evidencia histórica de un entorno académico; esta revisión no repite el experimento ni valida un despliegue nuevo. La verificación GCM se refiere a las transacciones del ejercicio, no a una auditoría de seguridad de SSH.
