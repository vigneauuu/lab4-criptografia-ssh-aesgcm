# Laboratorio 4 - Criptografía y Seguridad en Redes (CIT2113)

**Autor:** Matías Nicolás Primero Vigneau Andrades (Sección 4)  
**Universidad Diego Portales**

## Contenido del repositorio

- `docker/Dockerfile` y `docker/sshd_config`: Configuración del servidor SSH en Docker restringido a `curve25519-sha256`, `aes256-ctr`, `hmac-sha2-256` y `ssh-ed25519`.
- `scripts/descifrar_transacciones.py`: Script en Python que extrae la salt y el PIN cifrado del paquete `RSA_PIN|`, recupera el PIN mediante RSA-OAEP (SHA-256), deriva la clave AES-256 con Scrypt (`n=2^14`, `r=8`, `p=1`) y descifra verificando la autenticidad de las 40 transacciones en AES-256-GCM.
- `resultados/transacciones_recuperadas.txt`: Salida completa de las 40 transacciones recuperadas.
- `figuras/`: Todas las capturas de pantalla y acercamientos de evidencia utilizados en el informe (`fig01a` a `fig09`).
- `main.tex`: Código fuente LaTeX del informe final.
