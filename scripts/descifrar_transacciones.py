import sys
from pathlib import Path
from scapy.all import rdpcap, Raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def buscar_archivo(nombre, arg_idx):
    if len(sys.argv) > arg_idx:
        return Path(sys.argv[arg_idx])
    base = Path(__file__).resolve().parent
    for ruta in [Path(nombre), base / nombre, base.parent / nombre]:
        if ruta.exists():
            return ruta
    raise FileNotFoundError(f"No se encontró el archivo: {nombre}")


def main():
    pcap_path = buscar_archivo("transacciones_cifradas.pcap", 1)
    key_path = buscar_archivo("clave_privada.pem", 2)

    with open(key_path, "rb") as f:
        clave_privada = serialization.load_pem_private_key(f.read(), password=None)

    paquetes = rdpcap(str(pcap_path))
    salt = None
    pin_cifrado = None
    transacciones_cifradas = []

    for i, pkt in enumerate(paquetes, start=1):
        if not pkt.haslayer(Raw):
            continue
        payload = bytes(pkt[Raw].load)

        if payload.startswith(b"RSA_PIN|"):
            contenido = payload[len(b"RSA_PIN|"):]
            salt = contenido[:16]
            pin_cifrado = contenido[16:]
            print(f"[+] Paquete RSA_PIN detectado (paquete #{i}, {len(payload)} bytes)")
            print(f"[+] Salt (16 bytes): {salt.hex()}")
        elif payload.startswith(b"AESGCM|"):
            transacciones_cifradas.append((i, payload[len(b"AESGCM|"):]))

    if salt is None or pin_cifrado is None:
        raise RuntimeError("No se encontró el paquete RSA_PIN en la captura.")

    # Descifrar PIN usando RSA-OAEP con SHA-256
    pin = clave_privada.decrypt(
        pin_cifrado,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    ).decode("utf-8").strip()

    print("[+] PIN recuperado mediante RSA")
    print(f"[+] PIN: {pin}")

    # Derivar clave AES de 256 bits con Scrypt (n=2^14, r=8, p=1)
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    clave_aes = kdf.derive(pin.encode("utf-8"))

    print(f"[+] Clave AES-256 (Scrypt): {clave_aes.hex()}")
    print(f"[+] Transacciones cifradas encontradas: {len(transacciones_cifradas)}\n")

    # Descifrar y verificar autenticidad de cada transacción con AES-GCM
    aesgcm = AESGCM(clave_aes)
    validas = 0
    invalidas = 0
    print("========== TRANSACCIONES ==========\n")

    for num, (pkt_id, datos) in enumerate(transacciones_cifradas, start=1):
        nonce = datos[:12]
        ciphertext = datos[12:]
        try:
            texto_plano = aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
            validas += 1
            print(f"[Transacción {num}] [OK tag GCM]")
            print(texto_plano)
            print()
        except InvalidTag:
            invalidas += 1
            print(f"[!] Paquete #{pkt_id} rechazado: fallo de autenticación AES-GCM (InvalidTag)\n")

    total = len(transacciones_cifradas)
    print(f"[+] Verificación AES-GCM completada: {validas}/{total} transacciones autenticadas ({invalidas} rechazadas)")


if __name__ == "__main__":
    main()
