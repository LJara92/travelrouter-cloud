"""Cifrado de secretos guardados por el portal (contraseñas de los routers).

AES-256-GCM con la clave TRC_SECRET_KEY (fuera de la base, en el .env del servidor). Cada valor se ata a su
equipo (dato asociado "grupo/equipo"): una fila copiada a otro equipo no se puede descifrar.
Una copia de la base sin el .env no sirve para leer las contraseñas.
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_RAW = os.environ.get("TRC_SECRET_KEY", "")


def _key():
    if not _RAW:
        raise RuntimeError("falta TRC_SECRET_KEY")
    k = base64.urlsafe_b64decode(_RAW + "=" * (-len(_RAW) % 4))
    if len(k) != 32:
        raise RuntimeError("TRC_SECRET_KEY debe tener 32 bytes")
    return k


def enabled() -> bool:
    try:
        _key()
        return True
    except Exception:
        return False


def seal(plaintext: str, context: str) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(_key()).encrypt(nonce, plaintext.encode(), context.encode())
    return "v1:" + base64.urlsafe_b64encode(nonce + ct).decode()


def unseal(blob: str, context: str) -> str:
    if not blob or not blob.startswith("v1:"):
        raise ValueError("formato desconocido")
    raw = base64.urlsafe_b64decode(blob[3:])
    return AESGCM(_key()).decrypt(raw[:12], raw[12:], context.encode()).decode()
