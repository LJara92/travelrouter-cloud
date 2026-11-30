"""Contraseñas (scrypt), sesiones server-side, CSRF, TOTP y límite de intentos."""
import base64
import hashlib
import hmac
import io
import os
import secrets
import time
from collections import defaultdict, deque

import pyotp
import segno

from . import vault
from .db import q, q1, x

SESSION_TTL = 8 * 3600          # sesión absoluta
SESSION_IDLE = 30 * 60          # inactividad
# Con HTTPS se usa el prefijo __Host-: el navegador no deja que un subdominio (p. ej. la GUI de los routers,
# que sirve JS del router) pise o fije esta cookie.
SECURE = os.environ.get("TRC_SECURE_COOKIES", "0") == "1"
PFX = "__Host-" if SECURE else ""
COOKIE = PFX + "trc_session"
LANG_COOKIE = PFX + "trc_lang"
GUI_COOKIE = PFX + "trc_gui"


# ---------- contraseñas ----------
def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def check_pw(pw: str, stored: str) -> bool:
    try:
        _, s, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=2 ** 15, r=8, p=1,
                              maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


# hash para comparar en tiempo constante aunque el usuario no exista
DUMMY_HASH = hash_pw(secrets.token_hex(8))


def pw_problems(pw: str) -> str:
    if len(pw) < 12:
        return "La contraseña debe tener al menos 12 caracteres."
    if pw.lower() == pw or pw.upper() == pw or not any(c.isdigit() for c in pw):
        return "Usá mayúsculas, minúsculas y números."
    return ""


# ---------- tokens ----------
def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def new_token(n=32) -> str:
    return secrets.token_urlsafe(n)


# ---------- sesiones ----------
def create_session(user_id: int, ip: str, mfa_ok: bool) -> str:
    tok = new_token()
    now = int(time.time())
    x("INSERT INTO sessions (token_hash, user_id, mfa_ok, csrf, ip, created_at, last_seen) VALUES (?,?,?,?,?,?,?)",
      (token_hash(tok), user_id, 1 if mfa_ok else 0, new_token(16), ip, now, now))
    return tok


def load_session(tok: str):
    if not tok:
        return None
    s = q1("SELECT s.*, u.username, u.role, u.client_id, u.totp_enabled, u.mfa_required, u.disabled, u.lang, u.support "
           "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (token_hash(tok),))
    now = int(time.time())
    if not s or s["disabled"] or now - s["created_at"] > SESSION_TTL or now - s["last_seen"] > SESSION_IDLE:
        if s:
            x("DELETE FROM sessions WHERE token_hash = ?", (s["token_hash"],))
        return None
    x("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, s["token_hash"]))
    return s


def set_mfa_ok(tok: str):
    # se rota el token al subir de nivel (evita fijación de sesión)
    old = token_hash(tok)
    s = q1("SELECT * FROM sessions WHERE token_hash = ?", (old,))
    new = new_token()
    x("UPDATE sessions SET token_hash = ?, mfa_ok = 1, csrf = ? WHERE token_hash = ?",
      (token_hash(new), new_token(16), old))
    return new if s else None


def drop_session(tok: str):
    if tok:
        x("DELETE FROM sessions WHERE token_hash = ?", (token_hash(tok),))


def drop_user_sessions(user_id: int):
    x("DELETE FROM sessions WHERE user_id = ?", (user_id,))


# ---------- TOTP ----------
# La semilla se guarda cifrada (AES-256-GCM con TRC_SECRET_KEY, atada al id del usuario): una copia de la base o
# de un backup sin la clave no sirve para generar códigos. Si se pierde TRC_SECRET_KEY, el MFA se resetea con cli.py.
def new_totp_secret() -> str:
    return pyotp.random_base32()


def _totp_ctx(user_id: int) -> str:
    return f"totp/{user_id}"


def seal_totp(secret: str, user_id: int) -> str:
    return vault.seal(secret, _totp_ctx(user_id)) if vault.enabled() else secret


def open_totp(stored: str, user_id: int) -> str:
    """Semilla en claro a partir de lo guardado (cifrado "v1:..." o, en bases viejas, texto plano)."""
    if not stored:
        return ""
    if not stored.startswith("v1:"):
        return stored
    try:
        return vault.unseal(stored, _totp_ctx(user_id))
    except Exception:
        return ""


def migrate_totp_secrets() -> int:
    """Cifra las semillas que todavía estén en texto plano. Devuelve cuántas cifró."""
    if not vault.enabled():
        return 0
    n = 0
    for r in q("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'v1:%'"):
        x("UPDATE users SET totp_secret=? WHERE id=? AND totp_secret=?", (seal_totp(r["totp_secret"], r["id"]), r["id"], r["totp_secret"]))
        n += 1
    return n


def totp_ok(secret: str, code: str, user_id: int = None) -> bool:
    """Valida el código y, si se pasa user_id, impide reusar el mismo código (o uno anterior)."""
    code = (code or "").replace(" ", "")
    if not secret or not code.isdigit() or len(code) != 6:
        return False
    t = pyotp.TOTP(secret)
    now = int(time.time()) // 30
    for step in (0, -1, 1):
        if hmac.compare_digest(t.at((now + step) * 30), code):
            if user_id is None:
                return True
            row = q1("SELECT totp_last FROM users WHERE id=?", (user_id,))
            if row and (row["totp_last"] or 0) >= now + step:
                return False          # código ya usado: posible replay
            x("UPDATE users SET totp_last=? WHERE id=?", (now + step, user_id))
            return True
    return False


def totp_qr_svg(secret: str, username: str) -> str:
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="TravelRouter Cloud")
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=2, dark="#0f172a", light="#ffffff",
                                    xmldecl=False, svgns=True)
    return buf.getvalue().decode()


# ---------- límite de intentos ----------
_attempts = defaultdict(deque)


def rate_limited(key: str, limit=8, window=900) -> bool:
    now = time.time()
    dq = _attempts[key]
    while dq and now - dq[0] > window:
        dq.popleft()
    return len(dq) >= limit


def note_failure(key: str):
    _attempts[key].append(time.time())


def clear_failures(key: str):
    _attempts.pop(key, None)
