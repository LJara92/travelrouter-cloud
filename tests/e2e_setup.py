"""E2E del piloto: admin + MFA, crea clientes (tokens de alta) y un usuario de solo lectura.
Uso (dentro del contenedor del portal): python e2e_setup.py <pw_admin_temporal> <archivo_salida_json>"""
import json
import re
import sqlite3
import sys

import httpx
import pyotp

BASE = "http://127.0.0.1:8000"
admin_pw, out = sys.argv[1], sys.argv[2]
c = httpx.Client(base_url=BASE, follow_redirects=False)


def csrf(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def secret_of(user):
    con = sqlite3.connect("/data/trconsole.db")
    from app.security import open_totp
    uid, stored = con.execute("SELECT id, totp_secret FROM users WHERE username=?", (user,)).fetchone()
    return open_totp(stored, uid)


# 1) password incorrecto
r = c.post("/login", data={"username": "admin", "password": "nope"})
assert "incorrectos" in r.text, "login malo debería fallar"

# 2) login admin -> obligado a configurar MFA
r = c.post("/login", data={"username": "admin", "password": admin_pw})
assert r.status_code == 303, r.status_code
r = c.get("/")
assert r.headers["location"] == "/mfa/setup", r.headers
r = c.get("/mfa/setup")
tok = csrf(r.text)
r = c.post("/mfa/setup", data={"code": "000000", "csrf": tok})
assert "incorrecto" in r.text
code = pyotp.TOTP(secret_of("admin")).now()
r = c.post("/mfa/setup", data={"code": code, "csrf": tok})
assert r.status_code == 303 and r.headers["location"] == "/", r.text[:300]
assert c.get("/").status_code == 200
print("OK admin + MFA configurado")

# 3) clientes
tokens = {}
for name, slug in (("Acme (demo)", "acme-demo"), ("Globex (demo)", "globex-demo")):
    t = csrf(c.get("/clients").text)
    r = c.post("/clients", data={"name": name, "slug": slug, "csrf": t})
    m = re.search(r'id="tok">([^<]+)<', r.text)
    assert m, r.text[:500]
    tokens[slug] = m.group(1).strip()
print("OK clientes:", list(tokens))

# 4) usuario de solo lectura para Acme (sin MFA obligatorio, para el test)
con = sqlite3.connect("/data/trconsole.db")
acme_id = con.execute("SELECT id FROM clients WHERE slug='acme-demo'").fetchone()[0]
t = csrf(c.get("/users").text)
r = c.post("/users", data={"username": "acme.lectura", "role": "client", "client_id": acme_id, "csrf": t})
pw = re.search(r'id="pw">([^<]+)<', r.text).group(1).strip()
print("OK usuario solo lectura creado")

# 5) logout y sesión invalidada
t = csrf(c.get("/").text)
c.post("/logout", data={"csrf": t})
assert c.get("/").status_code == 303

json.dump({"tokens": tokens, "client_user": "acme.lectura", "client_pw": pw}, open(out, "w"))
print("OK guardado", out)
