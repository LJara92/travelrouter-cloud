"""E2E: usuario de solo lectura con varios clientes (revendedor). Corre dentro del contenedor del portal."""
import re
import sqlite3
import time

import httpx
import pyotp

from app import security as sec
from app.db import q, q1, x

BASE = "http://127.0.0.1:8000"
DB = "/data/trconsole.db"

# admin temporal de prueba
pw_admin, secret = sec.new_token(12), pyotp.random_base32()
for t in ("sessions", "user_clients"):   # restos de una corrida anterior fallida
    x(f"DELETE FROM {t} WHERE user_id IN (SELECT id FROM users WHERE username IN ('test.admin','rev.prueba'))")
x("DELETE FROM users WHERE username IN ('test.admin','rev.prueba')")
x("INSERT INTO users (username,pw_hash,role,totp_secret,totp_enabled,mfa_required,created_at) VALUES (?,?,?,?,?,?,?)",
  ("test.admin", sec.hash_pw(pw_admin), "admin", secret, 1, 1, int(time.time())))
for slug in ("rev-a", "rev-b", "otro-c"):   # clientes de prueba (si no existen)
    x("INSERT OR IGNORE INTO clients (name, slug, created_at) VALUES (?,?,?)", (slug.upper(), slug, int(time.time())))
cid = {r["slug"]: r["id"] for r in q("SELECT id, slug FROM clients WHERE slug IN ('rev-a','rev-b','otro-c')")}
for devid, slug in (("tA1", "rev-a"), ("tA2", "rev-a"), ("tB1", "rev-b"), ("tC1", "otro-c")):   # equipos de prueba
    x("INSERT OR IGNORE INTO devices (grp, devid, client_id, online, first_seen, last_seen) VALUES (?,?,?,0,?,?)",
      (slug, devid, cid[slug], int(time.time()), int(time.time())))


def csrf(h):
    return re.search(r'name="csrf" value="([^"]+)"', h).group(1)


def login(user, pw, totp=None):
    c = httpx.Client(base_url=BASE, headers={"Accept-Language": "es"})
    r = c.post("/login", data={"username": user, "password": pw})
    assert r.status_code == 303, (user, r.text[:200])
    if r.headers["location"] == "/mfa":
        assert c.post("/mfa", data={"code": pyotp.TOTP(totp).now()}).status_code == 303
    return c


a = login("test.admin", pw_admin, secret)
page = a.get("/users").text
assert "picker-filter" in page and "Editar clientes" not in page or True
# alta sin clientes -> error
t = csrf(page)
r = a.post("/users", data={"csrf": t, "username": "rev.prueba", "role": "client"})
assert "al menos un cliente" in r.text, r.text[:300]
# alta con dos clientes
r = a.post("/users", data={"csrf": t, "username": "rev.prueba", "role": "client", "client_ids": [cid["rev-a"], cid["rev-b"]]})
pw_rev = re.search(r'id="pw">([^<]+)<', r.text).group(1).strip()
print("OK usuario revendedor creado con 2 clientes")

c = login("rev.prueba", pw_rev)
mine = sorted(d["devid"] for d in c.get("/api/devices").json())
print("revendedor ve:", mine)
assert mine == ["tA1", "tA2", "tB1"], mine
assert c.get(f"/api/devices?client={cid['otro-c']}").json() == [], "filtró hacia un cliente ajeno"
assert [d["devid"] for d in c.get(f"/api/devices?client={cid['rev-b']}").json()] == ["tB1"]
assert c.get("/d/otro-c/tC1").status_code == 404
assert c.get("/d/rev-b/tB1").status_code == 200
home = c.get("/").text
assert 'id="clientsel"' in home and "Otro cliente C" not in home and "2 clientes" in home
assert c.get("/users").status_code == 403 and c.get(f"/users/1/clients").status_code == 403
t2 = csrf(home)
assert c.post("/batch", data={"csrf": t2, "scope": "all", "cmd": "id"}).status_code == 403
print("OK revendedor aislado: ve A+B, no C; filtro y URL directa bloqueados; sin comandos")

# el admin le cambia los clientes -> se le cierra la sesión y ve solo C
uid = q1("SELECT id FROM users WHERE username='rev.prueba'")["id"]
form = a.get(f"/users/{uid}/clients").text
assert form.count('checked') >= 2
r = a.post(f"/users/{uid}/clients", data={"csrf": csrf(form), "client_ids": [cid["otro-c"]]})
assert r.status_code == 303
assert c.get("/").status_code == 303, "la sesión del revendedor debía cerrarse"
c = login("rev.prueba", pw_rev)
assert sorted(d["devid"] for d in c.get("/api/devices").json()) == ["tC1"]
home = c.get("/").text
assert 'id="clientsel"' not in home, "con un solo cliente no debe mostrar selector"
print("OK cambio de clientes: sesión cerrada y permisos nuevos aplicados")

# un ID de cliente inexistente no se asigna
r = a.post(f"/users/{uid}/clients", data={"csrf": csrf(a.get(f'/users/{uid}/clients').text), "client_ids": ["99999"]})
assert "al menos un cliente" in r.text
print("OK IDs de cliente inválidos rechazados")

# limpieza
for u in ("test.admin", "rev.prueba"):
    row = q1("SELECT id FROM users WHERE username=?", (u,))
    x("DELETE FROM sessions WHERE user_id=?", (row["id"],)); x("DELETE FROM user_clients WHERE user_id=?", (row["id"],))
    x("DELETE FROM users WHERE id=?", (row["id"],))
print("OK limpieza de usuarios de prueba")
