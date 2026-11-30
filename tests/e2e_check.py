"""E2E: inventario, aislamiento por cliente, comandos en lote y bloqueo de la API de rttys sin el portal."""
import json
import os
import re
import sqlite3
import time

import httpx
import pyotp

BASE = "http://127.0.0.1:8000"
cfg = json.load(open("/data/e2e.json"))


def csrf(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(user, pw, totp_user=None):
    c = httpx.Client(base_url=BASE, follow_redirects=False)
    r = c.post("/login", data={"username": user, "password": pw})
    assert r.status_code == 303, (user, r.text[:200])
    if r.headers["location"] == "/mfa":
        from app.security import open_totp
        uid, stored = sqlite3.connect("/data/trconsole.db").execute(
            "SELECT id, totp_secret FROM users WHERE username=?", (totp_user or user,)).fetchone()
        r = c.post("/mfa", data={"code": pyotp.TOTP(open_totp(stored, uid)).now()})
        assert r.status_code == 303 and r.headers["location"] == "/", r.text[:200]
    return c


# --- admin (el test 1 dejó la pass temporal; MFA activo) ---
admin_pw = os.environ["ADMIN_PW"]
a = login("admin", admin_pw)
devs = a.get("/api/devices").json()
print("admin ve", len(devs), "equipos:", sorted(d["devid"] for d in devs))
assert len(devs) == 5, devs
for _ in range(20):
    devs = a.get("/api/devices").json()
    if all(d["model"] and d["fw"] and d["mac"] for d in devs):
        break
    time.sleep(3)
for d in sorted(devs, key=lambda d: d["devid"]):
    print(f"  {d['devid']:8} {d['client']:15} online={d['online']} {d['model']:7} {d['fw']:7} {d['mac']} pub={d['public_ip']} wan={d['wan_ip']}")
assert all(d["model"] and d["fw"] and d["mac"] for d in devs), "inventario incompleto"
assert not any(d["devid"] in ("intruso", "colado") for d in devs)
print("OK inventario completo, intrusos fuera")

# --- comando en lote a todo el cliente Acme ---
con = sqlite3.connect("/data/trconsole.db")
acme = con.execute("SELECT id FROM clients WHERE slug='acme-demo'").fetchone()[0]
t = csrf(a.get(f"/?client={acme}").text)
r = a.post("/batch", data={"csrf": t, "scope": "client", "client_id": acme,
                           "cmd": "echo \"$(cat /sim/gl-hw-info/model) $(cat /sim/glversion)\"; id -un"})
assert r.status_code == 303, r.text[:300]
jid = r.headers["location"].rsplit("/", 1)[1]
for _ in range(30):
    j = a.get(f"/api/jobs/{jid}").json()
    if j["status"] == "done":
        break
    time.sleep(1)
print("trabajo", jid, j["status"], j["summary"])
for res in j["results"]:
    print(f"  {res['devid']:8} {res['state']:7} code={res['code']} out={res['out'].strip()!r}")
assert j["summary"].get("ok") == 3 and len(j["results"]) == 3, j
# lote a seleccionados de dos clientes
t = csrf(a.get("/").text)
r = a.post("/batch", data={"csrf": t, "scope": "selected", "t": ["acme-demo/dm0001a", "globex-demo/dm0002b"], "cmd": "uptime"})
jid2 = r.headers["location"].rsplit("/", 1)[1]
time.sleep(4)
j2 = a.get(f"/api/jobs/{jid2}").json()
print("trabajo", jid2, "(seleccionados)", j2["summary"])
assert j2["summary"].get("ok") == 2
print("OK comandos en lote")

# --- cliente de solo lectura ---
c = login(cfg["client_user"], cfg["client_pw"])
mine = c.get("/api/devices").json()
print("acme.lectura ve:", sorted(d["devid"] for d in mine))
assert {d["devid"] for d in mine} == {"dm0001a", "dm0003c", "kl15bc4"}
assert c.get("/d/globex-demo/dm0002b").status_code == 404
assert c.get("/d/acme-demo/dm0001a").status_code == 200
assert "Ejecutar comando" not in c.get("/d/acme-demo/dm0001a").text
for path in ("/clients", "/users", "/audit", "/jobs", f"/jobs/{jid}"):
    assert c.get(path).status_code == 403, path
t = csrf(c.get("/").text)
assert c.post("/batch", data={"csrf": t, "scope": "all", "cmd": "id"}).status_code == 403
assert c.post("/d/acme-demo/dm0001a/cmd", data={"csrf": t, "cmd": "id"}).status_code == 403
print("OK cliente aislado y de solo lectura")

# --- CSRF ---
assert a.post("/batch", data={"csrf": "x", "scope": "all", "cmd": "id"}).status_code == 400
print("OK CSRF")

# --- API de rttys sin pasar por el portal (con la contraseña de rttys, pero sin la clave del portal) ---
r = httpx.Client(base_url="http://rttys:5913")
r.post("/api/signin", json={"password": os.environ["TRC_RTTYS_PASSWORD"]})
resp = r.post("/api/cmd/dm0001a", params={"group": "acme-demo"}, json={"username": "root", "cmd": "id"})
print("rttys /api/cmd sin clave del portal ->", resp.status_code)
assert resp.status_code == 403
print("OK la API de rttys solo obedece al portal")
