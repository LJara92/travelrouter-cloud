"""E2E de idiomas: inglés por defecto, español por preferencia, y sin restos en español en las páginas en inglés."""
import re
import time

import httpx
import pyotp

from app import security as sec
from app.db import q, q1, x

BASE = "http://127.0.0.1:8000"
SPANISH = re.compile(r"\b(equipos?|clientes?|usuarios?|contraseña|comandos?|ingresar|cerrar sesión|guardar|todavía|"
                     r"ejecutar|seleccion|también|verificación|auditoría|cuenta|alta de|nombre|estado|modelo|hace \d|"
                     r"sin asignar|revocar|actividad|editar|nuevo|nueva|habilitar|resetear|ningún)\b", re.I)


def visible_text(html):
    html = re.sub(r"<script.*?</script>", " ", html, flags=re.S)
    html = re.sub(r"<style.*?</style>", " ", html, flags=re.S)
    html = re.sub(r'<td class="mono">.*?</td>', " ", html, flags=re.S)   # datos del registro (objetivo/detalle)
    html = re.sub(r'(placeholder|title|data-confirm)="([^"]*)"', r" \2 ", html)
    return re.sub(r"<[^>]+>", " ", html)


def leftovers(html, allow=()):
    t = visible_text(html)
    for a in allow:
        t = t.replace(a, " ")
    return sorted({m.group(0).lower() for m in SPANISH.finditer(t)})


# 1) sin sesión: idioma del navegador
c = httpx.Client(base_url=BASE)
en = c.get("/login", headers={"Accept-Language": "en-US,en;q=0.9"}).text
es = c.get("/login", headers={"Accept-Language": "es-AR,es;q=0.9"}).text
assert "Sign in" in en and 'lang="en"' in en, en[:400]
assert "Ingresar" in es and 'lang="es"' in es
assert "Sign in" in c.get("/login", headers={"Accept-Language": "fr-FR"}).text, "por defecto debe ser inglés"
r = c.get("/lang/es?next=/login"); assert r.status_code == 303
assert "Ingresar" in c.get("/login", headers={"Accept-Language": "en"}).text, "la cookie manda sobre el navegador"
assert c.get("/lang/en?next=//evil.com").headers["location"] == "/", "redirección abierta"
print("OK login: inglés por defecto, español por navegador o elección; sin redirección abierta")

# 2) admin de prueba en inglés
pw, secret = sec.new_token(12), pyotp.random_base32()
for _r in q("SELECT id FROM users WHERE username IN ('i18n.admin','i18n.client')"):
    x("DELETE FROM sessions WHERE user_id=?", (_r["id"],)); x("DELETE FROM user_clients WHERE user_id=?", (_r["id"],))
    x("DELETE FROM users WHERE id=?", (_r["id"],))
x("DELETE FROM clients WHERE slug IN ('i18n-test','i18n-two')")
uid = x("INSERT INTO users (username,pw_hash,role,totp_secret,totp_enabled,mfa_required,created_at,lang) VALUES (?,?,?,?,?,?,?,?)",
        ("i18n.admin", sec.hash_pw(pw), "admin", secret, 1, 1, int(time.time()), "en"))
a = httpx.Client(base_url=BASE)
a.post("/login", data={"username": "i18n.admin", "password": pw})
a.post("/mfa", data={"code": pyotp.TOTP(secret).now()})
# datos para que las páginas tengan contenido
cid = x("INSERT INTO clients (name, slug, created_at) VALUES ('I18n Test Client','i18n-test',?)", (int(time.time()),))
dev = q1("SELECT grp, devid FROM devices LIMIT 1")
names = [r["name"] for r in q("SELECT name FROM clients")] + ["i18n.admin", "i18n.client"]
pages = ["/", "/clients", "/users", "/audit", "/jobs", "/account", f"/users/{uid}/clients" if False else "/users"]
if dev:
    pages.append(f"/d/{dev['grp']}/{dev['devid']}")
bad = {}
for p in pages:
    html = a.get(p).text
    assert 'lang="en"' in html, p
    lo = leftovers(html, allow=names)
    if lo:
        bad[p] = lo
# alta de cliente y usuario (páginas de resultado)
t = re.search(r'name="csrf" value="([^"]+)"', a.get("/clients").text).group(1)
r = a.post("/clients", data={"csrf": t, "name": "I18n Two", "slug": "i18n-two"})
lo = leftovers(r.text, allow=names + ["I18n Two"]); bad.update({"/clients (alta)": lo} if lo else {})
assert "Device enrollment" in r.text and "Save the token now" in r.text
r = a.post("/users", data={"csrf": t, "username": "i18n.client", "role": "client", "client_ids": [cid]})
lo = leftovers(r.text, allow=names); bad.update({"/users (alta)": lo} if lo else {})
pwc = re.search(r'id="pw">([^<]+)<', r.text).group(1).strip()
ucid = q1("SELECT id FROM users WHERE username='i18n.client'")["id"]
html = a.get(f"/users/{ucid}/clients").text
lo = leftovers(html, allow=names); bad.update({"/users/N/clients": lo} if lo else {})
# error traducido
r = a.post("/clients", data={"csrf": t, "name": "x", "slug": "BAD SLUG"})
assert "lower case letters" in r.text, "error sin traducir"
print("restos en español:", bad or "ninguno")
assert not bad

# 3) cliente: navegador en inglés, sin preferencia guardada
cc = httpx.Client(base_url=BASE, headers={"Accept-Language": "en-US"})
cc.post("/login", data={"username": "i18n.client", "password": pwc})
html = cc.get("/").text
assert "Your devices" in html and not leftovers(html, allow=names), leftovers(html, allow=names)
# elige español -> queda guardado en su usuario
cc.get("/lang/es?next=/")
assert q1("SELECT lang FROM users WHERE id=?", (ucid,))["lang"] == "es"
assert "Tus equipos" in cc.get("/", headers={"Accept-Language": "en"}).text
print("OK admin y cliente en inglés sin restos; preferencia guardada por usuario")

# limpieza
for u in ("i18n.admin", "i18n.client"):
    row = q1("SELECT id FROM users WHERE username=?", (u,))
    x("DELETE FROM sessions WHERE user_id=?", (row["id"],)); x("DELETE FROM user_clients WHERE user_id=?", (row["id"],))
    x("DELETE FROM users WHERE id=?", (row["id"],))
x("DELETE FROM clients WHERE slug IN ('i18n-test','i18n-two')")
print("OK limpieza")
