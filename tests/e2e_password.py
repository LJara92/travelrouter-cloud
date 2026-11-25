"""Contraseña por router: cifrada, solo admins, nunca en el HTML, auditada. Corre dentro del portal (usa lab/simgui1)."""
import re, time
import httpx
from app import security as sec, vault
from app.db import q1, x

BASE = "http://127.0.0.1:8000"; G, D = "lab", "simgui1"; PW = "S3cret-Router!pw"
ok = lambda c, m: print(("OK   " if c else "FALLA") + " " + m)
admin = q1("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY id LIMIT 1")
x("DELETE FROM users WHERE username='pw.cliente'")
x("INSERT INTO users (username,pw_hash,role,totp_enabled,mfa_required,created_at) VALUES ('pw.cliente','x','client',0,0,?)", (int(time.time()),))
cli = q1("SELECT id FROM users WHERE username='pw.cliente'")
lab = q1("SELECT client_id FROM devices WHERE grp=? AND devid=?", (G, D))
x("INSERT OR IGNORE INTO user_clients (user_id, client_id) VALUES (?,?)", (cli["id"], lab["client_id"]))
ta, tc = sec.create_session(admin["id"], "127.0.0.1", True), sec.create_session(cli["id"], "127.0.0.1", True)
a = httpx.Client(base_url=BASE, cookies={sec.COOKIE: ta}, follow_redirects=False)
c = httpx.Client(base_url=BASE, cookies={sec.COOKIE: tc}, follow_redirects=False)
try:
    ok(vault.enabled(), "clave de cifrado configurada")
    page = a.get(f"/d/{G}/{D}").text; csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    ok("sin cargar" in page or "not set" in page, "sin contraseña: muestra 'sin cargar'")
    r = a.post(f"/d/{G}/{D}/pw", data={"csrf": "malo", "password": PW}); ok(r.status_code == 400, "guardar sin CSRF rechazado")
    r = a.post(f"/d/{G}/{D}/pw", data={"csrf": csrf, "password": PW}, headers={"Origin": "https://evil.com"}); ok(r.status_code == 403, "guardar desde otro sitio rechazado")
    r = a.post(f"/d/{G}/{D}/pw", data={"csrf": csrf, "password": PW}); ok(r.status_code == 303 and "pw_guardada" in r.headers["location"], "admin guarda la contraseña")
    row = q1("SELECT pw_enc, pw_set_by FROM devices WHERE grp=? AND devid=?", (G, D))
    ok(row["pw_enc"].startswith("v1:") and PW not in row["pw_enc"], "en la base queda cifrada (no en texto plano)")
    ok(row["pw_set_by"] is not None, "se registra quién la cambió")
    try:
        vault.unseal(row["pw_enc"], f"{G}/otro"); ok(False, "copiada a otro equipo no debería descifrar")
    except Exception:
        ok(True, "el cifrado está atado al equipo (no sirve en otro)")
    page = a.get(f"/d/{G}/{D}").text
    ok(PW not in page and "••••••••" in page, "la ficha NO trae la contraseña en el HTML (solo enmascarada)")
    r = a.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": "malo"}); ok(r.status_code == 400, "ver sin CSRF rechazado")
    r = a.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": csrf, "purpose": "ver"}); ok(r.status_code == 200 and r.json()["pw"] == PW, "admin la ve con el ojo")
    ok("no-store" in r.headers.get("cache-control", ""), "respuesta sin caché")
    r = a.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": csrf, "purpose": "copiar"}); ok(r.json()["pw"] == PW, "admin la copia")
    acts = [r_["action"] for r_ in __import__("app.db", fromlist=["q"]).q("SELECT action FROM audit WHERE target=? ORDER BY id DESC LIMIT 3", (f"{G}/{D}",))]
    ok(acts[:3] == ["password_router_copiada", "password_router_vista", "password_router_guardada"], f"auditoría: {acts[:3]}")
    # cliente de solo lectura
    cpage = c.get(f"/d/{G}/{D}").text; ccsrf = re.search(r'name="csrf" value="([^"]+)"', cpage)
    ok("data-pw" not in cpage and "Contraseña" not in cpage and "Password" not in cpage, "el cliente no ve ni el recuadro")
    r = c.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": ccsrf.group(1) if ccsrf else "x"}); ok(r.status_code in (401, 403), f"el cliente no puede pedirla ({r.status_code})")
    r = c.post(f"/d/{G}/{D}/pw", data={"csrf": ccsrf.group(1) if ccsrf else "x", "password": "hack"}); ok(r.status_code in (302, 303, 403) and q1("SELECT pw_enc FROM devices WHERE grp=? AND devid=?", (G, D))["pw_enc"] == row["pw_enc"], "el cliente no puede cambiarla")
    r = httpx.post(f"{BASE}/d/{G}/{D}/pw/reveal", data={"csrf": csrf}); ok(r.status_code == 401, "sin sesión: nada")
    r = a.get("/api/devices"); ok("pw_enc" not in r.text and PW not in r.text, "la API de equipos no la expone")
    term = a.get(f"/d/{G}/{D}/term").text; ok("Copiar contraseña" in term or "Copy password" in term, "la consola ofrece copiarla")
    r = a.post(f"/d/{G}/{D}/pw", data={"csrf": csrf, "action": "clear"}); ok(q1("SELECT pw_enc FROM devices WHERE grp=? AND devid=?", (G, D))["pw_enc"] is None, "admin la borra")
    r = a.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": csrf}); ok(r.status_code == 404, "borrada: no hay nada que ver")
finally:
    sec.drop_session(ta); sec.drop_session(tc)
    x("DELETE FROM user_clients WHERE user_id=?", (cli["id"],)); x("DELETE FROM sessions WHERE user_id=?", (cli["id"],)); x("DELETE FROM users WHERE id=?", (cli["id"],))
