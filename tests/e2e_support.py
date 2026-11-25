"""Perfil Soporte (GUI web + copiar contraseña, sin editar) y lectura de servidores VPN (etiqueta SERVER)."""
import json, re, time
import httpx
from app import security as sec, vault
from app.db import q, q1, x
from app.main import gui_allowed
from app.rttys import parse_extra

BASE = "http://127.0.0.1:8000"
fails = []
def ok(c, m):
    print(("OK   " if c else "FALLA") + " " + m)
    if not c: fails.append(m)

def sess(uid, lang="es"):
    tok = sec.create_session(uid, "127.0.0.1", True)
    return tok, httpx.Client(base_url=BASE, cookies={sec.COOKIE: tok}, follow_redirects=False, timeout=60,
                             headers={"Accept-Language": lang, "Sec-Fetch-Site": "same-origin"})
csrf = lambda c, p: re.search(r'name="csrf" value="([^"]+)"', c.get(p).text).group(1)

# --- parser de servidores VPN ---
now = int(time.time())
out = f"""now={now}
vsrv=wg|0|true|51821|10.99.99.1/24
vpeer=wg|Slate7_TR01|10.99.99.2/24|{now-20}|23614000|33690000
vpeer=wg|TR-02|10.99.99.3/24|0|0|0
vpeer=wg|Viejo|10.99.99.4/24|{now-4000}|100|200
"""
e = parse_extra(out)
sv = e["servers"][0]
ok(sv["active"] and sv["port"] == "51821" and sv["online"] == 1 and len(sv["peers"]) == 3, f"servidor WireGuard leído (1/3 conectados)")
ok(sv["peers"][0]["name"] == "Slate7_TR01" and sv["peers"][0]["connected"], "peers ordenados: conectados primero")
ok(e["vpn"] == [], "sin VPN cliente")
ok(parse_extra(f"now={now}\n")["servers"] == [], "equipo sin servidor: lista vacía")

admin = q1("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY id LIMIT 1")["id"]
G, D = "lab", "simgui1"
dev = q1("SELECT * FROM devices WHERE grp=? AND devid=?", (G, D))
other = q1("SELECT * FROM devices WHERE client_id IS NOT NULL AND client_id<>? LIMIT 1", (dev["client_id"],))
old_extra = dev["extra"]
x("UPDATE devices SET extra=? WHERE grp=? AND devid=?", (json.dumps(e), G, D))
x("DELETE FROM users WHERE username IN ('e2e-sop','e2e-cli')")
toks = []
try:
    ta, a = sess(admin); toks.append(ta)
    # alta de Soporte desde la pantalla de usuarios
    tk = csrf(a, "/users")
    r = a.post("/users", data={"csrf": tk, "username": "e2e-sop", "role": "support", "client_ids": str(dev["client_id"])})
    u = q1("SELECT * FROM users WHERE username='e2e-sop'")
    ok(r.status_code == 200 and u and u["role"] == "client" and u["support"] == 1 and u["mfa_required"] == 1, "alta de usuario Soporte (MFA obligatorio)")
    a.post("/users", data={"csrf": tk, "username": "e2e-cli", "role": "client", "client_ids": str(dev["client_id"])})
    c_ = q1("SELECT * FROM users WHERE username='e2e-cli'")
    ok(c_["support"] == 0, "cliente común sigue sin Soporte")
    page = a.get("/users").text
    ok("Hacer Soporte" in page and "Quitar Soporte" in page, "botones Hacer/Quitar Soporte en Usuarios")
    x("UPDATE users SET totp_enabled=1 WHERE id IN (?,?)", (u["id"], c_["id"]))   # para no caer en el alta de MFA
    # contraseña de prueba en el equipo
    if vault.enabled():
        x("UPDATE devices SET pw_enc=? WHERE grp=? AND devid=?", (vault.seal("Prueba-123", f"{G}/{D}"), G, D))
    ts, sp = sess(u["id"]); tc, cl = sess(c_["id"]); toks += [ts, tc]
    p = sp.get(f"/d/{G}/{D}").text
    ok("Abrir GUI web" in p and "Abrir consola" not in p and "Ejecutar comando" not in p, "Soporte ve GUI web, no consola ni comandos")
    ok('data-act="copiar"' in p and 'data-act="ver"' not in p and 'data-act="editar"' not in p and 'id="pwedit"' not in p, "Soporte: solo copiar contraseña")
    ok("Prueba-123" not in p, "la contraseña no viene en el HTML")
    ok("Servidor VPN" in p and "Slate7_TR01" in p, "ficha muestra el servidor VPN y sus equipos")
    tk = csrf(sp, f"/d/{G}/{D}")
    r = sp.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": tk, "purpose": "copiar"})
    ok(r.status_code == 200 and r.json().get("pw") == "Prueba-123", "Soporte puede copiar la contraseña")
    ok(q1("SELECT username FROM audit WHERE action='password_router_copiada' ORDER BY id DESC LIMIT 1")["username"] == "e2e-sop", "la copia queda auditada")
    ok(sp.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": tk, "purpose": "ver"}).status_code == 403, "Soporte NO puede verla")
    before = q1("SELECT pw_enc FROM devices WHERE grp=? AND devid=?", (G, D))["pw_enc"]
    r = sp.post(f"/d/{G}/{D}/pw", data={"csrf": tk, "password": "hack"})
    ok(r.status_code == 403 and q1("SELECT pw_enc FROM devices WHERE grp=? AND devid=?", (G, D))["pw_enc"] == before, "Soporte NO puede cambiarla")
    ok(sp.post(f"/d/{G}/{D}/pw", data={"csrf": tk, "action": "clear"}).status_code == 403, "Soporte NO puede borrarla")
    ok(sp.get(f"/d/{G}/{D}/term").status_code == 403, "Soporte NO abre consola")
    ok(sp.post(f"/d/{G}/{D}/cmd", data={"csrf": tk, "cmd": "id"}).status_code == 403, "Soporte NO manda comandos")
    r = sp.post(f"/d/{G}/{D}/gui", data={"csrf": tk})
    ok(r.status_code != 403, f"Soporte puede pedir la GUI (respuesta {r.status_code})")
    ok(sp.post(f"/d/{other['grp']}/{other['devid']}/gui", data={"csrf": tk}).status_code == 400, "Soporte NO abre GUI de otro cliente")
    ok(sp.post(f"/d/{other['grp']}/{other['devid']}/pw/reveal", data={"csrf": tk, "purpose": "copiar"}).status_code == 400, "Soporte NO copia contraseñas de otro cliente")
    ok(gui_allowed(u["id"], G, D) and not gui_allowed(u["id"], other["grp"], other["devid"]), "revalidación de la GUI respeta sus clientes")
    ok(not gui_allowed(c_["id"], G, D), "cliente común: sin GUI")
    # cliente común
    p = cl.get(f"/d/{G}/{D}").text; tk2 = csrf(cl, f"/d/{G}/{D}")
    ok("Abrir GUI web" not in p and "data-pw" not in p, "cliente común: sin GUI ni contraseña")
    ok(cl.post(f"/d/{G}/{D}/gui", data={"csrf": tk2}).status_code == 403, "cliente común NO abre GUI")
    ok(cl.post(f"/d/{G}/{D}/pw/reveal", data={"csrf": tk2, "purpose": "copiar"}).status_code == 403, "cliente común NO copia contraseña")
    # quitar Soporte corta todo al instante
    a.post(f"/users/{u['id']}/action", data={"csrf": csrf(a, "/users"), "action": "support"})
    ok(q1("SELECT support FROM users WHERE id=?", (u["id"],))["support"] == 0 and not gui_allowed(u["id"], G, D), "Quitar Soporte: pierde la GUI")
    ok(sp.get(f"/d/{G}/{D}").status_code in (302, 303), "Quitar Soporte: cierra sus sesiones")
    # lista: etiqueta SERVER
    j = a.get("/api/devices").json(); row = next(r for r in j if r["devid"] == D)
    ok(row["srv"] == {"on": True, "online": 1, "total": 3}, f"API de la lista con datos del servidor: {row['srv']}")
    js = open("/srv/app/static/app.js").read(); ok("srv-" in js and "SERVER" in js, "la lista dibuja la etiqueta SERVER")
    x("UPDATE users SET support=1 WHERE id=?", (u["id"],)); ts2, sp2 = sess(u["id"], "en"); toks.append(ts2)
    ok("Open web GUI" in sp2.get(f"/d/{G}/{D}").text or "web GUI" in sp2.get(f"/d/{G}/{D}").text, "textos en inglés para Soporte")
finally:
    x("UPDATE devices SET extra=?, pw_enc=NULL WHERE grp=? AND devid=?", (old_extra, G, D))
    for un in ("e2e-sop", "e2e-cli"):
        r = q1("SELECT id FROM users WHERE username=?", (un,))
        if r:
            x("DELETE FROM sessions WHERE user_id=?", (r["id"],)); x("DELETE FROM user_clients WHERE user_id=?", (r["id"],)); x("DELETE FROM users WHERE id=?", (r["id"],))
    for t in toks: sec.drop_session(t)
print("\n" + ("TODO OK" if not fails else f"{len(fails)} FALLAS"))
