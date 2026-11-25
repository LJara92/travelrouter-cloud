"""Renombrar equipo (también clientes) y test de velocidad desde el router (con lab/simgui1 online y con curl)."""
import json, re, time
import httpx
from app import security as sec
from app.db import q, q1, x

BASE = "http://127.0.0.1:8000"; G, D = "lab", "simgui1"
fails = []
def ok(c, m):
    print(("OK   " if c else "FALLA") + " " + m)
    if not c: fails.append(m)

def client_for(uid):
    tok = sec.create_session(uid, "127.0.0.1", True)
    return tok, httpx.Client(base_url=BASE, cookies={sec.COOKIE: tok}, follow_redirects=False, timeout=60,
                             headers={"Accept-Language": "es", "Sec-Fetch-Site": "same-origin"})

def csrf(c, path):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)

admin = q1("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY id LIMIT 1")["id"]
lab = q1("SELECT client_id FROM devices WHERE grp=? AND devid=?", (G, D))["client_id"]
x("DELETE FROM users WHERE username='e2e-client-st'")
uid = x("INSERT INTO users (username, pw_hash, role, mfa_required, created_at) VALUES ('e2e-client-st','x','client',0,?)", (int(time.time()),))
x("INSERT INTO user_clients (user_id, client_id) VALUES (?,?)", (uid, lab))
x("DELETE FROM speedtests WHERE grp=? AND devid=?", (G, D))
old = q1("SELECT label FROM devices WHERE grp=? AND devid=?", (G, D))["label"]
toks = []
try:
    ta, a = client_for(admin); tc, c = client_for(uid); toks += [ta, tc]
    page = c.get(f"/d/{G}/{D}").text
    ok('data-toggle="renamebox"' in page and 'id="renamebox"' in page, "el cliente ve el lápiz para renombrar")
    ok("Test de velocidad" in page and "Medir velocidad ahora" in page, "el cliente ve el test de velocidad")
    ok("Ejecutar comando" not in page and "Administración" not in page, "el cliente sigue sin ver herramientas de admin")
    tk = csrf(c, f"/d/{G}/{D}")
    r = c.post(f"/d/{G}/{D}/name", data={"csrf": tk, "label": "  Oficina\n  <b>Lagos</b>  "})
    lbl = q1("SELECT label FROM devices WHERE grp=? AND devid=?", (G, D))["label"]
    ok(r.status_code == 303 and lbl == "Oficina <b>Lagos</b>", f"cliente renombra su equipo (guardado: {lbl!r})")
    page = c.get(f"/d/{G}/{D}").text
    ok("Oficina &lt;b&gt;Lagos&lt;/b&gt;" in page and "<b>Lagos</b>" not in page, "el nombre se muestra escapado (sin HTML)")
    au = q1("SELECT * FROM audit WHERE action='equipo_renombrado' ORDER BY id DESC LIMIT 1")
    ok(au and au["username"] == "e2e-client-st" and au["target"] == f"{G}/{D}", "renombrado queda en auditoría con el usuario")
    ok(c.post(f"/d/{G}/{D}/name", data={"label": "x"}).status_code == 400, "sin CSRF: rechazado")
    other = q1("SELECT grp, devid FROM devices WHERE client_id IS NOT NULL AND client_id<>? LIMIT 1", (lab,))
    ok(c.post(f"/d/{other['grp']}/{other['devid']}/name", data={"csrf": tk, "label": "hack"}).status_code == 400
       and q1("SELECT label FROM devices WHERE grp=? AND devid=?", (other["grp"], other["devid"]))["label"] != "hack",
       "cliente NO puede renombrar equipos de otro cliente")
    ok(c.post(f"/d/{other['grp']}/{other['devid']}/speedtest", data={"csrf": tk}).status_code == 400, "cliente NO puede medir equipos de otro cliente")
    c.post(f"/d/{G}/{D}/name", data={"csrf": tk, "label": "   "})
    ok(q1("SELECT label FROM devices WHERE grp=? AND devid=?", (G, D))["label"] is None, "nombre vacío vuelve al nombre del router")
    c.post(f"/d/{G}/{D}/name", data={"csrf": tk, "label": "x" * 200})
    ok(len(q1("SELECT label FROM devices WHERE grp=? AND devid=?", (G, D))["label"]) == 80, "nombre limitado a 80 caracteres")
    # anónimo
    ok(httpx.post(f"{BASE}/d/{G}/{D}/speedtest", data={"csrf": tk}, headers={"Sec-Fetch-Site": "same-origin"}).status_code in (303, 302)
       and not q("SELECT 1 FROM speedtests WHERE grp=? AND devid=?", (G, D)), "sin sesión: no corre nada")
    # test real
    t0 = time.time(); r = c.post(f"/d/{G}/{D}/speedtest", data={"csrf": tk}); dt = time.time() - t0
    row = q1("SELECT * FROM speedtests WHERE grp=? AND devid=? ORDER BY id DESC LIMIT 1", (G, D))
    res = json.loads(row["data"]) if row else {}
    ok(r.status_code == 303 and row and row["ok"] == 1, f"test corrido en {dt:.0f} s: ↓ {(res.get('dl') or 0)/1e6:.1f} Mbps ↑ {(res.get('ul') or 0)/1e6:.1f} Mbps, ping {res.get('ping')} ms, {res.get('isp')}")
    ok(dt < 30, "entra en el límite de rttys")
    page = c.get(f"/d/{G}/{D}").text
    ok("speed-val" in page and "Mbps" in page and "e2e-client-st" in page, "resultado visible en la página del equipo")
    r = c.post(f"/d/{G}/{D}/speedtest", data={"csrf": tk})
    ok("m=st_espera" in r.headers.get("location", ""), "segundo test inmediato: pide esperar un minuto")
    ok(q1("SELECT * FROM audit WHERE action='speedtest' ORDER BY id DESC LIMIT 1")["username"] == "e2e-client-st", "test queda en auditoría")
    off = q1("SELECT grp, devid FROM devices WHERE online=0 AND client_id IS NOT NULL LIMIT 1")
    r = a.post(f"/d/{off['grp']}/{off['devid']}/speedtest", data={"csrf": csrf(a, f"/d/{off['grp']}/{off['devid']}")})
    ok("m=st_offline" in r.headers.get("location", ""), "equipo offline: no se intenta")
    en = c.get(f"/d/{G}/{D}", headers={"Accept-Language": "en"}, cookies={sec.LANG_COOKIE: "en"}).text
    ok("Speed test" in en and "Download" in en and "Rename" in en, "textos en inglés para clientes")
finally:
    x("UPDATE devices SET label=? WHERE grp=? AND devid=?", (old, G, D))
    x("DELETE FROM sessions WHERE user_id=?", (uid,)); x("DELETE FROM user_clients WHERE user_id=?", (uid,)); x("DELETE FROM users WHERE id=?", (uid,))
    for t in toks: sec.drop_session(t)
print("\n" + ("TODO OK" if not fails else f"{len(fails)} FALLAS"))
