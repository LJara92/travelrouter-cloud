"""Pruebas de los endurecimientos de seguridad (dentro del contenedor del portal, con lab/simgui1)."""
import asyncio, re, time
import httpx, pyotp
from app import security as sec
from app.db import q1, x

BASE = "http://127.0.0.1:8000"; GUI = {"Host": "gui.localhost:8080"}
ok = lambda c, m: print(("OK   " if c else "FALLA") + " " + m)
admin = q1("SELECT id, totp_secret FROM users WHERE role='admin' AND disabled=0 AND totp_secret IS NOT NULL ORDER BY id LIMIT 1")
tok = sec.create_session(admin["id"], "127.0.0.1", True)
ck = {sec.COOKIE: tok}

async def main():
    c = httpx.AsyncClient(base_url=BASE, cookies=ck, follow_redirects=False)
    # open redirect
    for nxt in ("/\\evil.com", "//evil.com", "https://evil.com", "/%0d%0aSet-Cookie:x"):
        r = await c.get("/lang/es", params={"next": nxt}); ok(r.headers["location"] in ("/", "/%0d%0aSet-Cookie:x"), f"lang next={nxt!r} -> {r.headers['location']}")
    # origen ajeno en POST
    page = (await c.get("/d/lab/simgui1")).text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = await c.post("/d/lab/simgui1/refresh", data={"csrf": csrf}, headers={"Origin": "https://gui.localhost:8080"}); ok(r.status_code == 403, f"POST desde la GUI al portal bloqueado ({r.status_code})")
    r = await c.post("/d/lab/simgui1/refresh", data={"csrf": csrf}, headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"}); ok(r.status_code == 403, "POST cross-site con Origin null bloqueado")
    r = await c.post("/login", data={"username": "nadie", "password": "x"}, headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"}); ok(r.status_code == 200, "login real de navegador (Origin null + same-origin) permitido")
    r = await c.post("/d/lab/simgui1/refresh", data={"csrf": csrf}, headers={"Origin": "https://gui.localhost:8080", "Sec-Fetch-Site": "same-site"}); ok(r.status_code == 403, "POST desde el subdominio GUI bloqueado (same-site)")
    r = await c.post("/login", data={"username": "x", "password": "y"}, headers={"Origin": "https://evil.com"}); ok(r.status_code == 403, "login CSRF bloqueado")
    r = await c.post("/d/lab/simgui1/refresh", data={"csrf": csrf}, headers={"Origin": "http://127.0.0.1:8000"}); ok(r.status_code in (302, 303), f"POST legítimo sigue andando ({r.status_code})")
    # headers del portal
    h = (await c.get("/")).headers
    ok(h.get("cross-origin-opener-policy") == "same-origin" and "frame-ancestors 'none'" in h["content-security-policy"], "headers del portal")
    # TOTP anti-replay
    seed = sec.open_totp(admin["totp_secret"], admin["id"])
    code = pyotp.TOTP(seed).now()
    x("UPDATE users SET totp_last=NULL WHERE id=?", (admin["id"],))
    ok(sec.totp_ok(seed, code, admin["id"]), "TOTP válido aceptado")
    ok(not sec.totp_ok(seed, code, admin["id"]), "TOTP reusado rechazado")
    # GUI
    r = await c.post("/d/lab/simgui1/gui", data={"csrf": csrf}, headers={"Origin": "http://127.0.0.1:8000"})
    path = r.headers["location"].split("gui.localhost:8080", 1)[1]
    g = httpx.AsyncClient(base_url=BASE, headers=GUI, follow_redirects=False, cookies={"Admin-Token": "de-otro-router"})
    r = await g.get(path)
    ok('"storage"' in r.headers.get("clear-site-data", ""), "abrir GUI limpia almacenamiento/SW")
    sc = r.headers.get_list("set-cookie")
    ok(any(s.startswith("Admin-Token=") and "Max-Age=0" in s for s in sc), "abrir GUI borra cookies de otro router")
    gc = r.cookies.get(sec.GUI_COOKIE); ok(gc and any("samesite=strict" in s.lower() for s in sc), "cookie GUI SameSite=Strict")
    g.cookies.clear(); g.cookies.set(sec.GUI_COOKIE, gc)
    r = await g.get("/sw.js", headers={"Service-Worker": "script"}); ok(r.status_code == 403, "registro de service worker bloqueado")
    r = await g.get("/cgi-bin/c")
    sc = r.headers.get_list("set-cookie")
    ok(r.text.strip() == "ok", "contenido del router llega")
    ok(not any("domain=" in s.lower() for s in sc), "router no puede poner cookies en el dominio padre")
    ok(not any(s.lower().startswith("trc_") for s in sc), "router no puede pisar cookies trc_*")
    ok(any(s.startswith("Admin-Token=abc") for s in sc), "cookies propias del router siguen funcionando")
    ok("strict-transport-security" not in r.headers and "access-control-allow-origin" not in r.headers, "headers peligrosos del router eliminados")
    ok(r.headers.get("x-frame-options") == "DENY" and "frame-ancestors 'none'" in r.headers.get("content-security-policy", ""), "GUI no se puede embeber (clickjacking)")
    # equipo revocado -> GUI cortada
    x("UPDATE devices SET revoked=1 WHERE grp='lab' AND devid='simgui1'")
    r = await g.get("/"); ok(r.status_code == 403, "equipo revocado: GUI cortada")
    x("UPDATE devices SET revoked=0 WHERE grp='lab' AND devid='simgui1'")
    sec.drop_session(tok)

asyncio.run(main())
