"""E2E consola + GUI (dentro del contenedor del portal, con un router simulado lab/simgui1)."""
import asyncio, json, re, sys
import httpx
from websockets.asyncio.client import connect
from app import security as sec
from app.db import q1

GRP, DEV = sys.argv[1], sys.argv[2]
BASE = "http://127.0.0.1:8000"
admin = q1("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY id LIMIT 1")
tok = sec.create_session(admin["id"], "127.0.0.1", True)
ck = {sec.COOKIE: tok}

async def main():
    c = httpx.AsyncClient(base_url=BASE, cookies=ck, follow_redirects=False)
    r = await c.get(f"/d/{GRP}/{DEV}/term"); assert r.status_code == 200 and "term.js" in r.text, r.status_code
    assert "'unsafe-inline'" in r.headers["content-security-policy"]
    # origen ajeno -> rechazado
    try:
        async with connect(f"ws://127.0.0.1:8000/d/{GRP}/{DEV}/term/ws", origin="http://evil.example",
                           additional_headers={"Cookie": f"{sec.COOKIE}={tok}"}) as w:
            await w.recv(); print("FALLA: origen ajeno aceptado"); return
    except Exception as e:
        print("origen ajeno rechazado:", type(e).__name__)
    async with connect(f"ws://127.0.0.1:8000/d/{GRP}/{DEV}/term/ws", origin="http://127.0.0.1:8000",
                       additional_headers={"Cookie": f"{sec.COOKIE}={tok}"}) as w:
        m = await asyncio.wait_for(w.recv(), 10); assert json.loads(m)["type"] == "login", m
        await w.send(json.dumps({"type": "winsize", "cols": 100, "rows": 30}))
        await asyncio.sleep(1)
        await w.send(b"\x00echo TRC-$((40+2)); cat /sim/glversion\n")
        buf = b""
        try:
            while b"TRC-42" not in buf or b"4.11.1" not in buf.split(b"TRC-42")[-1]:
                buf += (await asyncio.wait_for(w.recv(), 10))[1:]
        except asyncio.TimeoutError:
            pass
        print("consola OK" if b"TRC-42" in buf else "consola FALLA", repr(buf[-120:]))
    # GUI
    page = (await c.get(f"/d/{GRP}/{DEV}")).text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = await c.post(f"/d/{GRP}/{DEV}/gui", data={"csrf": "malo"}); assert r.status_code == 400
    r = await c.post(f"/d/{GRP}/{DEV}/gui", data={"csrf": csrf}); assert r.status_code in (302, 303), (r.status_code, r.text[:200])
    loc = r.headers["location"]; print("redirige a", loc.split("?")[0])
    g = httpx.AsyncClient(base_url=BASE, headers={"Host": "gui.localhost:8080"}, follow_redirects=False)
    r = await g.get("/"); assert r.status_code == 401, r.status_code          # sin pase
    path = loc.split("gui.localhost:8080", 1)[1]
    r = await g.get(path); assert r.status_code == 303, r.status_code
    gc = r.cookies.get("trc_gui"); assert gc
    r = await g.get(path); assert r.status_code == 403, "pase reutilizable!"
    r = await g.get("/", cookies={"trc_gui": gc})
    print("GUI", r.status_code, "OK" if "GL.iNet simulado" in r.text else "FALLA " + r.text[:200])
    assert sec.COOKIE not in r.headers.get("set-cookie", "")
    # la cookie del portal no sirve en el subdominio y la de la GUI no sirve en el portal
    g2 = httpx.AsyncClient(base_url=BASE, headers={"Host": "gui.localhost:8080"}); r = await g2.get("/", cookies=ck); assert r.status_code == 401
    sec.drop_session(tok)

asyncio.run(main())
