"""WebSocket de la GUI (estado en vivo del panel de GL) a través del portal. Requiere lab/simgui1 con un eco en /ws."""
import asyncio, re
import httpx
from websockets.asyncio.client import connect
from app import security as sec
from app.db import q1

BASE = "http://127.0.0.1:8000"; GUIH = "gui.localhost:8080"
ok = lambda c, m: print(("OK   " if c else "FALLA") + " " + m)
a = q1("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY id LIMIT 1"); tok = sec.create_session(a["id"], "x", True)

async def main():
    c = httpx.AsyncClient(base_url=BASE, cookies={sec.COOKIE: tok}, follow_redirects=False, timeout=60)
    csrf = re.search(r'name="csrf" value="([^"]+)"', (await c.get("/d/lab/simgui1")).text).group(1)
    r = await c.post("/d/lab/simgui1/gui", data={"csrf": csrf}, headers={"Origin": BASE})
    path = r.headers["location"].split(GUIH, 1)[1]
    g = httpx.AsyncClient(base_url=BASE, headers={"Host": GUIH}, follow_redirects=False)
    gc = (await g.get(path)).cookies.get(sec.GUI_COOKIE); ok(bool(gc), "sesión de GUI abierta")
    url = f"ws://{GUIH}/ws?sid=abc123"          # Host = subdominio de la GUI; la conexión va al portal local
    hdr = {"Cookie": f"{sec.GUI_COOKIE}={gc}"}
    kw = dict(host="127.0.0.1", port=8000, open_timeout=20)
    async with connect(url, additional_headers=hdr, origin=f"http://{GUIH}", **kw) as w:
        await w.send("estado vpn"); m = await asyncio.wait_for(w.recv(), 15)
        ok("router dice: estado vpn" in m and "sid=abc123" in m, f"WebSocket llega al router y vuelve: {m!r}")
    for desc, h, o in (("sin sesión de GUI", {}, f"http://{GUIH}"),
                       ("origen ajeno (otro sitio)", hdr, "https://evil.example"),
                       ("origen del portal (no de la GUI)", hdr, BASE)):
        try:
            async with connect(url, additional_headers=h, origin=o, **kw) as w:
                await w.send("x"); await asyncio.wait_for(w.recv(), 5); ok(False, f"{desc}: debería rechazarse")
        except Exception as e:
            ok(True, f"{desc}: rechazado ({type(e).__name__})")
    try:
        async with connect("ws://127.0.0.1:8000/ws", additional_headers={"Cookie": f"{sec.GUI_COOKIE}={gc}"}, origin=BASE, open_timeout=10) as w:
            await w.recv(); ok(False, "WS en el host del portal no debería ir al router")
    except Exception as e:
        ok(True, f"en el host del portal no se abre el túnel ({type(e).__name__})")

asyncio.run(main()); sec.drop_session(tok)
