"""Acceso remoto a cada router a través del portal (nunca directo a rttys):
- Consola: WebSocket navegador <-> portal <-> rttys (/api/connect). El portal autentica y audita.
- GUI web: subdominio propio (TRC_GUI_HOST) que el portal sirve como proxy hacia el proxy HTTP de rttys,
  con un pase de un solo uso y una cookie solo de ese subdominio.
"""
import asyncio
from collections import OrderedDict
import logging
import os
import re
import secrets
import time

import httpx
from websockets.asyncio.client import connect as ws_connect

from .rttys import PORTAL_KEY, RTTYS_URL

log = logging.getLogger("trc.remote")

GUI_HOST = os.environ.get("TRC_GUI_HOST", "")                 # p. ej. gui.example.com
GUI_SCHEME = os.environ.get("TRC_GUI_SCHEME", "https")
RTTYS_HTTP_PROXY = os.environ.get("TRC_RTTYS_HTTP_PROXY", "http://rttys:5914")
GUI_IDLE = 30 * 60
GUI_MAX = 8 * 3600      # tope absoluto de una sesión de GUI
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "content-length", "host", "cookie"}   # content-encoding se conserva


# ---------------- consola ----------------
async def rttys_sid(api):
    """Cookie de sesión del portal en rttys (se renueva si venció)."""
    sid = api.http.cookies.get("sid")
    if not sid:
        await api._signin()
        sid = api.http.cookies.get("sid")
    return sid


async def term_bridge(browser, api, grp, devid):
    """Puentea el WebSocket del navegador con el de rttys. Devuelve el código de cierre."""
    url = RTTYS_URL.replace("http://", "ws://").replace("https://", "wss://") + f"/api/connect/{devid}?group={grp}"
    sid = await rttys_sid(api)
    async with ws_connect(url, additional_headers={"X-Portal-Key": PORTAL_KEY, "Cookie": f"sid={sid}"},
                          max_size=None, open_timeout=10) as up:
        async def to_router():
            while True:
                m = await browser.receive()
                if m["type"] == "websocket.disconnect":
                    return
                if m.get("bytes") is not None:
                    await up.send(m["bytes"])
                elif m.get("text") is not None:
                    await up.send(m["text"])

        async def to_browser():
            async for msg in up:
                if isinstance(msg, bytes):
                    await browser.send_bytes(msg)
                else:
                    await browser.send_text(msg)

        tasks = [asyncio.create_task(to_router()), asyncio.create_task(to_browser())]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        rcvd = getattr(up.protocol, "close_rcvd", None)
        return (rcvd.code if rcvd else 1000), (rcvd.reason if rcvd else "")


# ---------------- GUI web ----------------
_passes = {}      # pase de un solo uso -> datos (60 s)
_gui = {}         # cookie de la GUI -> sesión


def new_pass(user, username, grp, devid, rtty_sid, dest):
    tok = secrets.token_urlsafe(32)
    _passes[tok] = {"user": user, "username": username, "grp": grp, "devid": devid, "rtty_sid": rtty_sid,
                    "dest": dest, "exp": time.time() + 60}
    return tok


def redeem_pass(tok):
    p = _passes.pop(tok, None)
    if not p or p["exp"] < time.time():
        return None
    sid = secrets.token_urlsafe(32)
    _gui[sid] = {**p, "last": time.time()}
    return sid


def gui_session(sid):
    s = _gui.get(sid or "")
    if not s or time.time() - s["last"] > GUI_IDLE or time.time() - s["exp"] > GUI_MAX:
        _gui.pop(sid or "", None)
        return None
    s["last"] = time.time()
    return s


def drop_gui_sessions_for(user_id):
    for k in [k for k, v in _gui.items() if v["user"] == user_id]:
        _gui.pop(k, None)


# En qué puerto atiende la web del router: la mayoría tiene http:80, algunos (p. ej. AX1800 4.8) solo https:443.
DETECT_SH = r"""L=$(netstat -lnt 2>/dev/null)
p(){ echo "$L" | grep -Eq "[:.]$1[[:space:]].*LISTEN"; }
if p 80; then echo http; elif p 443; then echo https; else echo none; fi"""


_proto = {}   # (grp, devid) -> (proto, dest, ts): el puerto de la web no cambia seguido


async def detect_web(api, grp, devid):
    hit = _proto.get((grp, devid))
    if hit and time.time() - hit[2] < 600:
        return hit[0], hit[1]
    code, out, err = await api.cmd(grp, devid, DETECT_SH, wait=15)
    proto = (out.strip().splitlines() or ["none"])[-1]
    if proto not in ("http", "https"):
        raise RuntimeError("el router no tiene la web escuchando en 80 ni 443")
    dest = "127.0.0.1:80" if proto == "http" else "127.0.0.1:443"
    _proto[(grp, devid)] = (proto, dest, time.time())
    return proto, dest


async def open_gui(api, grp, devid, dest="127.0.0.1:80", proto="http"):
    """Le pide a rttys una sesión de proxy hacia la web del router. Devuelve el sid de rttys."""
    r = await api._req("GET", f"/api/web2/{grp}/{devid}/{proto}/{dest}/", follow_redirects=False)
    rsid = r.cookies.get("rtty-http-sid")
    if r.status_code not in (301, 302) or not rsid:
        raise RuntimeError(f"rttys no abrió la sesión web ({r.status_code})")
    return rsid


_client = httpx.AsyncClient(base_url=RTTYS_HTTP_PROXY, timeout=httpx.Timeout(90, connect=10),
                            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50))

# ---- caché de archivos estáticos, POR EQUIPO ----
# El cuello de botella es la subida del router (a veces ~80 KB/s) y la GUI de GL baja 1-2 MB de JS/CSS.
# Se guarda por (grupo, equipo, ruta): nunca se comparte entre routers, así un router comprometido
# no puede colarle JS modificado a la GUI de otro.
STATIC_RE = re.compile(r"\.(?:js|css|woff2?|ttf|eot|svg|png|jpe?g|gif|ico|webp)$", re.I)
CACHE_TTL = 12 * 3600
CACHE_MAX = 200 * 1024 * 1024
_cache = OrderedDict()    # key -> (ts, status, headers, body)
_cache_size = 0
_inflight = {}            # key -> Future con lo mismo que _cache


def _cacheable(method, path, query):
    return method == "GET" and not query and bool(STATIC_RE.search(path))


def _cache_get(key):
    hit = _cache.get(key)
    if not hit:
        return None
    if time.time() - hit[0] > CACHE_TTL:
        _cache_drop(key)
        return None
    _cache.move_to_end(key)
    return hit


def _cache_put(key, val):
    global _cache_size
    _cache_drop(key)
    _cache[key] = val
    _cache_size += len(val[3])
    while _cache_size > CACHE_MAX and _cache:
        _cache_drop(next(iter(_cache)))


def _cache_drop(key):
    global _cache_size
    old = _cache.pop(key, None)
    if old:
        _cache_size -= len(old[3])


def _fix_headers(raw_headers):
    out = []
    for k, v in raw_headers:
        kl = k.lower()
        if kl in HOP:
            continue
        if kl == "set-cookie":
            # la web del router solo puede poner cookies en su propio host (nunca en el dominio padre)
            v = re.sub(r";\s*domain=[^;]*", "", v, flags=re.I)
            if re.match(r"\s*(__Host-|__Secure-)?trc_", v, re.I):
                continue
        if kl == "location" and re.match(r"^https?://", v, re.I):
            # el router se redirige a sí mismo (http->https, IP LAN, 127.0.0.1): dejarlo dentro del subdominio
            v = "/" + v.split("://", 1)[1].partition("/")[2]
        out.append((k, v))
    return out


async def _fetch(method, url, headers, body):
    """Pide al router y devuelve los bytes TAL CUAL vienen (si vienen comprimidos, siguen comprimidos)."""
    req = _client.build_request(method, url, headers=headers, content=body)
    r = await _client.send(req, stream=True)
    try:
        data = b"".join([c async for c in r.aiter_raw()])
    finally:
        await r.aclose()
    return r.status_code, _fix_headers(r.headers.multi_items()), data


def _router_headers(req_headers, ses):
    headers = {k: v for k, v in req_headers.items() if k.lower() not in HOP}
    jar = [c for c in req_headers.get("cookie", "").split(";")
           if c.strip() and not c.strip().split("=", 1)[0].removeprefix("__Host-").startswith("trc_")]
    jar.append(f"rtty-http-sid={ses['rtty_sid']}")
    headers["cookie"] = "; ".join(x.strip() for x in jar)
    headers["host"] = ses["dest"]
    return headers


async def _static(ses, path, headers):
    """Archivo estático con caché por equipo; si ya se está bajando (precarga), espera esa misma descarga."""
    key = (ses["grp"], ses["devid"], path)
    hit = _cache_get(key)
    if hit:
        return hit[1], hit[2], hit[3]
    fut = _inflight.get(key)
    if fut:
        _, st, hd, data = await asyncio.shield(fut)
        return st, hd, data
    fut = asyncio.get_running_loop().create_future()
    _inflight[key] = fut
    try:
        h = {k: v for k, v in headers.items() if k.lower() not in ("if-none-match", "if-modified-since", "range")}
        h["accept-encoding"] = "gzip"
        st, hd, data = await _fetch("GET", path, h, b"")
        hd = [(k, v) for k, v in hd if k.lower() != "set-cookie"]   # nada de cookies en lo cacheado
        val = (time.time(), st, hd, data)
        if st == 200:
            _cache_put(key, val)
        fut.set_result(val)
        return st, hd, data
    except Exception as e:
        fut.set_exception(e)
        fut.exception()          # marcada como leída
        raise
    finally:
        _inflight.pop(key, None)


async def proxy(request, ses):
    """Reenvía la petición del navegador a la web del router (vía el proxy HTTP de rttys)."""
    headers = _router_headers(request.headers, ses)
    path, query = request.url.path, request.url.query
    if _cacheable(request.method, path, query) and "gzip" in request.headers.get("accept-encoding", ""):
        return await _static(ses, path, headers)
    body = await request.body()
    return await _fetch(request.method, path + ("?" + query if query else ""), headers, body)


async def gui_ws_bridge(browser, ses, path, query):
    """WebSocket de la GUI de GL (estado en vivo: VPN, WAN, clientes) a través del proxy HTTP de rttys."""
    url = RTTYS_HTTP_PROXY.replace("http://", "ws://").replace("https://", "wss://") + path + (("?" + query) if query else "")
    headers = _router_headers({k: v for k, v in browser.headers.items()
                               if k.lower() not in ("sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions",
                                                    "sec-websocket-protocol", "origin", "upgrade", "connection")}, ses)
    headers.pop("host", None)
    headers.pop("user-agent", None)
    protos = [p.strip() for p in browser.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
    async with ws_connect(url, additional_headers=headers, subprotocols=protos or None, max_size=None,
                          open_timeout=15, origin=None) as up:
        await browser.accept(subprotocol=up.subprotocol)

        async def to_router():
            while True:
                m = await browser.receive()
                if m["type"] == "websocket.disconnect":
                    return
                if m.get("bytes") is not None:
                    await up.send(m["bytes"])
                elif m.get("text") is not None:
                    await up.send(m["text"])

        async def to_browser():
            async for msg in up:
                if isinstance(msg, bytes):
                    await browser.send_bytes(msg)
                else:
                    await browser.send_text(msg)

        tasks = [asyncio.create_task(to_router()), asyncio.create_task(to_browser())]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()


async def prewarm(ses):
    """Al abrir la GUI: baja en segundo plano la página y sus JS/CSS mientras el navegador hace la redirección."""
    try:
        h = _router_headers({"accept": "text/html", "accept-encoding": "identity"}, ses)
        st, hd, html = await _fetch("GET", "/", h, b"")
        assets = dict.fromkeys(re.findall(r'(?:src|href)="(/[^"?#]+)"', html.decode("utf-8", "replace")))
        todo = [a for a in assets if STATIC_RE.search(a)]
        await asyncio.gather(*[_static(ses, a, h) for a in todo[:20]], return_exceptions=True)
    except Exception as e:
        log.info("precarga GUI %s/%s: %s", ses.get("grp"), ses.get("devid"), e)
