"""TravelRouter Cloud — portal de administración de la flota de routers (delante de rttys 5.x)."""
import asyncio
import hmac
import ipaddress
import json
import logging
import os
import re
import shlex
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Form, Request, WebSocket
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context

from . import i18n
from . import security as sec
from .db import audit, q, q1, x
from .rttys import Rttys, inventory, poller
from . import jobs as jobsmod
from . import firmware as fwmod
from . import remote
from . import vault
from . import speedtest

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


class _Redact(logging.Filter):
    """Saca secretos de las URLs en los logs (clave de los hooks, pases de la GUI)."""
    _re = re.compile(r"([?&](?:k|t)=)[^&\s\"]+")

    def filter(self, record):
        if record.args:
            record.args = tuple(self._re.sub(r"\1***", a) if isinstance(a, str) else a for a in record.args)
        return True


logging.getLogger("uvicorn.access").addFilter(_Redact())
log = logging.getLogger("trc")

HOOK_KEY = os.environ.get("TRC_HOOK_KEY", "")            # secreto en la URL de los hooks de rttys
PORTAL_KEY = os.environ.get("TRC_PORTAL_KEY", "")
SECURE_COOKIES = os.environ.get("TRC_SECURE_COOKIES", "1") == "1"
PUBLIC_DEV_HOST = os.environ.get("TRC_DEVICE_HOST", "remote.example.com")
PUBLIC_DEV_PORT = os.environ.get("TRC_DEVICE_PORT", "5912")
PUBLIC_URL = os.environ.get("TRC_PUBLIC_URL", "http://localhost:8080").rstrip("/")
TRUSTED_PROXIES = [ipaddress.ip_network(n) for n in os.environ.get("TRC_TRUSTED_PROXIES", "127.0.0.1/32,172.16.0.0/12").split(",") if n]
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,15}$")   # rtty-go admite grupos de hasta 16 caracteres
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{3,64}$")

api = Rttys()


@asynccontextmanager
async def lifespan(app):
    bootstrap_admin()
    n = sec.migrate_totp_secrets()
    if n:
        log.warning("MFA: %d TOTP seed(s) encrypted in the database", n)
    task = asyncio.create_task(poller(api))
    fwtask = asyncio.create_task(fwmod.refresher())
    yield
    task.cancel(); fwtask.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
BASE = os.path.dirname(__file__)
app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")
tpl = Jinja2Templates(directory=os.path.join(BASE, "templates"))


def _asset_version():
    """Huella de los estáticos: va como ?v= en los <link>/<script> para que el navegador no use un CSS/JS viejo."""
    import hashlib
    h = hashlib.sha256()
    for root, _, files in os.walk(os.path.join(BASE, "static")):
        for f in sorted(files):
            with open(os.path.join(root, f), "rb") as fh:
                h.update(f.encode() + fh.read())
    return h.hexdigest()[:10]


tpl.env.globals["av"] = _asset_version()


def bootstrap_admin():
    """Primer arranque: crea el admin con una contraseña temporal que se imprime UNA vez en el log."""
    if q1("SELECT 1 FROM users WHERE role='admin'"):
        return
    user = os.environ.get("TRC_ADMIN_USER", "admin")
    pw = sec.new_token(12)
    x("INSERT INTO users (username, pw_hash, role, mfa_required, created_at) VALUES (?,?,?,?,?)",
      (user, sec.hash_pw(pw), "admin", 1, int(time.time())))
    log.warning("=" * 60)
    log.warning("Admin inicial creado: usuario '%s' / contraseña temporal: %s", user, pw)
    log.warning("Cambiala al entrar. El MFA se configura en el primer login.")
    log.warning("=" * 60)


# ---------------- helpers ----------------
def client_ip(request) -> str:
    peer = request.client.host if request.client else ""
    try:
        if any(ipaddress.ip_address(peer) in n for n in TRUSTED_PROXIES):
            # X-Forwarded-For is read RIGHT to LEFT, skipping trusted proxies (Traefik, a CDN): the first untrusted
            # address is the client. The left-most entry can be forged by anyone (CDNs such as Cloudflare keep the
            # header the client sent and append the real address).
            for hop in reversed([h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]):
                try:
                    if not any(ipaddress.ip_address(hop) in n for n in TRUSTED_PROXIES):
                        return hop[:64]
                except ValueError:
                    return peer
    except ValueError:
        pass
    return peer


@pass_context
def fmt_ago(ctx, ts):
    if not ts:
        return "—"
    return i18n.ago(int(time.time()) - int(ts), ctx.get("lang", i18n.DEFAULT))


def fmt_dur(sec_):
    if sec_ is None:
        return "—"
    s = int(sec_)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    return f"{d}d {h}h" if d else (f"{h}h {m}m" if h else f"{m}m")


def fmt_ts(ts):
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "—"


def fmt_bytes(n):
    if n is None:
        return "—"
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.2f} {u}"
        n /= 1024


tpl.env.filters.update(ago=fmt_ago, dur=fmt_dur, ts=fmt_ts, bytes=fmt_bytes)


def session_of(request: Request):
    return sec.load_session(request.cookies.get(sec.COOKIE, ""))


@pass_context
def _t(ctx, text):
    return i18n.translate(text, ctx.get("lang", i18n.DEFAULT))


tpl.env.globals["_"] = _t


@pass_context
def _action(ctx, code):
    return i18n.action(code, ctx.get("lang", i18n.DEFAULT))


tpl.env.filters["action"] = _action


_SCOPE_EN = ((r"^cliente: ", "client: "), (r"^toda la flota online", "entire online fleet"),
             (r"^(\d+) seleccionados", r"\1 selected"), (r" · 2do plano", " · background"),
             (r"^actualizar firmware a ", "upgrade firmware to "), (r"^reparar agente · (\d+) equipos", r"repair agent · \1 devices"),
             (r"^actualizar (\S+) a (\S+) · (\d+) equipos", r"upgrade \1 to \2 · \3 devices"))


@pass_context
def _scope(ctx, text):
    """El alcance de un trabajo se guarda en español; en inglés se traducen sus partes fijas."""
    if not text or ctx.get("lang", i18n.DEFAULT) == "es":
        return text
    for pat, rep in _SCOPE_EN:
        text = re.sub(pat, rep, text)
    return text


tpl.env.filters["scope"] = _scope


def lang_of(request: Request, s=None) -> str:
    """Idioma: el elegido por el usuario; si no, la cookie; si no, el del navegador."""
    if s is not None and s["lang"] in i18n.LANGS:
        return s["lang"]
    c = request.cookies.get(sec.LANG_COOKIE, "")
    return c if c in i18n.LANGS else i18n.pick(request.headers.get("accept-language", ""))


def render(request, _tpl, s=None, **ctx):
    if s is None and request.cookies.get(sec.COOKIE):
        s_ = session_of(request)
        lang = lang_of(request, s_)
    else:
        lang = lang_of(request, s)
    resp = tpl.TemplateResponse(request, _tpl, {"s": s, "lang": lang, **ctx})
    return resp


def redirect(url):
    return RedirectResponse(url, status_code=303)


def set_cookie(resp, tok):
    resp.set_cookie(sec.COOKIE, tok, httponly=True, secure=SECURE_COOKIES, samesite="strict",
                    max_age=sec.SESSION_TTL, path="/")
    return resp


def needs_mfa_setup(s):
    return (s["role"] == "admin" or s["mfa_required"]) and not s["totp_enabled"]


def guard(request: Request, admin=False):
    """Devuelve (sesión, None) o (None, respuesta de redirección/error)."""
    s = session_of(request)
    if not s:
        return None, redirect("/login")
    if not s["mfa_ok"]:
        return None, redirect("/mfa")
    if needs_mfa_setup(s) and request.url.path not in ("/mfa/setup", "/logout"):
        return None, redirect("/mfa/setup")
    if admin and s["role"] != "admin":
        return None, Response("Prohibido", status_code=403)
    return s, None


def background(cmd: str) -> str:
    """Envuelve un comando para que siga corriendo en el router aunque pase el límite de 30 s de rttys.
    El busybox de GL.iNet no trae nohup/setsid: se usa un subshell que ignora SIGHUP. Después se
    verifica que el proceso haya arrancado de verdad antes de informarlo."""
    tag = int(time.time())
    log, pidf = f"/tmp/trc-{tag}.log", f"/tmp/trc-{tag}.pid"
    return (f"( trap '' HUP; sh -c {shlex.quote(cmd)} > {log} 2>&1 < /dev/null & echo $! > {pidf} ); sleep 2; "
            f"P=$(cat {pidf} 2>/dev/null); rm -f {pidf}; "
            f"if [ -n \"$P\" ] && kill -0 \"$P\" 2>/dev/null; then "
            f"echo \"Corriendo en segundo plano (pid $P). Salida: {log}\"; echo \"Para verla: cat {log}\"; "
            f"else echo \"Terminó enseguida o no arrancó. Salida:\"; cat {log} 2>/dev/null; fi")


def csrf_ok(s, token):
    return bool(s) and bool(token) and hmac.compare_digest(s["csrf"], token)


def is_support(s):
    return s["role"] == "client" and bool(s["support"])


def can_gui(s):
    """Quién puede abrir la GUI web de un router: admins y usuarios con perfil Soporte (solo en sus clientes)."""
    return s["role"] == "admin" or is_support(s)


def gui_allowed(user_id, grp, devid):
    """Revalida en cada pedido de la GUI (HTTP y WebSocket): usuario activo, equipo no revocado y, si es Soporte,
    que el equipo siga siendo de uno de sus clientes."""
    u = q1("SELECT disabled, role, support FROM users WHERE id=?", (user_id,))
    dev = q1("SELECT revoked, client_id FROM devices WHERE grp=? AND devid=?", (grp, devid))
    if not u or u["disabled"] or not dev or dev["revoked"]:
        return False
    if u["role"] == "admin":
        return True
    return bool(u["support"]) and dev["client_id"] is not None and bool(
        q1("SELECT 1 FROM user_clients WHERE user_id=? AND client_id=?", (user_id, dev["client_id"])))


def my_client_ids(s):
    """Clientes que puede ver un usuario de solo lectura (uno o varios, p. ej. un revendedor)."""
    return [r["client_id"] for r in q("SELECT client_id FROM user_clients WHERE user_id=?", (s["user_id"],))]


def my_clients(s):
    if s["role"] == "admin":
        return q("SELECT * FROM clients ORDER BY name")
    return q("SELECT c.* FROM clients c JOIN user_clients uc ON uc.client_id=c.id WHERE uc.user_id=? ORDER BY c.name",
             (s["user_id"],))


def visible_devices(s, client_id=None):
    base = "SELECT d.*, c.name AS client FROM devices d LEFT JOIN clients c ON c.id=d.client_id "
    if s["role"] == "admin":
        if client_id:
            return q(base + "WHERE d.client_id=? ORDER BY d.online DESC, d.devid", (client_id,))
        return q(base + "ORDER BY d.online DESC, c.name, d.devid")
    ids = my_client_ids(s)
    if client_id:
        ids = [i for i in ids if i == client_id]      # solo puede filtrar dentro de sus clientes
    if not ids:
        return []
    marks = ",".join("?" * len(ids))
    return q(base + f"WHERE d.client_id IN ({marks}) AND d.revoked=0 ORDER BY d.online DESC, c.name, d.devid", ids)


GUI_ORIGIN = f" {remote.GUI_SCHEME}://{remote.GUI_HOST}" if remote.GUI_HOST else ""


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    style = "'self' 'unsafe-inline'" if request.url.path.endswith("/term") else "'self'"
    resp.headers["Content-Security-Policy"] = (f"default-src 'self'; img-src 'self' data:; style-src {style}; "
                                               f"script-src 'self'; frame-ancestors 'none'; form-action 'self'{GUI_ORIGIN}; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if SECURE_COOKIES:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path not in ("/static",) and not request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def gui_page(msg, code=401):
    html = ("<!doctype html><meta charset=utf-8><title>TravelRouter Cloud</title>"
            "<body style='font-family:system-ui;background:#0b1020;color:#e6ebf5;display:grid;place-items:center;height:100vh'>"
            f"<div style='max-width:420px;text-align:center'><h2>TravelRouter Cloud</h2><p>{msg}</p></div>")
    return HTMLResponse(html, status_code=code)


@app.middleware("http")
async def gui_host(request: Request, call_next):
    """Subdominio de la GUI web de los routers: todo pasa por acá (pase de un solo uso + cookie propia)."""
    host = (request.headers.get("host") or "").split(":")[0]
    if not remote.GUI_HOST or host != remote.GUI_HOST.split(":")[0]:
        return await call_next(request)
    path = request.url.path
    # Un router podría intentar registrar un Service Worker para espiar las GUIs de otros routers: se bloquea.
    if request.headers.get("service-worker"):
        return gui_secure(Response("Service workers no permitidos", status_code=403))
    if path == "/__trc/open":
        sid = remote.redeem_pass(request.query_params.get("t", ""))
        if not sid:
            return gui_secure(gui_page("El enlace venció o ya se usó. Abrí la GUI de nuevo desde el portal.<br><br>"
                                       "This link expired or was already used. Open the GUI again from the portal.", 403))
        resp = RedirectResponse("/", status_code=303)
        # Cada GUI arranca limpia: se borran almacenamiento, caché, service workers y las cookies que haya
        # dejado la web de OTRO router (así un router no puede leer ni reusar datos de otro).
        resp.headers["Clear-Site-Data"] = '"storage", "cache"'
        for name in request.cookies:
            if name != sec.GUI_COOKIE:
                resp.delete_cookie(name, path="/")
        resp.set_cookie(sec.GUI_COOKIE, sid, httponly=True, secure=SECURE_COOKIES, samesite="strict", path="/")
        return gui_secure(resp)
    ses = remote.gui_session(request.cookies.get(sec.GUI_COOKIE))
    if not ses:
        return gui_secure(gui_page("La sesión de la GUI venció o se cerró. Abrila de nuevo desde el portal.<br><br>"
                                   "The GUI session expired or was closed. Open it again from the portal."))
    if not gui_allowed(ses["user"], ses["grp"], ses["devid"]):
        remote.drop_gui_sessions_for(ses["user"])
        return gui_secure(gui_page("Acceso revocado. / Access revoked.", 403))
    try:
        status, headers, body = await remote.proxy(request, ses)
    except Exception as e:
        log.warning("gui proxy %s/%s: %s", ses["grp"], ses["devid"], e)
        return gui_secure(gui_page("No se pudo llegar a la web del router (¿está online?). / Could not reach the router's web interface (is it online?).", 502))
    resp = Response(body, status_code=status)
    for k, v in headers:
        resp.headers.append(k, v)
    return gui_secure(resp)


def gui_secure(resp):
    """Headers que ponemos nosotros en TODO lo del subdominio de la GUI (los del router no pueden aflojarlos)."""
    for h in ("strict-transport-security", "alt-svc", "access-control-allow-origin",
              "access-control-allow-credentials", "content-security-policy", "x-frame-options"):
        if h in resp.headers:
            del resp.headers[h]
    resp.headers["Content-Security-Policy"] = "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=(), payment=()"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@app.middleware("http")
async def same_origin_posts(request: Request, call_next):
    """Defensa extra contra CSRF (además del token): todo POST del portal debe venir del propio portal."""
    if request.method not in ("GET", "HEAD", "OPTIONS") and not request.url.path.startswith("/hooks/"):
        host = (request.headers.get("host") or "").lower()
        site = request.headers.get("sec-fetch-site", "")
        origin = request.headers.get("origin", "")
        # 1) el navegador dice de dónde viene el pedido (Sec-Fetch-Site): solo se acepta el propio sitio
        if site and site not in ("same-origin", "none"):
            return Response("Origen no permitido", status_code=403)
        # 2) si manda un Origin real, tiene que ser este mismo host (con no-referrer los navegadores mandan "null")
        if origin and origin != "null" and origin.split("://", 1)[-1].split("/", 1)[0].lower() != host:
            return Response("Origen no permitido", status_code=403)
    return await call_next(request)


# ---------------- login / MFA ----------------
@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return render(request, "login.html")


@app.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form("")):
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{username.lower()}")
    if any(sec.rate_limited(k) for k in keys):
        audit(username, "login_bloqueado", ip=ip)
        return render(request, "login.html", error="Demasiados intentos. Esperá 15 minutos.")
    u = q1("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,))
    ok = sec.check_pw(password, u["pw_hash"] if u else sec.DUMMY_HASH) and u and not u["disabled"]
    if not ok:
        for k in keys:
            sec.note_failure(k)
        audit(username, "login_fallido", ip=ip)
        return render(request, "login.html", error="Usuario o contraseña incorrectos.")
    for k in keys:
        sec.clear_failures(k)
    tok = sec.create_session(u["id"], ip, mfa_ok=not u["totp_enabled"])
    audit(u["username"], "login_password_ok", ip=ip)
    return set_cookie(redirect("/mfa" if u["totp_enabled"] else "/"), tok)


@app.get("/mfa", response_class=HTMLResponse)
def mfa_form(request: Request):
    s = session_of(request)
    if not s:
        return redirect("/login")
    if s["mfa_ok"]:
        return redirect("/")
    return render(request, "mfa.html", s=s)


@app.post("/mfa")
def mfa(request: Request, code: str = Form("")):
    s = session_of(request)
    if not s:
        return redirect("/login")
    ip = client_ip(request)
    key = f"mfa:{s['user_id']}"
    if sec.rate_limited(key, limit=6):
        sec.drop_session(request.cookies.get(sec.COOKIE))
        audit(s["username"], "mfa_bloqueado", ip=ip)
        return redirect("/login")
    u = q1("SELECT totp_secret FROM users WHERE id=?", (s["user_id"],))
    if not sec.totp_ok(sec.open_totp(u["totp_secret"], s["user_id"]), code, s["user_id"]):
        sec.note_failure(key)
        audit(s["username"], "mfa_fallido", ip=ip)
        return render(request, "mfa.html", s=s, error="Código incorrecto.")
    sec.clear_failures(key)
    new = sec.set_mfa_ok(request.cookies.get(sec.COOKIE))
    x("UPDATE users SET last_login=? WHERE id=?", (int(time.time()), s["user_id"]))
    audit(s["username"], "login_ok", ip=ip)
    return set_cookie(redirect("/"), new)


@app.get("/mfa/setup", response_class=HTMLResponse)
def mfa_setup_form(request: Request):
    s = session_of(request)
    if not s or not s["mfa_ok"]:
        return redirect("/login")
    u = q1("SELECT * FROM users WHERE id=?", (s["user_id"],))
    if u["totp_enabled"]:
        return redirect("/account")
    secret = sec.open_totp(u["totp_secret"], u["id"]) or sec.new_totp_secret()
    if not u["totp_secret"] or not u["totp_secret"].startswith("v1:"):
        x("UPDATE users SET totp_secret=? WHERE id=?", (sec.seal_totp(secret, u["id"]), u["id"]))
    return render(request, "mfa_setup.html", s=s, qr=sec.totp_qr_svg(secret, u["username"]), secret=secret,
                  forced=needs_mfa_setup(s))


@app.post("/mfa/setup")
def mfa_setup(request: Request, code: str = Form(""), csrf: str = Form("")):
    s = session_of(request)
    if not s or not s["mfa_ok"] or not csrf_ok(s, csrf):
        return redirect("/login")
    u = q1("SELECT * FROM users WHERE id=?", (s["user_id"],))
    secret = sec.open_totp(u["totp_secret"], u["id"])
    if not sec.totp_ok(secret, code, s["user_id"]):
        return render(request, "mfa_setup.html", s=s, qr=sec.totp_qr_svg(secret, u["username"]) if secret else "",
                      secret=secret, forced=needs_mfa_setup(s), error="Código incorrecto, probá de nuevo.")
    x("UPDATE users SET totp_enabled=1 WHERE id=?", (u["id"],))
    audit(u["username"], "mfa_activado", ip=client_ip(request))
    return redirect("/")


@app.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    s = session_of(request)
    if s and csrf_ok(s, csrf):
        audit(s["username"], "logout", ip=client_ip(request))
        sec.drop_session(request.cookies.get(sec.COOKIE))
        remote.drop_gui_sessions_for(s["user_id"])
    resp = redirect("/login")
    resp.delete_cookie(sec.COOKIE, path="/")
    return resp


# ---------------- cuenta ----------------
@app.get("/account", response_class=HTMLResponse)
def account(request: Request):
    s, r = guard(request)
    if r:
        return r
    return render(request, "account.html", s=s)


@app.post("/account/password")
def account_password(request: Request, current: str = Form(""), new: str = Form(""), new2: str = Form(""),
                     csrf: str = Form("")):
    s, r = guard(request)
    if r:
        return r
    if not csrf_ok(s, csrf):
        return Response("CSRF", status_code=400)
    u = q1("SELECT * FROM users WHERE id=?", (s["user_id"],))
    err = "" if sec.check_pw(current, u["pw_hash"]) else "La contraseña actual no es correcta."
    err = err or ("Las contraseñas nuevas no coinciden." if new != new2 else sec.pw_problems(new))
    if err:
        return render(request, "account.html", s=s, error=err)
    x("UPDATE users SET pw_hash=? WHERE id=?", (sec.hash_pw(new), u["id"]))
    x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (u["id"], s["token_hash"]))
    audit(u["username"], "password_cambiada", ip=client_ip(request))
    return render(request, "account.html", s=s, ok="Contraseña actualizada. Se cerraron tus otras sesiones.")


# ---------------- equipos ----------------
def with_fw(devs):
    """Agrega a cada equipo su estado de firmware contra el catálogo oficial."""
    cat = fwmod.catalog()
    out = []
    for d in devs:
        d = dict(d)
        d["fw_status"], d["fw_ref"] = fwmod.status(d.get("model"), d.get("fw"), d.get("fw_build"),
                                                   cat.get((d.get("model") or "").lower()))
        out.append(d)
    return out


FW_FILTERS = ("vulnerable", "outdated", "unofficial", "unknown", "current", "update")


@app.get("/", response_class=HTMLResponse)
def home(request: Request, client: int = 0, fw: str = ""):
    s, r = guard(request)
    if r:
        return r
    alldevs = with_fw(visible_devices(s, client or None))
    counts = {k: sum(1 for d in alldevs if d["fw_status"] == k) for k in fwmod.STATES}
    devs = [d for d in alldevs if fw_match(d, fw)]
    clients = my_clients(s)
    stats = {"total": len(alldevs), "online": sum(1 for d in alldevs if d["online"]), "fwc": counts}
    return render(request, "devices.html", s=s, devs=devs, clients=clients, sel=client, stats=stats,
                  fwsel=fw if fw in FW_FILTERS else "")


def fw_match(d, fw):
    if fw == "update":
        return d["fw_status"] in ("vulnerable", "outdated")
    return fw not in FW_FILTERS or d["fw_status"] == fw


@app.get("/api/devices")
def api_devices(request: Request, client: int = 0, fw: str = ""):
    s, r = guard(request)
    if r:
        return JSONResponse({"error": "auth"}, status_code=401)
    keys = ("grp", "devid", "client", "label", "model", "fw", "mac", "hostname", "public_ip", "wan_ip",
            "online", "last_seen", "connected_since", "uptime", "fw_status", "fw_ref")
    out = []
    for d in with_fw(visible_devices(s, client or None)):
        if not fw_match(d, fw):
            continue
        row = {k: d[k] for k in keys}
        vpns = [v for v in extra_of(d).get("vpn", []) if v.get("enabled")]
        row["vpn"] = ("on" if any(v.get("connected") for v in vpns) else "off") if vpns else None
        srvs = [x for x in extra_of(d).get("servers", []) if x.get("enabled")]
        row["srv"] = {"on": any(x.get("active") for x in srvs), "online": sum(x.get("online", 0) for x in srvs),
                      "total": sum(len(x.get("peers", [])) for x in srvs)} if srvs else None
        out.append(row)
    return out


def device_for(s, grp, devid):
    d = q1("SELECT d.*, c.name AS client FROM devices d LEFT JOIN clients c ON c.id=d.client_id "
           "WHERE d.grp=? AND d.devid=?", (grp, devid))
    if not d or (s["role"] != "admin" and (d["client_id"] not in my_client_ids(s) or d["revoked"])):
        return None
    return d


@app.get("/d/{grp}/{devid}", response_class=HTMLResponse)
def device_page(request: Request, grp: str, devid: str):
    s, r = guard(request)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d:
        return Response("No encontrado", status_code=404)
    clients = q("SELECT * FROM clients ORDER BY name") if s["role"] == "admin" else []
    hist = q("SELECT * FROM audit WHERE target=? ORDER BY id DESC LIMIT 15", (f"{grp}/{devid}",)) if s["role"] == "admin" else []
    pw = ({"set": bool(d["pw_enc"]), "at": d["pw_set_at"], "by": d["pw_set_by"], "ok": vault.enabled(), "copy_only": False}
          if s["role"] == "admin" else {"set": bool(d["pw_enc"]) and vault.enabled(), "copy_only": True} if is_support(s) else None)
    ex = extra_of(d)
    ex["uplink_name"] = uplink_name(ex)
    rej = q1("SELECT ts, detail FROM audit WHERE action='equipo_rechazado' AND target=? AND ts > ? ORDER BY id DESC LIMIT 1",
             (f"{grp}/{devid}", int(time.time()) - 86400)) if s["role"] == "admin" else None
    up = None
    if s["role"] == "admin":
        cat = fwmod.catalog().get((d["model"] or "").lower())
        ok, why, _, ver = fwmod.upgrade_plan(d, cat, ex.get("persist"))
        up = {"ok": ok, "why": why, "version": ver}
    return render(request, "device.html", s=s, d=with_fw([d])[0], clients=clients, hist=hist, fwinfo=fw_info(d), pw=pw,
                  msg=request.query_params.get("m", ""), ex=ex, up=up, rej=rej,
                  st=speedtest.last_for(grp, devid), st_wait=speedtest.too_soon(grp, devid))


def extra_of(d):
    try:
        return json.loads(d["extra"]) if d["extra"] else {}
    except Exception:
        return {}


UPLINK = {"wan": "Ethernet 1", "secondwan": "Ethernet 2", "wan2": "Ethernet 2", "wwan": "Repetidor (WiFi)",
          "tethering": "Tethering (USB)"}


def uplink_name(e):
    u = (e.get("uplink") or "")
    if u.startswith("modem") or u.startswith("wwan_") or u in ("cellular", "4g", "5g"):
        return "Celular"
    return UPLINK.get(u, u or None)


def fw_info(d):
    m = (d["model"] or "").lower()
    cat = fwmod.catalog().get(m)
    return {"min": fwmod.SECURITY_MIN.get(m), "cat": cat,
            "notes": f"https://dl.gl-inet.com/router/{m}/stable" if m else None}


@app.get("/d/{grp}/{devid}/term", response_class=HTMLResponse)
def term_page(request: Request, grp: str, devid: str):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d:
        return Response("No encontrado", status_code=404)
    return render(request, "term.html", s=s, d=d, has_pw=bool(d["pw_enc"]) and vault.enabled())


@app.websocket("/d/{grp}/{devid}/term/ws")
async def term_ws(ws: WebSocket, grp: str, devid: str):
    s = sec.load_session(ws.cookies.get(sec.COOKIE, ""))
    origin = ws.headers.get("origin", "")
    host = ws.headers.get("host", "")
    ok = (s and s["mfa_ok"] and not s["disabled"] and s["role"] == "admin" and not needs_mfa_setup(s)
          and origin.split("://", 1)[-1] == host and device_for(s, grp, devid))
    dev = q1("SELECT revoked FROM devices WHERE grp=? AND devid=?", (grp, devid))
    if not ok or not dev or dev["revoked"]:
        await ws.close(code=4403)
        return
    await ws.accept()
    ip = client_ip(ws)
    t0 = time.time()
    audit(s["username"], "consola_abierta", f"{grp}/{devid}", "", ip)
    code, reason = 1000, ""
    try:
        code, reason = await remote.term_bridge(ws, api, grp, devid)
    except Exception as e:
        log.warning("consola %s/%s: %s", grp, devid, e)
        code, reason = 4500, "error"
    finally:
        audit(s["username"], "consola_cerrada", f"{grp}/{devid}", f"{int(time.time() - t0)} s", ip)
        try:
            await ws.close(code=code if 1000 <= code < 5000 else 1000, reason=reason[:100])
        except Exception:
            pass


@app.websocket("/{path:path}")
async def gui_ws(ws: WebSocket, path: str):
    """WebSockets del subdominio de la GUI (el panel de GL los usa para el estado en vivo). Mismas reglas que el resto
    de la GUI: sesión de GUI válida, origen del propio subdominio, usuario admin o Soporte activo y equipo no revocado."""
    host = (ws.headers.get("host") or "").split(":")[0]
    if not remote.GUI_HOST or host != remote.GUI_HOST.split(":")[0]:
        await ws.close(code=4404)
        return
    ses = remote.gui_session(ws.cookies.get(sec.GUI_COOKIE))
    origin_ok = ws.headers.get("origin", "") == f"{remote.GUI_SCHEME}://{remote.GUI_HOST}"
    if not (ses and origin_ok and gui_allowed(ses["user"], ses["grp"], ses["devid"])):
        await ws.close(code=4403)
        return
    try:
        await remote.gui_ws_bridge(ws, ses, "/" + path, ws.url.query)
    except Exception as e:
        log.info("gui ws %s/%s /%s: %s", ses["grp"], ses["devid"], path, type(e).__name__)
        try:
            await ws.close(code=1011)
        except Exception:
            pass


@app.post("/d/{grp}/{devid}/gui")
async def gui_open(request: Request, grp: str, devid: str, csrf: str = Form("")):
    s, r = guard(request)
    if r:
        return r
    if not can_gui(s):
        return Response("Prohibido", status_code=403)
    d = device_for(s, grp, devid)
    if not d or d["revoked"] or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    if not remote.GUI_HOST:
        return Response("La GUI web no está configurada (TRC_GUI_HOST).", status_code=503)
    try:
        proto, dest = await remote.detect_web(api, grp, devid)
        rsid = await remote.open_gui(api, grp, devid, dest, proto)
    except Exception as e:
        log.warning("gui %s/%s: %s", grp, devid, e)
        return gui_page("No se pudo abrir la web del router (¿está online?).<br><br>"
                        "Could not open the router's web interface (is it online?).", 502)
    tok = remote.new_pass(s["user_id"], s["username"], grp, devid, rsid, dest)
    asyncio.create_task(remote.prewarm({"grp": grp, "devid": devid, "rtty_sid": rsid, "dest": dest}))
    audit(s["username"], "gui_abierta", f"{grp}/{devid}", f"{proto}://{dest}", client_ip(request))
    return redirect(f"{remote.GUI_SCHEME}://{remote.GUI_HOST}/__trc/open?t={tok}")


@app.post("/d/{grp}/{devid}/cmd", response_class=HTMLResponse)
async def device_cmd(request: Request, grp: str, devid: str, cmd: str = Form(""), bg: int = Form(0),
                     csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf) or not cmd.strip():
        return Response("Solicitud inválida", status_code=400)
    audit(s["username"], "comando" + ("_2doplano" if bg else ""), f"{grp}/{devid}", cmd, client_ip(request))
    try:
        code, out, err = await api.cmd(grp, devid, background(cmd) if bg else cmd, wait=30)
        result = {"code": code, "out": out, "err": err}
    except Exception as e:
        result = {"code": None, "out": "", "err": str(e)}
    audit(s["username"], "comando_resultado", f"{grp}/{devid}", f"code={result['code']}", client_ip(request))
    clients = q("SELECT * FROM clients ORDER BY name")
    hist = q("SELECT * FROM audit WHERE target=? ORDER BY id DESC LIMIT 15", (f"{grp}/{devid}",))
    d2 = device_for(s, grp, devid)
    return render(request, "device.html", s=s, d=with_fw([d2])[0], fwinfo=fw_info(d2), clients=clients, hist=hist,
                  result=result, last_cmd=cmd)


@app.post("/d/{grp}/{devid}/refresh")
async def device_refresh(request: Request, grp: str, devid: str, csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    if not device_for(s, grp, devid) or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    try:
        await inventory(api, grp, devid)
    except Exception as e:
        log.warning("refresh %s/%s: %s", grp, devid, e)
    return redirect(f"/d/{grp}/{devid}")


@app.post("/d/{grp}/{devid}/edit")
def device_edit(request: Request, grp: str, devid: str, label: str = Form(""), client_id: int = Form(0),
                revoked: int = Form(0), csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    if not device_for(s, grp, devid) or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    x("UPDATE devices SET label=?, client_id=?, revoked=? WHERE grp=? AND devid=?",
      (label.strip()[:80] or None, client_id or None, 1 if revoked else 0, grp, devid))
    audit(s["username"], "equipo_editado", f"{grp}/{devid}", f"label={label} client={client_id} revoked={revoked}",
          client_ip(request))
    return redirect(f"/d/{grp}/{devid}")


@app.post("/d/{grp}/{devid}/name")
def device_rename(request: Request, grp: str, devid: str, label: str = Form(""), csrf: str = Form("")):
    """Nombre visible del equipo. Lo pueden cambiar también los usuarios cliente (solo en sus propios equipos)."""
    s, r = guard(request)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    new = " ".join(label.split())[:80] or None          # sin saltos de línea ni espacios de más
    if new != d["label"]:
        x("UPDATE devices SET label=? WHERE grp=? AND devid=?", (new, grp, devid))
        audit(s["username"], "equipo_renombrado", f"{grp}/{devid}", f"{d['label'] or '—'} → {new or '—'}", client_ip(request))
    return redirect(f"/d/{grp}/{devid}")


@app.post("/d/{grp}/{devid}/speedtest")
async def device_speedtest(request: Request, grp: str, devid: str, csrf: str = Form("")):
    """Test de velocidad corrido desde el router (bajada, subida, latencia). Disponible también para clientes."""
    s, r = guard(request)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    if not d["online"]:
        return redirect(f"/d/{grp}/{devid}?m=st_offline#speed")
    if speedtest.too_soon(grp, devid):
        return redirect(f"/d/{grp}/{devid}?m=st_espera#speed")
    res = await speedtest.run(api, grp, devid, s["username"], uplink_name(extra_of(d)))
    mb = lambda v: f"{v / 1e6:.1f}" if v else "—"
    audit(s["username"], "speedtest", f"{grp}/{devid}",
          res.get("error") or f"↓ {mb(res['dl'])} Mbps · ↑ {mb(res['ul'])} Mbps · {res.get('ping') or '—'} ms · {res.get('isp') or ''}",
          client_ip(request))
    return redirect(f"/d/{grp}/{devid}#speed")


@app.post("/d/{grp}/{devid}/rebind")
def device_rebind(request: Request, grp: str, devid: str, csrf: str = Form("")):
    """Libera el token atado al equipo: en su próxima conexión queda atado al token de alta ACTUAL de su cliente
    (para reinstalaciones con un comando nuevo). Sigue exigiendo un token válido."""
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    x("UPDATE devices SET token_hash=NULL WHERE grp=? AND devid=?", (grp, devid))
    _last_reject.pop(f"{grp}/{devid}", None)
    audit(s["username"], "equipo_revinculado", f"{grp}/{devid}", "token liberado: se ata al token de alta actual", client_ip(request))
    return redirect(f"/d/{grp}/{devid}?m=revinculado")


# ---------------- mantenimiento: reparar agente y actualizar firmware ----------------
def repair_cmd():
    base = PUBLIC_URL
    return (f"wget -qO /tmp/tr-install.sh {base}/install.sh 2>/dev/null || curl -fsSL -o /tmp/tr-install.sh {base}/install.sh; "
            "sh /tmp/tr-install.sh --repair")


def _later_reinventory(targets, delay=45):
    async def go():
        await asyncio.sleep(delay)
        for g, dv in targets:
            x("UPDATE devices SET inv_at=NULL WHERE grp=? AND devid=?", (g, dv))
    asyncio.create_task(go())


@app.post("/d/{grp}/{devid}/repair")
async def device_repair(request: Request, grp: str, devid: str, csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or d["revoked"] or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    cmd = repair_cmd()
    audit(s["username"], "agente_reparado", f"{grp}/{devid}", "install.sh --repair", client_ip(request))
    try:
        code, out, err = await api.cmd(grp, devid, cmd, wait=60)
        await inventory(api, grp, devid)
    except Exception as e:
        code, out, err = None, "", str(e)
    s2 = sec.load_session(request.cookies.get(sec.COOKIE, ""))
    return render(request, "device_result.html", s=s2 or s, d=d, title=_tr(request, s, "Reparar agente"),
                  result={"code": code, "out": out, "err": err})


@app.post("/d/{grp}/{devid}/upgrade")
async def device_upgrade(request: Request, grp: str, devid: str, csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    cat = fwmod.catalog().get((d["model"] or "").lower())
    ok, why, cmd, ver = fwmod.upgrade_plan(d, cat, extra_of(d).get("persist"))
    if not ok:
        return redirect(f"/d/{grp}/{devid}?m=up_{why}")
    pre, run = cmd
    jid = jobsmod.create_job(s["username"], pre + background(run), f"actualizar firmware a {ver}", [(grp, devid)])
    audit(s["username"], "firmware_actualizacion", f"{grp}/{devid}", f"{d['fw']} -> {ver} (trabajo {jid})", client_ip(request))
    jobsmod.launch(api, jid)
    _later_reinventory([(grp, devid)], 600)
    return redirect(f"/jobs/{jid}")


@app.post("/batch/action")
async def batch_action(request: Request):
    """Acciones de mantenimiento sobre varios equipos: reparar agente o actualizar firmware (un trabajo por modelo)."""
    s, r = guard(request, admin=True)
    if r:
        return r
    form = await request.form()
    if not csrf_ok(s, form.get("csrf", "")):
        return Response("CSRF", status_code=400)
    action = form.get("action")
    scope = form.get("scope", "selected")
    if scope == "client":
        rows = q("SELECT * FROM devices WHERE client_id=? AND revoked=0", (int(form.get("client_id") or 0),))
    elif scope == "all":
        rows = q("SELECT * FROM devices WHERE online=1 AND revoked=0")
    else:
        rows = []
        for t in form.getlist("t"):
            if "/" in t:
                g, dv = t.split("/", 1)
                row = q1("SELECT * FROM devices WHERE grp=? AND devid=? AND revoked=0", (g, dv))
                if row:
                    rows.append(row)
    if not rows:
        return Response("No hay equipos para ese alcance.", status_code=400)
    jobs_made, skipped = [], []
    if action == "repair":
        targets = [(d["grp"], d["devid"]) for d in rows if d["online"]]
        skipped = [(d, "offline") for d in rows if not d["online"]]
        if targets:
            jid = jobsmod.create_job(s["username"], repair_cmd(), f"reparar agente · {len(targets)} equipos", targets)
            audit(s["username"], "agente_reparado", f"trabajo {jid}", f"{len(targets)} equipos", client_ip(request))
            jobsmod.launch(api, jid); jobs_made.append((jid, _tr(request, s, "Reparar agente"), len(targets)))
            _later_reinventory(targets, 60)
    elif action == "upgrade":
        cat = fwmod.catalog(); groups = {}
        for d in rows:
            m = (d["model"] or "").lower()
            ok, why, cmd, ver = fwmod.upgrade_plan(d, cat.get(m), extra_of(d).get("persist"))
            if ok:
                groups.setdefault((m, ver), {"cmd": cmd, "t": []})["t"].append((d["grp"], d["devid"]))
            else:
                skipped.append((d, why))
        for (m, ver), g in groups.items():
            pre, run = g["cmd"]
            jid = jobsmod.create_job(s["username"], pre + background(run), f"actualizar {m.upper()} a {ver} · {len(g['t'])} equipos", g["t"])
            audit(s["username"], "firmware_actualizacion", f"trabajo {jid}", f"{m} -> {ver}: {len(g['t'])} equipos", client_ip(request))
            jobsmod.launch(api, jid); jobs_made.append((jid, f"{m.upper()} → {ver}", len(g["t"])))
            _later_reinventory(g["t"], 600)
    else:
        return Response("Acción inválida", status_code=400)
    return render(request, "batch_result.html", s=s, jobs=jobs_made, skipped=skipped, action=action)


def _tr(request, s, text):
    return i18n.translate(text, lang_of(request, s))


# ---------------- contraseña de cada router (cifrada, solo admins, auditada) ----------------
@app.post("/d/{grp}/{devid}/pw")
def device_pw_save(request: Request, grp: str, devid: str, csrf: str = Form(""), password: str = Form(""),
                   action: str = Form("save")):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    if not vault.enabled():
        return Response("Falta TRC_SECRET_KEY en el servidor.", status_code=503)
    if action == "clear":
        x("UPDATE devices SET pw_enc=NULL, pw_set_at=?, pw_set_by=? WHERE grp=? AND devid=?",
          (int(time.time()), s["username"], grp, devid))
        audit(s["username"], "password_router_borrada", f"{grp}/{devid}", "", client_ip(request))
        return redirect(f"/d/{grp}/{devid}?m=pw_borrada")
    if not password or len(password) > 128 or any(ord(c) < 32 for c in password):
        return redirect(f"/d/{grp}/{devid}?m=pw_invalida")
    x("UPDATE devices SET pw_enc=?, pw_set_at=?, pw_set_by=? WHERE grp=? AND devid=?",
      (vault.seal(password, f"{grp}/{devid}"), int(time.time()), s["username"], grp, devid))
    audit(s["username"], "password_router_guardada", f"{grp}/{devid}", "", client_ip(request))
    return redirect(f"/d/{grp}/{devid}?m=pw_guardada")


@app.post("/d/{grp}/{devid}/pw/reveal")
def device_pw_reveal(request: Request, grp: str, devid: str, csrf: str = Form(""), purpose: str = Form("ver")):
    """Devuelve la contraseña en el momento (nunca va en el HTML de la página). Cada uso queda en la auditoría.
    El perfil Soporte solo puede copiarla (no verla ni cambiarla)."""
    s, r = guard(request)
    if r:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not (s["role"] == "admin" or (is_support(s) and purpose == "copiar")):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return JSONResponse({"error": "invalid"}, status_code=400)
    if not d["pw_enc"]:
        return JSONResponse({"error": "empty"}, status_code=404)
    try:
        pw = vault.unseal(d["pw_enc"], f"{grp}/{devid}")
    except Exception as e:
        log.warning("no se pudo descifrar la contraseña de %s/%s: %s", grp, devid, type(e).__name__)
        return JSONResponse({"error": "decrypt"}, status_code=500)
    action = "password_router_copiada" if purpose == "copiar" else "password_router_vista"
    audit(s["username"], action, f"{grp}/{devid}", "", client_ip(request))
    return JSONResponse({"pw": pw}, headers={"Cache-Control": "no-store"})



# ---------------- comandos en lote ----------------
@app.post("/batch")
async def batch_create(request: Request):
    s, r = guard(request, admin=True)
    if r:
        return r
    form = await request.form()
    if not csrf_ok(s, form.get("csrf", "")):
        return Response("CSRF", status_code=400)
    cmd = (form.get("cmd") or "").strip()
    bg = form.get("bg") == "1"
    scope = form.get("scope", "selected")
    if not cmd:
        return redirect("/")
    if scope == "client":
        cid = int(form.get("client_id") or 0)
        c = q1("SELECT * FROM clients WHERE id=?", (cid,))
        if not c:
            return Response("Cliente inválido", status_code=400)
        targets = [(d["grp"], d["devid"]) for d in q("SELECT grp, devid FROM devices WHERE client_id=? AND revoked=0", (cid,))]
        label = f"cliente: {c['name']}"
    elif scope == "all":
        targets = [(d["grp"], d["devid"]) for d in q("SELECT grp, devid FROM devices WHERE online=1 AND revoked=0")]
        label = "toda la flota online"
    else:
        targets = []
        for t in form.getlist("t"):
            if "/" in t:
                g, dv = t.split("/", 1)
                if q1("SELECT 1 FROM devices WHERE grp=? AND devid=?", (g, dv)):
                    targets.append((g, dv))
        label = f"{len(targets)} seleccionados"
    if not targets:
        return Response("No hay equipos para ese alcance.", status_code=400)
    if bg:
        label += " · 2do plano"
    jid = jobsmod.create_job(s["username"], background(cmd) if bg else cmd, label, targets)
    audit(s["username"], "comando_lote", f"trabajo {jid}", f"[{label}] {cmd}", client_ip(request))
    jobsmod.launch(api, jid)
    return redirect(f"/jobs/{jid}")


@app.get("/jobs", response_class=HTMLResponse)
def jobs_page(request: Request):
    s, r = guard(request, admin=True)
    if r:
        return r
    rows = q("SELECT * FROM jobs ORDER BY id DESC LIMIT 100")
    sums = {j["id"]: jobsmod.summary(j["id"]) for j in rows}
    return render(request, "jobs.html", s=s, rows=rows, sums=sums)


@app.get("/jobs/{jid}", response_class=HTMLResponse)
def job_page(request: Request, jid: int):
    s, r = guard(request, admin=True)
    if r:
        return r
    j = q1("SELECT * FROM jobs WHERE id=?", (jid,))
    if not j:
        return Response("No encontrado", status_code=404)
    return render(request, "job.html", s=s, j=j)


@app.get("/api/jobs/{jid}")
def job_api(request: Request, jid: int):
    s, r = guard(request, admin=True)
    if r:
        return JSONResponse({"error": "auth"}, status_code=401)
    j = q1("SELECT * FROM jobs WHERE id=?", (jid,))
    if not j:
        return JSONResponse({"error": "not found"}, status_code=404)
    res = q("SELECT r.*, COALESCE(d.label, d.hostname, r.devid) AS name, c.name AS client FROM job_results r "
            "LEFT JOIN devices d ON d.grp=r.grp AND d.devid=r.devid LEFT JOIN clients c ON c.id=d.client_id "
            "WHERE r.job_id=? ORDER BY c.name, name", (jid,))
    return {"status": j["status"], "summary": jobsmod.summary(jid),
            "results": [dict(x_) for x_ in res]}

# ---------------- clientes ----------------
@app.get("/clients", response_class=HTMLResponse)
def clients_page(request: Request):
    s, r = guard(request, admin=True)
    if r:
        return r
    rows = q("SELECT c.*, (SELECT COUNT(*) FROM devices d WHERE d.client_id=c.id) AS n, "
             "(SELECT COUNT(*) FROM devices d WHERE d.client_id=c.id AND d.online=1) AS on_ FROM clients c ORDER BY name")
    return render(request, "clients.html", s=s, rows=rows)


def enroll_info(slug, token):
    return {"slug": slug, "token": token, "host": PUBLIC_DEV_HOST, "port": PUBLIC_DEV_PORT, "url": PUBLIC_URL}


DIST_DIR = os.path.join(BASE, "dist")
DIST_RE = re.compile(r"^rtty-go-[0-9.]+-(arm64|arm)$")


@app.get("/dist/{name}")
def dist(name: str):
    """Binarios del agente (los mismos de la release oficial, descomprimidos). El instalador verifica su SHA-256."""
    path = os.path.join(DIST_DIR, name)
    if not DIST_RE.match(name) or not os.path.isfile(path):
        return Response(status_code=404)
    return Response(open(path, "rb").read(), media_type="application/octet-stream")


@app.get("/install.sh")
def install_script():
    """Instalador público del agente (no contiene secretos: el token se pasa como argumento)."""
    path = os.path.join(BASE, "install.sh")
    return Response(open(path, "rb").read(), media_type="text/x-shellscript")


@app.post("/clients", response_class=HTMLResponse)
def clients_create(request: Request, name: str = Form(""), slug: str = Form(""), csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    if not csrf_ok(s, csrf):
        return Response("CSRF", status_code=400)
    slug = slug.strip().lower()
    err = "" if SLUG_RE.match(slug) else "El identificador va en minúsculas, números y guiones (2 a 16 caracteres)."
    err = err or ("Ya existe un cliente con ese identificador." if q1("SELECT 1 FROM clients WHERE slug=?", (slug,)) else "")
    if err or not name.strip():
        return render(request, "clients.html", s=s, rows=q("SELECT c.*, 0 AS n, 0 AS on_ FROM clients c ORDER BY name"),
                      error=err or "Falta el nombre.")
    tok = sec.new_token(24)
    cid = x("INSERT INTO clients (name, slug, enroll_hash, created_at) VALUES (?,?,?,?)",
            (name.strip()[:80], slug, sec.token_hash(tok), int(time.time())))
    x("UPDATE devices SET client_id=? WHERE grp=? AND client_id IS NULL", (cid, slug))
    audit(s["username"], "cliente_creado", slug, name, client_ip(request))
    return render(request, "enroll.html", s=s, name=name, e=enroll_info(slug, tok))


@app.post("/clients/{cid}/rotate", response_class=HTMLResponse)
def clients_rotate(request: Request, cid: int, csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    c = q1("SELECT * FROM clients WHERE id=?", (cid,))
    if not c or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    tok = sec.new_token(24)
    x("UPDATE clients SET enroll_hash=? WHERE id=?", (sec.token_hash(tok), cid))
    audit(s["username"], "token_rotado", c["slug"], "", client_ip(request))
    return render(request, "enroll.html", s=s, name=c["name"], e=enroll_info(c["slug"], tok), rotated=True)


# ---------------- usuarios ----------------
@app.get("/users", response_class=HTMLResponse)
def users_page(request: Request):
    s, r = guard(request, admin=True)
    if r:
        return r
    rows = q("SELECT u.*, (SELECT GROUP_CONCAT(c.name, ' · ') FROM user_clients uc JOIN clients c ON c.id=uc.client_id "
             "WHERE uc.user_id=u.id) AS client, (SELECT COUNT(*) FROM user_clients uc WHERE uc.user_id=u.id) AS nclients "
             "FROM users u ORDER BY role, username")
    return render(request, "users.html", s=s, rows=rows, clients=q("SELECT * FROM clients ORDER BY name"))


def users_rows():
    return q("SELECT u.*, (SELECT GROUP_CONCAT(c.name, ' · ') FROM user_clients uc JOIN clients c ON c.id=uc.client_id "
             "WHERE uc.user_id=u.id) AS client, (SELECT COUNT(*) FROM user_clients uc WHERE uc.user_id=u.id) AS nclients "
             "FROM users u ORDER BY role, username")


def valid_client_ids(raw):
    ids = set()
    for v in raw:
        try:
            ids.add(int(v))
        except (TypeError, ValueError):
            pass
    if not ids:
        return []
    marks = ",".join("?" * len(ids))
    return [r["id"] for r in q(f"SELECT id FROM clients WHERE id IN ({marks})", list(ids))]


def set_user_clients(uid, ids):
    x("DELETE FROM user_clients WHERE user_id=?", (uid,))
    for cid in ids:
        x("INSERT OR IGNORE INTO user_clients (user_id, client_id) VALUES (?,?)", (uid, cid))
    x("UPDATE users SET client_id=? WHERE id=?", (ids[0] if ids else None, uid))   # compatibilidad


@app.post("/users", response_class=HTMLResponse)
async def users_create(request: Request):
    s, r = guard(request, admin=True)
    if r:
        return r
    form = await request.form()
    if not csrf_ok(s, form.get("csrf", "")):
        return Response("CSRF", status_code=400)
    username = (form.get("username") or "").strip()
    role = form.get("role", "client")
    support = role == "support"
    role = "client" if support else role
    ids = valid_client_ids(form.getlist("client_ids"))
    err = "" if USER_RE.match(username) else "Usuario inválido (3-64 caracteres: letras, números . _ @ -)."
    err = err or ("Ese usuario ya existe." if q1("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (username,)) else "")
    err = err or ("Elegí al menos un cliente." if role == "client" and not ids else "")
    if role not in ("admin", "client"):
        err = "Rol inválido."
    if err:
        return render(request, "users.html", s=s, error=err, clients=q("SELECT * FROM clients ORDER BY name"), rows=users_rows())
    pw = sec.new_token(12)
    # Soporte entra a la GUI de los routers: MFA obligatorio, como los admins
    uid = x("INSERT INTO users (username, pw_hash, role, mfa_required, created_at, support) VALUES (?,?,?,?,?,?)",
            (username, sec.hash_pw(pw), role, 1 if (role == "admin" or support or form.get("mfa_required")) else 0,
             int(time.time()), 1 if support else 0))
    if role == "client":
        set_user_clients(uid, ids)
    audit(s["username"], "usuario_creado", username, f"{'support' if support else role} · clients={len(ids)}", client_ip(request))
    return render(request, "user_created.html", s=s, username=username, pw=pw)


@app.get("/users/{uid}/clients", response_class=HTMLResponse)
def user_clients_form(request: Request, uid: int):
    s, r = guard(request, admin=True)
    if r:
        return r
    u = q1("SELECT * FROM users WHERE id=?", (uid,))
    if not u or u["role"] != "client":
        return Response("No encontrado", status_code=404)
    mine = {r["client_id"] for r in q("SELECT client_id FROM user_clients WHERE user_id=?", (uid,))}
    return render(request, "user_clients.html", s=s, u=u, clients=q("SELECT * FROM clients ORDER BY name"), mine=mine)


@app.post("/users/{uid}/clients")
async def user_clients_save(request: Request, uid: int):
    s, r = guard(request, admin=True)
    if r:
        return r
    form = await request.form()
    u = q1("SELECT * FROM users WHERE id=?", (uid,))
    if not u or u["role"] != "client" or not csrf_ok(s, form.get("csrf", "")):
        return Response("Solicitud inválida", status_code=400)
    ids = valid_client_ids(form.getlist("client_ids"))
    if not ids:
        mine = {r["client_id"] for r in q("SELECT client_id FROM user_clients WHERE user_id=?", (uid,))}
        return render(request, "user_clients.html", s=s, u=u, clients=q("SELECT * FROM clients ORDER BY name"),
                      mine=mine, error="Elegí al menos un cliente.")
    set_user_clients(uid, ids)
    sec.drop_user_sessions(uid)   # que vuelva a entrar con los permisos nuevos
    names = [r["name"] for r in q(f"SELECT name FROM clients WHERE id IN ({','.join('?'*len(ids))})", ids)]
    audit(s["username"], "usuario_clientes", u["username"], ", ".join(names)[:1500], client_ip(request))
    return redirect("/users")


@app.post("/users/{uid}/action", response_class=HTMLResponse)
def users_action(request: Request, uid: int, action: str = Form(""), csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    u = q1("SELECT * FROM users WHERE id=?", (uid,))
    if not u or not csrf_ok(s, csrf) or u["id"] == s["user_id"]:
        return Response("Solicitud inválida", status_code=400)
    if action == "toggle":
        x("UPDATE users SET disabled=? WHERE id=?", (0 if u["disabled"] else 1, uid))
        sec.drop_user_sessions(uid)
    elif action == "reset_mfa":
        x("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", (uid,))
        sec.drop_user_sessions(uid)
    elif action == "support" and u["role"] == "client":
        on = 0 if u["support"] else 1
        x("UPDATE users SET support=?, mfa_required=CASE WHEN ?=1 THEN 1 ELSE mfa_required END WHERE id=?", (on, on, uid))
        sec.drop_user_sessions(uid)
        remote.drop_gui_sessions_for(uid)
        audit(s["username"], "usuario_soporte", u["username"], "activado" if on else "quitado", client_ip(request))
        return redirect("/users")
    elif action == "reset_pw":
        pw = sec.new_token(12)
        x("UPDATE users SET pw_hash=? WHERE id=?", (sec.hash_pw(pw), uid))
        sec.drop_user_sessions(uid)
        audit(s["username"], "usuario_reset_pw", u["username"], "", client_ip(request))
        return render(request, "user_created.html", s=s, username=u["username"], pw=pw, reset=True)
    else:
        return Response("Acción inválida", status_code=400)
    audit(s["username"], f"usuario_{action}", u["username"], "", client_ip(request))
    return redirect("/users")


@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request):
    s, r = guard(request, admin=True)
    if r:
        return r
    return render(request, "audit.html", s=s, rows=q("SELECT * FROM audit ORDER BY id DESC LIMIT 300"))


# ---------------- hooks de rttys (red interna) ----------------
def hook_key_ok(request: Request):
    return HOOK_KEY and hmac.compare_digest(request.query_params.get("k", ""), HOOK_KEY)


_last_reject = {}


@app.post("/hooks/device")
async def hook_device(request: Request):
    """rttys pregunta si acepta un equipo.
    - Equipo ya dado de alta: debe presentar el MISMO token con el que se registró (queda atado a él).
      Rotar el token del cliente no lo afecta; para bloquearlo se usa Revocar.
    - Equipo nuevo: debe presentar el token de alta ACTUAL de su cliente; ahí queda atado."""
    if not hook_key_ok(request):
        return Response(status_code=403)
    try:
        body = await request.json()
    except Exception:
        return Response(status_code=400)
    grp, devid, tok = body.get("group", ""), body.get("devid", ""), body.get("token", "")
    th = sec.token_hash(tok) if tok else ""
    c = q1("SELECT * FROM clients WHERE slug=?", (grp,))
    d = q1("SELECT revoked, token_hash FROM devices WHERE grp=? AND devid=?", (grp, devid))
    reason = ""
    if not c or not tok:
        reason = "cliente inexistente o sin token"
    elif d and d["revoked"]:
        reason = "equipo revocado"
    elif d and d["token_hash"]:
        if not hmac.compare_digest(d["token_hash"], th):
            reason = "token distinto al de su alta"
    elif not (c["enroll_hash"] and hmac.compare_digest(c["enroll_hash"], th)):
        reason = "token de alta inválido o rotado"
    if reason:
        key, now = f"{grp}/{devid}", time.time()
        if now - _last_reject.get(key, 0) > 600:      # una entrada por equipo cada 10 min
            _last_reject[key] = now
            audit("rttys", "equipo_rechazado", key, reason)
        return Response(status_code=403)
    now = int(time.time())
    if d is None:
        x("INSERT INTO devices (grp, devid, client_id, token_hash, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
          (grp, devid, c["id"], th, now, now))
        audit("rttys", "equipo_alta", f"{grp}/{devid}", f"cliente {c['name']}")
    elif not d["token_hash"]:
        x("UPDATE devices SET token_hash=? WHERE grp=? AND devid=?", (th, grp, devid))
    return Response(status_code=200)


@app.get("/hooks/user")
def hook_user(request: Request):
    """rttys pregunta si permite una llamada a su API: solo si la hace el portal."""
    if not hook_key_ok(request):
        return Response(status_code=403)
    key = request.headers.get("x-portal-key", "")
    if PORTAL_KEY and hmac.compare_digest(key, PORTAL_KEY):
        return Response(status_code=200)
    audit("rttys", "api_rechazada", request.headers.get("x-rttys-device-id", ""),
          request.headers.get("x-original-url", ""))
    return Response(status_code=403)


@app.get("/lang/{code}")
def set_lang(request: Request, code: str, next: str = "/"):
    if code not in i18n.LANGS:
        code = i18n.DEFAULT
    if (not next.startswith("/") or next.startswith("//") or "\\" in next
            or any(ord(ch) < 32 for ch in next) or len(next) > 200):
        next = "/"
    s = session_of(request)
    if s:
        x("UPDATE users SET lang=? WHERE id=?", (code, s["user_id"]))
    resp = redirect(next)
    resp.set_cookie(sec.LANG_COOKIE, code, max_age=365 * 86400, httponly=True, secure=SECURE_COOKIES, samesite="lax", path="/")
    return resp


@app.get("/myip")
def myip(request: Request):
    """La IP pública de quien consulta (la usan los routers en el inventario). Sin datos sensibles."""
    return Response(client_ip(request), media_type="text/plain")


@app.get("/healthz")
def healthz():
    return {"ok": True}
