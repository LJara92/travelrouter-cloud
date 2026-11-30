"""TravelRouter Cloud — portal de administración de la flota de routers (delante de rttys 5.x)."""
import asyncio
import hmac
import ipaddress
import json
import logging
import os
import re
import shlex
import threading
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
from . import alerts
from . import opnsense as opnmod
from . import topology as topomod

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
PUBLIC_URL = os.environ.get("TRC_PUBLIC_URL", "").rstrip("/")
TRUSTED_PROXIES = [ipaddress.ip_network(n) for n in os.environ.get("TRC_TRUSTED_PROXIES", "127.0.0.1/32,172.16.0.0/12").split(",") if n]
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,15}$")   # rtty-go admite grupos de hasta 16 caracteres
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{3,64}$")

api = Rttys()


@asynccontextmanager
async def lifespan(app):
    bootstrap_admin()
    n = sec.migrate_totp_secrets()
    if n:
        log.warning("MFA: %d semilla(s) TOTP cifradas en la base", n)
    task = asyncio.create_task(poller(api))
    fwtask = asyncio.create_task(fwmod.refresher())
    altask = asyncio.create_task(alerts.watcher())
    yield
    task.cancel(); fwtask.cancel(); altask.cancel()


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
# WhatsApp de soporte (solo dígitos, con código de país). Vacío = sin botones de asistencia ni planes.
tpl.env.globals["support_wa"] = re.sub(r"\D", "", os.environ.get("TRC_SUPPORT_WHATSAPP", ""))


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
            # X-Forwarded-For se lee de DERECHA a IZQUIERDA salteando los proxies de confianza (Traefik,
            # Cloudflare): la primera IP que no es de confianza es el cliente. La de más a la izquierda la
            # puede inventar cualquiera (Cloudflare conserva el XFF que manda el cliente y le agrega la real).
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
    """MFA obligatorio para todos los usuarios (admins, soporte y solo lectura)."""
    return not s["totp_enabled"]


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
    dev = q1("SELECT revoked, client_id, kind FROM devices WHERE grp=? AND devid=?", (grp, devid))
    if not u or u["disabled"] or not dev or dev["revoked"] or dev["kind"] == "opnsense":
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
    # el usuario ve el alias que le puso a cada cliente (si tiene); real_name es el nombre del admin
    return q("SELECT c.*, COALESCE(NULLIF(uc.alias, ''), c.name) AS name, c.name AS real_name, uc.alias AS alias "
             "FROM clients c JOIN user_clients uc ON uc.client_id=c.id WHERE uc.user_id=? "
             "ORDER BY COALESCE(NULLIF(uc.alias, ''), c.name) COLLATE NOCASE", (s["user_id"],))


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
    return q("SELECT d.*, COALESCE(NULLIF(uc.alias, ''), c.name) AS client FROM devices d LEFT JOIN clients c ON c.id=d.client_id "
             "LEFT JOIN user_clients uc ON uc.client_id=d.client_id AND uc.user_id=? "
             f"WHERE d.client_id IN ({marks}) AND d.revoked=0 ORDER BY d.online DESC, client, d.devid", [s["user_id"], *ids])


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
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request):
    return render(request, "register.html", f={})


@app.post("/register", response_class=HTMLResponse)
def register(request: Request, username: str = Form(""), email: str = Form(""), password: str = Form(""),
             password2: str = Form(""), website: str = Form("")):
    """Registro abierto: siempre crea un usuario de SOLO LECTURA sin clientes asignados. Un admin después le asigna
    los equipos (clientes) y, si corresponde, el perfil Soporte. MFA obligatorio en el primer ingreso."""
    ip = client_ip(request)
    username, email = username.strip().lower(), email.strip().lower()
    f = {"username": username, "email": email}
    if website:                                   # campo trampa (los bots lo completan)
        return render(request, "register.html", f=f, error="No se pudo crear la cuenta.")
    if sec.rate_limited(f"reg:{ip}", limit=3, window=3600):
        return render(request, "register.html", f=f, error="Demasiados registros desde esta conexión. Probá más tarde.")
    err = ("Usuario inválido: 3 a 32 caracteres, minúsculas, números, punto, guion o guion bajo."
           if not USERNAME_RE.match(username) else "")
    err = err or ("Ingresá un mail válido." if not EMAIL_RE.match(email) else "")
    err = err or ("Las contraseñas no coinciden." if password != password2 else sec.pw_problems(password))
    err = err or ("Ese usuario ya existe." if q1("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (username,)) else "")
    if err:
        return render(request, "register.html", f=f, error=err)
    sec.note_failure(f"reg:{ip}")                 # cuenta registros por IP (no es un fallo)
    x("INSERT INTO users (username, pw_hash, role, mfa_required, created_at, support, email, alert_servers, pending) "
      "VALUES (?,?,?,?,?,?,?,?,1)", (username, sec.hash_pw(password), "client", 1, int(time.time()), 0, email, 0))
    audit(username, "usuario_registrado", username, f"pendiente de aprobación · {email}", ip)
    admins = [r["email"] for r in q("SELECT email FROM users WHERE role='admin' AND disabled=0 AND email IS NOT NULL AND email<>''")]
    mail_later(admins, f"Nuevo registro en TravelRouter Cloud: {username}",
               f"Se registró un usuario nuevo y espera tu aprobación.\n\nUsuario: {username}\nMail: {email}\nIP: {ip}\n\n"
               f"Aprobalo o rechazalo en {alerts.PUBLIC_URL}/users\n\nMientras no lo apruebes, no puede entrar.")
    return render(request, "register.html", f={}, done=True)


def mail_later(to, subject, text):
    """Manda mails en segundo plano (no demora la respuesta). Si el SMTP no está configurado, no hace nada."""
    to = [t for t in (to if isinstance(to, list) else [to]) if t]
    if not to or not alerts.enabled():
        return

    def run():
        for t in to:
            try:
                alerts.send(t, subject, text)
            except Exception as e:
                log.warning("mail a %s: %s", t, e)
    threading.Thread(target=run, daemon=True).start()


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
    if u["pending"]:
        return render(request, "login.html", error="Tu cuenta todavía está pendiente de aprobación. Te avisamos por mail cuando esté lista.")
    tok = sec.create_session(u["id"], ip, mfa_ok=not u["totp_enabled"])
    audit(u["username"], "login_password_ok", ip=ip)
    if not u["totp_enabled"]:
        single_session(u["id"], u["username"], tok, ip)
    return set_cookie(redirect("/mfa" if u["totp_enabled"] else "/"), tok)


def single_session(user_id, username, keep_tok, ip):
    """Una sola sesión por usuario: al completar el login (con MFA si lo tiene) se cierran las demás y sus GUIs web.
    Se hace recién ahí para que alguien con solo la contraseña no pueda echar al usuario real."""
    keep = sec.token_hash(keep_tok)
    n = q1("SELECT COUNT(*) AS n FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, keep))["n"]
    if n:
        x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, keep))
        remote.drop_gui_sessions_for(user_id)
        audit(username, "sesiones_cerradas", detail=f"{n} sesión(es) anterior(es) cerrada(s) al entrar desde otro equipo", ip=ip)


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
    if new:
        single_session(s["user_id"], s["username"], new, ip)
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
    return render(request, "account.html", s=s, acct=account_ctx(s))


EMAIL_RE = re.compile(r"^[^@\s<>,;\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")


def account_ctx(s):
    u = q1("SELECT email, alert_servers FROM users WHERE id=?", (s["user_id"],))
    return {"email": u["email"] or "", "alert": bool(u["alert_servers"]), "smtp": alerts.enabled(),
            "clients": my_clients(s) if is_support(s) else []}


@app.post("/account/alerts")
def account_alerts(request: Request, email: str = Form(""), alert: int = Form(0), test: int = Form(0), csrf: str = Form("")):
    s, r = guard(request)
    if r:
        return r
    if not csrf_ok(s, csrf):
        return Response("CSRF", status_code=400)
    email = email.strip()
    if email and not EMAIL_RE.match(email):
        return render(request, "account.html", s=s, acct=account_ctx(s), error="Mail inválido.")
    if alert and not email:
        return render(request, "account.html", s=s, acct=account_ctx(s), error="Para recibir avisos, cargá un mail.")
    x("UPDATE users SET email=?, alert_servers=? WHERE id=?", (email or None, 1 if alert else 0, s["user_id"]))
    audit(s["username"], "alertas_config", s["username"], f"mail={'sí' if email else 'no'} avisos={'sí' if alert else 'no'}",
          client_ip(request))
    if test and email:
        lang = lang_of(request, s)
        subj = "TravelRouter Cloud: mail de prueba" if lang == "es" else "TravelRouter Cloud: test email"
        body = ("Si te llegó este mail, los avisos de servidores caídos van a llegar a esta dirección." if lang == "es"
                else "If you got this email, VPN server alerts will reach this address.")
        try:
            alerts.send(email, subj, body)
        except Exception as e:
            log.warning("mail de prueba a %s: %s", email, type(e).__name__)
            return render(request, "account.html", s=s, acct=account_ctx(s), error="Se guardó, pero no se pudo mandar el mail de prueba.")
        return render(request, "account.html", s=s, acct=account_ctx(s), ok="Guardado. Te mandamos un mail de prueba.")
    return render(request, "account.html", s=s, acct=account_ctx(s), ok="Guardado.")


@app.post("/account/aliases")
async def account_aliases(request: Request):
    """Soporte: alias propio para cada uno de sus clientes (solo lo ve él; el nombre real no cambia)."""
    s, r = guard(request)
    if r:
        return r
    form = await request.form()
    if not csrf_ok(s, form.get("csrf", "")) or not is_support(s):
        return Response("Solicitud inválida", status_code=400)
    for c in my_clients(s):
        if f"alias_{c['id']}" not in form:
            continue
        new = " ".join(str(form.get(f"alias_{c['id']}", "")).split())[:80] or None
        if new != (c["alias"] or None):
            x("UPDATE user_clients SET alias=? WHERE user_id=? AND client_id=?", (new, s["user_id"], c["id"]))
            audit(s["username"], "alias_cliente", c["slug"], f"{c['real_name']} → {new or '(sin alias)'}", client_ip(request))
    return render(request, "account.html", s=s, acct=account_ctx(s), ok="Alias guardados.")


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
        return render(request, "account.html", s=s, acct=account_ctx(s), error=err)
    x("UPDATE users SET pw_hash=? WHERE id=?", (sec.hash_pw(new), u["id"]))
    x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (u["id"], s["token_hash"]))
    audit(u["username"], "password_cambiada", ip=client_ip(request))
    return render(request, "account.html", s=s, acct=account_ctx(s), ok="Contraseña actualizada. Se cerraron tus otras sesiones.")


# ---------------- equipos ----------------
def with_fw(devs):
    """Agrega a cada equipo su estado de firmware contra el catálogo oficial."""
    cat = fwmod.catalog()
    out = []
    for d in devs:
        d = dict(d)
        if d.get("kind") == "opnsense":
            d["fw_status"], d["fw_ref"] = opnmod.fw_status(extra_of(d))
            out.append(d)
            continue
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


@app.get("/devices.csv")
def devices_csv(request: Request, client: int = 0):
    """Exporta los equipos visibles (con el filtro de cliente) a CSV. Admins y Soporte."""
    s, r = guard(request)
    if r:
        return r
    if not can_gui(s):
        return Response("No autorizado", status_code=403)
    import csv, io
    fwl = {"current": "al día", "outdated": "para actualizar", "vulnerable": "vulnerable", "unofficial": "no oficial", "unknown": "sin datos"}
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Nombre", "ID", "Cliente", "Estado", "Último contacto (UTC)", "Modelo", "Firmware", "Estado firmware",
                "MAC", "IP pública", "IP WAN", "Rol VPN"])

    def cell(v):     # evita inyección de fórmulas al abrirlo en Excel/Sheets
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    devs = with_fw(visible_devices(s, client or None))
    for d in devs:
        ex = extra_of(d)
        role = "servidor" if any(x_.get("enabled") for x_ in ex.get("servers", []) or ex.get("wireguard", [])) else \
            ("cliente" if any(v.get("enabled") for v in ex.get("vpn", [])) else "")
        w.writerow([cell(v) for v in (
            d["label"] or d["hostname"] or d["devid"], f"{d['grp']}/{d['devid']}", d["client"], "online" if d["online"] else "offline",
            time.strftime("%Y-%m-%d %H:%M", time.gmtime(d["last_seen"])) if d["last_seen"] else "",
            "OPNsense" if d["kind"] == "opnsense" else (d["model"] or "").upper(), d["fw"], fwl.get(d["fw_status"], ""),
            d["mac"], d["public_ip"], d["wan_ip"], role)])
    audit(s["username"], "equipos_exportados", f"cliente {client}" if client else "todos", f"{len(devs)} equipos", client_ip(request))
    name = f"equipos-{time.strftime('%Y-%m-%d')}.csv"
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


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
            "online", "last_seen", "connected_since", "uptime", "fw_status", "fw_ref", "kind")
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


@app.get("/topology", response_class=HTMLResponse)
def topology_page(request: Request, client: int = 0, hub: str = ""):
    """Qué equipos se conectan a cada servidor VPN. La ven los tres perfiles, cada uno con sus equipos visibles."""
    s, r = guard(request)
    if r:
        return r
    clients = my_clients(s)
    hubs, solo = topomod.build(visible_devices(s, client or None))
    if hub:        # solo la topología de ese servidor (botón de la ficha del equipo)
        hubs = [h for h in hubs if f"{h['grp']}/{h['devid']}" == hub]
    if s["role"] != "admin":
        # los peers fuera de la flota (notebooks, celulares de terceros) solo los ven los administradores
        for h in hubs:
            h["kids"] = [k for k in h["kids"] if not k["ext"]]
            h["online_kids"] = sum(1 for k in h["kids"] if k["connected"])
    kids = [k for h in hubs for k in h["kids"]]
    stats = {"hubs": len(hubs), "hubs_up": sum(1 for h in hubs if h["up"]), "kids": len(kids),
             "kids_on": sum(1 for k in kids if k["connected"]), "ext": sum(1 for k in kids if k["ext"]),
             "solo": sum(solo.values())}
    return render(request, "topology.html", s=s, hubs=hubs, solo=solo if not hub else {}, stats=stats, clients=clients, sel=client, hub=hub,
                  gui=can_gui(s))


def device_for(s, grp, devid):
    d = q1("SELECT d.*, COALESCE(NULLIF(uc.alias, ''), c.name) AS client FROM devices d LEFT JOIN clients c ON c.id=d.client_id "
           "LEFT JOIN user_clients uc ON uc.client_id=d.client_id AND uc.user_id=? "
           "WHERE d.grp=? AND d.devid=?", (s["user_id"] if s["role"] != "admin" else -1, grp, devid))
    if not d or (s["role"] != "admin" and (d["client_id"] not in my_client_ids(s) or d["revoked"])):
        return None
    return d


def gl_device_for(s, grp, devid):
    """Como device_for, pero solo equipos GL.iNet (con agente rtty). Los OPNsense no tienen consola, GUI ni comandos."""
    d = device_for(s, grp, devid)
    return d if d and d["kind"] != "opnsense" else None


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
    opn = d["kind"] == "opnsense"
    pw = None if opn else ({"set": bool(d["pw_enc"]), "at": d["pw_set_at"], "by": d["pw_set_by"], "ok": vault.enabled(), "copy_only": False}
          if s["role"] == "admin" else {"set": bool(d["pw_enc"]) and vault.enabled(), "copy_only": True} if is_support(s) else None)
    ex = extra_of(d)
    ex["uplink_name"] = uplink_name(ex)
    rej = q1("SELECT ts, detail FROM audit WHERE action='equipo_rechazado' AND target=? AND ts > ? ORDER BY id DESC LIMIT 1",
             (f"{grp}/{devid}", int(time.time()) - 86400)) if s["role"] == "admin" else None
    up = None
    if s["role"] == "admin" and not opn:
        cat = fwmod.catalog().get((d["model"] or "").lower())
        ok, why, _, ver = fwmod.upgrade_plan(d, cat, ex.get("persist"))
        up = {"ok": ok, "why": why, "version": ver}
    mine = my_clients(s) if s["role"] != "admin" else []
    regroup = None
    if s["role"] == "admin":
        p = q1("SELECT grp FROM devices WHERE moved_from=?", (f"{grp}/{devid}",))
        regroup = {"to": p["grp"]} if p else ({"from": d["moved_from"]} if d["moved_from"] else None)
    return render(request, "device.html", s=s, d=with_fw([d])[0], clients=clients, hist=hist, fwinfo=fw_info(d), pw=pw,
                  movable=mine if len(mine) > 1 else [], regroup=regroup,
                  msg=request.query_params.get("m", ""), ex=ex, up=up, rej=rej,
                  st=speedtest.last_for(grp, devid) if can_gui(s) else None, st_wait=speedtest.too_soon(grp, devid), opn=opn,
                  can_speed=can_gui(s),
                  st_pending=speedtest.pending(grp, devid) if opn else None,
                  opn_cmd=request.query_params.get("opn_cmd") == "1")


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
    d = gl_device_for(s, grp, devid)
    if not d:
        return Response("No encontrado", status_code=404)
    return render(request, "term.html", s=s, d=d, has_pw=bool(d["pw_enc"]) and vault.enabled())


@app.websocket("/d/{grp}/{devid}/term/ws")
async def term_ws(ws: WebSocket, grp: str, devid: str):
    s = sec.load_session(ws.cookies.get(sec.COOKIE, ""))
    origin = ws.headers.get("origin", "")
    host = ws.headers.get("host", "")
    ok = (s and s["mfa_ok"] and not s["disabled"] and s["role"] == "admin" and not needs_mfa_setup(s)
          and origin.split("://", 1)[-1] == host and gl_device_for(s, grp, devid))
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
    d = gl_device_for(s, grp, devid)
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
    d = gl_device_for(s, grp, devid)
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
    d2 = gl_device_for(s, grp, devid)
    return render(request, "device.html", s=s, d=with_fw([d2])[0], fwinfo=fw_info(d2), clients=clients, hist=hist,
                  result=result, last_cmd=cmd)


@app.post("/d/{grp}/{devid}/refresh")
async def device_refresh(request: Request, grp: str, devid: str, csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    if not gl_device_for(s, grp, devid) or not csrf_ok(s, csrf):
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


# ---------------- cambiar el group de un router (pasarlo a otro cliente de verdad) ----------------
# Corre en el router, en segundo plano porque reiniciar el agente corta la sesión de rttys. Guarda una copia de la
# configuración; si en 2 minutos el agente no se registra con el group nuevo, vuelve solo al anterior.
REGROUP_SH = r"""C=/etc/tr-cloud.conf
[ -f "$C" ] && [ -x /etc/init.d/tr-cloud ] || { echo "ERR sin agente instalado"; exit 1; }
cp "$C" "$C.bak" && chmod 600 "$C.bak" || { echo "ERR no pude copiar la configuración"; exit 1; }
( trap '' HUP
  sleep 3
  sed -i "s/^GROUP=.*/GROUP=__G__/; s/^TOKEN=.*/TOKEN=__T__/" "$C"
  logger -t tr-cloud "cambio-de-grupo __TAG__"
  /etc/init.d/tr-cloud restart
  ok=0; i=0
  while [ $i -lt 24 ]; do
    sleep 5; i=$((i+1))
    if logread 2>/dev/null | sed -n '/cambio-de-grupo __TAG__/,$p' | grep -qi "registered successfully"; then ok=1; break; fi
  done
  if [ $ok = 1 ]; then rm -f "$C.bak"; logger -t tr-cloud "cambio de grupo OK: __G__"
  else cp "$C.bak" "$C"; rm -f "$C.bak"; /etc/init.d/tr-cloud restart; logger -t tr-cloud "cambio de grupo fallido: vuelvo al anterior"; fi
) > /dev/null 2>&1 < /dev/null &
echo OK"""


_regroup_started = {}      # "grp/devid" viejo -> cuándo se inició el cambio (para no confundir la última reconexión)


async def regroup_device(s, d, c2, ip):
    """Pasa el router d al group del cliente c2. Devuelve (ok, motivo). El registro nuevo copia todo el viejo
    (nombre, contraseña, historial) y queda atado a un token propio; el viejo se borra cuando el nuevo se conecta."""
    if d["kind"] == "opnsense":
        return False, "opnsense"
    if d["revoked"]:
        return False, "revocado"
    if not d["online"]:
        return False, "offline"
    if d["grp"] == c2["slug"]:
        return False, "mismo_grupo"
    if q1("SELECT 1 FROM devices WHERE grp=? AND devid=?", (c2["slug"], d["devid"])):
        return False, "ya_existe"
    if q1("SELECT 1 FROM devices WHERE moved_from=?", (f"{d['grp']}/{d['devid']}",)):
        return False, "en_curso"
    tok = sec.new_token(24)
    cols = [r["name"] for r in q("PRAGMA table_info(devices)")]
    over = {"grp": c2["slug"], "client_id": c2["id"], "token_hash": sec.token_hash(tok), "online": 0,
            "connected_since": None, "moved_from": f"{d['grp']}/{d['devid']}", "inv_at": None}
    exprs = ", ".join("?" if c in over else c for c in cols)
    args = [over[c] for c in cols if c in over]
    x(f"INSERT INTO devices ({', '.join(cols)}) SELECT {exprs} FROM devices WHERE grp=? AND devid=?",
      (*args, d["grp"], d["devid"]))
    script = (REGROUP_SH.replace("__G__", c2["slug"]).replace("__T__", tok)
              .replace("__TAG__", f"{d['devid']}-{int(time.time())}"))
    _regroup_started[f"{d['grp']}/{d['devid']}"] = time.time()
    try:
        code, out, err = await api.cmd(d["grp"], d["devid"], script, wait=20)
    except Exception as e:
        code, out, err = -1, "", str(e)
    if code != 0 or "OK" not in out:
        x("DELETE FROM devices WHERE grp=? AND devid=?", (c2["slug"], d["devid"]))
        why = (out + " " + err).strip()[:120] or "sin respuesta"
        audit(s["username"], "equipo_cambio_grupo", f"{d['grp']}/{d['devid']}", f"no se pudo iniciar: {why}", ip)
        return False, "no_inicio"
    audit(s["username"], "equipo_cambio_grupo", f"{d['grp']}/{d['devid']}", f"→ {c2['slug']} ({c2['name']}): iniciado", ip)
    return True, ""


def regroup_finish(new_grp, devid, old):
    """El router se conectó con el group nuevo: se mueve el historial y se borra el registro viejo."""
    og, _, od = old.partition("/")
    for tbl in ("speedtests", "opn_tasks"):
        x(f"UPDATE {tbl} SET grp=? WHERE grp=? AND devid=?", (new_grp, og, od))
    x("DELETE FROM server_alerts WHERE grp=? AND devid=?", (og, od))
    x("UPDATE audit SET target=? WHERE target=?", (f"{new_grp}/{devid}", old))
    x("DELETE FROM devices WHERE grp=? AND devid=?", (og, od))
    x("UPDATE devices SET moved_from=NULL WHERE grp=? AND devid=?", (new_grp, devid))
    audit("rttys", "equipo_cambio_grupo", f"{new_grp}/{devid}", f"completado (antes {old})")


@app.post("/d/{grp}/{devid}/regroup")
async def device_regroup(request: Request, grp: str, devid: str, client_id: int = Form(0), csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = gl_device_for(s, grp, devid)
    c2 = q1("SELECT * FROM clients WHERE id=?", (client_id,))
    if not d or not c2 or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    ok, why = await regroup_device(s, d, c2, client_ip(request))
    return redirect(f"/d/{grp}/{devid}?m=" + ("regroup_ok" if ok else "regroup_" + why))


@app.post("/d/{grp}/{devid}/client")
def device_move(request: Request, grp: str, devid: str, client_id: int = Form(0), csrf: str = Form("")):
    """Usuarios cliente/soporte con varios clientes (p. ej. un revendedor): mueven un equipo entre SUS clientes.
    El equipo tiene que ser de uno de sus clientes y el destino también. Los admins usan el formulario de Administración."""
    s, r = guard(request)
    if r:
        return r
    d = device_for(s, grp, devid)
    mine = my_client_ids(s)
    if not d or not csrf_ok(s, csrf) or s["role"] == "admin" or d["client_id"] not in mine or client_id not in mine:
        return Response("Solicitud inválida", status_code=400)
    if client_id != d["client_id"]:
        new = q1("SELECT name FROM clients WHERE id=?", (client_id,))
        x("UPDATE devices SET client_id=? WHERE grp=? AND devid=?", (client_id, grp, devid))
        audit(s["username"], "equipo_movido", f"{grp}/{devid}", f"{d['client'] or '—'} → {new['name']}", client_ip(request))
    return redirect(f"/d/{grp}/{devid}?m=movido")


@app.post("/d/{grp}/{devid}/speedtest")
async def device_speedtest(request: Request, grp: str, devid: str, csrf: str = Form("")):
    """Test de velocidad corrido desde el router (bajada, subida, latencia). Admins y Soporte (no solo lectura)."""
    s, r = guard(request)
    if r:
        return r
    if not can_gui(s):
        return Response("No autorizado", status_code=403)
    d = device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    if not d["online"]:
        return redirect(f"/d/{grp}/{devid}?m=st_offline#speed")
    if speedtest.too_soon(grp, devid):
        return redirect(f"/d/{grp}/{devid}?m=st_espera#speed")
    if d["kind"] == "opnsense":     # no se entra al OPNsense: queda en cola y su agente lo toma al consultar
        speedtest.enqueue(grp, devid, s["username"])
        audit(s["username"], "speedtest", f"{grp}/{devid}", "pedido (OPNsense)", client_ip(request))
        return redirect(f"/d/{grp}/{devid}#speed")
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
    d = gl_device_for(s, grp, devid)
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
    d = gl_device_for(s, grp, devid)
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
    d = gl_device_for(s, grp, devid)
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
    """Acciones de mantenimiento sobre varios equipos: reparar agente o actualizar firmware (un trabajo por modelo).
    Soporte solo puede actualizar firmware, y solo en equipos de sus clientes (seleccionados o todos los de un cliente)."""
    s, r = guard(request)
    if r:
        return r
    form = await request.form()
    if not csrf_ok(s, form.get("csrf", "")):
        return Response("CSRF", status_code=400)
    action = form.get("action")
    scope = form.get("scope", "selected")
    if s["role"] != "admin":
        if not (is_support(s) and action == "upgrade" and scope in ("selected", "client")):
            return Response("No autorizado", status_code=403)
        mine = my_client_ids(s)
        if scope == "client" and int(form.get("client_id") or 0) not in mine:
            return Response("No autorizado", status_code=403)
    if action == "delete":
        return _batch_delete(request, s, form)
    if action == "regroup":
        return await _batch_regroup(request, s, form)
    if scope == "client":
        rows = q("SELECT * FROM devices WHERE client_id=? AND revoked=0 AND kind<>'opnsense'", (int(form.get("client_id") or 0),))
    elif scope == "all":
        rows = q("SELECT * FROM devices WHERE online=1 AND revoked=0 AND kind<>'opnsense'")
    else:
        rows = []
        for t in form.getlist("t"):
            if "/" in t:
                g, dv = t.split("/", 1)
                row = q1("SELECT * FROM devices WHERE grp=? AND devid=? AND revoked=0 AND kind<>'opnsense'", (g, dv))
                if row:
                    rows.append(row)
    if s["role"] != "admin":
        rows = [d for d in rows if d["client_id"] in mine]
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


async def _batch_regroup(request, s, form):
    """Pasa los equipos SELECCIONADOS al group de otro cliente, de a uno (cada router cambia su configuración)."""
    c2 = q1("SELECT * FROM clients WHERE id=?", (int(form.get("to_client") or 0),))
    if not c2:
        return Response("Elegí el cliente de destino.", status_code=400)
    started, skipped = [], []
    for t in form.getlist("t"):
        if "/" not in t:
            continue
        g, dv = t.split("/", 1)
        d = q1("SELECT d.*, c.name AS client FROM devices d LEFT JOIN clients c ON c.id=d.client_id WHERE d.grp=? AND d.devid=?", (g, dv))
        if not d:
            continue
        ok, why = await regroup_device(s, d, c2, client_ip(request))
        (started.append(d) if ok else skipped.append((d, why)))
    if not started and not skipped:
        return Response("Elegí los equipos.", status_code=400)
    return render(request, "batch_result.html", s=s, jobs=[], skipped=skipped, action="regroup", deleted=started, to=c2)


def _batch_delete(request, s, form):
    """Borra del portal los equipos SELECCIONADOS (nunca por cliente ni toda la flota). Solo los que están offline y no
    revocados: un equipo online o revocado que se borra vuelve a darse de alta solo si su agente sigue con un token válido."""
    rows, deleted, skipped = [], [], []
    for t in form.getlist("t"):
        if "/" in t:
            g, dv = t.split("/", 1)
            row = q1("SELECT * FROM devices WHERE grp=? AND devid=?", (g, dv))
            if row:
                rows.append(row)
    if not rows:
        return Response("Elegí los equipos a borrar.", status_code=400)
    for d in rows:
        if d["online"]:
            skipped.append((d, "online"))
            continue
        if d["revoked"]:
            skipped.append((d, "revocado"))
            continue
        key = (d["grp"], d["devid"])
        for tbl in ("speedtests", "server_alerts", "opn_tasks"):
            x(f"DELETE FROM {tbl} WHERE grp=? AND devid=?", key)
        x("DELETE FROM devices WHERE grp=? AND devid=?", key)
        audit(s["username"], "equipo_borrado", f"{d['grp']}/{d['devid']}",
              f"{d['label'] or d['hostname'] or d['devid']} · {d['model'] or d['kind']} · {d['mac'] or '—'}", client_ip(request))
        deleted.append(d)
    return render(request, "batch_result.html", s=s, jobs=[], skipped=skipped, action="delete", deleted=deleted)


def _tr(request, s, text):
    return i18n.translate(text, lang_of(request, s))


# ---------------- contraseña de cada router (cifrada, solo admins, auditada) ----------------
@app.post("/d/{grp}/{devid}/pw")
def device_pw_save(request: Request, grp: str, devid: str, csrf: str = Form(""), password: str = Form(""),
                   action: str = Form("save")):
    s, r = guard(request, admin=True)
    if r:
        return r
    d = gl_device_for(s, grp, devid)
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
    d = gl_device_for(s, grp, devid)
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



# ---------------- reinicio y WiFi del router (admins y Soporte) ----------------
IFACE_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")


def wifi_iface_of(d, iface):
    """Solo se aceptan redes WiFi que el último inventario mostró en ESE equipo."""
    if not IFACE_RE.match(iface or ""):
        return None
    return next((w for w in extra_of(d).get("wifi", []) if w.get("iface") == iface), None)


@app.post("/d/{grp}/{devid}/reboot")
async def device_reboot(request: Request, grp: str, devid: str, csrf: str = Form("")):
    s, r = guard(request)
    if r:
        return r
    if not can_gui(s):
        return Response("No autorizado", status_code=403)
    d = gl_device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    if not d["online"]:
        return redirect(f"/d/{grp}/{devid}?m=reboot_offline")
    try:   # en segundo plano: el reinicio corta la sesión de rttys
        await api.cmd(grp, devid, "( trap '' HUP; sleep 2; reboot ) > /dev/null 2>&1 < /dev/null & echo OK", wait=15)
    except Exception as e:
        log.warning("reboot %s/%s: %s", grp, devid, e)
        return redirect(f"/d/{grp}/{devid}?m=reboot_err")
    audit(s["username"], "equipo_reiniciado", f"{grp}/{devid}", "", client_ip(request))
    _later_reinventory([(grp, devid)], 180)
    return redirect(f"/d/{grp}/{devid}?m=reboot_ok")


@app.post("/d/{grp}/{devid}/wifi/reveal")
async def wifi_reveal(request: Request, grp: str, devid: str, csrf: str = Form(""), purpose: str = Form("ver"),
                      iface: str = Form("")):
    """Clave del WiFi leída del router en el momento (no se guarda en el portal). Auditada."""
    s, r = guard(request)
    if r:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not can_gui(s):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    d = gl_device_for(s, grp, devid)
    if not d or not csrf_ok(s, csrf) or not wifi_iface_of(d, iface):
        return JSONResponse({"error": "invalid"}, status_code=400)
    if not d["online"]:
        return JSONResponse({"error": "offline"}, status_code=409)
    try:
        code, out, _ = await api.cmd(grp, devid, f'echo "K=$(uci -q get wireless.{iface}.key)"; echo "E=$(uci -q get wireless.{iface}.encryption)"', wait=15)
    except Exception:
        return JSONResponse({"error": "router"}, status_code=502)
    kv = dict(l.split("=", 1) for l in (out or "").splitlines() if l[:2] in ("K=", "E="))
    key, enc = kv.get("K", ""), kv.get("E", "").strip()
    audit(s["username"], "wifi_clave_copiada" if purpose == "copiar" else "wifi_clave_vista", f"{grp}/{devid}", iface, client_ip(request))
    return JSONResponse({"pw": key if key else ("(sin clave: red abierta)" if enc in ("", "none") else "")},
                        headers={"Cache-Control": "no-store"})


@app.post("/d/{grp}/{devid}/wifi")
async def wifi_edit(request: Request, grp: str, devid: str, csrf: str = Form(""), iface: str = Form(""),
                    ssid: str = Form(""), password: str = Form("")):
    """Cambia nombre y/o clave de una red WiFi del router. La clave vacía deja la actual."""
    s, r = guard(request)
    if r:
        return r
    if not can_gui(s):
        return Response("No autorizado", status_code=403)
    d = gl_device_for(s, grp, devid)
    w = wifi_iface_of(d, iface) if d else None
    if not d or not csrf_ok(s, csrf) or not w:
        return Response("Solicitud inválida", status_code=400)
    if not d["online"]:
        return redirect(f"/d/{grp}/{devid}?m=wifi_offline#wifi")
    ssid = ssid.strip()
    if not (1 <= len(ssid.encode()) <= 32) or any(ord(c) < 32 for c in ssid):
        return redirect(f"/d/{grp}/{devid}?m=wifi_ssid#wifi")
    if password and (not 8 <= len(password) <= 63 or any(ord(c) < 32 or ord(c) > 126 for c in password)):
        return redirect(f"/d/{grp}/{devid}?m=wifi_key#wifi")
    cmd = f"uci set wireless.{iface}.ssid={shlex.quote(ssid)}"
    if password:
        cmd += (f"; uci set wireless.{iface}.key={shlex.quote(password)}"
                f"; case \"$(uci -q get wireless.{iface}.encryption)\" in ''|none) uci set wireless.{iface}.encryption=psk2 ;; esac")
    cmd += "; uci commit wireless || exit 1; ( trap '' HUP; sleep 1; wifi reload ) > /dev/null 2>&1 < /dev/null & echo OK"
    try:
        code, out, _ = await api.cmd(grp, devid, cmd, wait=20)
    except Exception as e:
        log.warning("wifi %s/%s: %s", grp, devid, e)
        return redirect(f"/d/{grp}/{devid}?m=wifi_err#wifi")
    if "OK" not in (out or ""):
        return redirect(f"/d/{grp}/{devid}?m=wifi_err#wifi")
    ex = extra_of(d)
    for x_ in ex.get("wifi", []):
        if x_.get("iface") == iface:
            x_["ssid"] = ssid[:64]
    x("UPDATE devices SET extra=? WHERE grp=? AND devid=?", (json.dumps(ex), grp, devid))
    detail = (f"{iface}: «{w.get('ssid')}» → «{ssid}»" if ssid != w.get("ssid") else iface) + (" · clave cambiada" if password else "")
    audit(s["username"], "wifi_editada", f"{grp}/{devid}", detail, client_ip(request))
    _later_reinventory([(grp, devid)], 60)
    return redirect(f"/d/{grp}/{devid}?m=wifi_ok#wifi")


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
        targets = [(d["grp"], d["devid"]) for d in q("SELECT grp, devid FROM devices WHERE client_id=? AND revoked=0 AND kind<>'opnsense'", (cid,))]
        label = f"cliente: {c['name']}"
    elif scope == "all":
        targets = [(d["grp"], d["devid"]) for d in q("SELECT grp, devid FROM devices WHERE online=1 AND revoked=0 AND kind<>'opnsense'")]
        label = "toda la flota online"
    else:
        targets = []
        for t in form.getlist("t"):
            if "/" in t:
                g, dv = t.split("/", 1)
                if q1("SELECT 1 FROM devices WHERE grp=? AND devid=? AND kind<>'opnsense'", (g, dv)):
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
    s, r = guard(request)
    if r:
        return r
    j = q1("SELECT * FROM jobs WHERE id=?", (jid,))
    if j and s["role"] != "admin" and not (is_support(s) and j["username"] == s["username"]):
        j = None      # Soporte solo ve los trabajos que lanzó
    if not j:
        return Response("No encontrado", status_code=404)
    return render(request, "job.html", s=s, j=j)


@app.get("/api/jobs/{jid}")
def job_api(request: Request, jid: int):
    s, r = guard(request)
    if r:
        return JSONResponse({"error": "auth"}, status_code=401)
    j = q1("SELECT * FROM jobs WHERE id=?", (jid,))
    if j and s["role"] != "admin" and not (is_support(s) and j["username"] == s["username"]):
        j = None      # Soporte solo ve los trabajos que lanzó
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
    return render(request, "clients.html", s=s, rows=clients_rows())


def clients_rows():
    return q("SELECT c.*, (SELECT COUNT(*) FROM devices d WHERE d.client_id=c.id) AS n, "
             "(SELECT COUNT(*) FROM devices d WHERE d.client_id=c.id AND d.online=1) AS on_ FROM clients c ORDER BY name COLLATE NOCASE")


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


# ---------------- OPNsense: reporte saliente, sin acceso entrante ----------------
@app.get("/opn/agent.py")
def opn_agent():
    """Agente de OPNsense (público, sin secretos; el instalador verifica su SHA-256)."""
    return Response(opnmod.agent_bytes(), media_type="text/x-python")


@app.get("/opn/install.sh")
def opn_install():
    return Response(open(os.path.join(BASE, "opn_install.sh"), "rb").read(), media_type="text/x-shellscript")


_opn_last = {}


def opn_auth(request: Request):
    """El OPNsense que llama, por su token (Bearer). None si no vale."""
    auth = request.headers.get("authorization", "")
    tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not tok or len(tok) > 200:
        return None
    d = q1("SELECT * FROM devices WHERE kind='opnsense' AND push_hash=?", (sec.token_hash(tok),))
    return d if d and not d["revoked"] else None


@app.post("/api/opn/tasks")
def opn_tasks(request: Request):
    """El agente pregunta si hay algo pendiente. La única tarea posible es 'speedtest' (el script vive en el agente)."""
    d = opn_auth(request)
    if not d:
        return JSONResponse({"error": "auth"}, status_code=401)
    t = speedtest.pending(d["grp"], d["devid"])
    if not t or t["taken_at"]:
        return JSONResponse({"tasks": []})
    x("UPDATE opn_tasks SET taken_at=? WHERE id=?", (int(time.time()), t["id"]))
    return JSONResponse({"tasks": [{"id": t["id"], "type": "speedtest"}]})


@app.post("/api/opn/result")
async def opn_result(request: Request):
    """Resultado de un speedtest pedido. Solo se acepta para una tarea tomada de ESE equipo."""
    d = opn_auth(request)
    if not d:
        return JSONResponse({"error": "auth"}, status_code=401)
    body = await request.body()
    try:
        j = json.loads(body) if len(body) < 64 * 1024 else None
        tid = int(j.get("id"))
    except Exception:
        return JSONResponse({"error": "bad"}, status_code=400)
    t = q1("SELECT * FROM opn_tasks WHERE id=? AND grp=? AND devid=? AND taken_at IS NOT NULL AND done_at IS NULL",
           (tid, d["grp"], d["devid"]))
    if not t:
        return JSONResponse({"error": "no_task"}, status_code=404)
    res = speedtest.parse(str(j.get("out") or ""))
    iface = str(j.get("iface") or "")[:20]
    res["uplink"] = next((i["descr"] for i in extra_of(d).get("interfaces", []) if i.get("dev") == iface), iface or None)
    x("UPDATE opn_tasks SET done_at=? WHERE id=?", (int(time.time()), tid))
    speedtest.store(d["grp"], d["devid"], t["username"], res)
    mb = lambda v: f"{v / 1e6:.1f}" if v else "—"
    audit(t["username"], "speedtest", f"{d['grp']}/{d['devid']}",
          res.get("error") or f"↓ {mb(res.get('dl'))} Mbps · ↑ {mb(res.get('ul'))} Mbps · {res.get('ping') or '—'} ms · {res.get('isp') or ''}")
    return JSONResponse({"ok": True})


@app.post("/api/opn/report")
async def opn_report(request: Request):
    """Un OPNsense manda su estado. Autenticado con el token propio del equipo (Bearer); solo actualiza ESE equipo."""
    d = opn_auth(request)
    if not d:
        return JSONResponse({"error": "auth"}, status_code=401)
    key = (d["grp"], d["devid"])
    now = int(time.time())
    if now - _opn_last.get(key, 0) < opnmod.MIN_INTERVAL:
        return JSONResponse({"ok": True, "skipped": True})
    body = await request.body()
    if len(body) > opnmod.MAX_BODY:
        return JSONResponse({"error": "too_large"}, status_code=413)
    try:
        rep = json.loads(body)
        assert isinstance(rep, dict)
        f, ex = opnmod.normalize(rep, now)
    except Exception:
        return JSONResponse({"error": "bad_report"}, status_code=400)
    _opn_last[key] = now
    x("UPDATE devices SET online=1, last_seen=?, connected_since=CASE WHEN online=1 THEN connected_since ELSE ? END, "
      "public_ip=?, model=?, fw=?, hostname=?, uptime=?, wan_ip=?, extra=?, inv_at=? WHERE grp=? AND devid=?",
      (now, now, client_ip(request), f["model"], f["fw"], f["hostname"], f["uptime"], f["wan_ip"], json.dumps(ex), now) + key)
    return JSONResponse({"ok": True})


def _new_opn_token(grp, devid):
    tok = sec.new_token(32)
    x("UPDATE devices SET push_hash=? WHERE grp=? AND devid=?", (sec.token_hash(tok), grp, devid))
    return tok


@app.post("/clients/{cid}/opnsense", response_class=HTMLResponse)
def opn_create(request: Request, cid: int, name: str = Form(""), csrf: str = Form("")):
    """Da de alta un OPNsense para un cliente y muestra (una sola vez) el comando de instalación."""
    s, r = guard(request, admin=True)
    if r:
        return r
    c = q1("SELECT * FROM clients WHERE id=?", (cid,))
    name = " ".join(name.split())[:80]
    if not c or not csrf_ok(s, csrf) or not name:
        return Response("Solicitud inválida", status_code=400)
    import secrets as _sx
    devid = "opn-" + "".join(_sx.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(6))
    now = int(time.time())
    x("INSERT INTO devices (grp, devid, client_id, label, kind, model, online, first_seen, last_seen) "
      "VALUES (?,?,?,?, 'opnsense', 'OPNsense', 0, ?, NULL)", (c["slug"], devid, cid, name, now))
    tok = _new_opn_token(c["slug"], devid)
    audit(s["username"], "opnsense_alta", f"{c['slug']}/{devid}", name, client_ip(request))
    return render(request, "opn_enroll.html", s=s, name=name, client=c, grp=c["slug"], devid=devid,
                  cmd=opnmod.install_cmd(PUBLIC_URL, tok), url=PUBLIC_URL)


@app.post("/d/{grp}/{devid}/opn/token", response_class=HTMLResponse)
def opn_rotate(request: Request, grp: str, devid: str, csrf: str = Form("")):
    """Nuevo token para un OPNsense (el anterior deja de servir al instante): para reinstalar o si se filtró."""
    s, r = guard(request, admin=True)
    if r:
        return r
    d = device_for(s, grp, devid)
    if not d or d["kind"] != "opnsense" or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    tok = _new_opn_token(grp, devid)
    _opn_last.pop((grp, devid), None)
    c = q1("SELECT * FROM clients WHERE id=?", (d["client_id"],))
    audit(s["username"], "opnsense_token", f"{grp}/{devid}", "", client_ip(request))
    return render(request, "opn_enroll.html", s=s, name=d["label"] or devid, client=c, grp=grp, devid=devid,
                  cmd=opnmod.install_cmd(PUBLIC_URL, tok), url=PUBLIC_URL, rotated=True)


@app.post("/clients/{cid}/name")
def clients_rename(request: Request, cid: int, name: str = Form(""), csrf: str = Form("")):
    """Nombre visible del cliente. El identificador (grupo de rttys) no cambia: los equipos se conectan con él."""
    s, r = guard(request, admin=True)
    if r:
        return r
    c = q1("SELECT * FROM clients WHERE id=?", (cid,))
    new = " ".join(name.split())[:80]
    if not c or not csrf_ok(s, csrf) or not new:
        return Response("Solicitud inválida", status_code=400)
    if new != c["name"]:
        x("UPDATE clients SET name=? WHERE id=?", (new, cid))
        audit(s["username"], "cliente_renombrado", c["slug"], f"{c['name']} → {new}", client_ip(request))
    return redirect("/clients")


@app.post("/clients/{cid}/delete")
def clients_delete(request: Request, cid: int, csrf: str = Form("")):
    """Borra un cliente SIN equipos (si tiene, hay que moverlos o borrarlos antes). Saca la asignación a sus usuarios."""
    s, r = guard(request, admin=True)
    if r:
        return r
    c = q1("SELECT * FROM clients WHERE id=?", (cid,))
    if not c or not csrf_ok(s, csrf):
        return Response("Solicitud inválida", status_code=400)
    n = q1("SELECT COUNT(*) AS n FROM devices WHERE client_id=?", (cid,))["n"]
    if n:
        return render(request, "clients.html", s=s, rows=clients_rows(),
                      error=f"No se puede borrar «{c['name']}»: tiene {n} equipo(s). Movelos a otro cliente o borralos primero.")
    # equipos de otro cliente que todavía se conectan con el group de este: si se borra, el portal los rechazaría
    g = q("SELECT COALESCE(label, hostname, devid) AS name FROM devices WHERE grp=?", (c["slug"],))
    if g:
        names = ", ".join(r["name"] for r in g[:5]) + ("…" if len(g) > 5 else "")
        return render(request, "clients.html", s=s, rows=clients_rows(),
                      error=f"No se puede borrar «{c['name']}»: {len(g)} equipo(s) todavía se conectan con su identificador ({names}). "
                            "Usá «Cambiar de cliente» en esos equipos y después borralo.")
    users = [u["username"] for u in q("SELECT u.username FROM users u JOIN user_clients uc ON uc.user_id=u.id WHERE uc.client_id=?", (cid,))]
    x("DELETE FROM user_clients WHERE client_id=?", (cid,))
    x("UPDATE users SET client_id=NULL WHERE client_id=?", (cid,))
    x("DELETE FROM clients WHERE id=?", (cid,))
    audit(s["username"], "cliente_borrado", c["slug"], f"{c['name']}" + (f" · usuarios: {', '.join(users)}" if users else ""),
          client_ip(request))
    return redirect("/clients")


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
    return render(request, "users.html", s=s, rows=rows, clients=q("SELECT * FROM clients ORDER BY name"),
                  msg=request.query_params.get("m", ""))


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
    # se borran solo los clientes que se sacan, así no se pierden los alias de los que quedan
    if ids:
        x(f"DELETE FROM user_clients WHERE user_id=? AND client_id NOT IN ({','.join('?' * len(ids))})", (uid, *ids))
    else:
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
    email = (form.get("email") or "").strip()
    if email and not EMAIL_RE.match(email):
        return render(request, "users.html", s=s, error="Mail inválido.", clients=q("SELECT * FROM clients ORDER BY name"), rows=users_rows())
    uid = x("INSERT INTO users (username, pw_hash, role, mfa_required, created_at, support, email, alert_servers) VALUES (?,?,?,?,?,?,?,?)",
            (username, sec.hash_pw(pw), role, 1,
             int(time.time()), 1 if support else 0, email or None, 1 if (email and form.get("alert_servers")) else 0))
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


@app.post("/users/{uid}/email")
def users_email(request: Request, uid: int, email: str = Form(""), alert: int = Form(0), test: int = Form(0),
                csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    u = q1("SELECT * FROM users WHERE id=?", (uid,))
    email = email.strip()
    if not u or not csrf_ok(s, csrf) or (email and not EMAIL_RE.match(email)):
        return Response("Solicitud inválida", status_code=400)
    x("UPDATE users SET email=?, alert_servers=? WHERE id=?", (email or None, 1 if (alert and email) else 0, uid))
    audit(s["username"], "alertas_config", u["username"], f"mail={'sí' if email else 'no'} avisos={'sí' if alert and email else 'no'}",
          client_ip(request))
    if test and email:
        es = (u["lang"] or lang_of(request, s)) == "es"
        try:
            alerts.send(email, "TravelRouter Cloud: mail de prueba" if es else "TravelRouter Cloud: test email",
                        ("Si te llegó este mail, los avisos de servidores VPN caídos van a llegar a esta dirección." if es
                         else "If you got this email, VPN server down alerts will reach this address."))
            audit(s["username"], "alertas_prueba", u["username"], email, client_ip(request))
            return redirect("/users?m=mail_ok")
        except Exception as e:
            log.warning("mail de prueba a %s: %s", email, type(e).__name__)
            return redirect("/users?m=mail_err")
    return redirect("/users")


@app.post("/users/{uid}/action", response_class=HTMLResponse)
def users_action(request: Request, uid: int, action: str = Form(""), csrf: str = Form("")):
    s, r = guard(request, admin=True)
    if r:
        return r
    u = q1("SELECT * FROM users WHERE id=?", (uid,))
    if not u or not csrf_ok(s, csrf) or u["id"] == s["user_id"]:
        return Response("Solicitud inválida", status_code=400)
    if action == "approve" and u["pending"]:
        x("UPDATE users SET pending=0 WHERE id=?", (uid,))
        audit(s["username"], "usuario_aprobado", u["username"], "", client_ip(request))
        mail_later(u["email"], "Your TravelRouter Cloud account is approved / Tu cuenta fue aprobada",
                   f"Hi {u['username']},\n\nYour TravelRouter Cloud account was approved. Sign in at {alerts.PUBLIC_URL}/login "
                   "(you'll set up two-step verification the first time).\n\n---\n\n"
                   f"Hola {u['username']},\n\nTu cuenta de TravelRouter Cloud fue aprobada. Entrá en {alerts.PUBLIC_URL}/login "
                   "(la primera vez vas a configurar la verificación en dos pasos).")
        return redirect("/users")
    if action == "reject" and u["pending"]:
        x("DELETE FROM user_clients WHERE user_id=?", (uid,))
        x("DELETE FROM users WHERE id=?", (uid,))
        audit(s["username"], "usuario_rechazado", u["username"], u["email"] or "", client_ip(request))
        return redirect("/users")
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
    elif action == "delete":
        # nunca uno mismo (filtrado arriba) ni el último administrador habilitado
        if u["role"] == "admin" and not q1("SELECT 1 FROM users WHERE role='admin' AND disabled=0 AND id<>?", (uid,)):
            return Response("No se puede borrar el último administrador.", status_code=400)
        clients = q("SELECT c.name FROM user_clients uc JOIN clients c ON c.id=uc.client_id WHERE uc.user_id=?", (uid,))
        sec.drop_user_sessions(uid)
        remote.drop_gui_sessions_for(uid)
        x("DELETE FROM sessions WHERE user_id=?", (uid,))
        x("DELETE FROM user_clients WHERE user_id=?", (uid,))
        x("DELETE FROM users WHERE id=?", (uid,))
        role = "admin" if u["role"] == "admin" else ("soporte" if u["support"] else "solo lectura")
        audit(s["username"], "usuario_borrado", u["username"],
              role + (" · clientes: " + ", ".join(c["name"] for c in clients) if clients else ""), client_ip(request))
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
    d = q1("SELECT revoked, token_hash, kind, moved_from FROM devices WHERE grp=? AND devid=?", (grp, devid))
    reason = ""
    if d and d["kind"] == "opnsense":
        reason = "identificador reservado a un OPNsense"
    elif not c or not tok:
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
    if d is not None and d["moved_from"]:
        regroup_finish(grp, devid, d["moved_from"])          # cambio de group completado
    else:
        # se volvió a conectar con el group VIEJO más de 1 minuto después de iniciar un cambio: el router lo revirtió
        old = f"{grp}/{devid}"
        pend = q1("SELECT grp FROM devices WHERE moved_from=?", (old,))
        if pend and now - _regroup_started.get(old, 0) > 60:
            x("DELETE FROM devices WHERE grp=? AND devid=?", (pend["grp"], devid))
            _regroup_started.pop(old, None)
            audit("rttys", "equipo_cambio_grupo", old, f"fallido: el router volvió a {grp}")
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
