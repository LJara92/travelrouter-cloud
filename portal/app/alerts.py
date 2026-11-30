"""Alertas por mail: un SERVIDOR VPN (TR que hostea a otros TRs) que se cae y no vuelve en GRACE segundos.

- Solo equipos cuyo último inventario muestra un servidor VPN habilitado (WireGuard/OpenVPN). Los TRs comunes no avisan.
- Destinatarios: usuarios activos con mail y el aviso prendido; los clientes/Soporte solo por equipos de sus clientes,
  los admins por toda la flota.
- Un mail al caerse (pasados GRACE s, así un reinicio o un corte corto no genera ruido) y otro cuando vuelve.
- Estado en la tabla server_alerts: no se repite el aviso aunque se reinicie el portal.

SMTP por variables de entorno (p. ej. puerto 465 con SSL):
TRC_SMTP_HOST, TRC_SMTP_PORT, TRC_SMTP_USER, TRC_SMTP_PASS, TRC_SMTP_FROM, TRC_SMTP_REPLY_TO.
"""
import asyncio
import html
import json
import logging
import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from .db import audit, q, q1, x

log = logging.getLogger("trc")

SMTP_HOST = os.environ.get("TRC_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("TRC_SMTP_PORT", "465") or 465)
SMTP_USER = os.environ.get("TRC_SMTP_USER", "")
SMTP_PASS = os.environ.get("TRC_SMTP_PASS", "")
SMTP_FROM = os.environ.get("TRC_SMTP_FROM", "") or SMTP_USER
REPLY_TO = os.environ.get("TRC_SMTP_REPLY_TO", "")
PUBLIC_URL = os.environ.get("TRC_PUBLIC_URL", "").rstrip("/")
GRACE = int(os.environ.get("TRC_ALERT_GRACE", "300"))     # segundos caído antes de avisar
EVERY = 60
MAX_AGE = 6 * 3600       # no avisar caídas viejas (p. ej. al activar la función o tras un corte largo del portal)


def enabled():
    return bool(SMTP_HOST and SMTP_USER and SMTP_PASS)


def send(to, subject, text, html_body=None):
    """Manda un mail (bloqueante: llamarlo con asyncio.to_thread desde código async)."""
    if not enabled():
        raise RuntimeError("SMTP sin configurar")
    msg = EmailMessage()
    msg["From"] = formataddr(("TravelRouter Cloud", SMTP_FROM))
    msg["To"] = to
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=SMTP_FROM.split("@")[-1])
    if REPLY_TO:
        msg["Reply-To"] = REPLY_TO
    msg.set_content(text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    ctx = ssl.create_default_context()
    if SMTP_PORT == 465:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx, timeout=20) as s:
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
    else:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as s:
            s.starttls(context=ctx)
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)


def server_info(dev):
    """(es_servidor, peers_configurados, peers_conectados_en_el_último_inventario) según el inventario guardado."""
    try:
        ex = json.loads(dev["extra"] or "{}")
    except ValueError:
        return False, 0, 0
    srvs = [s for s in ex.get("servers", []) if s.get("enabled")]
    return bool(srvs), sum(len(s.get("peers", [])) for s in srvs), sum(s.get("online", 0) for s in srvs)


def recipients(dev):
    rows = q("SELECT u.id, u.email, u.lang, u.role FROM users u WHERE u.disabled=0 AND u.alert_servers=1 "
             "AND u.email IS NOT NULL AND u.email<>''")
    out = []
    for u in rows:
        if u["role"] == "admin" or (dev["client_id"] and q1(
                "SELECT 1 FROM user_clients WHERE user_id=? AND client_id=?", (u["id"], dev["client_id"]))):
            out.append(u)
    return out


def _fmt_dur(sec):
    sec = max(0, int(sec))
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    return (f"{d}d " if d else "") + (f"{h}h " if h or d else "") + f"{m}m"


def _when(ts):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


TXT = {
    "es": {"down_subj": "⚠️ Servidor VPN caído: {name}", "up_subj": "✅ Servidor VPN de nuevo online: {name}",
           "down_title": "Servidor VPN caído", "up_title": "Servidor VPN de nuevo online",
           "down_intro": "El servidor {name} está offline desde hace {dur}.",
           "up_intro": "El servidor {name} volvió a estar online. Estuvo caído {dur}.",
           "client": "Cliente", "since": "Offline desde", "back": "Online de nuevo", "peers": "Equipos que usaban este servidor",
           "peers_val": "{online} conectados de {total} configurados (último inventario)",
           "impact": "Mientras siga caído, esos travel routers no tienen la VPN de este servidor.",
           "open": "Ver el equipo en el portal", "foot": "Recibís este aviso porque lo activaste en Mi cuenta de TravelRouter Cloud."},
    "en": {"down_subj": "⚠️ VPN server down: {name}", "up_subj": "✅ VPN server back online: {name}",
           "down_title": "VPN server down", "up_title": "VPN server back online",
           "down_intro": "The server {name} has been offline for {dur}.",
           "up_intro": "The server {name} is back online. It was down for {dur}.",
           "client": "Client", "since": "Offline since", "back": "Back online", "peers": "Devices using this server",
           "peers_val": "{online} connected of {total} configured (last inventory)",
           "impact": "While it stays down, those travel routers don't have this server's VPN.",
           "open": "Open the device in the portal", "foot": "You get this alert because you turned it on in My account on TravelRouter Cloud."},
}


def build(kind, dev, lang, down_since, now, peers_total, peers_online):
    t = TXT["es" if lang == "es" else "en"]
    name = dev["label"] or dev["hostname"] or dev["devid"]
    dur = _fmt_dur(now - down_since)
    url = f"{PUBLIC_URL}/d/{dev['grp']}/{dev['devid']}"
    rows = [(t["client"], dev["client"] or "—"), (t["since"], _when(down_since))]
    if kind == "up":
        rows.append((t["back"], _when(now)))
    if peers_total:
        rows.append((t["peers"], t["peers_val"].format(online=peers_online, total=peers_total)))
    subj = t[f"{kind}_subj"].format(name=name)
    intro = t[f"{kind}_intro"].format(name=name, dur=dur)
    lines = [intro, ""] + [f"{k}: {v}" for k, v in rows]
    if kind == "down" and peers_total:
        lines += ["", t["impact"]]
    lines += ["", f"{t['open']}: {url}", "", "—", t["foot"]]
    color = "#d97706" if kind == "down" else "#16a34a"
    e = html.escape
    trs = "".join(f"<tr><td style='padding:6px 14px 6px 0;color:#64748b'>{e(k)}</td><td style='padding:6px 0'><b>{e(v)}</b></td></tr>"
                  for k, v in rows)
    body = f"""<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f5f7fb;padding:24px">
<div style="max-width:560px;margin:auto;background:#fff;border-radius:14px;overflow:hidden;border:1px solid #e3e8f0">
<div style="height:5px;background:{color}"></div><div style="padding:22px 26px">
<div style="font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:#7449e9;font-weight:700">TravelRouter Cloud</div>
<h2 style="margin:8px 0 6px;color:#0f172a">{e(t[f'{kind}_title'])}: {e(name)}</h2>
<p style="color:#334155;margin:0 0 14px">{e(intro)}</p>
<table style="font-size:14px;color:#0f172a;border-collapse:collapse">{trs}</table>
{f"<p style='color:#92400e;background:#fef3c7;border-radius:8px;padding:10px 12px;font-size:14px'>{e(t['impact'])}</p>" if kind == "down" and peers_total else ""}
<p style="margin:20px 0 4px"><a href="{e(url)}" style="background:#7449e9;color:#fff;text-decoration:none;padding:10px 16px;border-radius:9px;font-weight:600;display:inline-block">{e(t['open'])}</a></p>
</div><div style="padding:12px 26px;background:#f8fafc;color:#94a3b8;font-size:12px">{e(t['foot'])}</div></div></div>"""
    return subj, "\n".join(lines), body


async def notify(kind, dev, down_since, now, peers_total, peers_online):
    if not enabled():          # sin SMTP configurado: se sigue el estado pero no se manda nada
        return []
    sent = []
    for u in recipients(dev):
        subj, text, body = build(kind, dev, u["lang"], down_since, now, peers_total, peers_online)
        try:
            await asyncio.to_thread(send, u["email"], subj, text, body)
            sent.append(u["email"])
        except Exception as e:
            log.warning("alerta %s %s/%s -> %s: %s", kind, dev["grp"], dev["devid"], u["email"], type(e).__name__)
    audit("alertas", "alerta_servidor_caido" if kind == "down" else "alerta_servidor_online",
          f"{dev['grp']}/{dev['devid']}", f"mails: {len(sent)}" + (f" ({', '.join(sent)[:300]})" if sent else ""))
    return sent


async def check_once(now=None):
    now = now or int(time.time())
    devs = q("SELECT d.*, c.name AS client FROM devices d LEFT JOIN clients c ON c.id=d.client_id WHERE d.revoked=0")
    for d in devs:
        key = (d["grp"], d["devid"])
        st = q1("SELECT * FROM server_alerts WHERE grp=? AND devid=?", key)
        is_srv, total, online = server_info(d)
        if d["online"]:
            if st:
                x("DELETE FROM server_alerts WHERE grp=? AND devid=?", key)
                if st["sent_at"]:
                    await notify("up", d, st["down_since"], now, total, online)
            continue
        if not is_srv:
            continue
        down_since = d["last_seen"] or now
        if not st:
            x("INSERT INTO server_alerts (grp, devid, down_since, sent_at) VALUES (?,?,?,NULL)", key + (down_since,))
            st = {"down_since": down_since, "sent_at": None}
        if st["sent_at"] is None and now - st["down_since"] >= GRACE:
            if now - st["down_since"] > MAX_AGE:      # caída vieja: se marca como avisada sin mandar
                x("UPDATE server_alerts SET sent_at=0 WHERE grp=? AND devid=?", key)
                continue
            await notify("down", d, st["down_since"], now, total, online)
            x("UPDATE server_alerts SET sent_at=? WHERE grp=? AND devid=?", (now,) + key)


async def watcher():
    while True:
        await asyncio.sleep(EVERY)
        try:
            await check_once()
        except Exception as e:
            log.warning("alertas: %s", e)
