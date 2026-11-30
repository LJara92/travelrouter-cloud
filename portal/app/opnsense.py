"""Servidores OPNsense: monitoreo por REPORTE SALIENTE (el firewall manda su estado; el portal nunca entra).

- Cada OPNsense es un equipo (devices.kind='opnsense') con su propio token (devices.push_hash). El token solo sirve
  para reportar el estado de ESE equipo: no da acceso a nada del portal.
- Sin GUI, sin consola, sin comandos: no existe ningún canal del portal hacia el firewall (ni para admins).
- El reporte se normaliza al mismo formato que el inventario de los GL.iNet (extra.servers), así la etiqueta SERVER,
  la ficha y los avisos por mail funcionan igual.
"""
import hashlib
import os
import re
import time

BASE = os.path.dirname(__file__)
OFFLINE_AFTER = 180          # sin reportes durante 3 min -> offline
MIN_INTERVAL = 20            # reportes más seguidos se ignoran
MAX_BODY = 512 * 1024
DEVID_RE = re.compile(r"^opn-[a-z0-9]{6}$")


def agent_bytes():
    with open(os.path.join(BASE, "opn_agent.py"), "rb") as f:
        return f.read()


def agent_sha():
    return hashlib.sha256(agent_bytes()).hexdigest()


def install_cmd(url, token):
    return (f"fetch -qo /tmp/trc-opn.sh {url}/opn/install.sh && sh /tmp/trc-opn.sh {url} {token} {agent_sha()}"
            f"; rm -f /tmp/trc-opn.sh")


def _s(v, n=80):
    return str(v)[:n] if v is not None else None


def _i(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _f(v):
    try:
        return float(str(v).split()[0])
    except (TypeError, ValueError, IndexError):
        return None


def normalize(rep, now):
    """Reporte del agente -> (campos de devices, extra). Todo acotado y tipado: el reporte viene de afuera."""
    sy = rep.get("system") if isinstance(rep.get("system"), dict) else {}
    mem = sy.get("mem") if isinstance(sy.get("mem"), dict) else {}
    disk = sy.get("disk") if isinstance(sy.get("disk"), dict) else {}
    upd = sy.get("updates") if isinstance(sy.get("updates"), dict) else None
    ifs = []
    for i in (rep.get("interfaces") or [])[:24]:
        if isinstance(i, dict) and i.get("dev") not in ("lo0", "wireguard", "enc0", "pflog0", "pfsync0"):
            ifs.append({"name": _s(i.get("name"), 20), "descr": _s(i.get("descr"), 40), "dev": _s(i.get("dev"), 20),
                        "ip": _s(i.get("ip"), 45), "up": bool(i.get("up"))})
    gws = []
    for g in (rep.get("gateways") or [])[:16]:
        if isinstance(g, dict):
            st = (_s(g.get("status"), 20) or "").lower()
            gws.append({"name": _s(g.get("name"), 60), "status": st, "ok": st in ("none", "online", "ok", ""),
                        "delay": _f(g.get("delay")), "loss": _f(g.get("loss")), "monitor": _s(g.get("monitor"), 45)})
    servers = []
    for s in (rep.get("wireguard") or [])[:8]:
        if not isinstance(s, dict):
            continue
        peers = []
        for p in (s.get("peers") or [])[:300]:
            if not isinstance(p, dict):
                continue
            hs = _i(p.get("handshake"))
            ago = (now - hs) if hs else None
            peers.append({"name": _s(p.get("name")) or "—", "ip": _s(p.get("ip"), 45), "endpoint": _s(p.get("endpoint"), 45),
                          "handshake": hs, "handshake_ago": ago, "connected": bool(ago is not None and ago < 300),
                          "rx": _i(p.get("rx")), "tx": _i(p.get("tx"))})
        peers.sort(key=lambda p: (not p["connected"], (p["name"] or "").lower()))
        en, up = bool(s.get("enabled")), bool(s.get("up"))
        servers.append({"type": "WireGuard", "name": _s(s.get("name"), 60), "enabled": en, "up": up, "active": en and up,
                        "port": _s(s.get("port"), 8), "subnet": _s(s.get("subnet"), 45), "peers": peers,
                        "online": sum(1 for p in peers if p["connected"])})
    wan = next((i for i in ifs if i["name"] == "wan"), None)
    fields = {"model": "OPNsense", "fw": _s(sy.get("version"), 40), "hostname": _s(sy.get("hostname"), 80),
              "uptime": _i(sy.get("uptime")), "wan_ip": wan["ip"] if wan else None}
    extra = {"kind": "opnsense", "at": now, "agent": _s(rep.get("agent"), 10),
             "system": {"load": [_f(v) for v in (sy.get("load") or [])[:3]], "ncpu": _i(sy.get("ncpu")),
                        "mem": {"total": _i(mem.get("total")), "used": _i(mem.get("used"))} if mem else None,
                        "disk": {"total": _i(disk.get("total")), "used": _i(disk.get("used"))} if disk else None,
                        "updates": {"count": _i(upd.get("count")), "latest": _s(upd.get("latest"), 30),
                                    "checked": _i(upd.get("checked"))} if upd else None},
             "interfaces": ifs, "gateways": gws, "servers": servers, "vpn": []}
    return fields, extra


def fw_status(extra):
    u = (extra.get("system") or {}).get("updates")
    if not u or u.get("count") is None:
        return "unknown", None
    return ("outdated" if u["count"] > 0 else "current"), u.get("latest")
