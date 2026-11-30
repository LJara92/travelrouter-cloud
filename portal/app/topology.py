"""Topología: qué equipos se conectan a cada servidor VPN de la flota.

Se arma solo con el último inventario de cada equipo (no consulta a los routers):
- Host: un equipo con un servidor VPN habilitado (travel router con WireGuard/OpenVPN server, u OPNsense con WireGuard).
- Hijos: los peers configurados en ese servidor. Un peer es un equipo de la flota si algún router visible tiene una VPN
  cliente con esa misma IP de túnel; como casi todos los servidores GL.iNet usan la misma red (10.0.0.0/24), cuando hay
  más de un candidato se desempata por el endpoint (IP pública o DDNS del host) y por el cliente.
- Lo que no matchea es un equipo "fuera de la flota" (celular, notebook…): solo se conoce nombre e IP de la VPN.
Solo se usan equipos que el usuario ya puede ver, así que nadie ve routers de otros clientes.
"""
import json
import time

ONLINE_HS = 300     # handshake de WireGuard más reciente que esto = conectado (igual que en el inventario)


def _extra(d):
    try:
        return json.loads(d["extra"]) if d["extra"] else {}
    except Exception:
        return {}


def _ip(v):
    return (v or "").split("/")[0].split(",")[0].strip()


def _host(ep):
    """'1.2.3.4:51820' / '[::1]:51820' / 'abc.glddns.com:51820' -> host en minúsculas."""
    ep = (ep or "").strip().lower()
    if ep.startswith("["):
        return ep[1:].split("]")[0]
    return ep.rsplit(":", 1)[0] if ep.count(":") == 1 else ep


def _name(d):
    return d["label"] or d["hostname"] or d["devid"]


def _servers(d, ex):
    """Servidores VPN habilitados del equipo, en un formato común para TR y OPNsense."""
    if not ex.get("servers") and ex.get("wireguard"):     # formato crudo del agente OPNsense (el portal lo normaliza en "servers")
        now = ex.get("now") or ex.get("at") or int(time.time())
        out = []
        for s in ex.get("wireguard") or []:
            if not s.get("enabled"):
                continue
            peers = [{"name": p.get("name") or "", "ip": _ip(p.get("ip")),
                      "handshake_ago": (now - p["handshake"]) if p.get("handshake") else None,
                      "connected": bool(p.get("handshake") and now - p["handshake"] < ONLINE_HS)}
                     for p in s.get("peers", [])]
            out.append({"type": "WireGuard", "active": bool(s.get("up")), "subnet": s.get("subnet"), "peers": peers})
        return out
    return [{"type": s.get("type"), "active": bool(s.get("active")), "subnet": s.get("subnet"),
             "peers": [{"name": p.get("name") or "", "ip": _ip(p.get("ip")), "handshake_ago": p.get("handshake_ago"),
                        "connected": bool(p.get("connected"))} for p in s.get("peers", [])]}
            for s in ex.get("servers") or [] if s.get("enabled")]


def _node(d, ex):
    return {"grp": d["grp"], "devid": d["devid"], "name": _name(d), "client": d["client"], "client_id": d["client_id"],
            "model": "OPNsense" if d["kind"] == "opnsense" else (d["model"] or "").upper() or None, "mac": d["mac"],
            "hostname": d["hostname"], "online": bool(d["online"]), "last_seen": d["last_seen"], "lan": ex.get("lan"), "inv_at": ex.get("at"),
            "opn": d["kind"] == "opnsense"}


def build(devs):
    """devs: equipos visibles para el usuario (filas de devices + client). Devuelve (hubs, sueltos_por_cliente)."""
    devs = [d for d in devs if not d["revoked"]]
    exs = {(d["grp"], d["devid"]): _extra(d) for d in devs}
    # VPN cliente de cada router: IP de túnel -> [(equipo, host del endpoint)]
    by_ip = {}
    for d in devs:
        for v in exs[(d["grp"], d["devid"])].get("vpn") or []:
            if v.get("enabled") and _ip(v.get("ip")):
                by_ip.setdefault(_ip(v.get("ip")), []).append((d, _host(v.get("endpoint"))))
    hubs, used, pend = [], set(), []
    for d in devs:
        ex = exs[(d["grp"], d["devid"])]
        srvs = _servers(d, ex)
        if not srvs:
            continue
        hub = _node(d, ex)
        hub_up = hub["online"] and any(s["active"] for s in srvs)
        hub.update(types=sorted({s["type"] for s in srvs if s["type"]}), subnet=srvs[0]["subnet"], up=hub_up, kids=[])
        names = {x.lower() for x in (d["public_ip"], d["wan_ip"]) if x}
        ddns = (d["ddns"] or "").lower()
        for s in srvs:
            for p in s["peers"]:
                kid = {"peer": p["name"], "ip": p["ip"], "handshake_ago": p["handshake_ago"],
                       "connected": bool(hub_up and p["connected"]), "name": p["name"] or p["ip"] or "—",
                       "ext": True, "online": False}
                hub["kids"].append(kid)
                pend.append((d, names, ddns, kid))
        hubs.append(hub)

    def ours(h, names, ddns):
        return bool(h) and (h in names or bool(ddns and h.startswith(ddns + ".")))

    # 1ª pasada: el endpoint del router apunta a este host; 2ª: mismo cliente. Solo si hay un único candidato.
    for strict in (True, False):
        for d, names, ddns, kid in pend:
            if not kid["ext"]:
                continue
            cands = [(c, h) for c, h in by_ip.get(kid["ip"], []) if c is not d and (c["grp"], c["devid"]) not in used]
            pick = [c for c, h in cands if ours(h, names, ddns)] if strict else \
                [c for c, h in cands if c["client_id"] == d["client_id"]]
            if len(pick) == 1:
                c = pick[0]
                used.add((c["grp"], c["devid"]))
                kid.update(_node(c, exs[(c["grp"], c["devid"])]), ext=False)
                kid["connected"] = kid["connected"] and kid["online"]
    for hub in hubs:
        hub["kids"].sort(key=lambda k: (k["ext"], not k["connected"], (k["name"] or "").lower()))
        hub["online_kids"] = sum(1 for k in hub["kids"] if k["connected"])
    hub_keys = {(h["grp"], h["devid"]) for h in hubs}
    solo = {}
    for d in devs:
        k = (d["grp"], d["devid"])
        if k not in hub_keys and k not in used:
            solo[d["client"] or "—"] = solo.get(d["client"] or "—", 0) + 1
    hubs.sort(key=lambda h: (h["client"] or "", not h["up"], h["name"].lower()))
    return hubs, solo
