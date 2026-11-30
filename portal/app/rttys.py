"""Cliente de la API de rttys 5.x (solo red interna) + inventario periódico de los equipos."""
import asyncio
import base64
import logging
import os
import time

import httpx

from .db import q, q1, x

log = logging.getLogger("trc.rttys")

RTTYS_URL = os.environ.get("TRC_RTTYS_URL", "http://rttys:5913")
RTTYS_PASSWORD = os.environ.get("TRC_RTTYS_PASSWORD", "")
# rttys reenvía los headers originales al user-hook: con esto el hook sabe que la llamada viene del portal
PORTAL_KEY = os.environ.get("TRC_PORTAL_KEY", "")
POLL_SECONDS = int(os.environ.get("TRC_POLL_SECONDS", "20"))
INVENTORY_EVERY = int(os.environ.get("TRC_INVENTORY_EVERY", "900"))
PUBLIC_URL = os.environ.get("TRC_PUBLIC_URL", "").rstrip("/")
# En producción los routers entran por Traefik: rttys ve la IP del proxy, no la del router.
IP_FROM_INVENTORY = os.environ.get("TRC_IP_FROM_INVENTORY", "0") == "1"

# Corre en el router (busybox). Lee primero la info de GL.iNet; en el simulador, /sim/gl-hw-info.
INVENTORY_SH = r"""
d=/proc/gl-hw-info; [ -d "$d" ] || d=/sim/gl-hw-info
r(){ [ -r "$1" ] && head -n1 "$1" 2>/dev/null | tr -d '\r\n'; }
echo "model=$(r $d/model)"
echo "mac=$(r $d/device_mac)"
echo "ddns=$(r $d/device_ddns)"
fw=$(r /etc/glversion); [ -n "$fw" ] || fw=$(r /sim/glversion); echo "fw=$fw"
echo "fwbuild=$(r /etc/version.date)"
h=$(uci -q get system.@system[0].hostname 2>/dev/null); [ -n "$h" ] || h=$(cat /proc/sys/kernel/hostname); echo "host=$h"
w=$(ubus call network.interface.wan status 2>/dev/null | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null)
[ -n "$w" ] || w=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'); echo "wan=$w"
echo "uptime=$(cut -d. -f1 /proc/uptime)"
echo "now=$(date +%s)"
dev=$(ip route show default 2>/dev/null | head -n1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
ifc=$(ubus call network.interface dump 2>/dev/null | jsonfilter -e "@.interface[@.l3_device='$dev'].interface" 2>/dev/null | head -n1)
echo "uplink=$ifc"; echo "uplink_dev=$dev"
echo "wan_proto=$(ubus call network.interface.$ifc status 2>/dev/null | jsonfilter -e '@.proto' 2>/dev/null)"
echo "wan_gw=$(ip route show default 2>/dev/null | head -n1 | sed -n 's/.*via \([0-9.]*\).*/\1/p')"
echo "wan_dns=$(ubus call network.interface.$ifc status 2>/dev/null | jsonfilter -e '@["dns-server"][*]' 2>/dev/null | tr '\n' ' ')"
echo "clients=$(grep -c . /tmp/dhcp.leases 2>/dev/null)"
# equipos conectados ahora: WiFi = estaciones asociadas a las redes que emite el router (no la del hotel en modo repetidor);
# cable = MACs aprendidas en los bridges locales que no están en el WiFi (tabla del bridge; si no hay "bridge", vecinos ARP).
W=$(for i in $(iw dev 2>/dev/null | awk '$1=="Interface"{n=$2} $1=="type"&&$2=="AP"{print n}'); do
  iw dev $i station dump 2>/dev/null | awk '$1=="Station"{print tolower($2)}'; done | sort -u)
if command -v bridge >/dev/null 2>&1; then src=fdb
  L=$(bridge fdb show 2>/dev/null | awk '/ master br-/ && !/permanent/ {print tolower($1)}' | sort -u)
else src=neigh
  L=$(ip neigh show 2>/dev/null | awk '$3 ~ /^br-/ && $5 ~ /:/ && $NF !~ /FAILED|INCOMPLETE/ {print tolower($5)}' | sort -u)
fi
echo "lan=$(printf '%s\n' "$W" | grep -c :)|$(printf '%s\n' "$L" | grep -vxF "$W" | grep -c :)|$src"
for i in $(uci -q show wireless 2>/dev/null | sed -n "s/^wireless\.\([^.=]*\)=wifi-iface$/\1/p"); do
  rd=$(uci -q get wireless.$i.device); echo "wifi=$i|$rd|$(uci -q get wireless.$i.disabled)|$(uci -q get wireless.$rd.disabled)|$(uci -q get wireless.$i.ssid)"
done
for i in $(uci -q show network 2>/dev/null | sed -n "s/^network\.\([^.=]*\)=interface$/\1/p"); do
  p=$(uci -q get network.$i.proto); case "$p" in wgclient|ovpnclient) ;; *) continue ;; esac
  cfg=$(uci -q get network.$i.config); dis=$(uci -q get network.$i.disabled)
  up=$(ubus call network.interface.$i status 2>/dev/null | jsonfilter -e '@.up' 2>/dev/null)
  ip4=$(ip -4 -o addr show dev $i 2>/dev/null | awk '{print $4}' | head -n1)
  if [ "$p" = wgclient ]; then
    name=$(uci -q get wireguard.$cfg.name); g=$(uci -q get wireguard.$cfg.group_id); grp=$(uci -q get wireguard.group_$g.group_name)
    ep=$(wg show $i endpoints 2>/dev/null | awk '{print $2}' | head -n1); [ -n "$ep" ] || ep=$(uci -q get wireguard.$cfg.end_point)
    hs=$(wg show $i latest-handshakes 2>/dev/null | awk '{print $2}' | head -n1)
    trf=$(wg show $i transfer 2>/dev/null | awk '{print $2" "$3}' | head -n1)
  else
    name=$(uci -q get ovpnclient.$cfg.name); g=$(uci -q get ovpnclient.$cfg.group_id); grp=$(uci -q get ovpnclient.group_$g.group_name)
    ep=""; hs=""; trf="$(cat /sys/class/net/$i/statistics/rx_bytes 2>/dev/null) $(cat /sys/class/net/$i/statistics/tx_bytes 2>/dev/null)"
  fi
  t=$(uci -q show route_policy | grep -F ".via='$i'" | grep -v gl_process | head -n1 | cut -d. -f2)
  tn=""; ks=""; ren=""; [ -n "$t" ] && { tn=$(uci -q get route_policy.$t.name); ks=$(uci -q get route_policy.$t.killswitch); ren=$(uci -q get route_policy.$t.enabled); }
  echo "vpn=$p|$i|${dis:-0}|$up|$tn|$ks|$name|$grp|$ip4|$ep|$hs|$trf|$ren"
done
# servidores VPN (el TR hace de servidor para otros equipos). De wg solo se leen nombre, IP, handshake y tráfico: nunca claves.
if [ "$(uci -q get network.wgserver.proto)" = wgserver ]; then
  up=$(ubus call network.interface.wgserver status 2>/dev/null | jsonfilter -e '@.up' 2>/dev/null)
  echo "vsrv=wg|$(uci -q get network.wgserver.disabled)|$up|$(uci -q get wireguard_server.main_server.port)|$(uci -q get wireguard_server.main_server.address_v4)"
  D=$(wg show wgserver dump 2>/dev/null | tail -n +2 | awk '{print $1" "$5" "$6" "$7}')
  for s in $(uci -q show wireguard_server 2>/dev/null | sed -n "s/^wireguard_server\.\([^.=]*\)=peers$/\1/p" | head -n 100); do
    pk=$(uci -q get wireguard_server.$s.public_key)
    l=$(echo "$D" | awk -v k="$pk" '$1==k {print $2"|"$3"|"$4}')
    echo "vpeer=wg|$(uci -q get wireguard_server.$s.name | tr -d '|')|$(uci -q get wireguard_server.$s.client_ip)|$l"
  done
fi
if [ "$(uci -q get ovpnserver.global.enable)" = 1 ]; then
  up=false; pidof openvpn >/dev/null 2>&1 && up=true
  echo "vsrv=ovpn|0|$up|$(uci -q get ovpnserver.vpn.port)|$(uci -q get ovpnserver.vpn.subnet)"
fi
if grep -qx /etc/rc.d/S99tr-cloud /etc/sysupgrade.conf 2>/dev/null && grep -q '# tr-cloud$' /etc/rc.local 2>/dev/null; then echo persist=1; else echo persist=0; fi
[ -f /tmp/upgrade_status ] && echo "upg=$(cat /tmp/upgrade_status)"
if [ -n "$PUB_URL" ]; then p=$(curl -fsS -m 6 "$PUB_URL/myip" 2>/dev/null || wget -qO- -T 6 "$PUB_URL/myip" 2>/dev/null); echo "pub=$p"; fi
"""


class Rttys:
    def __init__(self):
        self.http = httpx.AsyncClient(base_url=RTTYS_URL, timeout=40,
                                      headers={"X-Portal-Key": PORTAL_KEY})

    async def _signin(self):
        r = await self.http.post("/api/signin", json={"password": RTTYS_PASSWORD})
        r.raise_for_status()

    async def _req(self, method, path, **kw):
        r = await self.http.request(method, path, **kw)
        if r.status_code == 401:
            await self._signin()
            r = await self.http.request(method, path, **kw)
        return r

    async def groups(self):
        r = await self._req("GET", "/api/groups")
        r.raise_for_status()
        return r.json()

    async def devs(self, group):
        r = await self._req("GET", "/api/devs", params={"group": group})
        r.raise_for_status()
        return r.json()

    async def cmd(self, group, devid, script, username="root", wait=30):
        """Corre `sh -c script` en el equipo. Devuelve (code, stdout, stderr) o lanza RuntimeError."""
        r = await self._req("POST", f"/api/cmd/{devid}", params={"group": group, "wait": wait},
                            json={"username": username, "cmd": "sh", "params": ["-c", script]})
        if r.status_code != 200:
            raise RuntimeError(f"rttys respondió {r.status_code}")
        d = r.json()
        if "err" in d:
            raise RuntimeError(d.get("msg") or f"error {d['err']}")
        return d.get("code", -1), _b64(d.get("stdout", "")), _b64(d.get("stderr", ""))


def _b64(s):
    if not s:
        return ""
    try:
        return base64.b64decode(s, validate=True).decode("utf-8", "replace")
    except Exception:
        return s


def parse_extra(out):
    """Arma el JSON del inventario ampliado (líneas repetidas wifi=/vpn= son listas)."""
    kv, wifi, vpn, servers, peers = {}, [], [], [], []
    for line in out.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "wifi":
            p = (v.split("|") + [""] * 5)[:5]
            wifi.append({"iface": p[0], "radio": p[1], "on": p[2] != "1" and p[3] != "1", "ssid": p[4][:64]})
        elif k == "vpn":
            p = (v.split("|") + [""] * 13)[:13]
            rx, _, tx = (p[11] or "").partition(" ")
            vpn.append({"type": "WireGuard" if p[0] == "wgclient" else "OpenVPN", "iface": p[1], "enabled": p[2] != "1" and p[12] != "0",
                        "up": p[3] == "true", "tunnel": p[4][:60], "killswitch": p[5] == "1", "profile": p[6][:80],
                        "group": p[7][:80], "ip": p[8], "endpoint": p[9][:80],
                        "handshake": int(p[10]) if p[10].isdigit() else None,
                        "rx": int(rx) if rx.isdigit() else None, "tx": int(tx) if tx.isdigit() else None})
        elif k == "vsrv":
            p = (v.split("|") + [""] * 5)[:5]
            servers.append({"type": "WireGuard" if p[0] == "wg" else "OpenVPN", "enabled": p[1] != "1", "up": p[2] == "true",
                            "port": p[3][:8], "subnet": p[4][:45], "peers": []})
        elif k == "lan":
            p = (v.split("|") + [""] * 3)[:3]
            if p[0].isdigit() and p[1].isdigit():
                kv["_lan"] = {"wifi": int(p[0]), "wired": int(p[1]), "src": p[2][:8]}
        elif k == "vpeer":
            p = (v.split("|") + [""] * 6)[:6]
            peers.append({"kind": p[0], "name": p[1][:80], "ip": p[2][:45],
                          "handshake": int(p[3]) if p[3].isdigit() and p[3] != "0" else None,
                          "rx": int(p[4]) if p[4].isdigit() else None, "tx": int(p[5]) if p[5].isdigit() else None})
        else:
            kv[k] = v
    now = int(kv["now"]) if kv.get("now", "").isdigit() else int(time.time())
    for t in vpn:
        recent = t["handshake"] and now - t["handshake"] < 300
        t["connected"] = bool(t["enabled"] and t["up"] and (recent if t["type"] == "WireGuard" else True))
        t["handshake_ago"] = (now - t["handshake"]) if t["handshake"] else None
    for pe in peers:
        pe["handshake_ago"] = (now - pe["handshake"]) if pe["handshake"] else None
        pe["connected"] = bool(pe["handshake"] and now - pe["handshake"] < 300)
        srv = next((x for x in servers if (x["type"] == "WireGuard") == (pe.pop("kind") == "wg")), None)
        if srv:
            srv["peers"].append(pe)
    for x in servers:
        x["active"] = x["enabled"] and x["up"]
        x["online"] = sum(1 for pe in x["peers"] if pe["connected"])
        x["peers"].sort(key=lambda pe: (not pe["connected"], pe["name"].lower()))
    c = kv.get("clients", "")
    return {"uplink": kv.get("uplink") or None, "uplink_dev": kv.get("uplink_dev") or None,
            "wan_proto": kv.get("wan_proto") or None, "wan_gw": kv.get("wan_gw") or None,
            "wan_dns": [x for x in (kv.get("wan_dns") or "").split() if x][:4],
            "clients": int(c) if c.isdigit() else None, "lan": kv.get("_lan"), "wifi": wifi, "vpn": vpn, "servers": servers,
            "persist": kv.get("persist") == "1" if "persist" in kv else None, "upg": kv.get("upg") or None,
            "at": int(time.time())}


def parse_kv(out):
    res = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k.strip()] = v.strip()
    return res


async def inventory(api: Rttys, grp, devid):
    script = (f"PUB_URL='{PUBLIC_URL}'\n" if PUBLIC_URL else "") + INVENTORY_SH
    code, out, err = await api.cmd(grp, devid, script, wait=20)
    kv = parse_kv(out)
    import json as _json
    x("UPDATE devices SET extra=? WHERE grp=? AND devid=?", (_json.dumps(parse_extra(out)), grp, devid))
    pub = kv.get("pub", "")
    if pub and len(pub) <= 45 and all(ch in "0123456789abcdefABCDEF.:" for ch in pub):
        x("UPDATE devices SET public_ip=? WHERE grp=? AND devid=?", (pub, grp, devid))
    up = kv.get("uptime")
    x("""UPDATE devices SET model=?, fw=?, fw_build=?, mac=?, ddns=?, hostname=?, wan_ip=?, uptime=?, inv_at=?
         WHERE grp=? AND devid=?""",
      (kv.get("model") or None, kv.get("fw") or None, kv.get("fwbuild") or None, (kv.get("mac") or "").upper() or None,
       kv.get("ddns") or None, kv.get("host") or None, kv.get("wan") or None,
       int(up) if up and up.isdigit() else None, int(time.time()), grp, devid))
    return kv


async def poll_once(api: Rttys):
    now = int(time.time())
    seen = set()
    for g in await api.groups():
        for d in await api.devs(g):
            key = (d.get("group") or g, d["id"])
            seen.add(key)
            row = q1("SELECT * FROM devices WHERE grp=? AND devid=?", key)
            since = now - int(d.get("connected") or 0)
            if row is None:
                client = q1("SELECT id FROM clients WHERE slug=?", (key[0],))
                x("""INSERT INTO devices (grp, devid, client_id, description, public_ip, online, connected_since,
                     uptime, first_seen, last_seen) VALUES (?,?,?,?,?,1,?,?,?,?)""",
                  (key[0], key[1], client["id"] if client else None, d.get("description") or d.get("desc"),
                   None if IP_FROM_INVENTORY else d.get("ipaddr"), since, d.get("uptime"), now, now))
            else:
                # conexión nueva (reboot, corte de internet): volver a leer el inventario
                reconnected = not row["online"] or abs((row["connected_since"] or 0) - since) > 90
                x("""UPDATE devices SET online=1, public_ip=COALESCE(?, public_ip), connected_since=?, last_seen=?, description=?,
                     inv_at=CASE WHEN ? THEN NULL ELSE inv_at END WHERE grp=? AND devid=?""",
                  (None if IP_FROM_INVENTORY else d.get("ipaddr"), since, now, d.get("description") or d.get("desc"), 1 if reconnected else 0,
                   key[0], key[1]))
    # OPNsense: no pasan por rttys; offline si dejan de reportar
    x("UPDATE devices SET online=0 WHERE kind='opnsense' AND online=1 AND last_seen < ?", (now - 180,))
    for row in q("SELECT grp, devid FROM devices WHERE online=1 AND kind<>'opnsense'"):
        if (row["grp"], row["devid"]) not in seen:
            x("UPDATE devices SET online=0 WHERE grp=? AND devid=?", (row["grp"], row["devid"]))
    # inventario: equipos nuevos o con datos viejos
    stale = [r for r in q("SELECT grp, devid FROM devices WHERE online=1 AND revoked=0 AND kind<>'opnsense' AND (inv_at IS NULL OR inv_at < ?)",
                          (now - INVENTORY_EVERY,))]
    for r in stale[:20]:
        try:
            await inventory(api, r["grp"], r["devid"])
        except Exception as e:
            log.warning("inventario %s/%s: %s", r["grp"], r["devid"], e)


async def poller(api: Rttys):
    while True:
        try:
            await poll_once(api)
        except Exception as e:
            log.warning("poll rttys: %s", e)
        await asyncio.sleep(POLL_SECONDS)
