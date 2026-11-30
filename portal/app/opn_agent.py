#!/usr/local/bin/python3
"""Agente de TravelRouter Cloud para OPNsense: SOLO LECTURA y SOLO SALIENTE.

Cada 60 s lee el estado del firewall y lo manda por HTTPS al portal con el token de este equipo.
No abre puertos, no crea túneles, no acepta comandos y no cambia nada de la configuración.
La única tarea que puede pedirle el portal es un test de velocidad, y el script del test vive acá (no lo manda el portal):
desde el portal no hay ningún camino de vuelta hacia este OPNsense (ni GUI ni consola).

Nunca se envían claves: de WireGuard solo nombre, IP de túnel, endpoint, último handshake y tráfico.

Config: /usr/local/etc/trc-opn.conf (URL=..., TOKEN=...), permisos 600.
Uso: trc-opn-agent [--once] [--print]
"""
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET

VERSION = "1.1"
CONF = os.environ.get("TRC_OPN_CONF", "/usr/local/etc/trc-opn.conf")
CONFIG_XML = os.environ.get("TRC_OPN_XML", "/conf/config.xml")
EVERY = 60            # reporte completo
TASK_EVERY = 15       # consulta liviana de tareas pendientes
# Única tarea que el agente sabe hacer: un test de velocidad FIJO (este mismo script, nunca uno que mande el portal).
SPEED_SH = r'''
command -v curl >/dev/null 2>&1 || { echo "err=sin_curl"; exit 0; }
U=https://speed.cloudflare.com; T=6; D=/tmp/trc-st.$$; mkdir -p $D; R="Referer: $U/"
M=$(curl -s -m 4 -H "$R" $U/meta 2>/dev/null)
echo "meta=$(echo "$M" | tr -d '\n')"
PW="-W 2"; [ "$(uname -s)" = FreeBSD ] && PW="-W 2000"     # en FreeBSD (OPNsense) -W va en milisegundos
P=$(ping -c 5 $PW 1.1.1.1 2>/dev/null)
echo "loss=$(echo "$P" | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p')"
echo "rtt=$(echo "$P" | sed -n 's/.*= \([0-9.]*\)\/\([0-9.]*\)\/\([0-9.]*\).*/\1 \2 \3/p')"
i=0; while [ $i -lt 4 ]; do i=$((i+1))
  curl -s -o /dev/null -m $T -H "$R" -w '%{speed_download} %{size_download}\n' "$U/__down?bytes=90000000" > $D/d$i 2>/dev/null &
done; wait
echo "dl=$(cat $D/d* 2>/dev/null | awk '{s+=$1; b+=$2} END {printf "%d %d", s, b}')"
i=0; while [ $i -lt 4 ]; do i=$((i+1))
  ( dd if=/dev/zero bs=65536 count=400 2>/dev/null | curl -s -o /dev/null -m $T -X POST -H "$R" \
      -H 'Content-Type: application/octet-stream' -T - -w '%{speed_upload} %{size_upload}\n' "$U/__up" ) > $D/u$i 2>/dev/null &
done; wait
echo "ul=$(cat $D/u* 2>/dev/null | awk '{s+=$1; b+=$2} END {printf "%d %d", s, b}')"
rm -rf $D
'''
os.environ["PATH"] = os.environ.get("PATH", "") + ":/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"


def sh(*cmd, timeout=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def sysctl(name):
    return sh("sysctl", "-n", name).strip()


def read_conf():
    c = {}
    with open(CONF) as f:
        for line in f:
            k, sep, v = line.strip().partition("=")
            if sep:
                c[k.strip()] = v.strip()
    return c


def txt(el, tag, default=""):
    x = el.find(tag) if el is not None else None
    return (x.text or "").strip() if x is not None and x.text else default


def system():
    out = {"version": sh("opnsense-version", "-v").strip() or None,
           "product": sh("opnsense-version", "-n").strip() or "OPNsense",
           "hostname": sh("hostname").strip() or None}
    m = re.search(r"sec = (\d+)", sysctl("kern.boottime"))
    out["uptime"] = int(time.time()) - int(m.group(1)) if m else None
    la = sysctl("vm.loadavg").strip("{} ").split()
    out["load"] = [float(v) for v in la[:3]] if len(la) >= 3 else None
    try:
        out["ncpu"] = int(sysctl("hw.ncpu"))
    except ValueError:
        out["ncpu"] = None
    try:
        page = int(sysctl("hw.pagesize"))
        total = int(sysctl("hw.physmem"))
        free = sum(int(sysctl(f"vm.stats.vm.v_{k}_count") or 0) for k in ("free", "inactive", "cache", "laundry"))
        out["mem"] = {"total": total, "used": max(0, total - free * page)}
    except ValueError:
        out["mem"] = None
    df = sh("df", "-k", "/").splitlines()
    if len(df) >= 2:
        p = df[-1].split()
        try:
            out["disk"] = {"total": int(p[1]) * 1024, "used": int(p[2]) * 1024}
        except (ValueError, IndexError):
            out["disk"] = None
    # actualizaciones: el resultado del último chequeo de firmware de OPNsense, si existe y es reciente
    try:
        st = os.stat("/tmp/pkg_upgrade.json")
        if time.time() - st.st_mtime < 7 * 86400:
            with open("/tmp/pkg_upgrade.json") as f:
                j = json.load(f)
            ups = len(j.get("upgrade_packages") or []) + len(j.get("new_packages") or [])
            out["updates"] = {"count": ups, "latest": j.get("product_latest") or (j.get("product") or {}).get("product_latest"),
                              "checked": int(st.st_mtime)}
    except Exception:
        pass
    return out


def interfaces(root):
    """Interfaces asignadas (WAN, LAN, OPTx) con su descripción e IPv4 actual."""
    ips = {}
    cur = None
    for line in sh("ifconfig", "-a").splitlines():
        m = re.match(r"^(\S+): flags=", line)
        if m:
            cur = m.group(1)
            ips[cur] = {"up": "<UP" in line, "ip": None}
            continue
        m = re.match(r"\s+inet (\d+\.\d+\.\d+\.\d+)", line)
        if m and cur and not ips[cur]["ip"]:
            ips[cur]["ip"] = m.group(1)
    out = []
    ifs = root.find("interfaces") if root is not None else None
    for el in list(ifs) if ifs is not None else []:
        dev = txt(el, "if")
        if not dev or txt(el, "enable") not in ("1", "yes") and el.tag not in ("wan", "lan"):
            continue
        st = ips.get(dev, {})
        out.append({"name": el.tag, "descr": txt(el, "descr") or el.tag.upper(), "dev": dev,
                    "ip": st.get("ip"), "up": st.get("up", False)})
    return out


def gateways():
    raw = sh("pluginctl", "-r", "return_gateways_status")
    try:
        j = json.loads(raw)
    except ValueError:
        return []
    items = []

    def walk(o):
        if isinstance(o, dict):
            if "status" in o and ("name" in o or "monitor" in o):
                items.append(o)
            else:
                for v in o.values():
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(j)
    out = []
    for g in items[:16]:
        out.append({"name": str(g.get("name") or "")[:60], "status": str(g.get("status") or "")[:20],
                    "delay": str(g.get("delay") or "")[:20], "loss": str(g.get("loss") or "")[:20],
                    "monitor": str(g.get("monitor") or "")[:45]})
    return out


def wireguard(root):
    wg = root.find("./OPNsense/wireguard") if root is not None else None
    if wg is None:
        return []
    peers = {}
    for c in wg.findall("./client/clients/client"):
        peers[c.get("uuid")] = {"name": txt(c, "name"), "pub": txt(c, "pubkey"), "ip": txt(c, "tunneladdress"),
                                "enabled": txt(c, "enabled") == "1"}
    live = {}
    for line in sh("wg", "show", "all", "dump").splitlines():
        p = line.split("\t")
        if len(p) == 9:        # línea de peer (las de interfaz tienen 5 campos y la clave privada: se ignoran)
            iface, pub, _psk, ep, _allowed, hs, rx, tx, _ka = p
            live[(iface, pub)] = {"endpoint": "" if ep == "(none)" else ep.rsplit(":", 1)[0],
                                  "hs": int(hs) if hs.isdigit() else 0, "rx": int(rx) if rx.isdigit() else 0,
                                  "tx": int(tx) if tx.isdigit() else 0}
    out = []
    general_on = txt(wg, "./general/enabled") == "1"
    for s in wg.findall("./server/servers/server"):
        iface = "wg" + (txt(s, "instance") or "0")
        srv = {"name": txt(s, "name")[:60], "iface": iface, "port": txt(s, "port")[:8],
               "subnet": txt(s, "tunneladdress").split(",")[0][:45],
               "enabled": general_on and txt(s, "enabled") == "1",
               "up": "UP" in (sh("ifconfig", iface).splitlines() or [""])[0], "peers": []}
        for uid in [u for u in txt(s, "peers").split(",") if u][:300]:
            pe = peers.get(uid)
            if not pe or not pe["enabled"]:
                continue
            lv = live.get((iface, pe["pub"]), {})
            srv["peers"].append({"name": pe["name"][:80], "ip": pe["ip"].split(",")[0][:45],
                                 "endpoint": lv.get("endpoint", "")[:45], "handshake": lv.get("hs") or None,
                                 "rx": lv.get("rx"), "tx": lv.get("tx")})
        out.append(srv)
    return out


def collect():
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except Exception:
        root = None
    return {"agent": VERSION, "now": int(time.time()), "system": system(), "interfaces": interfaces(root),
            "gateways": gateways(), "wireguard": wireguard(root)}


def call(conf, path, data=None):
    req = urllib.request.Request(conf["URL"].rstrip("/") + path, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + conf["TOKEN"],
                                          "User-Agent": "trc-opn-agent/" + VERSION}, method="POST")
    with urllib.request.urlopen(req, timeout=20, context=ssl.create_default_context()) as r:
        return r.status, json.loads(r.read() or b"{}")


def send(conf, data):
    return call(conf, "/api/opn/report", data)[0]


def default_iface():
    m = re.search(r"interface:\s*(\S+)", sh("route", "-n", "get", "default"))
    return m.group(1) if m else None


def run_tasks(conf):
    """Pregunta si hay tareas. Solo existe 'speedtest' (script fijo del agente): cualquier otra cosa se ignora."""
    st, j = call(conf, "/api/opn/tasks", {})
    for t in (j.get("tasks") or [])[:1]:
        if t.get("type") != "speedtest":
            continue
        try:
            out = subprocess.run(["sh", "-c", SPEED_SH], capture_output=True, text=True, timeout=90).stdout
        except Exception as e:
            out = "err=sin_respuesta"
        call(conf, "/api/opn/result", {"id": t.get("id"), "out": out[:20000], "iface": default_iface()})


def main():
    if "--print" in sys.argv:
        print(json.dumps(collect(), indent=1))
        return
    conf = read_conf()
    if "--once" in sys.argv:
        try:
            print("reporte enviado:", send(conf, collect()))
        except Exception as e:
            print("trc-opn-agent:", type(e).__name__, str(e)[:120], file=sys.stderr)
            sys.exit(1)
        return
    last = 0
    while True:
        try:
            if time.time() - last >= EVERY:
                last = time.time()
                send(conf, collect())
            run_tasks(conf)
        except Exception as e:
            print("trc-opn-agent:", type(e).__name__, str(e)[:120], file=sys.stderr)
        time.sleep(TASK_EVERY)


if __name__ == "__main__":
    main()
