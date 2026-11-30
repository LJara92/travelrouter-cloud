"""Test de velocidad corrido DESDE el router (no desde la compu de quien mira el portal).

Mide la conexión a Internet del propio travel router contra la red de Cloudflare: latencia, bajada y subida,
con 4 conexiones en paralelo durante unos segundos cada una. El tráfico propio del router en GL.iNet sale por
el uplink (WAN / repetidor / celular), así que el resultado refleja al proveedor de Internet del lugar.

Cloudflare exige el header Referer en /meta y rechaza (403) descargas de 100 MB o más por pedido.
Todo entra en una sola llamada a rttys (límite ~30 s): ~4 s de ping + 6 s de bajada + 6 s de subida.
"""
import json
import time

from .db import q, q1, x

DURATION = 6          # segundos por fase
STREAMS = 4
COOLDOWN = 60         # entre tests del mismo equipo
WAIT = 28             # espera máxima de rttys

SCRIPT = r'''
command -v curl >/dev/null 2>&1 || { echo "err=sin_curl"; exit 0; }
U=https://speed.cloudflare.com; T=%(dur)d; D=/tmp/trc-st.$$; mkdir -p $D; R="Referer: $U/"
M=$(curl -s -m 4 -H "$R" $U/meta 2>/dev/null)
echo "meta=$(echo "$M" | tr -d '\n')"
PW="-W 2"; [ "$(uname -s)" = FreeBSD ] && PW="-W 2000"     # en FreeBSD (OPNsense) -W va en milisegundos
P=$(ping -c 5 $PW 1.1.1.1 2>/dev/null)
echo "loss=$(echo "$P" | sed -n 's/.* \([0-9.]*\)%% packet loss.*/\1/p')"
echo "rtt=$(echo "$P" | sed -n 's/.*= \([0-9.]*\)\/\([0-9.]*\)\/\([0-9.]*\).*/\1 \2 \3/p')"
i=0; while [ $i -lt %(streams)d ]; do i=$((i+1))
  curl -s -o /dev/null -m $T -H "$R" -w '%%{speed_download} %%{size_download}\n' "$U/__down?bytes=90000000" > $D/d$i 2>/dev/null &
done; wait
echo "dl=$(cat $D/d* 2>/dev/null | awk '{s+=$1; b+=$2} END {printf "%%d %%d", s, b}')"
i=0; while [ $i -lt %(streams)d ]; do i=$((i+1))
  ( dd if=/dev/zero bs=65536 count=400 2>/dev/null | curl -s -o /dev/null -m $T -X POST -H "$R" \
      -H 'Content-Type: application/octet-stream' -T - -w '%%{speed_upload} %%{size_upload}\n' "$U/__up" ) > $D/u$i 2>/dev/null &
done; wait
echo "ul=$(cat $D/u* 2>/dev/null | awk '{s+=$1; b+=$2} END {printf "%%d %%d", s, b}')"
rm -rf $D
''' % {"dur": DURATION, "streams": STREAMS}

_running = set()


def parse(out):
    kv = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            kv[k.strip()] = v.strip()
    if kv.get("err"):
        return {"error": kv["err"]}
    r = {}
    try:
        m = json.loads(kv.get("meta") or "{}")
    except ValueError:
        m = {}
    r["ip"] = m.get("clientIp")
    r["isp"] = m.get("asOrganization")
    r["place"] = ", ".join(p for p in (m.get("city"), m.get("country")) if p) or None
    colo = m.get("colo")           # Cloudflare lo devuelve como objeto {iata, city, ...}
    if isinstance(colo, dict):
        colo = " · ".join(v for v in (colo.get("city"), colo.get("iata")) if v) or None
    r["colo"] = colo
    rtt = (kv.get("rtt") or "").split()
    r["ping"] = float(rtt[1]) if len(rtt) == 3 else None
    r["jitter"] = round(float(rtt[2]) - float(rtt[0]), 1) if len(rtt) == 3 else None
    r["loss"] = float(kv["loss"]) if kv.get("loss") else None
    used = 0
    for k in ("dl", "ul"):
        p = (kv.get(k) or "").split()
        r[k] = int(p[0]) * 8 if len(p) == 2 else None      # bytes/s -> bits/s
        used += int(p[1]) if len(p) == 2 else 0
    r["used"] = used
    if not r["dl"] and not r["ul"]:
        r["error"] = "sin_internet" if r["ping"] is None else "sin_resultado"
    return r


def last_for(grp, devid, n=5):
    rows = q("SELECT * FROM speedtests WHERE grp=? AND devid=? ORDER BY id DESC LIMIT ?", (grp, devid, n))
    out = []
    for row in rows:
        d = dict(row)
        try:
            d.update(json.loads(d.pop("data") or "{}"))
        except ValueError:
            pass
        out.append(d)
    return out


def store(grp, devid, username, res):
    x("INSERT INTO speedtests (grp, devid, ts, username, ok, data) VALUES (?,?,?,?,?,?)",
      (grp, devid, int(time.time()), username, 0 if res.get("error") else 1, json.dumps(res)))


# ---- OPNsense: el portal no puede entrar; deja el pedido en una cola y el agente lo toma al consultar ----
TASK_PICKUP = 300     # pedido sin tomar en 5 min (agente caído): vence
TASK_RUN = 180        # tomado y sin resultado en 3 min: falla


def pending(grp, devid):
    """Pedido de speedtest en curso para un OPNsense (o None). Vence los pedidos viejos."""
    now = int(time.time())
    for t in q("SELECT * FROM opn_tasks WHERE grp=? AND devid=? AND done_at IS NULL", (grp, devid)):
        if (t["taken_at"] and now - t["taken_at"] > TASK_RUN) or (not t["taken_at"] and now - t["created"] > TASK_PICKUP):
            x("UPDATE opn_tasks SET done_at=? WHERE id=?", (now, t["id"]))
            store(grp, devid, t["username"], {"error": "sin_respuesta" if t["taken_at"] else "no_tomado"})
        else:
            return dict(t)
    return None


def enqueue(grp, devid, username):
    return x("INSERT INTO opn_tasks (grp, devid, type, username, created) VALUES (?,?,'speedtest',?,?)",
             (grp, devid, username, int(time.time())))


def too_soon(grp, devid):
    """Segundos que faltan para poder repetir el test (0 si se puede)."""
    if (grp, devid) in _running or pending(grp, devid):
        return COOLDOWN
    r = q1("SELECT ts FROM speedtests WHERE grp=? AND devid=? ORDER BY id DESC LIMIT 1", (grp, devid))
    return max(0, COOLDOWN - (int(time.time()) - r["ts"])) if r else 0


async def run(api, grp, devid, username, uplink):
    _running.add((grp, devid))
    try:
        try:
            code, out, err = await api.cmd(grp, devid, SCRIPT, wait=WAIT)
            res = parse(out)
        except Exception as e:      # timeout de rttys, equipo que se cayó, etc.
            res = {"error": "sin_respuesta", "detail": str(e)[:200]}
        res["uplink"] = uplink
        store(grp, devid, username, res)
        return res
    finally:
        _running.discard((grp, devid))
