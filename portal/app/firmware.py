"""Estado de firmware de cada equipo contra el catálogo oficial de GL.iNet.

Fuente: API pública que usa dl.gl-inet.com -> https://firmware-api.gl-inet.com/cloud-api/model/info?model=<modelo>
Cada versión trae etapa (RELEASE/TESTING/SNAPSHOT), fecha de compilación, enlace y SHA-256.
"""
import asyncio
import logging
import re
import time

import httpx

from .db import q, x

log = logging.getLogger("trc.firmware")
API = "https://firmware-api.gl-inet.com/cloud-api/model/info"
REFRESH_EVERY = 6 * 3600

# Versión mínima con el arreglo del incidente GoodCloud (aviso de GL.iNet del 2026-11-20)
SECURITY_MIN = {
    "mg1300": "4.11.1", "mt3000": "4.11.1", "mt6000": "4.11.1", "e5800": "4.10.3",
    "be3600": "4.10.2", "be9300": "4.10.2", "be14000": "4.9.3",
    "be6500": "4.9.1", "mt3600be": "4.9.1", "mt5000": "4.9.1", "be10000": "4.8.7",
    "ax1800": "4.8.4", "axt1800": "4.8.4", "sft1200": "4.8.4", "x3000": "4.8.4", "xe3000": "4.8.4",
    "mt2500": "4.7.14", "mt2500a": "4.7.14", "x2000": "4.7.14",
}

# estados, de peor a mejor (para ordenar y contar)
STATES = ("vulnerable", "outdated", "unofficial", "unknown", "current")


def parse(v):
    """'4.11.1' -> ((4, 11, 1), ''); '4.9.1-op25' -> ((4, 9, 1), 'op25')."""
    m = re.match(r"^\s*(\d+(?:\.\d+)*)(.*)$", v or "")
    if not m:
        return None, (v or "").strip()
    nums = tuple(int(n) for n in m.group(1).split("."))
    return nums + (0,) * (4 - len(nums)), m.group(2).strip(" -_")


def status(model, fw, fw_build, cat):
    """Devuelve (estado, detalle) para un equipo. cat: fila del catálogo o None."""
    if not model or not fw:
        return "unknown", ""
    model = model.lower()
    ver, suffix = parse(fw)
    if ver is None:
        return "unknown", ""
    smin = SECURITY_MIN.get(model)
    if smin and ver < parse(smin)[0]:
        return "vulnerable", smin
    if not cat or not cat["latest"]:
        return ("unofficial", "") if suffix else ("unknown", "")
    latest = parse(cat["latest"])[0]
    if suffix:
        return "unofficial", cat["latest"]
    if ver < latest:
        return "outdated", cat["latest"]
    if ver > latest:
        return "unofficial", cat["latest"]          # más nueva que la estable: beta/snapshot
    # misma versión: puede ser una compilación anterior (p. ej. 4.11.1 de prueba)
    if fw_build and cat["latest_build"] and fw_build[:10] < cat["latest_build"][:10]:
        return "outdated", cat["latest"]
    return "current", cat["latest"]


async def fetch_model(client, model):
    r = await client.get(API, params={"model": model}, timeout=20)
    r.raise_for_status()
    d = r.json()
    rel = [i for i in (d.get("info") or [])
           if (i.get("stage") or "").upper() == "RELEASE" and not i.get("partner")]
    if not rel:
        return None
    best = max(rel, key=lambda i: parse(i.get("version"))[0] or ())
    img = next((f for f in best.get("download") or [] if str(f.get("name", "")).endswith(".tar")), None) \
        or next(iter(best.get("download") or []), {})
    return {"latest": best.get("version"), "release_time": best.get("release_time"),
            "latest_build": img.get("compileTime"), "link": img.get("link"), "sha256": img.get("sha256"),
            "size": img.get("size"), "name": img.get("name")}


async def refresh_catalog(models=None):
    models = models or sorted({(r["model"] or "").lower() for r in q("SELECT DISTINCT model FROM devices") if r["model"]})
    if not models:
        return
    async with httpx.AsyncClient(headers={"User-Agent": "TravelRouterCloud/1.0"}) as c:
        for m in models:
            try:
                info = await fetch_model(c, m)
                if info:
                    x("""INSERT INTO firmware_catalog (model, latest, latest_build, release_time, link, sha256, size, name, checked_at, error)
                         VALUES (?,?,?,?,?,?,?,?,?,NULL) ON CONFLICT(model) DO UPDATE SET latest=excluded.latest,
                         latest_build=excluded.latest_build, release_time=excluded.release_time, link=excluded.link,
                         sha256=excluded.sha256, size=excluded.size, name=excluded.name, checked_at=excluded.checked_at, error=NULL""",
                      (m, info["latest"], info["latest_build"], info["release_time"], info["link"], info["sha256"],
                       info["size"], info["name"], int(time.time())))
            except Exception as e:
                log.warning("catálogo %s: %s", m, e)
                x("""INSERT INTO firmware_catalog (model, checked_at, error) VALUES (?,?,?)
                     ON CONFLICT(model) DO UPDATE SET checked_at=excluded.checked_at, error=excluded.error""",
                  (m, int(time.time()), str(e)[:200]))


UPGRADABLE = ("vulnerable", "outdated", "unofficial")


def upgrade_plan(d, cat, persist):
    """¿Se puede actualizar este equipo desde el portal? Devuelve (ok, motivo, comando, versión)."""
    st, _ = status(d["model"], d["fw"], d["fw_build"], cat)
    if not d["online"]:
        return False, "offline", None, None
    if d["revoked"]:
        return False, "revocado", None, None
    if not cat or not (cat["link"] and cat["sha256"] and cat["size"]):
        return False, "sin_catalogo", None, None
    if st not in UPGRADABLE:
        return False, "al_dia", None, cat["latest"]
    if not persist:
        return False, "sin_persistencia", None, cat["latest"]
    return True, "", upgrade_cmd(cat), cat["latest"]


def upgrade_cmd(cat):
    """Lo mismo que el botón Upgrade del panel de GL: one_click_upgrade baja la imagen oficial, verifica SHA-256 y firma
    de GL.iNet y la instala conservando la configuración (Keep Settings). Antes se verifica espacio y que el agente
    esté protegido para sobrevivir al upgrade."""
    import shlex
    link, sha, size = shlex.quote(cat["link"]), shlex.quote(cat["sha256"]), int(cat["size"])
    pre = ("command -v one_click_upgrade >/dev/null || { echo 'Este firmware no trae one_click_upgrade'; exit 1; }; "
           "grep -qx /etc/rc.d/S99tr-cloud /etc/sysupgrade.conf || { echo 'El agente no está protegido para el upgrade: primero Reparar agente'; exit 1; }; "
           f"F=$(df -k /tmp | awk 'NR==2{{print $4}}'); [ $((F*1024)) -gt {size + 30_000_000} ] || {{ echo 'No hay espacio libre en /tmp para la imagen'; exit 1; }}; "
           f"logger -t tr-cloud 'actualizando a {cat['latest']} desde TravelRouter Cloud'; "
           f"echo 'Descargando {cat['latest']} ({size // 1_000_000} MB), verificando y actualizando. El router se reinicia en unos minutos.'; ")
    return pre, f"one_click_upgrade {link} {sha} 1 0 0 '' {size}"


def catalog():
    return {r["model"]: r for r in q("SELECT * FROM firmware_catalog")}


async def refresher():
    """Catálogo completo cada 6 h; cada 10 min, solo los modelos nuevos que todavía no tiene."""
    await asyncio.sleep(15)
    last_full = 0
    while True:
        try:
            if time.time() - last_full > REFRESH_EVERY:
                await refresh_catalog(); last_full = time.time()
            else:
                have = set(catalog())
                missing = sorted({(r["model"] or "").lower() for r in q("SELECT DISTINCT model FROM devices") if r["model"]} - have)
                if missing:
                    await refresh_catalog(missing)
        except Exception as e:
            log.warning("refresh catálogo: %s", e)
        await asyncio.sleep(600)
