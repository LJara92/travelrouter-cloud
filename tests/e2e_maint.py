"""Inventario ampliado, Red y VPN, reparar agente y actualizar firmware (con lab/simgui1, router simulado)."""
import asyncio, json, re, time
import httpx
from app import security as sec
from app.db import q, q1, x
from app.rttys import Rttys, inventory

BASE = "http://127.0.0.1:8000"; G, D = "lab", "simgui1"
ok = lambda c, m: print(("OK   " if c else "FALLA") + " " + m)
admin = q1("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY id LIMIT 1")
tok = sec.create_session(admin["id"], "127.0.0.1", True)
c = httpx.Client(base_url=BASE, cookies={sec.COOKIE: tok}, follow_redirects=False, timeout=90, headers={"Accept-Language": "es"})

async def inv():
    api = Rttys(); await api._signin(); await inventory(api, G, D)
asyncio.run(inv())
ex = json.loads(q1("SELECT extra FROM devices WHERE grp=? AND devid=?", (G, D))["extra"])
ok("uplink_dev" in ex and ex["persist"] is False, f"inventario ampliado guardado (persist={ex['persist']}, gw={ex['wan_gw']})")
page = c.get(f"/d/{G}/{D}").text
ok("Red y VPN" in page and "Sin VPN cliente configurada" in page, "tarjeta Red y VPN (sin VPN)")
ok("Reparar agente" in page and "Se perdería al actualizar" in page, "ofrece reparar el agente porque no está protegido")
# VPN simulada como la de un router real
ex.update({"uplink": "wan", "wan_proto": "dhcp", "wan_dns": ["192.168.100.1"], "clients": 2,
           "wifi": [{"iface": "wifi2g", "radio": "r0", "on": True, "ssid": "Slate-9EDC"}],
           "vpn": [{"type": "WireGuard", "iface": "wgclient1", "enabled": True, "up": True, "tunnel": "Tunnel 1", "killswitch": True,
                    "profile": "SERVER-Eze Fiber", "group": "OPNSense", "ip": "10.10.0.37/32", "endpoint": "203.0.113.10:51821",
                    "handshake": 1, "rx": 7178207852, "tx": 1758076752, "connected": True, "handshake_ago": 42}]})
x("UPDATE devices SET extra=? WHERE grp=? AND devid=?", (json.dumps(ex), G, D))
page = c.get(f"/d/{G}/{D}").text
ok(all(t in page for t in ("Tunnel 1", "Kill switch", "SERVER-Eze Fiber", "OPNSense", "10.10.0.37/32", "Conectada", "6.69 GB", "Ethernet 1", "Slate-9EDC")), "tarjeta Red y VPN con VPN conectada")
api_rows = c.get("/api/devices").json(); me = [r for r in api_rows if r["devid"] == D][0]
ok(me["vpn"] == "on", "la lista recibe el estado de la VPN")
en = c.get(f"/d/{G}/{D}", headers={"Accept-Language": "en"}, cookies={sec.LANG_COOKIE: "en"}).text
ok("Network and VPN" in en or "Red y VPN" in en, "página renderiza también en inglés")
csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
# actualizar sin persistencia -> bloqueado
x("UPDATE devices SET fw_build='2026-11-01 10:00:00' WHERE grp=? AND devid=?", (G, D))
r = c.post(f"/d/{G}/{D}/upgrade", data={"csrf": csrf}); ok("up_sin_persistencia" in r.headers.get("location", ""), "actualizar bloqueado si el agente no está protegido")
# con persistencia -> crea trabajo; en el simulador no hay one_click_upgrade -> el chequeo previo frena
ex["persist"] = True; x("UPDATE devices SET extra=? WHERE grp=? AND devid=?", (json.dumps(ex), G, D))
cat = q1("SELECT size, link FROM firmware_catalog WHERE model='mt3000'"); ok(cat and cat["size"] and cat["link"], f"catálogo con tamaño ({cat['size'] if cat else None})")
r = c.post(f"/d/{G}/{D}/upgrade", data={"csrf": csrf}); jid = r.headers.get("location", "").rsplit("/", 1)[-1]
ok(r.status_code == 303 and jid.isdigit(), f"actualizar crea el trabajo #{jid}")
time.sleep(6)
res = q1("SELECT state, code, out FROM job_results WHERE job_id=?", (int(jid),))
ok(res and "no trae one_click_upgrade" in (res["out"] or ""), f"chequeo previo frena en un equipo sin herramienta de GL: {(res['out'] or '').strip()[:60]}")
cmd = q1("SELECT cmd FROM jobs WHERE id=?", (int(jid),))["cmd"]
ok("one_click_upgrade" in cmd and "1 0 0 " in cmd and str(cat["size"]) in cmd and "S99tr-cloud" in cmd, "comando: imagen oficial + sha + tamaño + Keep Settings + chequeo de persistencia")
# reparar (en el simulador no hay agente instalado -> el instalador lo dice)
r = c.post(f"/d/{G}/{D}/repair", data={"csrf": csrf}); ok(r.status_code == 200 and "no está instalado" in r.text, "reparar agente: corre el instalador y muestra la salida")
# lote
r = c.post("/batch/action", data={"csrf": csrf, "action": "upgrade", "scope": "selected", "t": [f"{G}/{D}", "rev-a/tA1"]})
ok(r.status_code == 200 and "Equipos no incluidos" in r.text and "offline" in r.text, "lote de actualización: crea trabajos y lista los salteados")
r = c.post("/batch/action", data={"csrf": "malo", "action": "repair", "t": [f"{G}/{D}"]}); ok(r.status_code == 400, "lote sin CSRF rechazado")
acts = [a["action"] for a in q("SELECT action FROM audit ORDER BY id DESC LIMIT 6")]
ok("firmware_actualizacion" in acts and "agente_reparado" in acts, "todo queda en la auditoría")
sec.drop_session(tok)
