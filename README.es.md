# TravelRouter Cloud

**Portal de administración remota para travel routers GL.iNet, autoalojado.** Es una alternativa a GoodCloud que corre en tu propio servidor.

<img src="docs/screenshots/devices.png" alt="Vista de la flota: estado, firmware, VPN y servidores VPN" width="100%">

Cada router mantiene una conexión saliente y cifrada con tu servidor. Por eso funciona detrás del WiFi de un hotel, de CGNAT o de 4G, sin abrir puertos. Desde un portal web podés:

- **Inventario:** online/offline, modelo, firmware, MAC, IP pública y WAN, uplink, WiFi, clientes DHCP, VPN cliente y **servidores VPN** (WireGuard/OpenVPN).
- **Firmware:** estado de cada equipo contra el catálogo oficial de GL.iNet (vulnerable / para actualizar / al día). Actualización con un clic o en lote, con la imagen oficial y conservando la configuración.
- **Acceso remoto:** consola web (shell) y la **GUI web** del router a través del portal.
- **Comandos en lote:** a equipos seleccionados, a todo un cliente o a toda la flota, con la salida de cada equipo.
- **Test de velocidad:** lo corre el propio router, para separar "el router anda mal" de "el internet del lugar es lento".
- **Topología:** qué routers se conectan a cada servidor VPN (travel router u OPNsense), con la cantidad de equipos por WiFi y por cable de cada uno. Los servidores grandes se agrupan por estado y tienen buscador.
- **WiFi y reinicio:** ver o copiar la clave de cada red (se lee del router en el momento, no se guarda), cambiar nombre y clave, y reiniciar el router.
- **Cambiar un router de cliente:** el portal cambia el group del agente en el router y lo ata a un token propio; si no logra reconectarse en 2 minutos, vuelve solo al anterior.
- **Avisos y monitoreo:** mail cuando un servidor VPN se cae y cuando vuelve; un agente opcional, de solo lectura, informa el estado de un OPNsense (WAN, gateways, peers de WireGuard).
- **Exportar a CSV** la lista de equipos (admins y soporte).
- **Clientes y usuarios:** cada cliente ve solo sus equipos. Hay tres roles: **admin**, **solo lectura** y **soporte** (ver más abajo). Registro opcional desde el login, con aprobación de un admin.
- **Contraseña de cada router:** guardada cifrada (AES-256-GCM), tapada en pantalla, y cada vez que alguien la ve o la copia queda auditado.
- **Seguridad:** MFA TOTP obligatorio para todos (semillas cifradas en la base), una sola sesión por usuario, auditoría completa, token de alta por cliente y cada equipo atado a su token.
- **Idiomas:** inglés y español.

---

## Capturas

Todos los datos de las capturas son ficticios: salen de una instancia de demo con routers simulados.

<table>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/device.png" alt="Ficha del equipo: inventario, estado del firmware, contraseña del router tapada, red y VPN" width="100%"><br><sub>Ficha del equipo: inventario, estado del firmware, contraseña del router tapada, red y VPN</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/vpn-server.png" alt="Un router como servidor WireGuard: equipos conectados, último contacto y tráfico" width="100%"><br><sub>Un router como servidor WireGuard: equipos conectados, último contacto y tráfico</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/speedtest.png" alt="Test de velocidad corrido desde el propio router, con historial" width="100%"><br><sub>Test de velocidad corrido desde el propio router, con historial</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/console.png" alt="Consola web (shell) del router a través del portal" width="100%"><br><sub>Consola web (shell) del router a través del portal</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/batch.png" alt="Comando en lote a todos los routers de un cliente, con la salida de cada uno" width="100%"><br><sub>Comando en lote a todos los routers de un cliente, con la salida de cada uno</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/enroll.png" alt="Alta de un cliente: un comando por router" width="100%"><br><sub>Alta de un cliente: un comando por router</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/users.png" alt="Usuarios y roles: admin, soporte, cliente (lectura) y revendedores" width="100%"><br><sub>Usuarios y roles: admin, soporte, cliente (lectura) y revendedores</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/customer-view.png" alt="Lo que ve un cliente o revendedor: solo sus routers" width="100%"><br><sub>Lo que ve un cliente o revendedor: solo sus routers</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/audit.png" alt="Auditoría" width="100%"><br><sub>Auditoría</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/login.png" alt="Ingreso, con MFA TOTP" width="100%"><br><sub>Ingreso, con MFA TOTP</sub></td>
</tr>
</table>

## Cómo funciona

```
 router (agente rtty-go) ──TLS :443──▶ Traefik ──▶ rttys (red interna) ◀── API ── Portal (FastAPI) ◀── HTTPS ── vos / clientes
                                                   │  dev-hook: ¿el token del equipo es válido? ──▶ │
                                                   │  user-hook: ¿el que llama es el portal?    ──▶ │
```

| Componente | Qué hace |
|---|---|
| **rttys 5.6** | Mantiene abiertas las conexiones de los routers. Su panel y su API **no se publican nunca**: solo los usa el portal, por una red interna de Docker. |
| **rtty-go 1.2.2** (agente, en [`agent/`](agent/)) | Corre en cada router como servicio. Se instala con un comando y sobrevive a las actualizaciones de firmware. |
| **Portal** (`portal/`, Python/FastAPI + SQLite) | Usuarios, MFA, clientes, inventario, firmware, consola, proxy de la GUI, trabajos en lote y auditoría. Valida, a través de los hooks de rttys, cada equipo que se conecta. |
| **Traefik 3** | TLS con Let's Encrypt para el portal, el subdominio de la GUI y la conexión de los routers (enrutada por SNI). |

**Sí, es Docker:** todo corre con **Docker Compose**, en cuatro contenedores endurecidos (solo lectura, sin capacidades de Linux, con límites de memoria; Traefik ve Docker a través de un proxy de solo lectura). Solo se publican los puertos 80 y 443.

## Requisitos

- Un servidor o VPS Linux con **Docker Engine 24+** y el plugin **Compose**. Con 1 vCPU y 1 GB de RAM alcanza para cientos de routers.
- Puertos **80 y 443** abiertos a internet. No hace falta exponer nada más.
- **Tres nombres DNS** (registros A) apuntando al servidor, por ejemplo:
  - `cloud.tudominio.com` → el portal
  - `gui.tudominio.com` → la GUI web de los routers (un origen aparte, aislado del portal)
  - `remote.tudominio.com` → la conexión de los routers
- Routers: **GL.iNet con firmware 4.x, ARM/ARM64**, que cubre los modelos actuales (MT3000, MT6000, BE3600, BE9300, AX1800, MT2500, MT3600BE…). Los modelos viejos MIPS no están soportados por el agente incluido.

## Instalación (producción)

### 1. Preparar el servidor

Instalar Docker en Debian/Ubuntu:

```bash
curl -fsSL https://get.docker.com | sh
```

Crear los tres registros DNS A y esperar a que resuelvan:

```bash
dig +short cloud.tudominio.com
```

### 2. Bajar y configurar

```bash
git clone https://github.com/<tu-usuario>/travelrouter-cloud.git
cd travelrouter-cloud
./setup.sh
```

`setup.sh` pide los tres dominios y un mail para Let's Encrypt. Genera:

- `.env`, con secretos aleatorios y permisos 600. Nunca pisa uno existente.
- `rttys/rttys.conf`.

### 3. Levantar

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

Traefik pide los certificados solo, en uno o dos minutos.

### 4. Primer ingreso

La contraseña temporal del admin aparece **una sola vez** en el log:

```bash
docker compose -f docker-compose.prod.yml logs portal | grep -A1 "Admin inicial"
```

Entrá a `https://cloud.tudominio.com` con el usuario `admin` y esa contraseña. Te va a pedir configurar el MFA (Google Authenticator, 1Password…). Después cambiá la contraseña en **Mi cuenta**.

> ⚠️ **Guardá `TRC_SECRET_KEY`** (está en `.env`) en tu gestor de contraseñas. Con esa clave se cifran las contraseñas de los routers: si se pierde, no se pueden recuperar.

### 5. Dar de alta el primer router

1. **Clientes → Nuevo cliente.** El identificador lleva de 2 a 16 caracteres: minúsculas, números y guiones (por ejemplo `acme`). Copiá el comando de alta: se muestra una sola vez, pero se puede regenerar.
2. En el router, por SSH como root, pegá el comando. Baja el agente desde **tu** servidor, verifica su SHA-256, lo instala como servicio y lo protege para que sobreviva a las actualizaciones de firmware.
3. En segundos aparece en **Equipos**.

El token de alta es del cliente, y cada equipo queda **atado** al token con el que se dio de alta:

- Si regenerás el token, los equipos que ya están conectados no se cortan. Solo se frenan las altas nuevas con el token viejo.
- Para bloquear un equipo puntual se usa **Revocar**.
- Si reinstalás un equipo con un token nuevo, usá **Re-vincular**.

### 6. Usuarios

En **Usuarios → Nuevo usuario**:

| Rol | Qué puede hacer |
|---|---|
| **Admin** | Todo, en todos los clientes: comandos, consola, acciones en lote, clientes, usuarios, borrar y cambiar equipos de cliente, aprobar registros. |
| **Solo lectura** | Ver los equipos de sus clientes (uno o varios, por ejemplo un revendedor), la topología y los avisos. Renombrar equipos y moverlos entre sus propios clientes. |
| **Soporte** | Solo lectura, más la **GUI web** del router, **copiar** su contraseña, test de velocidad, **WiFi** (ver o copiar la clave, cambiar nombre y clave), **reiniciar**, **actualizar firmware en lote**, exportar a CSV y alias propios para sus clientes. |

El MFA es obligatorio para todos. Quien se registra desde el login empieza como solo lectura y sin clientes, hasta que un admin lo aprueba y le asigna sus equipos.

## Mantenimiento

| Tarea | Cómo |
|---|---|
| Actualizar | `git pull && docker compose -f docker-compose.prod.yml up -d --build` |
| Ver logs | `docker compose -f docker-compose.prod.yml logs -f portal` |
| Resetear un usuario (contraseña temporal nueva y MFA borrado) | `docker compose -f docker-compose.prod.yml exec portal python -m app.cli reset-user <usuario>` |
| Backup | La base SQLite (`/data/trconsole.db`, en el volumen `portal-data`) **y** tu `.env`. Ver los comandos abajo. |

Comandos para el backup:

```bash
docker compose -f docker-compose.prod.yml exec portal python -c \
  "import sqlite3; s=sqlite3.connect('/data/trconsole.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d)"
docker compose -f docker-compose.prod.yml cp portal:/data/backup.db ./backup-$(date +%F).db
```

Recomendaciones para el servidor:

- **Firewall:** abrí solo 22 (SSH, solo con clave), 80 y 443. Ojo: Docker publica puertos por su cuenta, así que revisá que otros contenedores del mismo servidor no expongan cosas que no querés.
- **SSH:** desactivá el ingreso con contraseña y usá fail2ban.

### ¿Ya tenés Traefik (u otro proxy) en el servidor?

`docker-compose.prod.yml` trae su propio Traefik. Si ya tenés uno:

1. Sacá el servicio `traefik` del compose.
2. Conectá `rttys` y `portal` a la red de tu proxy.
3. Dejá los mismos labels, cambiando `certresolver=le` por el tuyo.

Tu proxy tiene que hacer esto:

- **HTTP:**
  - `PORTAL_HOST` → `portal:8000`, **menos `/hooks`**: esa ruta no se publica nunca.
  - `GUI_HOST` → `portal:8000`.
  - Con WebSockets habilitados.
- **TCP con terminación TLS por SNI:** `DEVICE_HOST:443` → `rttys:5912` (TCP plano después del TLS).

## Variables de `.env`

| Variable | Para qué es |
|---|---|
| `PORTAL_HOST`, `GUI_HOST`, `DEVICE_HOST` | Los tres nombres DNS. |
| `ACME_EMAIL` | Mail para Let's Encrypt. |
| `RTTYS_PASSWORD` / `TRC_RTTYS_PASSWORD` | Contraseña interna de rttys (mismo valor). |
| `HOOK_KEY` / `TRC_HOOK_KEY` | Clave con la que rttys llama a los hooks del portal (mismo valor). |
| `TRC_PORTAL_KEY` | Clave que el portal le manda a rttys. rttys solo ejecuta comandos si la recibe. |
| `TRC_SECRET_KEY` | Clave de cifrado de las contraseñas de los routers. **Hacele backup.** |
| `TRC_ADMIN_USER` | Usuario del primer admin (por defecto `admin`). |
| `TRC_DEVICE_PORT` | Puerto al que se conectan los routers (443 en producción). |
| `TRC_POLL_SECONDS`, `TRC_INVENTORY_EVERY` | Opcionales. Frecuencia del chequeo de estado (20 s) y del inventario completo (900 s). |
| `TRC_PUBLIC_URL` | URL pública del portal (se usa en los mails y en los comandos del agente). La pone el compose de producción. |
| `TRC_SMTP_HOST`, `TRC_SMTP_PORT`, `TRC_SMTP_USER`, `TRC_SMTP_PASS`, `TRC_SMTP_FROM`, `TRC_SMTP_REPLY_TO` | Opcional. SMTP para los avisos de servidores VPN, el aviso de registros a los admins y el mail de aprobación (465 = SSL; si no, STARTTLS). Sin esto no se manda ningún mail. |
| `TRC_ALERT_GRACE` | Opcional. Segundos que un servidor VPN tiene que estar caído antes de avisar (300 por defecto). |
| `TRC_SUPPORT_WHATSAPP` | Opcional. Número de WhatsApp (solo dígitos, con código de país) para el botón "Pedir asistencia" y las tarjetas de planes. Vacío los oculta. |
| `TRC_TRUSTED_PROXIES` | Opcional. Redes de proxies de confianza, que se saltean al leer `X-Forwarded-For` de derecha a izquierda (por defecto, las redes de Docker). Detrás de una CDN como Cloudflare, sumá sus rangos. |

## Seguridad

- **rttys no es público.** Su API y su proxy HTTP viven en una red interna. rttys consulta al portal:
  - por cada equipo que se conecta (dev-hook: token, cliente, revocado);
  - por cada comando (user-hook: clave del portal).
- **Cuentas.**
  - Contraseñas con scrypt.
  - Sesiones del lado del servidor, en una cookie `__Host-` (HttpOnly, Secure, SameSite=Strict), que vencen por inactividad y por tiempo máximo.
  - MFA TOTP con anti-replay.
  - Límite de intentos de login y de MFA.
- **Pedidos.** CSRF y chequeo de origen en todo POST. CSP estricta (sin JavaScript de terceros), HSTS, COOP/CORP y no se puede embeber.
- **GUI de los routers.**
  - Va en un subdominio aparte. Se abre con un pase de un solo uso (60 s) y la sesión dura 30 min sin uso u 8 h como máximo.
  - Se borra el almacenamiento al pasar de un router a otro, se bloquean los service workers y las cookies del router no pueden salir al dominio padre.
  - Se revalida en cada pedido y en cada WebSocket.
- **Contraseñas de routers** cifradas (AES-256-GCM, atadas a cada equipo). Nunca van en el HTML, y cada vez que alguien las ve o las copia queda auditado.
- **Aislamiento por cliente:** se aplica en el servidor, en cada página y llamada a la API.
- **Una sola sesión por usuario.** Entrar desde otro equipo cierra la sesión anterior (recién después del MFA, así una contraseña robada sola no puede echar al usuario real).
- **Registro:** crea un usuario pendiente, de solo lectura y sin clientes, que no puede entrar hasta que un admin lo aprueba. Un campo trampa y un límite por IP frenan a los bots.
- **Claves de WiFi:** se leen del router en el momento y no se guardan; al editar el WiFi solo se aceptan redes que el inventario vio en ese router, y todo va escapado.
- **Cambiar un router de cliente** lo ata a un token nuevo y propio; el registro viejo se borra recién cuando el router se reconecta con el group nuevo.
- **Auditoría:** ingresos, MFA, consolas, GUIs, comandos, contraseñas vistas o copiadas, cambios de usuarios, clientes y equipos, y equipos rechazados.

Para reportar vulnerabilidades: [SECURITY.md](SECURITY.md).

## Desarrollo y pruebas

Para levantarlo en local:

```bash
./setup.sh --local
docker compose up -d --build
```

- El portal queda en http://localhost:8080.
- Los routers se conectan a `<IP>:5912`, sin TLS (solo para laboratorio). Al comando de alta agregale `--no-tls --port 5912`.

En `tests/` hay pruebas de punta a punta: seguridad, aislamiento entre clientes, proxy de la GUI y sus WebSockets, contraseñas, rol soporte, test de velocidad, idiomas y más. Corren dentro del contenedor del portal, contra routers simulados (`sim/`: el agente real con datos falsos de GL.iNet).

```bash
docker build --platform linux/arm64 -f sim/Dockerfile -t trc-sim .
docker compose cp tests/e2e_security.py portal:/tmp/t.py
docker compose exec portal sh -c 'cd /srv && PYTHONPATH=/srv python /tmp/t.py'
```

La mayoría necesita un router simulado `lab/simgui1` online; ver el comentario al principio de cada archivo.

## Notas y limitaciones

- **Comandos de más de 30 s:** rttys corta los comandos a los 30 s. Para los largos está la opción "Correr en segundo plano", que deja la salida en `/tmp/trc-<ts>.log` del router.
- **Test de velocidad:** se mide contra la red de Cloudflare (`speed.cloudflare.com`).
- **Disponibilidad de los proyectos originales:** los repositorios de rtty/rttys ya no están en GitHub (verificado en 2026-11). Por eso el agente oficial verificado viene en [`agent/`](agent/) y la imagen de rttys está fijada por digest. Más detalle en [agent/README.md](agent/README.md).

## Licencia

El código se publica con **[licencia MIT](LICENSE)**: lo podés usar, modificar y alojar vos mismo, también con fines comerciales.

Los componentes de terceros mantienen su propia licencia:

- **Agente** (`agent/rtty-go-*`): rtty-go, de Jianhui Zhao, MIT. Ver [agent/LICENSE-rtty-go](agent/LICENSE-rtty-go).
- **xterm.js** (`portal/app/static/vendor/`): MIT. Ver su `LICENSE-xterm`.
- **rttys** (imagen de Docker, se baja de Docker Hub y no se redistribuye acá): Jianhui Zhao, MIT.

## Marcas

**"TravelRouter" y sus logos** (`brand/` y las imágenes de `portal/app/static/`) pertenecen a su titular y **no** están cubiertos por la licencia MIT. Podés mantenerlos sin modificar en una instalación propia, pero no usarlos para identificar otro producto o servicio ni para sugerir un respaldo oficial. Para usar tu propia marca, reemplazá `portal/app/static/icon.png`, `favicon.png`, `apple-touch-icon.png` y `wordmark-*.png`, y el texto "TravelRouter Cloud" de las plantillas.

GL.iNet y GoodCloud son marcas de GL Technologies (Hong Kong) Ltd. Este proyecto no está afiliado ni respaldado por GL.iNet.
