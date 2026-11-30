# TravelRouter Cloud

**A self-hosted remote-management portal for GL.iNet travel routers.** It's an alternative to GoodCloud that runs on your own server.

<img src="docs/screenshots/devices.png" alt="Fleet overview: status, firmware, VPN and VPN-server badges" width="100%">

Routers keep an outbound, encrypted connection to your server, so they stay reachable behind hotel WiFi, CGNAT or 4G, with no port forwarding. From one web portal you can:

- **Inventory**: online/offline status, model, firmware, MAC, public/WAN IP, uplink, WiFi, DHCP clients, VPN clients and VPN servers (WireGuard/OpenVPN).
- **Firmware**: status for each router against GL.iNet's official catalog (vulnerable / outdated / up to date). One-click or batch upgrades with the official image, keeping settings.
- **Remote access**: a web console (shell) and the router's own **web GUI**, proxied through the portal.
- **Batch commands**: run a command on selected routers, a whole customer, or the entire fleet, with per-device output.
- **Speed test**: run from the router itself, to tell "the router is slow" apart from "the local internet is slow".
- **Topology**: which routers connect to each VPN server (travel router or OPNsense), with WiFi and wired client counts per router. Large servers are grouped by state and searchable.
- **WiFi and reboot**: view or copy a network's password (read live from the router, never stored), change its name and password, and reboot the router.
- **Move a router to another customer**: the portal rewrites the agent's group on the router and binds it to a per-device token; if it can't reconnect within 2 minutes, it rolls back on its own.
- **Alerts and monitoring**: email when a VPN server goes down and comes back; an optional read-only agent reports OPNsense status (WAN, gateways, WireGuard peers).
- **CSV export** of the device list, for admins and support.
- **Customers and users**: each customer only sees its own routers. Roles: **admin**, **read-only** and **support** (see below). Optional self sign-up from the login page, approved by an admin.
- **Router passwords**: stored encrypted (AES-256-GCM), masked in the UI, and every view or copy is audited.
- **Security**: mandatory TOTP MFA for every user (seeds encrypted at rest), one session per user, a full audit log, per-customer enrollment tokens, and a device-to-token binding.
- **Languages**: English and Spanish.

> Spanish guide: **[README.es.md](README.es.md)**

---

## Screenshots

All the data in these screenshots is fictional, from a demo instance with simulated routers.

<table>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/device.png" alt="Device page: inventory, firmware status, the masked router password, network and VPN" width="100%"><br><sub>Device page: inventory, firmware status, the masked router password, network and VPN</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/vpn-server.png" alt="A router acting as WireGuard server: connected peers, last handshake, traffic" width="100%"><br><sub>A router acting as WireGuard server: connected peers, last handshake, traffic</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/speedtest.png" alt="Speed test run from the router itself, with history" width="100%"><br><sub>Speed test run from the router itself, with history</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/console.png" alt="Web console (shell) on the router, through the portal" width="100%"><br><sub>Web console (shell) on the router, through the portal</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/batch.png" alt="Batch command on all of a customer's routers, with per-device output" width="100%"><br><sub>Batch command on all of a customer's routers, with per-device output</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/enroll.png" alt="Customer enrollment: one command per router" width="100%"><br><sub>Customer enrollment: one command per router</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/users.png" alt="Users and roles: admin, support, customer (read-only), resellers" width="100%"><br><sub>Users and roles: admin, support, customer (read-only), resellers</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/customer-view.png" alt="What a customer or reseller sees: only their routers" width="100%"><br><sub>What a customer or reseller sees: only their routers</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/audit.png" alt="Audit log" width="100%"><br><sub>Audit log</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/login.png" alt="Sign-in, with TOTP MFA" width="100%"><br><sub>Sign-in, with TOTP MFA</sub></td>
</tr>
</table>

## How it works

```
 router (rtty-go agent) ──TLS :443──▶ Traefik ──▶ rttys (internal network) ◀── API ── Portal (FastAPI) ◀── HTTPS ── you / customers
                                                     │  dev-hook: is this device's token valid? ──▶ │
                                                     │  user-hook: is the caller the portal?   ──▶ │
```

| Component | What it does |
|---|---|
| **rttys 5.6** ([zhaojh329/rttys](https://hub.docker.com/r/zhaojh329/rttys)) | Keeps the routers' connections open. Its own panel and API are **never published**: only the portal talks to it, over an internal Docker network. |
| **rtty-go 1.2.2** (agent, in [`agent/`](agent/)) | Runs on each router as a service. It is installed with one command and survives firmware upgrades. |
| **Portal** (`portal/`, Python/FastAPI + SQLite) | Users, MFA, customers, inventory, firmware, console, GUI proxy, batch jobs and audit. It validates every device that connects, through rttys' hooks. |
| **Traefik 3** | TLS with Let's Encrypt for the portal, the GUI subdomain, and the routers' connection (routed by SNI). |

Everything runs with **Docker Compose**: four hardened containers (read-only, no Linux capabilities, memory limits; Traefik reaches Docker through a read-only socket proxy), and only ports 80 and 443 are published.

## Requirements

- A Linux server or VPS (1 vCPU / 1 GB RAM is enough for hundreds of routers) with **Docker Engine 24+** and the **Compose plugin**.
- Ports **80 and 443** open to the internet. Nothing else needs to be exposed.
- **Three DNS names** (A records) pointing to the server, for example:
  - `cloud.example.com` for the portal
  - `gui.example.com` for routers' web GUIs (a separate origin, isolated from the portal)
  - `remote.example.com` for the routers' connection
- Routers: **GL.iNet firmware 4.x on ARM/ARM64**, which covers current models (MT3000, MT6000, BE3600, BE9300, AX1800, MT2500, MT3600BE…). Older MIPS models aren't supported by the bundled agent.

## Deploy (production)

```bash
git clone https://github.com/<you>/travelrouter-cloud.git
cd travelrouter-cloud
./setup.sh                                   # asks for the 3 domains + Let's Encrypt e-mail, generates secrets
docker compose -f docker-compose.prod.yml up -d --build
```

`setup.sh` creates `.env` (mode 600), with random secrets, and `rttys/rttys.conf`. It never overwrites an existing `.env`.

**Get the first admin password.** It's printed once, in the portal log:

```bash
docker compose -f docker-compose.prod.yml logs portal | grep -A1 "Admin inicial"
```

Open `https://cloud.example.com` and sign in as `admin` with that password. You'll be asked to set up MFA (Google Authenticator, 1Password, …) and you should change the password under **My account**.

> ⚠️ **Back up `TRC_SECRET_KEY`** from `.env` in your password manager. It encrypts the router passwords stored in the portal. If you lose it, those passwords can't be recovered.

### Enroll your first router

1. **Clients → New client.** The identifier is 2–16 lowercase letters, digits or dashes, e.g. `acme`. Copy the enrollment command; it's shown once, and you can regenerate it.
2. On the router (over SSH, as root), paste the command. It downloads the agent from your server, checks its SHA-256, installs it as a service, and makes it survive firmware upgrades.
3. The router shows up in **Devices** within seconds.

The enrollment token belongs to the customer. Each router is **bound** to the token it enrolled with. Rotating a customer's token doesn't disconnect existing routers; it only blocks new enrollments with the old token. Use **Revoke** to cut a single router off.

### Users

**Users → New user**:

| Role | Can do |
|---|---|
| **Admin** | Everything (all customers): commands, console, batch actions, customers, users, deleting and moving devices, approving sign-ups. |
| **Read-only** | See their customers' routers (one or several customers, e.g. a reseller), topology and alerts. Rename devices and move them between their own customers. |
| **Support** | Read-only, plus the router **web GUI**, **copying** the router password, speed tests, **WiFi** (view/copy password, change name and password), **reboot**, **bulk firmware upgrades**, CSV export and private customer aliases. |

MFA is mandatory for everyone. Users who sign up from the login page start as read-only with no customers until an admin approves them and assigns their routers.

## Operating it

| Task | Command |
|---|---|
| Update | `git pull && docker compose -f docker-compose.prod.yml up -d --build` |
| Logs | `docker compose -f docker-compose.prod.yml logs -f portal` |
| Reset a user (new temporary password, MFA cleared) | `docker compose -f docker-compose.prod.yml exec portal python -m app.cli reset-user <username>` |
| Back up | Copy the `portal-data` volume (SQLite DB at `/data/trconsole.db`) **and** your `.env`. Example below. |

```bash
docker compose -f docker-compose.prod.yml exec portal python -c \
  "import sqlite3; s=sqlite3.connect('/data/trconsole.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d)"
docker compose -f docker-compose.prod.yml cp portal:/data/backup.db ./backup-$(date +%F).db
```

**Firewall.** Allow only 22 (SSH, key-only), 80 and 443. Docker publishes ports itself, so make sure no other container on the host exposes ports you don't want reachable.

### Already running Traefik (or another reverse proxy)?

`docker-compose.prod.yml` ships its own Traefik. If the host already has one, remove the `traefik` service, attach `rttys` and `portal` to your proxy's network, and keep the same labels (change `certresolver=le` to yours). What the proxy needs:

- HTTP: `PORTAL_HOST` → `portal:8000`, **except `/hooks`** (that path must never be published), and `GUI_HOST` → `portal:8000`. WebSockets must be allowed.
- TCP + TLS termination, routed by SNI: `DEVICE_HOST:443` → `rttys:5912`, as plain TCP after TLS.

## Configuration reference (`.env`)

| Variable | Meaning |
|---|---|
| `PORTAL_HOST`, `GUI_HOST`, `DEVICE_HOST` | The three DNS names. |
| `ACME_EMAIL` | E-mail for Let's Encrypt. |
| `RTTYS_PASSWORD` / `TRC_RTTYS_PASSWORD` | Internal rttys password (same value). |
| `HOOK_KEY` / `TRC_HOOK_KEY` | Secret rttys uses to call the portal's hooks (same value). |
| `TRC_PORTAL_KEY` | Secret the portal sends to rttys. rttys only runs commands for callers that present it. |
| `TRC_SECRET_KEY` | Encryption key for router passwords. **Back it up.** |
| `TRC_ADMIN_USER` | Username of the first admin (default `admin`). |
| `TRC_DEVICE_PORT` | Port the routers connect to (443 in production). |
| `TRC_POLL_SECONDS`, `TRC_INVENTORY_EVERY` | Optional: online-status polling (default 20 s) and full inventory refresh (default 900 s). |
| `TRC_PUBLIC_URL` | Public URL of the portal (used in emails and agent commands). Set by the production compose file. |
| `TRC_SMTP_HOST`, `TRC_SMTP_PORT`, `TRC_SMTP_USER`, `TRC_SMTP_PASS`, `TRC_SMTP_FROM`, `TRC_SMTP_REPLY_TO` | Optional: SMTP for VPN-server alerts, sign-up notifications to admins and approval emails (465 = SSL, otherwise STARTTLS). Without them, no emails are sent. |
| `TRC_ALERT_GRACE` | Optional: seconds a VPN server must stay down before alerting (default 300). |
| `TRC_SUPPORT_WHATSAPP` | Optional: WhatsApp number (digits, with country code) for the "Get support" button and the plan cards. Empty hides them. |
| `TRC_TRUSTED_PROXIES` | Optional: CIDRs of trusted proxies, skipped when reading `X-Forwarded-For` from right to left (default: Docker networks). Behind a CDN such as Cloudflare, add its ranges. |

## Security model

- **Nothing of rttys is public.** Its API and its HTTP proxy live on an internal network. rttys asks the portal about every device (dev-hook: token, customer, revoked) and every command (user-hook: portal key).
- **Accounts.** Passwords are hashed with scrypt. Sessions are kept server-side, in a `__Host-` cookie (HttpOnly, Secure, SameSite=Strict), with idle and absolute timeouts. TOTP MFA has anti-replay. Login and MFA attempts are rate-limited.
- **Requests.** CSRF tokens plus an origin check on every POST. Strict CSP with no third-party JavaScript, HSTS, COOP/CORP, and no framing.
- **Router web GUI.** It's served on its own subdomain:
  - A single-use 60 s pass opens it, and the session lasts 30 min idle / 8 h max.
  - Storage is cleared between routers, service workers are blocked, and router cookies can't escape to the parent domain.
  - Access is rechecked on every request and WebSocket.
- **Router passwords** are encrypted (AES-256-GCM, bound to the device). They're never put in the HTML, and every view or copy is audited.
- **Customer isolation** is enforced server-side on every page and API call. Customer and support users only ever see their customers' routers.
- **One session per user.** A new sign-in closes the previous session (only after MFA, so a stolen password alone can't kick the real user out).
- **Sign-up** creates a pending, read-only user with no customers; it can't sign in until an admin approves it. A honeypot field and a per-IP limit slow down bots.
- **WiFi passwords** are read from the router on demand and never stored; WiFi edits only accept networks seen in that router's inventory and are shell-escaped.
- **Moving a router** to another customer binds it to a fresh per-device token; the old record is removed only after the router reconnects with the new group.
- **Audit log.** Sign-ins, MFA, consoles, GUIs, commands, password views and copies, user, customer and device changes, and rejected devices.

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Development and tests

```bash
./setup.sh --local
docker compose up -d --build                 # http://localhost:8080 ; routers on <this-host>:5912 (no TLS, lab only)
```

To enroll a lab router against a local instance, use the enrollment command and add `--no-tls --port 5912`.

`tests/` holds end-to-end checks: security, multi-customer isolation, GUI/WebSocket proxy, passwords, support role, speed test, i18n and more. They run inside the portal container against simulated routers (`sim/`, the real agent with fake GL.iNet data):

```bash
docker build --platform linux/arm64 -f sim/Dockerfile -t trc-sim .
docker compose cp tests/e2e_security.py portal:/tmp/t.py
docker compose exec portal sh -c 'cd /srv && PYTHONPATH=/srv python /tmp/t.py'
```

Most tests expect a simulated router `lab/simgui1` to be online (see each file's docstring).

## Notes and limitations

- **rttys limits commands to 30 s.** Longer ones use "Run in background": the output is written to `/tmp/trc-<ts>.log` on the router.
- **Upstream availability.** The original rtty/rttys GitHub repositories are no longer online (checked 2026-11). The verified official agent binaries are bundled in [`agent/`](agent/), and the rttys image is pinned by digest. See [agent/README.md](agent/README.md).
- **Firmware catalog.** Firmware data comes from GL.iNet's public firmware API.

## License

The code is released under the **[MIT License](LICENSE)**: use it, modify it and host it yourself, including commercially.

Third-party components keep their own licenses:

- **Agent** (`agent/rtty-go-*`): rtty-go by Jianhui Zhao, MIT. See [agent/LICENSE-rtty-go](agent/LICENSE-rtty-go).
- **xterm.js** (`portal/app/static/vendor/`): MIT. See its `LICENSE-xterm`.
- **rttys** (Docker image, pulled from Docker Hub and not redistributed here): Jianhui Zhao, MIT.

## Trademarks

**"TravelRouter" and the TravelRouter logos** (`brand/` and the images in `portal/app/static/`) belong to their owner and are **not** covered by the MIT license. You can keep them in an unmodified, self-hosted install, but you can't use them to brand a different product or service, or to suggest an official endorsement. To rebrand, replace `portal/app/static/icon.png`, `favicon.png`, `apple-touch-icon.png` and `wordmark-*.png`, and the "TravelRouter Cloud" text in the templates.

GL.iNet and GoodCloud are trademarks of GL Technologies (Hong Kong) Ltd. This project isn't affiliated with or endorsed by GL.iNet.
