"""SQLite: usuarios, clientes (grupos de rttys), equipos, sesiones y auditoría."""
import os
import sqlite3
import threading
import time

DB_PATH = os.environ.get("TRC_DB", "/data/trconsole.db")
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,            -- grupo de rttys (rtty -g <slug>)
  enroll_hash TEXT,                     -- hash del token de alta de equipos
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','client')),
  client_id INTEGER REFERENCES clients(id),
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  mfa_required INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
  grp TEXT NOT NULL,
  devid TEXT NOT NULL,
  client_id INTEGER REFERENCES clients(id),
  label TEXT,
  description TEXT,
  model TEXT, fw TEXT, mac TEXT, hostname TEXT, ddns TEXT,
  wan_ip TEXT, public_ip TEXT,
  online INTEGER NOT NULL DEFAULT 0,
  connected_since INTEGER,
  uptime INTEGER,
  first_seen INTEGER, last_seen INTEGER, inv_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (grp, devid)
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  mfa_ok INTEGER NOT NULL DEFAULT 0,
  csrf TEXT NOT NULL,
  ip TEXT,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  username TEXT NOT NULL,
  cmd TEXT NOT NULL,
  scope TEXT NOT NULL,
  total INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'running',
  finished_at INTEGER
);
CREATE TABLE IF NOT EXISTS job_results (
  job_id INTEGER NOT NULL REFERENCES jobs(id),
  grp TEXT NOT NULL, devid TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',   -- pending | running | ok | error | offline
  code INTEGER, out TEXT, err TEXT, done_at INTEGER,
  PRIMARY KEY (job_id, grp, devid)
);
CREATE TABLE IF NOT EXISTS user_clients (   -- qué clientes ve cada usuario de solo lectura (revendedores: varios)
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, client_id)
);
CREATE TABLE IF NOT EXISTS firmware_catalog (   -- última estable oficial por modelo (API de GL.iNet)
  model TEXT PRIMARY KEY, latest TEXT, latest_build TEXT, release_time TEXT,
  link TEXT, sha256 TEXT, checked_at INTEGER, error TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  username TEXT,
  action TEXT NOT NULL,
  target TEXT,
  detail TEXT,
  ip TEXT
);
CREATE TABLE IF NOT EXISTS speedtests (   -- tests de velocidad corridos desde el router (app/speedtest.py)
  id INTEGER PRIMARY KEY,
  grp TEXT NOT NULL,
  devid TEXT NOT NULL,
  ts INTEGER NOT NULL,
  username TEXT,
  ok INTEGER NOT NULL,
  data TEXT
);
CREATE TABLE IF NOT EXISTS opn_tasks (   -- pedidos para un OPNsense (solo 'speedtest'); el agente los toma al consultar
  id INTEGER PRIMARY KEY,
  grp TEXT NOT NULL,
  devid TEXT NOT NULL,
  type TEXT NOT NULL,
  username TEXT,
  created INTEGER NOT NULL,
  taken_at INTEGER,
  done_at INTEGER
);
CREATE TABLE IF NOT EXISTS server_alerts (   -- servidores VPN caídos y si ya se avisó por mail (app/alerts.py)
  grp TEXT NOT NULL,
  devid TEXT NOT NULL,
  down_since INTEGER NOT NULL,
  sent_at INTEGER,
  PRIMARY KEY (grp, devid)
);
CREATE INDEX IF NOT EXISTS speedtests_dev ON speedtests (grp, devid, id);
"""


def connect():
    con = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    return con


_con = None


def db():
    global _con
    if _con is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _con = connect()
        _con.executescript(SCHEMA)
        cols = {r[1] for r in _con.execute("PRAGMA table_info(devices)")}
        if "token_hash" not in cols:   # token con el que el equipo se dio de alta (queda atado a él)
            _con.execute("ALTER TABLE devices ADD COLUMN token_hash TEXT")
        if "fw_build" not in cols:     # fecha de compilación del firmware (/etc/version.date)
            _con.execute("ALTER TABLE devices ADD COLUMN fw_build TEXT")
        if "kind" not in cols:         # 'glinet' (agente rtty) u 'opnsense' (reporte saliente, sin acceso entrante)
            _con.execute("ALTER TABLE devices ADD COLUMN kind TEXT NOT NULL DEFAULT 'glinet'")
            _con.execute("ALTER TABLE devices ADD COLUMN push_hash TEXT")
            _con.execute("CREATE INDEX IF NOT EXISTS devices_push ON devices (push_hash)")
        if "extra" not in cols:        # inventario ampliado (JSON): uplink, gateway, DNS, VPN, WiFi, clientes, persistencia
            _con.execute("ALTER TABLE devices ADD COLUMN extra TEXT")
        fcols = {r[1] for r in _con.execute("PRAGMA table_info(firmware_catalog)")}
        if "size" not in fcols:        # tamaño exacto de la imagen (lo exige one_click_upgrade)
            _con.execute("ALTER TABLE firmware_catalog ADD COLUMN size INTEGER")
            _con.execute("ALTER TABLE firmware_catalog ADD COLUMN name TEXT")
        if "pw_enc" not in cols:       # contraseña del router, cifrada (app/vault.py)
            _con.execute("ALTER TABLE devices ADD COLUMN pw_enc TEXT")
            _con.execute("ALTER TABLE devices ADD COLUMN pw_set_at INTEGER")
            _con.execute("ALTER TABLE devices ADD COLUMN pw_set_by TEXT")
        ucols = {r[1] for r in _con.execute("PRAGMA table_info(users)")}
        if "lang" not in ucols:      # idioma preferido del usuario (en / es)
            _con.execute("ALTER TABLE users ADD COLUMN lang TEXT")
        if "email" not in ucols:     # mail para alertas (servidor VPN caído)
            _con.execute("ALTER TABLE users ADD COLUMN email TEXT")
            _con.execute("ALTER TABLE users ADD COLUMN alert_servers INTEGER NOT NULL DEFAULT 0")
        if "support" not in ucols:   # perfil Soporte: usuario cliente que además puede abrir la GUI y copiar la contraseña
            _con.execute("ALTER TABLE users ADD COLUMN support INTEGER NOT NULL DEFAULT 0")
        if "pending" not in ucols:    # registro desde el login: espera la aprobación de un admin
            _con.execute("ALTER TABLE users ADD COLUMN pending INTEGER NOT NULL DEFAULT 0")
        if "totp_last" not in ucols:  # último paso TOTP usado (anti-replay)
            _con.execute("ALTER TABLE users ADD COLUMN totp_last INTEGER")
        if "moved_from" not in cols:   # cambio de group en curso: el registro nuevo apunta al viejo hasta que se conecta
            _con.execute("ALTER TABLE devices ADD COLUMN moved_from TEXT")
        if "alias" not in {r[1] for r in _con.execute("PRAGMA table_info(user_clients)")}:   # alias propio de Soporte
            _con.execute("ALTER TABLE user_clients ADD COLUMN alias TEXT")
        # migración: usuarios de un solo cliente (users.client_id) -> user_clients
        _con.execute("INSERT OR IGNORE INTO user_clients (user_id, client_id) "
                     "SELECT id, client_id FROM users WHERE client_id IS NOT NULL")
    return _con


def q(sql, args=()):
    with _lock:
        return db().execute(sql, args).fetchall()


def q1(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def x(sql, args=()):
    with _lock:
        cur = db().execute(sql, args)
        return cur.lastrowid


def audit(username, action, target="", detail="", ip=""):
    x("INSERT INTO audit (ts, username, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
      (int(time.time()), username, action, target, (detail or "")[:2000], ip))
