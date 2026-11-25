#!/bin/sh
# TravelRouter Cloud — alta de un router (GL.iNet / OpenWrt, busybox).
#
# Instala el agente rtty-go (cliente oficial de rttys 5.x), lo deja como servicio que arranca solo
# y sobrevive a las actualizaciones de firmware, y lo conecta al servidor de TravelRouter Cloud.
#
# Uso:
#   sh install.sh --server remote.example.com --group acme --token <TOKEN_DEL_CLIENTE> [--port 5912]
#                 [--dist https://cloud.example.com/dist]   (de dónde bajar el agente)
#   sh install.sh --status
#   sh install.sh --repair      (vuelve a habilitar el agente y su persistencia; no necesita token)
#   sh install.sh --uninstall
#
# Seguridad: el binario es el de la release oficial de rtty-go (GitHub), ya descomprimido y publicado por
# TravelRouter (el busybox de GL.iNet no descomprime .tar.bz2). El instalador verifica su SHA-256 contra el
# valor fijado acá antes de instalarlo: si alguien lo cambia en el servidor, no se instala.
# El token queda en /etc/tr-cloud.conf (permisos 600). La conexión va cifrada (TLS) hacia afuera:
# no abre puertos en el router.

RTTY_VER="1.2.2"
# SHA-256 del binario descomprimido de la release oficial v1.2.2 (tar.bz2 verificado: arm64 1289d9fd…, arm 08c3b392…)
SHA_arm64="caffdba911f7e43e6075532893d8f439e04ad895ab45e320ce4c31670829b766"
SHA_arm="d70c7d0627d73f84deaa1cc9839bfde101ff4c18e2db13624d1ef24001f9e573"
BIN=/usr/bin/tr-rtty
CONF=/etc/tr-cloud.conf
INIT=/etc/init.d/tr-cloud
KEEP=/etc/sysupgrade.conf
RCD=/etc/rc.d/S99tr-cloud
RCLOCAL=/etc/rc.local
# Línea de rescate en /etc/rc.local (GL.iNet lo conserva en los upgrades): si el agente quedó instalado pero
# deshabilitado (p. ej. después de actualizar el firmware), lo vuelve a habilitar y arrancar al final del arranque.
HOOK='[ -x /etc/init.d/tr-cloud ] && ! /etc/init.d/tr-cloud enabled && { /etc/init.d/tr-cloud enable; /etc/init.d/tr-cloud start; } # tr-cloud'

SERVER=""; PORT=5912; GROUP=""; TOKEN=""; MODE=install; TLS=1; DIST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --group) GROUP="$2"; shift ;;
    --token) TOKEN="$2"; shift ;;
    --dist) DIST="$2"; shift ;;
    --no-tls) TLS=0 ;;   # solo laboratorio: el servidor de producción usa TLS
    --status) MODE=status ;;
    --repair) MODE=repair ;;
    --uninstall) MODE=uninstall ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "opción desconocida: $1"; exit 2 ;;
  esac
  shift
done

say() { echo "[tr-cloud] $*"; }
die() { echo "[tr-cloud] ERROR: $*" >&2; exit 1; }

status() {
  if pidof tr-rtty >/dev/null 2>&1; then say "agente corriendo (pid $(pidof tr-rtty))"; else say "agente NO está corriendo"; fi
  [ -f "$CONF" ] && say "config: $(grep -v '^TOKEN=' "$CONF" | tr '\n' ' ')"
  [ -x "$INIT" ] && { "$INIT" enabled && say "arranca solo al encender: sí" || say "arranca solo al encender: NO"; }
  logread 2>/dev/null | grep -i rtty | tail -5
}

# Sobrevivir a los upgrades de firmware con "Keep Settings": sysupgrade conserva lo listado en /etc/sysupgrade.conf,
# pero NO el enlace de arranque /etc/rc.d/S99tr-cloud (sin él, el agente queda instalado pero no arranca).
persist() {
  touch "$KEEP"
  for f in "$BIN" "$INIT" "$CONF" "$RCD"; do grep -qx "$f" "$KEEP" || echo "$f" >> "$KEEP"; done
  if [ -f "$RCLOCAL" ]; then
    grep -q '# tr-cloud$' "$RCLOCAL" || {
      if grep -q '^exit 0' "$RCLOCAL"; then
        awk -v h="$HOOK" '!done && /^exit 0/ {print h; done=1} {print}' "$RCLOCAL" > "$RCLOCAL.tr" && cat "$RCLOCAL.tr" > "$RCLOCAL" && rm -f "$RCLOCAL.tr"
      else
        echo "$HOOK" >> "$RCLOCAL"
      fi; }
  else
    printf '%s\nexit 0\n' "$HOOK" > "$RCLOCAL"; chmod 755 "$RCLOCAL"
  fi
}

repair() {
  [ -f "$CONF" ] && [ -x "$BIN" ] && [ -x "$INIT" ] || die "el agente no está instalado: usá el comando de alta del portal"
  persist
  "$INIT" enabled || "$INIT" enable
  pidof tr-rtty >/dev/null 2>&1 || "$INIT" start
  sysupgrade -l 2>/dev/null | grep -q "^$RCD\$" && say "persistencia OK: sobrevive a los upgrades" || say "AVISO: sysupgrade no lista $RCD"
  grep -q '# tr-cloud$' "$RCLOCAL" && say "rescate en rc.local: OK"
  status
}

uninstall() {
  [ -x "$INIT" ] && { "$INIT" stop 2>/dev/null; "$INIT" disable 2>/dev/null; }
  killall tr-rtty 2>/dev/null
  rm -f "$INIT" "$BIN" "$CONF"
  [ -f "$KEEP" ] && sed -i '\#^/usr/bin/tr-rtty$#d; \#^/etc/init.d/tr-cloud$#d; \#^/etc/tr-cloud.conf$#d; \#^/etc/rc.d/S99tr-cloud$#d' "$KEEP"
  [ -f "$RCLOCAL" ] && sed -i '/# tr-cloud$/d' "$RCLOCAL"
  say "desinstalado"
}

case "$MODE" in
  status) status; exit 0 ;;
  repair) repair; exit 0 ;;
  uninstall) uninstall; exit 0 ;;
esac

[ "$(id -u)" = 0 ] || die "hay que correrlo como root"
[ -n "$SERVER" ] && [ -n "$GROUP" ] && [ -n "$TOKEN" ] || die "faltan --server, --group o --token (ver --help)"
echo "$GROUP" | grep -qE '^[a-z0-9][a-z0-9-]{1,15}$' || die "grupo inválido: '$GROUP' (minúsculas, números y guiones, hasta 16 caracteres)"
[ -n "$DIST" ] || DIST="https://$SERVER/dist"

# 1) arquitectura
case "$(uname -m)" in
  aarch64|arm64) ARCH=arm64; SHA=$SHA_arm64 ;;
  armv7*|armv6*|arm) ARCH=arm; SHA=$SHA_arm ;;
  mips*) die "este modelo es MIPS ($(uname -m)): todavía no hay agente para MIPS. Avisale a soporte." ;;
  *) die "arquitectura no soportada: $(uname -m)" ;;
esac
say "arquitectura $(uname -m) -> rtty-go $RTTY_VER linux-$ARCH"

# 2) descarga + verificación
TMP=$(mktemp -d /tmp/tr-cloud.XXXXXX) || die "no pude crear /tmp"
trap 'rm -rf "$TMP"' EXIT
URL="$DIST/rtty-go-$RTTY_VER-$ARCH"
NEW="$TMP/tr-rtty"
if command -v curl >/dev/null 2>&1; then curl -fsSL -m 120 -o "$NEW" "$URL"; else wget -q -O "$NEW" "$URL"; fi || die "no pude descargar $URL"
GOT=$(sha256sum "$NEW" | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || die "el archivo descargado NO coincide con el hash fijado ($GOT). No se instala nada."
say "descarga verificada (sha256 OK)"

# 3) identidad del equipo
ID=$(head -n1 /proc/gl-hw-info/device_ddns 2>/dev/null | tr -d '\r\n ')
[ -n "$ID" ] || ID=$(tr -d ':\n' < /sys/class/net/eth0/address 2>/dev/null)
[ -n "$ID" ] || die "no pude obtener un ID para el equipo"
MODEL=$(head -n1 /proc/gl-hw-info/model 2>/dev/null); FW=$(head -n1 /etc/glversion 2>/dev/null)

# 4) instalación
[ -x "$INIT" ] && "$INIT" stop 2>/dev/null
cp "$NEW" "$BIN" && chmod 755 "$BIN" || die "no pude copiar el binario a $BIN"
[ -d /etc/init.d ] || die "no existe /etc/init.d: ¿es un router OpenWrt/GL.iNet?"
umask 077
cat > "$CONF" <<EOF
SERVER=$SERVER
PORT=$PORT
GROUP=$GROUP
ID=$ID
TOKEN=$TOKEN
TLS=$TLS
EOF
chmod 600 "$CONF"
umask 022
cat > "$INIT" <<'EOF'
#!/bin/sh /etc/rc.common
# TravelRouter Cloud: agente de administración remota (rtty-go)
START=99
USE_PROCD=1

start_service() {
	[ -f /etc/tr-cloud.conf ] || return 1
	. /etc/tr-cloud.conf
	DESC="$(head -n1 /proc/gl-hw-info/model 2>/dev/null) $(head -n1 /etc/glversion 2>/dev/null)"
	procd_open_instance
	S=""; [ "${TLS:-1}" = 1 ] && S="-s"
	procd_set_param command /usr/bin/tr-rtty -g "$GROUP" -I "$ID" -h "$SERVER" -p "$PORT" $S -a -d "$DESC" -t "$TOKEN"
	procd_set_param respawn 3600 5 0
	procd_close_instance
}
EOF
[ -s "$INIT" ] || die "no pude crear $INIT"
chmod 755 "$INIT"

# 5) sobrevivir a las actualizaciones de firmware (cuando se conserva la configuración)
"$INIT" enable || die "no pude habilitar el servicio"
persist
LOGN=$(logread 2>/dev/null | wc -l)
"$INIT" start || die "no pude arrancar el servicio"
# esperar a que se registre en el servidor (solo mira mensajes nuevos del log)
newlog() { logread 2>/dev/null | tail -n +$((LOGN + 1)) | grep -i rtty; }
ok=0
for i in 1 2 3 4 5 6 7 8; do
  sleep 3
  if newlog | grep -qi "registered successfully"; then ok=1; break; fi
done
if [ "$ok" != 1 ] || ! pidof tr-rtty >/dev/null 2>&1; then
  say "el agente no logró registrarse. Mensajes del agente:"
  newlog | tail -8
  die "no quedó conectado. Revisá el token (¿es el último que generaste en el portal?), la hora del router y la salida a internet por el puerto 443."
fi
say "instalado: equipo '$ID' ($MODEL $FW) -> $SERVER:$PORT, cliente '$GROUP'"
status
say "Listo. En el portal debería aparecer en menos de un minuto."
