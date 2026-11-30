#!/bin/sh
# Instalador del agente de TravelRouter Cloud para OPNsense (solo lectura, solo saliente).
# Uso:  sh trc-opn.sh <URL_del_portal> <TOKEN> <SHA256_del_agente>
#       sh trc-opn.sh --uninstall
# No abre puertos ni túneles y no toca la configuración del firewall.
AG=/usr/local/sbin/trc-opn-agent
CONF=/usr/local/etc/trc-opn.conf
HOOK=/usr/local/etc/rc.syshook.d/start/90-trc-opn
PIDF=/var/run/trc-opn.pid

stop() { [ -f "$PIDF" ] && kill "$(cat "$PIDF")" 2>/dev/null; rm -f "$PIDF"; sleep 1; }

if [ "$1" = "--uninstall" ]; then
  stop; rm -f "$AG" "$CONF" "$HOOK"; echo "TravelRouter Cloud: agente desinstalado."; exit 0
fi
U="$1"; T="$2"; SUM="$3"
[ -n "$U" ] && [ -n "$T" ] && [ -n "$SUM" ] || { echo "Uso: sh $0 <URL> <TOKEN> <SHA256>"; exit 1; }
[ "$(uname -s)" = FreeBSD ] || { echo "Esto es para OPNsense (FreeBSD)."; exit 1; }
findpy() {
  for p in /usr/local/bin/python3 /usr/local/bin/python3.[0-9]*; do
    case "$p" in *-config|*m) continue ;; esac
    [ -x "$p" ] && { echo "$p"; return; }
  done
}
PY=$(findpy)
[ -n "$PY" ] || { echo "No se encontró python3 en este OPNsense."; exit 1; }

TMP=$(mktemp /tmp/trc-opn.XXXXXX) || exit 1
fetch -qo "$TMP" "$U/opn/agent.py" || { echo "No se pudo descargar el agente desde $U"; rm -f "$TMP"; exit 1; }
GOT=$(sha256 -q "$TMP")
[ "$GOT" = "$SUM" ] || { echo "El agente descargado no coincide con el esperado (SHA-256). No se instala."; rm -f "$TMP"; exit 1; }
cp "$TMP" "$AG" && chmod 755 "$AG"; rm -f "$TMP"

umask 077
printf 'URL=%s\nTOKEN=%s\n' "$U" "$T" > "$CONF"; chmod 600 "$CONF"
umask 022
mkdir -p "$(dirname "$HOOK")"
cat > "$HOOK" <<'HOOKEOF'
#!/bin/sh
# TravelRouter Cloud: arranca el agente de monitoreo (solo lectura) al iniciar OPNsense.
# Busca Python en cada arranque: las actualizaciones grandes de OPNsense pueden cambiar su versión.
for p in /usr/local/bin/python3 /usr/local/bin/python3.[0-9]*; do
  case "$p" in *-config|*m) continue ;; esac
  [ -x "$p" ] && { PY="$p"; break; }
done
[ -n "$PY" ] && [ -f /usr/local/sbin/trc-opn-agent ] || exit 0
/usr/sbin/daemon -f -r -R 30 -P /var/run/trc-opn.pid -t trc-opn "$PY" /usr/local/sbin/trc-opn-agent
HOOKEOF
chmod 755 "$HOOK"

stop
if "$PY" "$AG" --once; then
  "$HOOK"
  echo "TravelRouter Cloud: listo. Este OPNsense reporta su estado cada minuto (solo lectura)."
else
  echo "El agente quedó instalado pero el primer reporte falló: revisá la salida de arriba."; exit 1
fi
