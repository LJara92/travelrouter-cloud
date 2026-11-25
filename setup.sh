#!/bin/sh
# TravelRouter Cloud — configuración inicial.
#   ./setup.sh            producción: pide los dominios y el mail para Let's Encrypt
#   ./setup.sh --local    pruebas en esta máquina (http://localhost:8080)
# Genera .env (secretos aleatorios, permisos 600) y rttys/rttys.conf. No pisa un .env existente.
set -e
cd "$(dirname "$0")"
command -v openssl >/dev/null || { echo "falta openssl"; exit 1; }
MODE=prod; [ "$1" = "--local" ] && MODE=local
ask(){ v=""; while [ -z "$v" ]; do printf "%s" "$1" >&2; read -r v; done; echo "$v"; }

if [ -f .env ]; then
  echo ".env ya existe: no se toca (borralo si querés regenerarlo)."
else
  umask 077
  RP=$(openssl rand -hex 24); HK=$(openssl rand -hex 24)
  if [ "$MODE" = prod ]; then
    echo "Necesitás 3 nombres DNS (registros A) apuntando a la IP de este servidor."
    PH=$(ask "Dominio del portal          (ej. cloud.example.com):  ")
    GH=$(ask "Dominio de la GUI de routers (ej. gui.example.com):    ")
    DH=$(ask "Dominio para los routers     (ej. remote.example.com): ")
    EM=$(ask "Mail para Let's Encrypt: ")
    DP=443
  else
    PH=localhost:8080; GH=gui.localhost:8080; DH=${DEVICE_HOST:-127.0.0.1}; EM=; DP=5912
  fi
  cat > .env <<ENV
# --- dominios (los usa docker-compose.prod.yml) ---
PORTAL_HOST=$PH
GUI_HOST=$GH
DEVICE_HOST=$DH
ACME_EMAIL=$EM
# --- secretos (generados; no los compartas) ---
RTTYS_PASSWORD=$RP
HOOK_KEY=$HK
TRC_RTTYS_PASSWORD=$RP
TRC_HOOK_KEY=$HK
TRC_PORTAL_KEY=$(openssl rand -hex 24)
# Cifra las contraseñas de los routers guardadas en el portal. Hacé una copia en tu gestor de contraseñas:
# si se pierde, las contraseñas guardadas no se pueden recuperar.
TRC_SECRET_KEY=$(openssl rand -base64 32 | tr '+/' '-_')
TRC_DEVICE_HOST=$DH
TRC_DEVICE_PORT=$DP
# usuario del primer admin (la contraseña temporal sale una sola vez en el log del portal)
TRC_ADMIN_USER=admin
ENV
  echo "listo: .env creado (modo $MODE)"
fi
set -a; . ./.env; set +a
umask 077
sed -e "s/\${RTTYS_PASSWORD}/$RTTYS_PASSWORD/" -e "s/\${HOOK_KEY}/$HOOK_KEY/g" rttys/rttys.conf.tmpl > rttys/rttys.conf
echo "listo: rttys/rttys.conf"
if [ "$MODE" = prod ]; then
  echo "Siguiente paso: docker compose -f docker-compose.prod.yml up -d --build"
else
  echo "Siguiente paso: docker compose up -d --build   (portal en http://localhost:8080)"
fi
