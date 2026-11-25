# Router simulado (solo para pruebas): agente rtty-go + datos falsos de GL.iNet.
# Se compila desde la raíz del repo. El agente es arm64: en una PC x86 usá --platform linux/arm64 (emulación).
FROM --platform=linux/arm64 alpine:3.20
RUN apk add --no-cache curl busybox-extras
COPY agent/rtty-go-1.2.2-arm64 /usr/bin/rtty
COPY sim/entrypoint.sh /entrypoint.sh
RUN chmod +x /usr/bin/rtty
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
