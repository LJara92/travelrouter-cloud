#!/bin/sh
# Router simulado: datos falsos de GL.iNet + rtty-go conectado al rttys del piloto.
mkdir -p /sim/gl-hw-info
echo "$MODEL" > /sim/gl-hw-info/model
echo "$MAC" > /sim/gl-hw-info/device_mac
echo "$DEVID" > /sim/gl-hw-info/device_ddns
echo "$FW" > /sim/glversion
syslogd   # rtty-go loguea a syslog, como en el router
exec rtty -g "$GROUP" -I "$DEVID" -h "${SERVER:-rttys}" -p "${PORT:-5912}" -a -d "$MODEL $FW" -t "$TOKEN"
