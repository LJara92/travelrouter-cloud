# Se compila desde la raíz del repo (contexto "."), para incluir el agente de agent/.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY portal/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -r -u 10001 -d /srv trc && mkdir /data && chown trc /data
COPY portal/app ./app
# Agente para los routers (rtty-go 1.2.2 oficial, ver agent/README.md). Se verifica el hash al compilar:
# si alguien cambió un binario, la imagen no se construye.
COPY agent/rtty-go-* agent/SHA256SUMS ./app/dist/
RUN cd app/dist && sha256sum -c SHA256SUMS && rm SHA256SUMS
USER trc
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
