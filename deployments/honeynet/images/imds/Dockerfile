# Honeynet cell fake metadata service. Base pinned by digest (python:3.12.12-alpine3.22).
# Listens on port 80 like the real IMDS, so it runs as root inside the gVisor sandbox with
# every capability dropped except NET_BIND_SERVICE, a read-only root filesystem and
# no-new-privileges (see decoy/honeynet/cell.py).
FROM python:3.12.12-alpine3.22@sha256:848ba4413eb897e225159b8fc1b02094576cbae4aa73fc13142608ae2c8c0e32
COPY app.py /app/app.py
EXPOSE 80
CMD ["python3", "/app/app.py"]
