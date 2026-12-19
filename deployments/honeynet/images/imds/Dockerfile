# Honeynet cell fake metadata service. Base pinned by digest (python:3.12.12-alpine3.22).
# Runs unprivileged on 8080; cells advertise it as http://metadata:8080/ (decoy/honeynet).
FROM python:3.12.12-alpine3.22@sha256:848ba4413eb897e225159b8fc1b02094576cbae4aa73fc13142608ae2c8c0e32
RUN adduser -D -u 10001 imds
COPY app.py /app/app.py
USER 10001:10001
EXPOSE 8080
CMD ["python3", "/app/app.py"]
