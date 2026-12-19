# Honeynet cell web app. Base pinned by digest (python:3.12.12-alpine3.22).
FROM python:3.12.12-alpine3.22@sha256:848ba4413eb897e225159b8fc1b02094576cbae4aa73fc13142608ae2c8c0e32
RUN apk add --no-cache iputils-ping openssh-client postgresql-client \
 && adduser -D -u 10001 app
COPY app.py /app/app.py
USER 10001:10001
WORKDIR /app
EXPOSE 8080
CMD ["python3", "/app/app.py"]
