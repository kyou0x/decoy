# Honeynet cell internal Linux host (SSH). Base pinned by digest (alpine:3.24.4).
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache openssh-server openssh-client postgresql-client python3 iputils-ping \
 && sed -i -e 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' \
           -e 's/^#\?PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config \
 && printf 'Tessiva Bank internal systems. Authorized use only.\n' > /etc/motd
COPY seed.py /usr/local/sbin/decoy-seed
EXPOSE 22
# Root is needed for sshd privilege separation; the container runs under gVisor with a short
# capability allowlist and no-new-privileges (decoy/honeynet/cell.py).
ENTRYPOINT ["python3", "/usr/local/sbin/decoy-seed"]
