# Honeynet cell Postgres with watermarked synthetic data. Base pinned by digest
# (postgres:16-alpine). Runs as the image's postgres user (uid 70) with the data directory
# and init scripts on tmpfs owned by that user (disposable; see decoy/honeynet/cell.py).
FROM postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
COPY seed.sh /usr/local/bin/decoy-seed.sh
USER postgres
ENTRYPOINT ["/bin/sh", "/usr/local/bin/decoy-seed.sh"]
