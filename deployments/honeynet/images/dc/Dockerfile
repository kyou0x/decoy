# Honeynet cell Samba AD domain controller. Samba is GPL-3.0: it runs only as this separate
# container image, never linked into Decoy. Base pinned by digest (instantlinux/samba-dc
# 4.23.10-r0, multi-arch index).
FROM instantlinux/samba-dc:4.23.10-r0@sha256:178eb4add5e79bfb1bf8c509406dc5c1576209f6bfa821d0fd1d2d1017819bc6
COPY seed.py /usr/local/sbin/decoy-seed
ENTRYPOINT ["python3", "/usr/local/sbin/decoy-seed"]
