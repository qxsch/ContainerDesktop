# Container Desktop site-to-site tunnel. strongSwan with its userspace IPsec (kernel-libipsec),
# because the WSL kernel ships without ESP support.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      strongswan-charon strongswan-swanctl libcharon-extra-plugins iptables iproute2 kmod \
      wireguard-tools wireguard-go dnsmasq-base python3-minimal \
 && rm -rf /var/lib/apt/lists/*
COPY strongswan.conf /etc/strongswan.d/zz-container-desktop.conf
COPY entrypoint.sh /usr/local/bin/cd-s2s
COPY gateway.py /usr/local/bin/gateway.py
LABEL dev.containerdesktop.s2s="image"
ENTRYPOINT ["python3", "-u", "/usr/local/bin/gateway.py"]
