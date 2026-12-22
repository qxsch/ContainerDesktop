#!/bin/sh
set -eu
umask 077
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null
apt-get -qq update >/dev/null
apt-get -qq install -y wireguard-tools dnsmasq-base python3 iptables >/dev/null
install -d -m 700 /etc/wireguard
cd /etc/wireguard
[ -s relay.key ] || wg genkey > relay.key
printf '%s\n' "$pool" > pool
printf '%s\n' "$ranges" > ranges
printf '%s' '__HELPER__' | base64 -d > /usr/local/sbin/cd-wg-peer
chmod 700 /usr/local/sbin/cd-wg-peer
if [ "$self" = 1 ]; then
    ln -sf /usr/local/sbin/cd-wg-peer /usr/local/sbin/cd-wg-onboard
else
    rm -f /usr/local/sbin/cd-wg-onboard
fi
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/70-cd-wg.conf
sysctl -p /etc/sysctl.d/70-cd-wg.conf
cat > /etc/systemd/system/cd-wireguard.service <<EOF
[Unit]
Description=Container Desktop WireGuard relay
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/cd-wg-peer restore
ExecStop=/usr/sbin/ip link del cdwg
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/cd-dns.service <<EOF
[Unit]
Description=Container Desktop Azure DNS forwarder
After=cd-wireguard.service
Requires=cd-wireguard.service
[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --bind-interfaces --listen-address=$address --no-resolv --no-hosts --server=168.63.129.16
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable cd-wireguard cd-dns
systemctl restart cd-wireguard cd-dns || { journalctl -u cd-wireguard -u cd-dns -n 18 --no-pager; exit 1; }
if [ "$domain" != off ]; then
    apt-get -qq install -y caddy >/dev/null
    cat > /etc/systemd/system/cd-enroll.service <<EOF
[Unit]
Description=Container Desktop invitation redemption
After=cd-wireguard.service
[Service]
ExecStart=/usr/local/sbin/cd-wg-peer serve
Restart=on-failure
ProtectSystem=strict
ReadWritePaths=/etc/wireguard
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/caddy/Caddyfile <<EOF
$domain {
    reverse_proxy /enroll 127.0.0.1:8941
}
EOF
    chmod 644 /etc/caddy/Caddyfile
    systemctl daemon-reload
    systemctl enable cd-enroll caddy
    systemctl restart cd-enroll caddy
fi
systemctl is-active --quiet cd-wireguard
systemctl is-active --quiet cd-dns
printf 'CD_READY %s\n' "$(wg show cdwg public-key)"
