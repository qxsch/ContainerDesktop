# cdsbx guest networking

These Linux guest features help applications reach the Windows broker. They are **not a security boundary**: the host must enforce egress, reserve `198.18.0.0/15`, and authorize each request and stream independently of any guest DNS answer.

## Startup

`Setup.proxy` remains the TCP port on `10.0.0.1`. Commands and `dockerd` keep the upper- and lowercase HTTP(S) proxy variables. The optional `Setup` fields `policy_dns`, `transparent` and `trust_pem` default to `false`, `false` and an empty string. With any of them enabled, `Message::Setup(...).encode()` sends the `AdvancedSetup` wire tag. A legacy v2 guest cannot acknowledge that request by ignoring the new fields. Ordinary setup retains the original tag.

Rebuild the runtime with `.\scripts\cdsbx\build.ps1` after updating. Changes to the kernel and image recipes invalidate their caches. Both kernels need built-in IPv4 conntrack, nftables NAT and REDIRECT. All three Alpine images need `nft` and `openssl`, and the initramfs needs the updated `cdsbx-init`. Rebuild derived images that lack those tools. Setup fails rather than silently disabling a requested feature.

## Name resolution and streams

- Policy DNS requires a broker port. Init assigns `10.0.0.53/32` to `lo`, mounts a temporary `/etc/resolv.conf` pointing there, and passes the same non-127 address to `dockerd` so Docker bridge containers can reach it.
- The resolver accepts one uncompressed Internet-class question per UDP datagram or TCP connection, up to 4 KiB, with at most one EDNS0 record. It sends `CDSBX-DNS name.example HTTP/1.1\r\n\r\n` to the broker. A `200 OK` response contains a `Content-Length` and newline-separated IPv4 addresses. `403 Forbidden` becomes NXDOMAIN; broker and parsing failures become SERVFAIL. Approved A answers have a 30-second TTL. Other types, including AAAA, return no records on approval. An oversized UDP answer requests a TCP retry. Eight workers handle each transport.
- `transparent` implies policy DNS. Instead of returning the broker's addresses, init assigns one synthetic IPv4 address per approved name. It never reuses addresses during the boot. At 8,192 names, new assignments return SERVFAIL. Lookups still consult the broker, including for existing mappings.
- The guest `ip cdsbx` nftables table redirects TCP for the synthetic subnet from both local output and bridge prerouting to a listener. Init reads `SO_ORIGINAL_DST`, rejects unmapped addresses, sends `CDSBX-STREAM name.example:port HTTP/1.1\r\n\r\n`, and immediately relays raw bytes both ways. No HTTP acknowledgement is expected. There are 32 stream workers. This does not intercept direct IP connections, IPv6 or UDP applications such as QUIC.

## Temporary TLS roots

`trust_pem` accepts only public PEM certificate blocks (guest limit 192 KiB; the host can impose a lower limit). Init uses OpenSSL to decode and re-emit the certificates, appends them to a copy of the guest CA bundle in tmpfs, and bind-mounts it read-only over `/etc/ssl/certs/ca-certificates.crt`. Commands and `dockerd` receive `SSL_CERT_FILE`; commands also receive `NODE_EXTRA_CA_CERTS`.

The mount does not modify the persistent bundle and is omitted by the builder's non-recursive seal. Software can still copy public roots elsewhere. Applications with independent trust stores and containers' own root filesystems do not automatically inherit guest trust. Updating or replacing the mounted bundle in place is not supported during that boot.
