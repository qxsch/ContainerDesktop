# Corporate proxies and enterprise roots in cdsbx

These are independent opt-ins for [rules-mode network policies](cdsbx-firewall.md). The sections below describe Windows; [macOS](#macos) lists what differs there. They grant no destinations by themselves. For example, to require a corporate proxy for one HTTPS site:

```yaml
network:
  mode: rules
  upstream: system
  auth: negotiate
  enterpriseRoots: true
  domains: [git.corp.example]
```

Omit `auth` for an unauthenticated proxy. Omit `enterpriseRoots` unless the guest needs to trust the organization's certificate authorities. For a specific PAC file use `upstream: "pac:https://config.corp.example/proxy.pac"` instead of `system`.

## Selecting a proxy

- `direct` (default) uses the broker's normal vetted TCP connection. No proxy credentials are allowed.
- `system` reads the machine's static WinHTTP proxy first. If none is set, it reads the Windows Internet settings of the account running the broker: configured PAC, then static proxy, then WPAD over DHCP/DNS if automatic discovery is enabled. These are choices in order of configuration, **not** retries after an error.
- `pac:https://…` uses the specified PAC instead. Configured PAC URLs must use HTTPS, a fully qualified DNS name and a simple path. User information, escapes, queries and fragments are rejected. Use only trusted configuration servers and networks: WPAD itself does not authenticate the discovery source.

WinHTTP evaluates PAC for the origin scheme, name, port and `/`, not the guest's URL path or headers. Automatic logon for the PAC download is disabled. No proxy, `DIRECT`, a matching static bypass, unsupported settings, a failed CONNECT or a timeout denies the request. There is **no direct fallback**. Static bypass entries can be exact names or IPv4 addresses, optionally with a single `*` and/or a port. `<local>` does not match fully qualified names.

This applies to **brokered outbound connections**, not independent native firewall grants. Do not add direct IP grants if all traffic must use the corporate proxy. The broker resolves and vets the destination itself. It sends HTTP/1.1 CONNECT and Host with the first vetted **IPv4 address and port**, never a name for the proxy to resolve. The original hostname still matters for TLS and HTTP inside the tunnel. The proxy must honor numeric CONNECT, including non-443 ports if granted. Only HTTP proxies with a qualified DNS name or IPv4 address are supported; there is no SOCKS or TLS-to-proxy transport. Plain HTTP traffic remains visible to the proxy. Proxy setup has an eight-second deadline.

## Windows integrated authentication

Both authentication modes require an administrator-configured **static machine WinHTTP** proxy with a fully qualified DNS name. Check the machine setting with `netsh winhttp show proxy`. A PAC result must match that name and port exactly. A user setting or WPAD result alone can never authorize sending credentials. The guest cannot supply the proxy address, service principal, account or password. Credentials in proxy URLs, Basic authentication and automatic NTLM fallback are not supported.

Prefer `auth: negotiate`. The broker uses SSPI Negotiate as its Windows account, targeting `HTTP/proxy-fqdn` without delegation. The proxy must support Kerberos mutual authentication, with an initial `407 Proxy Authentication Required`, a `Proxy-Authenticate: Negotiate` challenge and a final Negotiate proof on `200`.

`auth: ntlm` explicitly selects SSPI NTLM, **only on an already authenticated and encrypted Windows IPsec connection**. NTLM does not mutually authenticate the proxy. Administrators must restrict the IPsec peer to the intended proxy; cdsbx checks socket security flags, not the organization's peer authorization rules. An unprotected connection or failed socket security query is refused before acquiring NTLM credentials. The proxy must complete the two NTLM challenges on that same connection. This option does not configure IPsec or change system authentication policy.

Each `407` needs one `Content-Length` (0–65536 bytes); chunked challenges and connection-close authentication are unsupported. Neither proxy response text nor auth tokens are included in broker errors.

## Guest trust

`enterpriseRoots: true` adds eligible public certificates from the Windows **Local Machine → Trusted Root Certification Authorities** physical stores `.Enterprise` and `.GroupPolicy`. The broker opens them read-only, checks self-signed CA status, validity and Windows TLS trust using cached data, and exports deduplicated PEM certificates. It does not export private keys, personal certificates, the default public root collection or the current user's roots. No eligible roots or a bundle above 180,000 bytes is an error, not a partial import.

This broadens trust for guest programs that use the guest system CA bundle. Programs with a separate trust store or certificate pinning may still reject intercepted TLS. The export is a snapshot, not a live copy of Windows trust policy or revocation settings. Restart the sandbox after changes.

## macOS

The rules are the same: no direct fallback, numeric CONNECT, HTTP proxies only and an eight-second deadline. The sources differ:

- **`system`** reads the proxy settings of the Mac's active network service (System Settings > Network > Details > Proxies, or a device management profile): the web proxy for the protocol first, then a PAC file, then automatic discovery. An entry under "Bypass proxy settings" that matches the name or the address denies the request. macOS evaluates PAC files in a separate process.
- **`auth: negotiate`** uses Kerberos through Apple's GSS framework, with the ticket the user already has from `kinit`, Ticket Viewer or the Kerberos single sign-on extension. The proxy must be the static one in those settings, by DNS name. macOS has no separate machine and user proxy settings: changing them needs an administrator or a profile. A second challenge is refused, so there is no way to fall back to NTLM.
- **`auth: ntlm`** is refused. It depends on Windows reporting an authenticated IPsec connection, which macOS does not offer to apps.
- **`enterpriseRoots: true`** exports the root certificates that an administrator or a device management profile trusts for TLS on this Mac (the admin trust settings), unless the user distrusts them. Apple's own roots, the user's roots and roots trusted only for other uses are left out.
