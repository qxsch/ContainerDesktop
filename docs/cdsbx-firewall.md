# cdsbx network policies and firewall (experimental)

Every cdsbx sandbox starts with no network. A network policy grants exactly the traffic it lists, and anything a policy cannot express or enforce is refused when the policy is parsed, never silently ignored. This page covers the five policy modes, the `network:` YAML block, the enforcement backends, logging, live changes and the library API. For sandboxes in general, see [cdsbx.md](cdsbx.md).

## Modes

| Mode | Enforced by | Matches | Live change | Per-connection log |
|---|---|---|---|---|
| `none` | No network adapter | Nothing; the guest has no IP networking | Yes (a running broker denies everything) | No |
| `allowlist` | Windows broker | HTTPS 443 to listed DNS names | Yes | Yes |
| `denylist` | Windows broker | HTTPS 443 to public DNS names except listed ones | Yes | Yes |
| `brokered` | Windows broker | DNS names, HTTPS (SNI), plain HTTP methods and paths, raw TCP ports, destination networks | Yes | Yes |
| `firewall` | OpenVMM native rules | IPv4 and IPv6 addresses and CIDRs, TCP, UDP and ICMP, ports and port ranges | Restart required | No |
| `services` | Windows host client | Only listed exact HTTPS operations (domain, method, path); no tunnel. See [service grants](cdsbx-profiles.md#restrict-https-to-one-operation-instead-of-an-entire-domain) | Restart required | Allowed and refused operations, without the capability key |

NVX cannot combine its proxy-only adapter with native egress rules, so a sandbox uses exactly one backend. The broker modes see DNS names and, for plain HTTP, requests. The firewall sees only packets: addresses, protocols and ports.

A lockdown, applied by the profile and approval layer, replaces any policy with `none`. A running broker applies that change live and closes every open connection. A `firewall` sandbox must be restarted for it to take effect.

## What every mode enforces

- **No inbound traffic and no Windows loopback.** OpenVMM denies LAN ingress and host loopback, and cdsbx never configures port forwarding. No policy can grant these.
- **Reserved ranges are never reachable.** These ranges cannot be granted:
  - IPv4: `0.0.0.0/8`, the sandbox subnet `10.0.0.0/24` (except DNS at the gateway, below), `100.100.100.200/32`, `127.0.0.0/8`, `168.63.129.16/32`, `169.254.0.0/16`, `192.0.0.0/24`, `192.88.99.0/24`, `224.0.0.0/4` and `240.0.0.0/4`.
  - IPv6: `::/96`, `::1`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/32`, `2002::/16`, `fd00:ec2::254`, `fe80::/10`, `fec0::/10` and `ff00::/8`.
  - These cover the cloud metadata services, the Azure wire server, multicast, and the NAT64, 6to4 and Teredo encodings of other addresses.
- **Private networks need an explicit grant.** The private ranges are reachable only through an allow rule marked `private: true` whose `destinations` list them, and broad rules never reach them.
  - IPv4: `10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15`, and the documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`.
  - IPv6: `fc00::/7` and the documentation range `2001:db8::/32`.
  - A rule with `destinations: [0.0.0.0/0]` does not reach `192.168.1.10`, but `{action: allow, private: true, destinations: [192.168.1.10]}` does.
- **Fail closed.**
  - Unknown keys, unsupported combinations, invalid names, malformed networks, networks with host bits set and oversized rule sets are all refused.
  - A live change that fails validation leaves the previous policy in force.
  - If the gateway of a networked sandbox exits, the VM is terminated rather than left with an unguarded proxy port.

## The `network:` block

This reference lists every key. Each mode accepts only the keys the table below allows, so this block is not itself a valid policy.

```yaml
network:
  mode: brokered            # none | allowlist | denylist | brokered | firewall
  default: deny             # deny | allow
  domains: [api.example.com]
  dns: false                # firewall only
  logging:                  # brokered only
    allowed: true
    denied: true
  rules:
    - name: source-control  # optional label, shown in logs and descriptions
      action: allow         # required: allow | deny
      protocol: https       # brokered: https | http | tcp; firewall: tcp | udp | icmp | any
      domains: [git.example.com, "*.git.example.com"]
      destinations: [203.0.113.0/24]
      except: []            # firewall only
      ports: [443, "8000-8100"]
      methods: [GET, HEAD]  # brokered http only
      paths: ["/v1/*"]      # brokered http only
      private: false
```

| Key | `none` | `allowlist` | `denylist` | `brokered` | `firewall` |
|---|---|---|---|---|---|
| `default` | `deny` only | `deny` only (implied) | `allow` only (implied) | `deny` (default) or `allow` | `deny` (default) or `allow` |
| `domains` | No | Required | Required | Optional; shorthand for one HTTPS allow rule named `domains` | No |
| `dns` | No | No | No | No (the broker resolves names) | Optional |
| `logging` | No | No | No | Optional | No (OpenVMM does not report connections) |
| `rules` | No | No | No | Optional | Optional |

- Rule keys:
  - `domains` and `methods`/`paths` apply only to `brokered`.
  - `except` applies only to `firewall`.
  - `destinations`, `ports` and `private` apply to both.
- `presets` is not supported. List every endpoint a profile requires as its own rule.
- Limits: 256 rules, and 256 entries per list.
- Names are case-insensitive DNS names. An exact name matches only itself. `*.example.org` matches subdomains, not the apex; add the apex separately. Literal IP addresses are not names. Use `destinations` to restrict the addresses a name may resolve to.
- Ports are a number (`443`) or an inclusive range (`"8000-8100"`) between 1 and 65535.
- Networks are an address (`198.51.100.7`, treated as `/32` or `/128`) or a CIDR without host bits (`198.51.100.0/24`).
- Errors name the offending key, for example `network.rules[2].paths: ...`.

Use `Policy::allows_https(host)` to check that every endpoint a profile requires remains reachable after a user edits its rules. It answers for HTTPS CONNECT to port 443 and applies only to broker modes; it is always `false` for `none` and `firewall`. A `true` answer is necessary but not sufficient, because address vetting happens when the broker resolves the name.

## Brokered mode

The guest's `HTTP_PROXY` and `HTTPS_PROXY` point at a broker on Windows loopback, which OpenVMM's proxy-only adapter makes the guest's only reachable destination. `NO_PROXY` covers only guest loopback. Tools that ignore proxy variables cannot connect.

The broker evaluates each request as follows:

1. **Deny rules, in order.** Any match refuses the request.
   - A deny rule without a protocol, or with `tcp`, matches every request to its names and ports.
   - `https` matches CONNECT tunnels and `http` matches plain HTTP requests.
   - Path deny rules match case-insensitively. They also try each path without `;` parameters and without a trailing slash.
2. **Allow rules, in order.** The first matching rule decides, and rules with a protocol are compared as follows:
   - `https` allows `CONNECT host:port` when the TLS ClientHello's SNI equals the requested name. A missing, different or unreadable SNI is refused. The broker relays the TLS stream unchanged and cannot see its URLs, headers or content.
   - `tcp` relays a raw `CONNECT` stream, such as SSH or a database protocol, without inspecting it. Raw TCP rules must list ports, and nothing reaches raw TCP through the default.
   - `http` allows absolute-form `http://` requests. Optional `methods` (uppercase) and `paths` filter them. A path matches exactly, or as a prefix when the pattern ends in `*`. Allow paths are case-sensitive. A path containing encoded separators, encoded or literal dot segments or `//` matches no allow path, and the query string is never compared.
3. **The default.**
   - `default: allow` admits only HTTPS on 443 and HTTP on 80 to public addresses.
   - `default: deny` refuses everything else.
   - The legacy `denylist` mode admits HTTPS on 443 only.

After a decision, the broker resolves the name once over IPv4 and vets every address before connecting:

- Reserved addresses are refused.
- A private address needs the deciding rule to have `private: true` and to list the address in `destinations`.
- A public address must lie inside the rule's `destinations` when the rule lists any.

The broker connects only to an address it has vetted. It refuses a connection that loops back to itself.

Plain HTTP is forwarded with exactly one framed body:

- The body must be framed by `Content-Length` or chunked encoding. Ambiguous framing is refused.
- Hop-by-hop headers and any header named in `Connection` are dropped, and both directions are closed after one response.
- Limits:
  - Request headers: 32 KiB. Response headers: 64 KiB.
  - Timeouts: request headers, TLS ClientHello and upstream connect 8 seconds each; idle 60 seconds; idle raw TCP 10 minutes.
  - At most 64 connections at once.

Example: a profile that requires two HTTPS APIs, a mirror reachable over plain HTTP, Git over SSH and one internal service.

```yaml
network:
  mode: brokered
  default: deny
  rules:
    - name: inference
      action: allow
      protocol: https
      domains: [api.example.com]
    - name: sign-in
      action: allow
      protocol: https
      domains: [login.example.com]
    - name: package-mirror
      action: allow
      protocol: http
      domains: [mirror.example.org]
      methods: [GET, HEAD]
      paths: ["/alpine/*"]
    - name: git-ssh
      action: allow
      protocol: tcp
      domains: [git.example.com]
      ports: [22]
    - name: internal-api
      action: allow
      protocol: https
      domains: [api.corp.example]
      destinations: [10.20.0.0/16]
      private: true
    - action: deny
      domains: ["*.untrusted.example"]
```

Raw TCP still needs the proxy. The guest's proxy is `10.0.0.1` on the port in `HTTPS_PROXY`. For SSH, use `ProxyCommand nc -X connect -x 10.0.0.1:<port> %h %p` or an equivalent.

## Firewall mode

OpenVMM checks every packet the guest sends. Deny rules always take precedence over allow rules, whatever their order. cdsbx compiles a firewall policy in this order:

1. Deny every reserved range.
2. Deny every private range except the networks of `private: true` grants.
3. With `dns: true`, deny every port of the gateway except 53, and ICMP to it.
4. Add your deny rules.
5. Add your allow rules. Rules that are not private grants exclude the private grants, so only the grant reaches them.
6. With `dns: true`, allow port 53 of the gateway.

Anything left falls to `default`.

- `destinations` empty means every IPv4 and IPv6 address. `except` must lie strictly inside one of the rule's destinations.
- `protocol: any` without ports matches all IP protocols. With ports, it matches TCP and UDP.
- ICMP rules cannot have ports.
- With `default: deny`, a private grant may restrict protocols and ports. With `default: allow`, a private grant opens its destinations completely, so it must not list a protocol or ports.
- A firewall with `default: deny` needs at least one allow rule or `dns: true`. Use `mode: none` for no network.
- NVX merges adjacent networks and accepts at most 256 native rules per action. cdsbx lowers the policy when it is parsed, so a policy that exceeds this limit is refused immediately.
- `dns: true` lets the guest query OpenVMM's DNS service at the gateway, `10.0.0.1`, and writes `nameserver 10.0.0.1` to the guest's `/etc/resolv.conf`.
  - **Security warning:** names resolve through Windows and are **not filtered**. A guest can encode data in DNS queries and send it out even when the firewall blocks other traffic. Keep `dns: false` unless this is an accepted risk.
  - Leave `dns: false` and use literal addresses when that matters.
- The guest receives no proxy variables in this mode.

```yaml
network:
  mode: firewall
  default: deny
  dns: true
  rules:
    - name: web
      action: allow
      protocol: tcp
      ports: [80, 443]
    - name: development-postgres
      action: allow
      protocol: tcp
      destinations: [10.20.30.15]
      ports: [5432]
      private: true
    - name: time
      action: allow
      protocol: udp
      destinations: [162.159.200.1]
      ports: [123]
    - name: no-scanner-range
      action: deny
      destinations: [203.0.114.0/24]
      except: [203.0.114.10]
```

Deny rules never need `private: true`: private ranges are already denied unless granted, and `private` applies to allow rules only.

## Logging

A named sandbox's broker appends one JSON object per line to `network.log` in the sandbox directory. At 4 MiB the log rotates to `network.log.1`. An ephemeral `run` prints refusals to stderr as `cdsbx proxy: ...`.

| Field | Meaning |
|---|---|
| `time` | Unix time in milliseconds |
| `action` | `allow`, `deny`, `revoke` (a live change closed the connection), `apply` (a policy took effect) or `error` |
| `protocol` | `https`, `http` or `tcp` |
| `host`, `port` | The requested name and port |
| `address` | The vetted address the broker connected to |
| `method`, `path` | Plain HTTP only; the query string is **never** logged |
| `rule` | The deciding rule's name, `rules[i]` or `default` |
| `reason` | Why the request was refused or the event happened |

- `logging.allowed: false` or `logging.denied: false` suppresses those events. `apply`, `revoke` and `error` events are always recorded.
- A firewall sandbox logs one `apply` event at start. OpenVMM does not report individual packets or connections.

## Live changes

A running broker sandbox accepts a new broker policy, or `none`, without a restart:

1. Persist the policy.
2. Call `Host::network_live(name, &policy)`.
3. The broker validates the policy, switches to it atomically, closes every open connection the new policy no longer permits (logging each as `revoke`) and acknowledges within 5 seconds.

A connection is kept only if the new policy still allows it under the same protocol. A TLS-checked tunnel may continue under a raw TCP rule, but never the reverse.

The result is one of three values:

- `Applied`: the running sandbox now enforces the policy.
- `NotRunning`: the sandbox is stopped, and its next start uses the persisted policy.
- `RestartRequired`: the change needs another backend or adapter, such as `firewall` to or from a broker mode or `none` to a networked mode. Nothing changed.

A rejected policy returns an error and leaves the old one in force.

## Library API

The `cdsbx::policy` module is public. These are the main entry points:

- `Policy::from_yaml(serde_yaml::Value) -> Result<Policy>` parses and validates a `network:` block.
- `Policy::validate`, `mode`, `online`, `uses_broker`, `allows_https(host)` and `describe() -> Vec<String>` return validation results and approval-ready descriptions.
- `Policy::native_rules() -> Result<Option<NativeRules>>` returns the exact OpenVMM allow and deny rules of a firewall policy, for inspection.
- `Host::network_live(name, &Policy) -> Result<LiveApply>` changes a running broker's policy. It does not persist the policy.
- `Host::network_events(name, cursor) -> Result<(Vec<NetworkEvent>, u64)>` reads log events after `cursor`. Start at `0` and pass the returned cursor to follow the log, including across rotation.

`Policy` keeps its earlier JSON forms: `"none"`, `{"allowlist": [...]}` and `{"denylist": [...]}`. The new forms are `{"brokered": {...}}` and `{"firewall": {...}}`.

## Limitations

- **Encrypted traffic is not inspected.** For HTTPS, the broker checks the requested name and the TLS SNI only. It cannot see or filter URLs, headers or bodies, and it does not authenticate the server for the client. Method and path rules apply to plain HTTP only.
- **Raw TCP is opaque.** A `tcp` rule relays any protocol on its ports to its names.
- **Permitted services can still receive data.** No mode prevents data transfer to a destination it allows, and shared hosting, CDNs, relays and VPN endpoints can make one allowed name or address reach more than intended.
- **The broker is IPv4-only.** It resolves names to IPv4 addresses only. Use `firewall` for IPv6 destinations.
- **The broker listens on Windows loopback.** Other local Windows processes are not isolated from that port.
- **Firewall changes need a restart.** Firewall connections are not logged individually.
- **The firewall's DNS is unfiltered.** With `dns: true`, the gateway resolves any name through Windows.
- **The gateway's lockdown covers TCP, UDP and ICMP.** With `dns: true` and `default: allow`, the deny rules that close the gateway's other ports cover only TCP, UDP and ICMP. OpenVMM's gateway does not serve other IP protocols.
- **Firewall mode needs a current guest runtime.** A guest runtime built before firewall mode does not configure its adapter without a proxy, so such a sandbox has no network until the runtime is rebuilt.
