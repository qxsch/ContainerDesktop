# cdsbx network policies and firewall (experimental)

The built-in profiles start offline. Use [rules mode](#rules-mode) to combine names, IP addresses, ports and protocols in one ordered list of allow and deny rules. Use `none` for no egress, or `lockdown: true` to forbid networking, live mounts and publishing together. For a one-page overview of the YAML see [cdsbx YAML at a glance](cdsbx-yaml.md), and for sandbox setup see [cdsbx.md](cdsbx.md).

## Modes

| Mode | Enforced by | Matches | Live change | Per-connection log |
|---|---|---|---|---|
| `none` | No network adapter | Nothing; the guest has no IP networking | Yes (a running broker denies everything) | No |
| `allowlist` | Windows broker | HTTPS 443 to listed DNS names | Yes | Yes |
| `denylist` | Windows broker | HTTPS 443 to public DNS names except listed ones | Yes | Yes |
| `rules` | OpenVMM **and** a per-VM Windows broker | Independent IP and name rules, policy DNS, optional transparent TCP and scoped HTTPS inspection, and `call` rules for single HTTPS operations | Restart required | Broker only |

`rules` replaces the former `hybrid`, `brokered`, `firewall` and `services` modes. Files that use them still load. `cdsbx fmt --write` can rename the first three; convert `services` to `call:` rules by hand. See [migrating](cdsbx-yaml.md#migrating-from-the-retired-modes). The sections below describe how the two enforcement paths of rules mode behave, which also explains the retired modes.

NVX cannot combine its proxy-only adapter with native egress rules. Rules mode instead uses a default-deny native adapter and opens **one** gateway TCP port for that VM's broker. The broker checks the Windows TCP connection owner against the launched OpenVMM worker. Guest DNS and routing helpers improve compatibility; they do not authorize egress.

`--lockdown` requests `none` and rejects incompatible grants, including mandatory HTTPS endpoints. It is a configuration option, not a command to disconnect existing VMs. For immediate shutdown see [emergency block](#emergency-block).

## Rules mode

Save this as `firewall.yaml`. GitHub goes through the broker, PostgreSQL and NTP use direct IP connections, and the last rule denies the indicated LAN. Replace private addresses with services you administer.

```yaml
network:
  mode: rules
  rules:
    - allow: https://github.com

    - allow: tcp://10.20.40.15:5432
      private: true

    - allow: udp://10.20.40.20:123
      private: true

    - deny: any://192.168.0.0/16
```

Every `allow:` and `deny:` line is shorthand for the long form. The first rule above is `{action: allow, protocol: https, domains: [github.com]}`, and the last is `{action: deny, destinations: [192.168.0.0/16]}`. The long form is still accepted and is what the rest of this page uses where it needs every key. The target grammar is in [cdsbx YAML at a glance](cdsbx-yaml.md#a-rule-is-one-line). There is no `default` key: everything that no rule allows is blocked, and `allow: any` is the way to open every address.

```powershell
cdsbx network validate .\firewall.yaml
cdsbx network explain .\firewall.yaml
cdsbx network test https://github.com/ -f .\firewall.yaml
cdsbx network test https://github.com/ --resolved 192.168.1.10 -f .\firewall.yaml
cdsbx network test tcp://10.20.40.15:5432 -f .\firewall.yaml
cdsbx network test udp://10.20.40.20:123 -f .\firewall.yaml
cdsbx create work --profile dev --firewall .\firewall.yaml
cdsbx start work
cdsbx exec work -- curl -fsS https://github.com/ -o /dev/null
cdsbx network inspect work
```

`test` returns a JSON decision, not a connectivity result. It does not contact the database, DNS or GitHub. Use `--method POST` for a particular operation and repeat `--resolved IP` to check a set of DNS answers. Test direct IP access as `tcp://IP:PORT`, `udp://IP:PORT` or `icmp://IP`, separately from a URL. DNS, proxy availability, TLS, credentials, headers, content and current quota usage can still prevent an allowed request.

Standalone files accept a raw policy, `version: 1` plus `network:`, or just the `network:` wrapper above. Use `--firewall FILE` for `run` or `create`; `--network` is for `none`, `allowlist` and `denylist`. Review the effective plan and confirm interactively or pass its exact `--approve HASH`. A profile's inherited restrictions may change the hash. To replace a saved policy, stop the sandbox, run `cdsbx network apply work .\firewall.yaml`, then start it again. Run `cdsbx validate .\firewall.yaml` first: it reports every problem with its line and runs the file's `tests`.

### Which rule wins?

| Rule | Effect |
|---|---|
| `allow: https://name` (or `domains` only) | Brokered HTTPS, HTTP or TCP. Top-level `domains` is an HTTPS/443 shorthand. |
| `domains` **and** `destinations` in one allow rule | The name **and every returned IPv4 address** must match. No direct IP grant. Use `private: true` for a private address. |
| `allow: tcp://10.20.0.15:5432` (or `destinations` only) | Native TCP, UDP, ICMP or `any`. Explicit destinations are mandatory; `any` stands for every address; reserved ranges stay blocked, and private networks need `private: true`. `except` subtracts subnets from that rule. |
| IP deny | Takes precedence on the native path and rejects broker connections if any resolved address matches the deny's protocol and port. |
| Domain deny | Takes precedence for that name at the broker. It cannot identify a name in an independently allowed IP connection. `deny: any://name` denies the name for every protocol. |

Rules mode requires at least one grant; everything no rule allows is blocked. The broker checks denies first, then selects the first matching grant for the protocol, preferring HTTPS over raw TCP for CONNECT. A failed address, inspection, expiry or quota check does not fall through to another rule. OpenVMM applies native denies before native allows. The internal gateway hop is reserved even if a user rule covers the entire VM subnet. `explain` shows the native rule budget using a preview port; the actual port is allocated at launch.

**For strict domain control, do not grant broad direct TCP/443 or opaque TCP tunnels.** A direct grant is permission to speak any application protocol on that address and port. It bypasses the broker's name, inspection, proxy, logging and quota checks. A domain allowlist also cannot prevent data transfer to a permitted destination.

### DNS and transparent applications

| `dns` | What the guest gets |
|---|---|
| `off` (default) | No gateway resolver. Use the proxy for names and literals for direct rules. |
| `policy` | Guest UDP/TCP resolver on `10.0.0.53`. Only names covered by broker grants can resolve. Real IPv4 answers alone do not open a native route. |
| `open` | Unfiltered Windows-backed DNS on `10.0.0.1:53`. Queries can disclose data independently of connection rules. |

`dns: true` and `dns: false` are older spellings of `open` and `off`. They still load, with a warning from `cdsbx validate`, and `cdsbx fmt --write` rewrites them.

`transparent: true` requires `policy` and selects it when `dns` is omitted. Apps and Docker bridge containers can use ordinary DNS and TCP without proxy variables: the guest gets synthetic addresses in `198.18.0.0/15` and routes those streams through the broker. This does not intercept literal IPs, external resolvers, IPv6 or UDP. DNS eligibility uses representative requests, not arbitrary path generation; use explicit proxy requests for narrow HTTP policies. See [guest networking and trust](cdsbx-guest-network.md).

Rules mode always blocks direct DNS on TCP/UDP 53 except the explicit `open` gateway, TCP/UDP 853, UDP 443 (`quic: block`), known resolver addresses and direct synthetic-subnet traffic. The broker blocks known resolver names, requires matching SNI for HTTPS and refuses encrypted ClientHello extensions, including GREASE. This can break clients that insist on ECH. It does not recognize arbitrary DNS-over-HTTPS services, tunnels on allowed ports or QUIC on every UDP port. Avoid granting general relays.

### Enterprise example

This is an illustrative policy, not a complete agent recipe. It is written in the long form because it uses sets, inspection, credentials and limits; the same rules can be written as `allow:` and `deny:` lines. It requires a corporate proxy that accepts numeric CONNECT, a credential named `copilot-api` that you define on the host (see [credentials and calls](cdsbx-credentials.md)) and a client compatible with inspected HTTP/1.1. The unpinned `github-meta` shorthand expands to only `github.com` and `api.github.com`. Use a reviewed hash-pinned feed for live metadata.

```yaml
version: 1
network:
  mode: rules
  enforce: enforce
  dns: policy
  transparent: true
  quic: block
  upstream: system
  sets:
    github: {feed: github-meta, domains: true}
    corp-db: {destinations: [10.20.40.15]}
  rules:
    - name: github
      action: allow
      protocol: https
      domains: [$github]
    - name: copilot-api
      action: allow
      protocol: https
      domains: [api.githubcopilot.com]
      inspect: true
      methods: [POST]
      paths: [/chat/completions]
      inject: {credential: copilot-api}
      limits: {requestsPerMinute: 30, bytesPerSecond: 8388608, uploadBytes: 16777216}
    - name: postgres
      action: allow
      protocol: tcp
      destinations: [$corp-db]
      ports: [5432]
      private: true
    - name: ntp
      action: allow
      protocol: udp
      destinations: [10.20.40.20]
      ports: [123]
      private: true
      expires: 2027-03-31
    - name: no-home-lan
      action: deny
      destinations: [192.168.0.0/16]
  tests:
    - {request: "https://github.com/qxsch/ContainerDesktop", expect: allow}
    - {request: "tcp://192.168.1.10:22", expect: deny}
    - {request: "https://api.githubcopilot.com/chat/completions", method: POST, expect: allow}
```

Inline `tests` reject the plan if a simulated verdict differs from `expect`, and `cdsbx validate` reports the failing test with its line. Restrictions apply in order: organization, profile, project, CLI. A child cannot widen a rules-mode parent, remove its denies or switch to another online backend. See [managed policies and signatures](cdsbx-managed.md) and [profile inheritance](cdsbx-profiles.md#how-permissions-and-inheritance-work).

| Need | Configuration and guide |
|---|---|
| Reusable names, networks and ports | [Sets and pinned feeds](cdsbx-sets.md). `cdsbx network refresh FILE` verifies snapshots; it never advances pins or changes a running sandbox. |
| Corporate proxy or CA trust | [WinHTTP, PAC, WPAD, SSPI and enterprise roots](cdsbx-upstream.md). `upstream: direct` is the default. No direct fallback from a required proxy. |
| URL, Git, header and body restrictions | [Opt-in HTTPS inspection](cdsbx-inspection.md). `inspect: true` terminates guest TLS on Windows for exact approved names. Tokens never go in YAML: a rule names a [credential](cdsbx-credentials.md) that the host defines. |
| Central collection | [Audit and learning](cdsbx-audit.md). `auditLog: true` enables a chained OCSF journal for named VMs. `cdsbx network verify NAME` checks its local chain. |
| Observe missing permissions | `enforce: audit` **allows** otherwise unmatched public broker HTTP/80 and HTTPS/443. It does not relax explicit denies or native rules. Review `cdsbx network learn NAME` manually; it never applies suggestions. |

### Local services and resource limits

Allow a specific Windows loopback service with `{action: allow, protocol: tcp, host: true, ports: [8080]}` or an authenticated sandbox publication with `{action: allow, protocol: tcp, peers: [webapp], ports: [8080]}`. Use `host.cdsbx.internal:8080` or `webapp.peer.cdsbx.internal:8080` via CONNECT or transparent TCP. These are explicit local exceptions, not external proxy destinations. Use the published **Windows** port, not the guest port. A host grant reaches whichever host process listens there; use [authenticated publishing and peer identity](cdsbx-ports.md#publish-authentication) for peers.

`limits` on broker grants are shared across connections for that rule during one gateway lifetime. `requestsPerMinute` counts requests or tunnel opens, `bytesPerSecond` counts both directions in a one-second window, and `uploadBytes` caps cumulative outbound bytes. Exceeding a limit rejects or closes the transfer, not rate-shaping it. Opaque tunnels count wire bytes including the TLS hello, plain HTTP counts forwarded data and inspected HTTPS counts decoded bodies. Native grants have no flow meters.

`expires` on an allow rule accepts RFC3339 or a date at **00:00 UTC**. The host closes expired broker streams. **The earliest active native expiry stops the entire VM**, even when paused, because OpenVMM cannot revoke native rules live. Save work first. Restart omits expired native grants. Watchdogs run approximately every 100 ms; this is not a real-time deadline.

For a stopped rules-mode sandbox, `cdsbx network grant work api.example.org --for 30m` requests temporary HTTPS/443 for one exact name for up to 24 hours. Use `--until` with a fixed RFC3339 timestamp instead for repeatable `--approve HASH` approval. Grants cannot widen a saved profile or project ceiling or override a deny.

### Emergency block

`cdsbx network block --all` requests immediate termination of networked and published VMs, including paused VMs, builds and disposable runs, and prevents new networking and publishing. This is abrupt: in-memory work can be lost. Offline VMs without publications can continue. `cdsbx network unblock --all` permits future launches without restarting anything. The block is scoped to the current `CDSBX_HOME` state directory, not all users, other state roots or the Windows machine.

## What every mode enforces

- **No unsolicited LAN ingress.** [Published ports](cdsbx-ports.md) use a separate Windows loopback listener and the VM control channel. Direct guest loopback is not Windows loopback. Rules mode can explicitly broker specific host or peer ports.
- **Reserved ranges are never reachable.** These ranges cannot be granted:
  - IPv4: `0.0.0.0/8`, the sandbox subnet `10.0.0.0/24` (except gateway infrastructure), `100.100.100.200/32`, `127.0.0.0/8`, `168.63.129.16/32`, `169.254.0.0/16`, `192.0.0.0/24`, `192.88.99.0/24`, `224.0.0.0/4` and `240.0.0.0/4`.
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

This block shows the keys of a rules-mode policy. Write `allow:` and `deny:` lines where you can, and use the long keys for what the shorthand does not say.

```yaml
network:
  mode: rules               # none | allowlist | denylist | rules
  dns: policy               # off | policy | open
  logging:
    allowed: true
    denied: true
  rules:
    - name: source-control  # optional label, shown in logs and descriptions
      action: allow         # required in the long form: allow | deny
      protocol: https       # https | http | tcp for names; tcp | udp | icmp | any for addresses
      domains: [git.example.com, "*.git.example.com"]
      ports: [443, "8000-8100"]
    - name: mirror
      action: allow
      protocol: http
      domains: [mirror.example.org]
      methods: [GET, HEAD]  # http only
      paths: ["/v1/**"]     # http only; * is one segment, a last ** is everything below
    - name: database
      action: allow
      protocol: tcp
      destinations: [10.20.0.0/16]
      except: [10.20.9.0/24]  # addresses only
      ports: [5432]
      private: true
```

| Key | `none` | `allowlist` | `denylist` | `rules` |
|---|---|---|---|---|
| `domains` | No | Required | Required | Optional; shorthand for one HTTPS allow rule named `domains` |
| `dns` | No | No | No | Optional |
| `logging` | No | No | No | Optional (OpenVMM does not report native connections) |
| `rules` | No | No | No | Required unless `domains` is given |

- Rule keys:
  - `allow` or `deny` with a target (`https://github.com`) is the shorthand. `action`, `protocol`, `domains`, `destinations` and `ports` are the long form of the same thing, and one rule cannot use both.
  - `domains`, `methods` and `paths` apply to the broker.
  - `except` applies to addresses.
  - `destinations`, `ports` and `private` apply to both.
- `default` does not exist in rules mode. Everything no rule allows is blocked. Use `allow: any` to open every address.
- `presets` is not supported. List every endpoint a profile requires as its own rule.
- Limits: 256 rules, and 256 entries per list.
- Names are case-insensitive DNS names. An exact name matches only itself. `*.example.org` matches subdomains, not the apex; add the apex separately. Literal IP addresses are not names. Use `destinations` to restrict the addresses a name may resolve to.
- Ports are a number (`443`) or an inclusive range (`"8000-8100"`) between 1 and 65535.
- Networks are an address (`198.51.100.7`, treated as `/32` or `/128`) or a CIDR without host bits (`198.51.100.0/24`).
- Errors name the offending key, for example `network.rules[2].paths: ...`.

Use `Policy::allows_https(host)` to check that every endpoint a profile requires remains reachable after a user edits its rules. It answers for HTTPS CONNECT to port 443 and applies only to broker rules; it is always `false` for `none`. A `true` answer is necessary but not sufficient, because address vetting happens when the broker resolves the name.

## How the broker decides

Names (`https://`, `http://` and `tcp://` with a DNS name) go through a broker on Windows loopback. In rules mode the guest's only route to it is the gateway port that OpenVMM opens for that VM. The guest's `HTTP_PROXY` and `HTTPS_PROXY` point at it, and `NO_PROXY` covers only guest loopback. Tools that ignore proxy variables cannot connect, unless `transparent: true` is set.

The broker evaluates each request as follows:

1. **Deny rules, in order.** Any match refuses the request.
   - A deny rule without a protocol, or with `tcp`, matches every request to its names and ports.
   - `https` matches CONNECT tunnels and `http` matches plain HTTP requests.
   - Path deny rules match case-insensitively. They also try each path without `;` parameters and without a trailing slash.
2. **Allow rules, in order.** The first matching rule decides, and rules with a protocol are compared as follows:
   - `https` allows `CONNECT host:port` when the TLS ClientHello's SNI equals the requested name. A missing, different or unreadable SNI is refused. The broker relays the TLS stream unchanged and cannot see its URLs, headers or content.
   - `tcp` relays a raw `CONNECT` stream, such as SSH or a database protocol, without inspecting it. Raw TCP rules must list ports, and nothing reaches raw TCP through the default.
   - `http` allows absolute-form `http://` requests. Optional `methods` (uppercase) and `paths` filter them. `paths` are [path patterns](cdsbx-yaml.md#paths-and-wildcards): `/v1/models` matches one path, `*` matches one segment and a last `**` matches everything below, so `/v1/**` covers `/v1` and all beneath it. Allow paths are case-sensitive. A path containing encoded separators, encoded or literal dot segments or `//` matches no allow path, and the query string is never compared.
3. **The default.** Everything that no rule allows is refused. The legacy `denylist` mode admits HTTPS on 443 only, and the retired `brokered` mode with `default: allow` admitted HTTPS on 443 and HTTP on 80 to public addresses.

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

Example: a profile that requires two HTTPS APIs, a mirror reachable over plain HTTP, Git over SSH and one internal service. The rule that pins resolved addresses uses the long form; the others use the shorthand.

```yaml
network:
  mode: rules
  rules:
    - name: inference
      allow: https://api.example.com
    - name: sign-in
      allow: https://login.example.com
    - name: package-mirror
      allow: http://mirror.example.org
      methods: [GET, HEAD]
      paths: ["/alpine/**"]
    - name: git-ssh
      allow: tcp://git.example.com:22
    - name: internal-api
      action: allow
      protocol: https
      domains: [api.corp.example]
      destinations: [10.20.0.0/16]
      private: true
    - deny: any://*.untrusted.example
```

Raw TCP still needs the proxy. The guest's proxy is `10.0.0.1` on the port in `HTTPS_PROXY`. For SSH, use `ProxyCommand nc -X connect -x 10.0.0.1:<port> %h %p` or an equivalent.

## How native rules are compiled

Addresses (`tcp://10.20.0.15:5432`, `udp://…`, `icmp://…`, `any://…`, or `any` for every address) are enforced by OpenVMM, which checks every packet the guest sends. Deny rules always take precedence over allow rules, whatever their order. cdsbx compiles the native rules in this order:

1. Deny every reserved range.
2. Deny every private range except the networks of `private: true` grants.
3. With `dns: open`, deny every port of the gateway except 53, and ICMP to it.
4. Add your deny rules.
5. Add your allow rules. Rules that are not private grants exclude the private grants, so only the grant reaches them.
6. With `dns: open`, allow port 53 of the gateway.

Anything left is blocked.

- A rule needs explicit destinations: a list of addresses or CIDRs, or `any` for every address. `except` must lie strictly inside one of the rule's destinations.
- `any://` without ports matches all IP protocols. With ports, it matches TCP and UDP.
- ICMP rules cannot have ports.
- A private grant may restrict protocols and ports.
- NVX merges adjacent networks and accepts at most 256 native rules per action. cdsbx lowers the policy when it is parsed, so a policy that exceeds this limit is refused immediately.
- `dns: open` lets the guest query OpenVMM's DNS service at the gateway, `10.0.0.1`, and writes `nameserver 10.0.0.1` to the guest's `/etc/resolv.conf`.
  - **Security warning:** names resolve through Windows and are **not filtered**. A guest can encode data in DNS queries and send it out even when the firewall blocks other traffic. Keep `dns: off` or `policy` unless this is an accepted risk.

```yaml
network:
  mode: rules
  dns: open
  rules:
    - name: web
      allow: tcp://any:80,443
    - name: development-postgres
      allow: tcp://10.20.30.15:5432
      private: true
    - name: time
      allow: udp://162.159.200.1:123
    - name: no-scanner-range
      deny: any://203.0.114.0/24
      except: [203.0.114.10]
```

Deny rules never need `private: true`: private ranges are already denied unless granted, and `private` applies to allow rules only.

## Logging

A named sandbox's broker appends one JSON object per line to `network.log` in the sandbox directory. At 4 MiB the log rotates to `network.log.1`. An ephemeral `run` prints refusals to stderr as `cdsbx proxy: ...`. The app reads both files (and the VM log, `openvmm.log`) on its Sandboxes › Logs page, where you can pick a profile or a sandbox, follow the log live, and show only the `would-deny` events of profiles that set `enforce: audit` as Audited.

| Field | Meaning |
|---|---|
| `time` | Unix time in milliseconds |
| `action` | `allow`, `close`, `deny`, `dns`, `would-deny`, `revoke` (policy change or expiry), `apply` or `error` |
| `protocol` | `https`, `http` or `tcp` |
| `host`, `port` | The requested name and port |
| `address` | The vetted address the broker connected to |
| `method`, `path` | Plain HTTP only; the query string is **never** logged |
| `rule` | The deciding rule's name, `rules[i]` or `default` |
| `reason` | Why the request was refused or the event happened |

- `logging.allowed: false` or `logging.denied: false` suppresses those events. `apply`, `revoke` and `error` events are always recorded.
- A rules-mode sandbox with native rules logs one `apply` event at start. OpenVMM does not report individual packets or connections.

## Live changes

The library supports live changes between `allowlist`, `denylist` and `none` on an existing proxy-only adapter. CLI `network apply` always requires a stopped sandbox. Changes to or from rules mode, and to calls, require a restart.

1. Persist the policy.
2. Call `Host::network_live(name, &policy)`.
3. The broker validates the policy, switches to it atomically, closes every open connection the new policy no longer permits (logging each as `revoke`) and acknowledges within 5 seconds.

A connection is kept only if the new policy still allows it under the same protocol. A TLS-checked tunnel may continue under a raw TCP rule, but never the reverse.

The result is one of three values:

- `Applied`: the running sandbox now enforces the policy.
- `NotRunning`: the sandbox is stopped, and its next start uses the persisted policy.
- `RestartRequired`: the change needs another backend or adapter, such as rules mode to or from a broker-only mode or `none` to a networked mode. Nothing changed.

A rejected policy returns an error and leaves the old one in force.

## Library API

The `cdsbx::policy` module is public. These are the main entry points:

- `Policy::from_yaml(serde_yaml::Value) -> Result<Policy>` parses and validates a `network:` block.
- `Policy::validate`, `mode`, `online`, `uses_broker`, `allows_https(host)` and `describe() -> Vec<String>` return validation results and approval-ready descriptions.
- `Policy::native_rules() -> Result<Option<NativeRules>>` returns OpenVMM allow and deny rules, using a preview broker port for rules mode.
- `Policy::simulate`, `Config::restrict_network`, `Host::apply_policy`, `Host::block_network` and `Host::unblock_network` expose the same decisions and lifecycle controls without launching the CLI.
- `Host::network_live(name, &Policy) -> Result<LiveApply>` changes a running broker's policy. It does not persist the policy.
- `Host::network_events(name, cursor) -> Result<(Vec<NetworkEvent>, u64)>` reads log events after `cursor`. Start at `0` and pass the returned cursor to follow the log, including across rotation.

`Policy` keeps its earlier JSON forms: `"none"`, `{"allowlist": [...]}` and `{"denylist": [...]}`. Structured modes use `{"hybrid": {...}}` for rules mode, and `{"brokered": {...}}`, `{"firewall": {...}}` or `{"services": {...}}` for the retired modes. The resolved JSON representation is not the YAML input schema. For the YAML, `cdsbx_spec::network::canonicalize` turns the readable forms (`mode: rules`, `allow:` lines, `call:` rules) into the form the engine reads, and `cdsbx_spec::schema` holds the schema, so the CLI, the engine and the visual editor agree on what a file says.

## Limitations

- **HTTPS tunnels are opaque by default.** Unless a rule explicitly enables inspection, the broker checks the name and SNI, not URLs, headers, bodies or the remote certificate. The application must verify TLS.
- **Raw TCP is opaque.** A `tcp` rule relays any protocol on its ports to its names.
- **Permitted services can still receive data.** No mode prevents data transfer to a destination it allows, and shared hosting, CDNs, relays and VPN endpoints can make one allowed name or address reach more than intended. `allow: any` is the widest case.
- **The broker is IPv4-only.** Use destination rules (addresses) for IPv6.
- **The broker listens on Windows loopback.** Rules mode checks the VM worker's TCP ownership. Legacy proxy-only modes do not provide this isolation. The host account and its writable files must be trusted.
- **Native rule changes need a restart.** Native connections are not logged individually.
- **The gateway's open DNS is unfiltered.** With `dns: open`, the gateway resolves any name through Windows.
- **The gateway's lockdown covers TCP, UDP and ICMP.** With `dns: open`, the deny rules that close the gateway's other ports cover only TCP, UDP and ICMP. OpenVMM's gateway does not serve other IP protocols.
- **Native rules need a current guest runtime.** A guest runtime built before native rules existed does not configure its adapter without a proxy, so such a sandbox has no network until the runtime is rebuilt.
