# Rules-mode network sets and pinned feeds

Use `network.sets` to reuse lists in a [rules-mode network policy](cdsbx-firewall.md). `$name` stands for a whole list entry, not a substring. The rule still determines what is allowed, denied, logged and shown for approval.

```yaml
version: 1
network:
  mode: rules
  sets:
    github: {feed: github-meta, domains: true}
    corp-db: {destinations: [10.20.40.15]}
    db-ports: {ports: [5432, "8000-8010"]}
    mirrors: {domains: [mirror.example.org, "*.mirror.example.org"]}
  domains: [$github]
  rules:
    - {name: mirrors, action: allow, protocol: https, domains: [$mirrors, packages.example.org]}
    - {name: database, action: allow, protocol: tcp, destinations: [$corp-db], ports: [$db-ports], private: true}
    - {name: other-db-hosts, action: deny, destinations: [10.20.40.0/24], except: [$corp-db]}
```

The **unpinned** `github-meta` example is a fixed built-in pair: `github.com` and `api.github.com`. It grants no wildcard, package registry, download host or other GitHub service. It never contacts GitHub and cannot be refreshed. Add a `sha256` pin for the actual metadata feed; a failed refresh never falls back to this pair.

## Set rules

- Define 1–64 sets if `sets` is present. Names are case-sensitive, 1–64 ASCII letters, digits, `-`, `_` or `.`, starting with a letter or digit.
- A literal set has exactly one nonempty list: `domains`, `destinations` or `ports`. Use a destination set for `except`. Only domain sets work in the top-level HTTPS `domains` shorthand. No nested references, unused definitions, unknown options or type conversions.
- Rules retain their order and labels. Before approval, cdsbx validates the expanded policy, including private grants, network exclusions and native rule budgets. Descriptions show effective names, networks and ports, not references. The normal limits of 256 entries per list, **including after expansion**, and 256 rules across both paths still apply. Large feeds fail rather than truncate.

## Refresh a pinned snapshot

1. Obtain and review the exact input bytes through a trusted channel. Compute their SHA-256 (e.g. `(Get-FileHash .\deny.txt -Algorithm SHA256).Hash` in PowerShell). Put the quoted 64 hexadecimal digits in `sha256`. A checksum from an untrusted policy is not evidence that a grant is safe.
2. Run `cdsbx network refresh .\firewall.yaml` on a network-only file: either `version: 1` and `network`, or the raw `mode: rules` mapping. For a profile or project, export that block to a separate policy file first. The Rust entry point is `cdsbx::policy::refresh_feeds(&path)`.
3. Review the returned policy description (or run `cdsbx network explain .\firewall.yaml`) and apply through the normal approval process. Refresh does not edit YAML, approve a policy or change a running sandbox. For a different snapshot, review and replace the pin and refresh again. Pins never advance automatically.

For example, replace the placeholder with the real hash of a UTF-8 `deny.txt` next to the policy:

```yaml
mode: rules
sets:
  bad:
    feed: threat-intel
    snapshot: deny.txt
    sha256: "<64 hex digits>"
    domains: true
domains: ["*.example.org"]
rules:
  - {name: blocked, action: deny, domains: [$bad]}
```

For each feed choose **one** supported list as a boolean `true`, not a string. Use the following definitions inside `sets`, replacing every placeholder:

```yaml
git: {feed: github-meta, group: website, domains: true, sha256: "<pin>"}
azure-we: {feed: azure-service-tags, tag: AzureCloud.WestEurope, destinations: true, snapshot: ServiceTags_Public.json, sha256: "<pin>"}
mail: {feed: microsoft-365, service: Exchange, domains: true, sha256: "<pin>"}
bad-ips: {feed: threat-intel, destinations: true, snapshot: deny.txt, sha256: "<pin>"}
```

| Feed | Selected data | Source on explicit refresh |
|---|---|---|
| `github-meta` | `domains` string arrays, optionally one exact top-level `group` under `domains` | `https://api.github.com/meta` or JSON snapshot |
| `azure-service-tags` | `properties.addressPrefixes` from the one `values` entry whose `name` equals `tag` | Local Azure service tags JSON snapshot only; no scraping rotating download URLs |
| `microsoft-365` | `domains` from `urls` or `destinations` from `ips`, optionally filtered by exact `serviceArea` using `service` | `https://endpoints.office.com/endpoints/worldwide` with a fixed client request ID, or JSON snapshot |
| `threat-intel` | One domain or network per line; blank lines and whole-line `#` comments skipped | Local UTF-8 snapshot only, for direct `action: deny` matches, never `except` or an allow rule |

These are address/name lists only. Provider port, protocol and other metadata do not generate grants. Domain lists accept only valid DNS names and leading `*.` wildcards; URLs or unsupported patterns fail. Feed domains are lowercased, sorted and deduplicated. Networks are combined only where the exact union can be represented. Empty selections fail.

## Storage and trust boundary

Parsing never downloads data or opens the named snapshot. It reads only the private `feeds` cache under `CDSBX_HOME` (default `%LOCALAPPDATA%\cdsbx`), addressed by SHA-256, and verifies the bytes again on every load. A missing or corrupt entry fails closed. The pin is over **the original bytes**, including whitespace and line endings, before selecting names or networks.

Refresh accepts plain local `.json` or `.txt` filenames beside the policy, not paths, links, devices or URLs. Remote refresh uses only the two fixed HTTPS endpoints above, with a vetted public IPv4 address, normal TLS verification, no proxy, credentials or redirects. Use a vetted snapshot if direct access is unavailable. No data is published until all pins and the policy validate.

Limits: 1 MiB of policy YAML, eight feed definitions per policy, 16 MiB per snapshot, 8,192 selected entries before normalization, 32 cached `.feed` files. If full, remove obsolete `<sha256>.feed` files only after checking which policies still use them. There is no background refresh or implicit eviction.
