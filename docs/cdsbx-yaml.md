# cdsbx YAML at a glance

Every cdsbx file is plain YAML that you can write by hand, generate from an agent, or edit visually in **Sandboxes > Profiles** (the **Visual** and **YAML** tabs show the same document and translate changes both ways). One command checks all of it without starting anything:

```powershell
cdsbx init sandbox -o cdsbx.yaml      # a starter file that already validates
cdsbx validate cdsbx.yaml             # errors and warnings with file:line:column, and a hint for each
cdsbx fmt --write cdsbx.yaml          # rewrite retired spellings, keeping comments
cdsbx schema profile > profile.schema.json   # JSON Schema for editors and agents
```

## Three kinds of file

| File | Starts with | Used for |
|---|---|---|
| Sandbox | `version: 1` and `kind: Sandbox` | One sandbox: profile, resources, workspace, network, lifecycle. Usually `cdsbx.yaml` in a project. See [profiles and projects](cdsbx-profiles.md). |
| Profile | `version: 1` and `kind: Profile` | A reusable environment that sandboxes and other profiles extend. |
| Network policy | `mode:` (or `network:`) | Only the network, shared between sandboxes with `--firewall FILE`. `cdsbx init network` prints one. |

## Four network modes

| `mode` | What it gives the sandbox |
|---|---|
| `none` | No network adapter. This is the default. |
| `allowlist` | HTTPS to the listed domains. Nothing else. |
| `denylist` | HTTPS to the public internet except the listed domains. |
| `rules` | An ordered list of allow and deny rules over names, addresses, protocols and ports, with optional inspection, limits, expiry and tests. Everything no rule allows is blocked. |

`rules` replaces the former `hybrid`, `brokered`, `firewall` and `services` modes. Old files still load, with a warning from `cdsbx validate`, and `cdsbx fmt --write` rewrites the mode. The visual editor offers the old modes only to files that already use them. See [migrating](#migrating-from-the-retired-modes).

## A rule is one line

```yaml
network:
  mode: rules
  rules:
    - allow: https://api.github.com              # HTTPS through the broker
    - allow: [https://github.com, https://*.githubusercontent.com]
    - allow: tcp://db.example.org:5432           # raw TCP through the broker, by name
    - allow: tcp://10.20.0.15:5432               # a direct connection, enforced by OpenVMM
      private: true
    - allow: udp://162.159.200.1:123
    - deny: any://192.168.0.0/16                 # a deny always wins
  tests:
    - {request: "https://api.github.com/", expect: allow}
    - {request: "tcp://192.168.1.10:22", expect: deny}
```

A target is `scheme://host[:ports]`:

| Part | Values |
|---|---|
| scheme | `https`, `http`, `tcp`, `udp`, `icmp` or `any` (`any` is for deny rules). |
| host | A DNS name (`api.example.org`, `*.example.org` for subdomains), an IP address, a CIDR (`10.20.0.0/16`), `any` for every address, `host.cdsbx.internal` for the Windows host, or `NAME.peer.cdsbx.internal` for another sandbox's published port. |
| ports | `443`, a range such as `8000-8100`, or a list such as `80,443`. HTTPS defaults to 443 and HTTP to 80. |

Names go through the Windows broker, which can check the TLS name, filter HTTP methods and paths, inspect HTTPS, add credentials and meter traffic. Addresses are enforced natively by OpenVMM, which cannot see names but is the strongest barrier. Rules can carry the same modifiers as before: `name`, `private`, `except`, `inspect`, `methods`, `paths`, `inject`, `limits` and `expires`. See [network policies and firewall](cdsbx-firewall.md) for what each does.

**The shorthand and the long form are the same rule.** `allow: https://github.com` equals `{action: allow, protocol: https, domains: [github.com]}`. Write whichever you prefer: the visual editor keeps a rule in the form you used and shows the one-line version on every rule card.

### Allowing every address

```yaml
rules:
  - deny: any://192.168.0.0/16
  - deny: any://tracker.example
  - allow: any
```

`allow: any` opens every IPv4 and IPv6 address and port directly (`0.0.0.0/0` and `::/0`), with no name checks, so put the denies you need next to it. It never overrides the host's own limits: loopback, link-local, cloud metadata, multicast and the other reserved ranges stay blocked, and private networks stay unreachable unless a rule grants them with `private: true`. There is no `default: allow` in rules mode, which is why the policy always reads as what it permits.

### Calling one HTTPS operation

```yaml
network:
  mode: rules
  rules:
    - call: POST https://api.example.org/v1/chat
      as: MODEL
      bearer: copilot
```

A `call` lets the sandbox make exactly one HTTPS operation, with no tunnel. The sandbox sees it as `$CDSBX_MODEL_URL` and never holds the credential named by `bearer`. Calls replace the former `services` mode. For now a sandbox with calls cannot also have allow or deny rules.

## Checking a file

`cdsbx validate` reports every problem at once in the form `file:line:column: severity[code]: message` and a hint when it knows the fix, for example a misspelled key or a missing `private: true`. Use `--format json` for scripts and agents, `--format github` for annotations in Actions, `--format sarif` for code scanning and `--deny-warnings` to fail on retired spellings. `--resolve` also resolves the file against the installed runtime.

```powershell
cdsbx validate cdsbx.yaml --deny-warnings
cdsbx network explain policy.yaml          # what the policy allows, with the native rule budget
cdsbx network test https://api.github.com/ -f policy.yaml
```

Add `tests:` to a file and `cdsbx validate` runs them too, so a policy that stops allowing what it promised never ships. The visual editor shows the same findings under the form and under the YAML editor.

To get completion and inline errors in an editor, write the schema once with `cdsbx schema sandbox` (or `profile`, `network`) and point a YAML language server at it.

## Migrating from the retired modes

| Before | Now |
|---|---|
| `mode: hybrid` | `mode: rules`. Nothing else changes. |
| `mode: brokered` with rules | `mode: rules`. Keep the rules; `default: deny` is implied and can be removed. |
| `mode: brokered` with `default: allow` | `allow: tcp://any:80,443` as the last rule, with the denies before it. It connects directly instead of through the broker. |
| `mode: firewall` | `mode: rules`, and give every IP rule explicit `destinations` (`any` for all addresses). `dns: true` becomes `dns: open`. |
| `mode: services` | `call:` rules. |

`cdsbx fmt --write` renames the mode. It stops and says why when a rule needs a decision from you, such as a firewall rule without destinations.
