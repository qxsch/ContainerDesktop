# Machine-managed cdsbx networking

On Windows, deploy policy to the **64-bit view** of `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\cdsbx` using Group Policy or another administrator-controlled deployment mechanism. Keep the key and its parent protected: only administrators and SYSTEM should have write, delete or permission-changing rights. Sandbox operators need read access. This Windows ACL is the trust boundary; signing does not protect against someone who can replace the pin or delete the key. There is no per-user registry, environment variable or project-file substitute for this authority.

| Value (all `REG_SZ`) | Contents |
| --- | --- |
| `NetworkPolicy` | Required when the key exists. One version 1 YAML document, at most 1 MiB including the UTF-16 terminator. |
| `NetworkPolicyPublicKey` | Optional administrator-pinned Ed25519 public key: standard padded Base64 of the 32 raw bytes, not PEM. |
| `NetworkPolicySignature` | Required with the pin: standard padded Base64 of the 64-byte detached Ed25519 signature. |

Sign the **exact UTF-8 encoding of the registry string**, excluding its terminating NUL. Preserve line endings, trailing newlines and whitespace. Keep the private signing key off the endpoint. Either set both signature values or omit both. A missing key means unmanaged; a present but incomplete key, wrong value type, read failure, bad signature or invalid document blocks online operation. `mode: none` remains available for lockdown even during a failed rollout.

### macOS

On a Mac the same three values are strings in a property list for `dev.qxsch.cdsbx`:

- **Device management (MDM):** a configuration profile for the device with managed preferences (a custom settings payload) for `dev.qxsch.cdsbx`. macOS writes it to `/Library/Managed Preferences/dev.qxsch.cdsbx.plist`. A profile for a single user is not consulted.
- **Without MDM:** an administrator writes `/Library/Preferences/dev.qxsch.cdsbx.plist`, for example `sudo defaults write /Library/Preferences/dev.qxsch.cdsbx NetworkPolicy -string "$(cat policy.yaml)"`, then `sudo chmod 644` on the file. It counts only when the managed file is absent.

The file must belong to root and be writable by nobody else; a link, a wrong owner, an incomplete or an invalid file blocks online operation, as an invalid key does on Windows. `defaults` strips trailing newlines from `$(cat …)`, so sign the string as it is stored.

## Example

`NetworkPolicy`:

```yaml
version: 1
network:
  mode: hybrid
  default: deny
  rules:
    - action: allow
      protocol: https
      domains: ["*.example.org"]
    - name: no-uploads
      action: deny
      domains: [uploads.example.org]
    - action: allow
      protocol: tcp
      destinations: [10.20.30.0/24]
      ports: [5432]
      private: true
    - name: retired-server
      action: deny
      destinations: [10.20.30.12]
```

A profile may request just this subset:

```yaml
network:
  mode: hybrid
  domains: [api.example.org, git.example.org]
```

The profile gets HTTPS to those two names, **not** the database grant. A project can select only `api.example.org`; the CLI cannot then add `git.example.org` back. Both organization denies remain in the resolved rules, even when redundant. Their labels start with `org.broker.` or `org.ip.` and include the index in that backend and the original name (truncated to fit). The `org.` prefix is reserved. A deny for a DNS name does not, by itself, deny an independent direct IP grant. Review both paths.

## Resolution and changes

- **Organization → hybrid profile → project → CLI.** Each hybrid layer is an upper bound, not a list of default grants. Denies are inherited; allows must be requested, and each must fit within a single higher-level grant. Omitted grants are not added back. An implicit offline profile default does not itself establish a hybrid ceiling.
- For a machine-wide empty ceiling use `version: 1` and `network: {mode: none}`. Hybrid documents require at least one allow rule. A deny-only hybrid document is invalid, never an unlimited ceiling. Machine documents are self-contained: use literal rules rather than `sets`, feeds or `tests`.
- Under a hybrid ceiling the only alternatives are enforced, default-deny hybrid networking or no network. Switching to a legacy backend, `services` or audit-only enforcement is refused. DNS can narrow from `open` to `policy` or `off`, or from `policy` to `off`. Required logging cannot be disabled. Transparent routing, enterprise roots, upstream and proxy authentication must match.
- The comparison is deliberately conservative. It accepts, for example, narrowing a wildcard to a subdomain or a direct subnet and port range to a host and port. It does not combine partial grants. Keep protocols, private access, host/peer settings, inspection, methods, paths and limits unchanged. A grant may expire sooner but never later. Keep destination/exclusion lists together when the parent uses `except`. Splitting a broker grant or changing overlapping grants can expose a different first match or multiply a quota, so ambiguous changes are refused. Use disjoint grants where independent narrowing is needed.
- Resolution records a SHA-256 fingerprint of the machine document, its pin and parsed hybrid settings. This field and inherited rules are part of the serialized effective policy used for hashing and approvals. The host re-reads machine policy at online launch and live validation, checks the actual grants and denies, and rejects stale or incomplete stored policies rather than trusting their hash. Resolve and approve again after a policy or pin change, including removal. Registry edits do not by themselves revoke connections in a running VM; stop or restart affected sandboxes.

See [network policy and firewall](cdsbx-firewall.md) for enforcement details.
