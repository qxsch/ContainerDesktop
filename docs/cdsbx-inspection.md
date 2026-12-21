# Opt-in HTTPS inspection in cdsbx

Use this only for a development sandbox and endpoints you control. **Inspection ends the guest's TLS connection on the Windows host.** The broker sees the plaintext request and response. Without `inspect: true` an HTTPS rule remains an opaque, SNI-checked tunnel. For a single fixed API operation, consider [service grants](cdsbx-profiles.md#restrict-https-to-one-operation-instead-of-an-entire-domain) instead.

## Example

This `network:` block grants one API operation and read-only smart HTTP access to one Git repository. Replace the example names with your trusted endpoints. Do not add overlapping uninspected grants, raw TCP or direct IP routes to the same services. The broker chooses the matching destination rule before it can see the HTTP request; a rejected request does not fall through to another rule.

```yaml
network:
  mode: hybrid
  default: deny
  rules:
    - name: model
      action: allow
      protocol: https
      domains: [api.example.test]
      inspect: true
      methods: [POST]
      paths: [/v1/model]
      headers:
        require: {Content-Type: application/json}
        deny: [Cookie]
      inject: {header: Authorization, credential: "cdsbx:copilot"}
      content:
        maxUploadBytes: 1048576
        maxDownloadBytes: 8388608
        uploadTypes: [application/json]
        downloadTypes: [application/json]
        blockExecutables: true
    - name: read-project
      action: allow
      protocol: https
      domains: [git.example.test]
      inspect: true
      git:
        repositories: [team/project.git]
        operations: [fetch]
  tests:
    - {request: "https://api.example.test/v1/model", method: POST, expect: allow}
    - {request: "https://api.example.test/v1/other", method: POST, expect: deny}
    - {request: "https://git.example.test/team/project.git/git-upload-pack", method: POST, expect: allow}
    - {request: "https://git.example.test/team/project.git/git-receive-pack", method: POST, expect: deny}
```

Offline tests check the route, including Git operation and repository. They do not exercise live DNS, TLS, headers, credentials or content checks. A successful simulation is not a connectivity test.

## Scope and trust

- Only `mode: hybrid` HTTPS **allow** rules with exact lowercase DNS names can opt in. No wildcards, IP literals or implicit inspection. The broker still vets DNS and addresses and requires matching CONNECT, SNI and HTTP `Host`, including the port. HTTPS defaults to 443.
- Each start creates fresh, 24-hour, name-constrained roots for at most 16 distinct inspected names. Each root signs one server certificate with one exact DNS name; the broker then discards the signing key. The host keeps only Windows user-scoped DPAPI ciphertext for the idle server key. There is no persistent key file. Only public certificate PEMs go into the guest's runtime trust bundle. Windows system trust is unchanged.
- The broker opens a separate TLS session on the already connected socket. Windows validates the origin chain and DNS name. The guest's temporary roots are **not** trusted upstream. There is no second DNS lookup, reconnect or redirect following.
- Restart to change inspection or renew expired trust. Certificate-pinned clients and clients with private trust stores may refuse the connection; do not disable verification. Other sandboxes do not share this trust.

## Request and response checks

- One HTTP/1.1 request per TLS connection. The VM-facing TLS endpoint advertises only HTTP/1.1. No HTTP/2, upgrades, range responses, redirects, `Expect`, trailers or compressed bodies. Use fixed lengths or simple chunked bodies without extensions. The broker decodes chunks, checks complete bodies before forwarding, and closes after one response. Unframed response bodies and ambiguous or duplicate headers are refused. A refusal can appear as a closed connection.
- `methods` permits a subset of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; omitting it allows those six. `GET` and `HEAD` cannot have bodies. `paths` is an optional case-sensitive list of exact paths or prefixes ending in `*`. Use absolute paths with letters, digits, `/`, `-`, `_`, `.`, `~` only. Empty or dot segments and percent escapes in the path are refused. Generic path rules do not filter query strings. Git and credential grants further restrict queries.
- `headers.require` compares exact, case-sensitive, non-secret values after trimming surrounding header whitespace. Names are case-insensitive. Supported fields are `Accept`, `User-Agent`, `Cache-Control`, `Git-Protocol` and `Content-Type`; `headers.deny` rejects the presence of listed request header names. The broker rebuilds the request, forwarding at most those five fields and asking for identity encoding. It does not pass through guest authentication or cookies. Responses retain the status, content type and checked body, not arbitrary origin headers.
- `git.repositories` lists exact, relative repository names ending in `.git`. `fetch` allows discovery via `GET /team/project.git/info/refs?service=git-upload-pack` and `POST /team/project.git/git-upload-pack` with `application/x-git-upload-pack-request`. `push` permits the corresponding `git-receive-pack` pair. Both operations can be listed. Other paths, extra query parameters, dumb HTTP, LFS and SSH are not part of this grant. This controls the HTTP service, not branches, refs, pack contents or Git objects.
- `content.maxUploadBytes` and `maxDownloadBytes` default to 4 MiB and 16 MiB per request and response, respectively. Each can be 0 through 64 MiB. `uploadTypes` and `downloadTypes` are optional allowlists of exact MIME types for nonempty bodies; parameters are ignored. `blockExecutables` defaults to `true` and checks common executable extensions, media types and file signatures (including PE, ELF, Mach-O, WebAssembly and shebangs). This is not malware scanning: it does not unpack archives or detect every encoding. Use narrow type allowlists and trusted endpoints. Logged byte counts cover decoded bodies, not headers or TLS framing.

## Optional bearer credential

`inject: {bearer: copilot}` is equivalent to the example above. `cdsbx:copilot` is **an alias, not a Credential Manager target**. Only `Authorization` is supported. Neither syntax accepts arbitrary Windows credential names. Never put a token, password or other secret in YAML, request examples, URLs, environment variables or a header check.

Injection requires one public DNS name on 443, one `GET` or `POST`, and one exact service-compatible path without query or escapes. It cannot be combined with `git`. The broker rejects guest `Authorization`, `Proxy-Authorization` and `Cookie` fields. For `POST`, send `Content-Type: application/json`. No guest headers are forwarded on this route. The broker retrieves the token only after validating the request and upstream TLS.

Create a Windows **Generic Credential** under the same user that runs cdsbx. Use a descriptive username and the least-privileged bearer token as the password. The target uses the [same route binding as services](cdsbx-profiles.md#restrict-https-to-one-operation-instead-of-an-entire-domain): `cdsbx:ALIAS:` followed by the lowercase SHA-256 digest of the compact UTF-8 JSON array `[domain,path,method]`. This PowerShell example prints only the target for the example route:

```powershell
$route = ConvertTo-Json -Compress -InputObject @('api.example.test', '/v1/model', 'POST')
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($route))
    'cdsbx:copilot:' + ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
} finally {
    $sha.Dispose()
}
```

Any code in the sandbox can exercise the granted operation and incur costs. Grant only endpoints you trust not to reflect credentials or turn requests into arbitrary operations. Changing the alias, domain, method or path requires a matching target. Delete or rotate the external credential in Windows Credential Manager when access should end.
