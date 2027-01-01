# Opt-in HTTPS inspection in cdsbx

Use this only for a development sandbox and endpoints you control. **Inspection ends the guest's TLS connection on the Windows host.** The broker sees the plaintext request and response. Without `inspect: true` an HTTPS rule remains an opaque, SNI-checked tunnel. For a single fixed API operation, consider [call rules](cdsbx-profiles.md#restrict-https-to-one-operation-instead-of-an-entire-domain) instead.

## Example

This `network:` block grants one API operation and read-only smart HTTP access to one Git repository. Replace the example names with your trusted endpoints. Do not add overlapping uninspected grants, raw TCP or direct IP routes to the same services. The broker chooses the matching destination rule before it can see the HTTP request; a rejected request does not fall through to another rule.

```yaml
network:
  mode: rules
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
      inject: {credential: model-api}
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

- Only `mode: rules` HTTPS **allow** rules with exact lowercase DNS names can opt in. No wildcards, IP literals or implicit inspection. The broker still vets DNS and addresses and requires matching CONNECT, SNI and HTTP `Host`, including the port. HTTPS defaults to 443.
- Each start creates fresh, 24-hour, name-constrained roots for at most 16 distinct inspected names. Each root signs one server certificate with one exact DNS name; the broker then discards the signing key. The host keeps only Windows user-scoped DPAPI ciphertext for the idle server key. There is no persistent key file. Only public certificate PEMs go into the guest's runtime trust bundle. Windows system trust is unchanged.
- The broker opens a separate TLS session on the already connected socket. Windows validates the origin chain and DNS name. The guest's temporary roots are **not** trusted upstream. There is no second DNS lookup, reconnect or redirect following.
- Restart to change inspection or renew expired trust. Certificate-pinned clients and clients with private trust stores may refuse the connection; do not disable verification. Other sandboxes do not share this trust.

## Request and response checks

- One HTTP/1.1 request per TLS connection. The VM-facing TLS endpoint advertises only HTTP/1.1. No HTTP/2, upgrades, range responses, redirects, `Expect`, trailers or compressed bodies. Use fixed lengths or simple chunked bodies without extensions. The broker decodes chunks, checks complete bodies before forwarding, and closes after one response. Unframed response bodies and ambiguous or duplicate headers are refused. A refusal can appear as a closed connection.
- `methods` permits a subset of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; omitting it allows those six. `GET` and `HEAD` cannot have bodies. `paths` is an optional list of [path patterns](cdsbx-yaml.md#paths-and-wildcards): `/v1/model` is one exact path, `*` is one segment and a last `**` is everything below, so `/v1/**` covers `/v1` and all beneath it. Allow paths are case-sensitive, and a wildcard is always a whole segment. Use absolute paths with letters, digits, `/`, `-`, `_`, `.`, `~`, `:` and the wildcards only. Empty or dot segments and percent escapes in the path are refused. Generic path rules do not filter query strings. Git grants further restrict queries.
- `headers.require` compares exact, case-sensitive, non-secret values after trimming surrounding header whitespace. Names are case-insensitive. Supported fields are `Accept`, `User-Agent`, `Cache-Control`, `Git-Protocol` and `Content-Type`; `headers.deny` rejects the presence of listed request header names. The broker rebuilds the request, forwarding at most those five fields and asking for identity encoding. It does not pass through guest authentication or cookies. Responses retain the status, content type and checked body, not arbitrary origin headers.
- `git.repositories` lists exact, relative repository names ending in `.git`. `fetch` allows discovery via `GET /team/project.git/info/refs?service=git-upload-pack` and `POST /team/project.git/git-upload-pack` with `application/x-git-upload-pack-request`. `push` permits the corresponding `git-receive-pack` pair. Both operations can be listed. Other paths, extra query parameters, dumb HTTP, LFS and SSH are not part of this grant. This controls the HTTP service, not branches, refs, pack contents or Git objects.
- `content.maxUploadBytes` and `maxDownloadBytes` default to 4 MiB and 16 MiB per request and response, respectively. Each can be 0 through 64 MiB. `uploadTypes` and `downloadTypes` are optional allowlists of exact MIME types for nonempty bodies; parameters are ignored. `blockExecutables` defaults to `true` and checks common executable extensions, media types and file signatures (including PE, ELF, Mach-O, WebAssembly and shebangs). This is not malware scanning: it does not unpack archives or detect every encoding. Use narrow type allowlists and trusted endpoints. Logged byte counts cover decoded bodies, not headers or TLS framing.

## Adding a credential

`inject: {credential: model-api}` makes the host add a header to each request that the rule allows, so the sandbox never holds the token. The credential is a name that the **host** defines, as described in [credentials and calls](cdsbx-credentials.md): where its secret comes from (the operating system's credential store, an environment variable or a provider such as the GitHub CLI), where it may be sent and how it is presented. Never put a token, password or other secret in YAML, request examples, URLs, environment variables or a header check.

```powershell
cdsbx credential add model-api --scope "POST https://api.example.test/v1/model"
cdsbx credential set model-api     # asks for the token without echo
cdsbx credential check policy.yaml # is `model-api` defined, does it allow what the rule sends, is there a secret?
```

`inject` takes only `credential`. Injection requires public DNS names on port 443, and cannot be combined with `git` or `private`. The host checks the method, host and canonical path of every request against the credential's scopes before it fetches the secret, so a rule that is broader than its credential gets a refusal instead of leaking the token. The broker rejects guest `Authorization`, `Proxy-Authorization` and `Cookie` fields, so a sandbox cannot shadow or reveal the credential. A `401` from the service makes the host forget a cached answer, and the next request asks again. The credential's name, never a header or a secret, appears in the logs.

One credential can be named by any number of rules, profiles and sandboxes. For a client that can use a base URL, a [call rule](cdsbx-yaml.md#calling-https-operations) needs no inspection at all.

Any code in the sandbox can exercise the granted operation and incur costs. Grant only endpoints you trust not to reflect credentials or turn requests into arbitrary operations. Give the credential the least-privileged token, narrow its scopes to the operations the rule allows, and rotate or delete the secret (`cdsbx credential set`, `cdsbx credential clear`) when access should end.
