# cdsbx credentials and calls (experimental)

> **Experimental.** The credential files, commands and rule keys on this page may change between releases without a migration path.

A sandbox never holds a secret. A rule names a **credential** (`credential: github`), and the host keeps what the name means: where the secret comes from, where it may be sent and how it goes on the request. The host adds the secret to an outgoing request after it has checked that the request is going somewhere the credential allows. The sandbox sees the answer and never the token, and a log line holds the credential's name and nothing else.

| What | Where it lives | Holds |
|---|---|---|
| `credential: github` | A profile or sandbox file, which you share and commit | Only the name. |
| `credentials.yaml` | The cdsbx state folder of the host: `%LOCALAPPDATA%\cdsbx` on Windows, `~/Library/Application Support/cdsbx` on macOS (`CDSBX_HOME` moves it) | Where each credential may be sent (`scopes`), how it is presented (`auth`) and where its secret comes from. No secrets. |
| The secret | The operating system's credential store, an environment variable, a provider program or a command | The token. |

One credential serves many rules. GitHub has dozens of operations and one login: define `github` once and name it in every `call:` that reaches GitHub, or in every inspected rule that should send it. The same goes for a credential you define yourself.

## Try it: GitHub works out of the box

`github` is built into cdsbx and is there after every update. It asks the GitHub CLI for your login, so there is nothing to store:

```powershell
gh auth login                    # once; cdsbx never copies this token anywhere
cdsbx credential test github     # asks gh for the token now and says whether it works
```

Name it in a rule. This profile lets its sandboxes read the issues of any repository and comment on them, and nothing else:

```yaml
version: 1
kind: Profile
name: issue-bot
extends: dev
network:
  mode: rules
  rules:
    - call: GET https://api.github.com/repos/*/*/issues/**
      as: GITHUB
      credential: github
      query: [state, labels, per_page, page]
      send: {Accept: application/vnd.github+json, X-GitHub-Api-Version: "2022-11-28"}
    - call: POST https://api.github.com/repos/*/*/issues/*/comments
      as: GITHUB
      credential: github
```

Inside the sandbox there is no token and no network. The sandbox gets a base URL in `$CDSBX_GITHUB_BASE` and talks plain HTTP to the host:

```sh
curl --noproxy '*' "$CDSBX_GITHUB_BASE/repos/qxsch/ContainerDesktop/issues?state=open&per_page=5"
curl --noproxy '*' -d '{"body": "Looks good"}' "$CDSBX_GITHUB_BASE/repos/qxsch/ContainerDesktop/issues/12/comments"
```

The host matches the request against the two rules, checks it against the scopes of `github`, asks `gh` for a token and makes the HTTPS request. Anything else, such as `DELETE`, a repository's pull requests or a query parameter that is not listed, gets a `403` and never leaves the host.

```mermaid
sequenceDiagram
    participant G as Sandbox
    participant H as Host broker
    participant S as Secret source
    participant A as api.github.com
    G->>H: GET $CDSBX_GITHUB_BASE/repos/o/r/issues (no secret)
    H->>H: a call rule matches method, path and query
    H->>H: credential github allows GET api.github.com/repos/o/r/issues
    H->>S: gh auth token (reused until it expires)
    S-->>H: token
    H->>A: GET /repos/o/r/issues with Authorization
    A-->>H: 200
    H-->>G: 200 (no Authorization, no cookies)
```

The paths use two wildcards. `*` is exactly one segment and `**` is everything below. See [paths and wildcards](cdsbx-yaml.md#paths-and-wildcards) for the full table.

## Calls

A `call` lets a sandbox make exactly one kind of HTTPS request, with no tunnel. Every call rule takes these keys and nothing else:

| Key | What it sets |
|---|---|
| `call` | Required. `METHODS https://HOST/PATH`: one or more of `GET`, `POST`, `PUT`, `PATCH` and `DELETE` joined with `\|`, one exact lowercase host and a [path pattern](cdsbx-yaml.md#paths-and-wildcards). The port is always 443. `GET\|POST https://api.example.org/v1/**`. A list names several addresses, up to 32, all on the same host. |
| `as` | Required. The name of the call, from `A-Z`, `0-9` and `_`, up to 48 characters. The sandbox gets `CDSBX_NAME_BASE`, and `CDSBX_NAME_URL` when the name stands for one exact address. |
| `credential` | Optional. The credential that signs the request. Without one, the request goes out as it is. |
| `query` | Optional. The query parameters the sandbox may add, such as `[state, page]`, to any address of the call. Any other parameter is refused. Without `query`, no query is allowed. |
| `send` | Optional. Up to 8 plain headers the host adds, such as `Accept`. A header that carries a secret (`Authorization`, `X-Api-Key`, ...) is refused: that is what a credential is for. |

Several addresses on one host are one rule with a list. They share the credential, the query parameters and the headers, and the sandbox gets one `$CDSBX_GITHUB_BASE` for all of them:

```yaml
network:
  mode: rules
  rules:
    - call:
        - GET https://api.github.com/repos/*/*/issues/**
        - POST https://api.github.com/repos/*/*/issues/*/comments
      as: GITHUB
      credential: github
      query: [state, labels, per_page, page]
```

Rules with the same `as` are one service with several operations too. They must name the same host and the same credential. Write separate rules when the operations need their own query parameters or headers, as in the example at the top. Only a name that stands for one address has a `CDSBX_NAME_URL`.

### The address of a call and the scopes of a credential

A credential already lists where its secret may go, so why does a call name an address too? They say different things:

| | Where it lives | What it says | Who uses it |
|---|---|---|---|
| `scopes` of the credential | `credentials.yaml`, on the host | The most that the secret may ever be used for, by any sandbox | The host, on every request |
| `call` | A profile or a sandbox | What this sandbox may ask for, and under which name | The host matches requests against it, and the sandbox gets `CDSBX_NAME_BASE` |

So a call can be narrower than its credential: `github` allows all of `api.github.com`, and a sandbox that only reads issues gets a call for `GET https://api.github.com/repos/*/*/issues/**` and nothing more. A credential that reaches several hosts, as `github` does with `api.github.com` and `uploads.github.com`, needs one call for each host, because the addresses of a call share one host and the sandbox needs a base URL for each. A call can never be wider than its credential: an address that the scopes do not allow is the error `credential-scope`. `cdsbx validate --check-credentials` and `cdsbx credential check` report it, a start refuses the sandbox, and the desktop app marks the address and does not save the profile. A request that got through anyway would get a `403`. A credential that names no scopes allows any address and any method.

You do not have to type the address. In the desktop, pick the credential and the scopes that it allows are offered as starting points (see [in the desktop app](#in-the-desktop-app)), and `cdsbx credential show NAME` lists them in a terminal. A wildcard host in a scope, such as `*.example.org`, is not offered, because a call names one exact host.

- **What the host forwards.** `Accept`, `If-None-Match` and `Content-Type` from the sandbox, and a fixed-length body of at most 4 MiB for every method but `GET`. The request has its own `User-Agent` (`cdsbx/VERSION`), so GitHub accepts it.
- **What comes back.** The status, the body, and `Content-Type`, `ETag`, `Last-Modified`, `Retry-After`, `X-RateLimit-*` and `Link`, which is rewritten to the base URL so that pagination keeps working. No cookies, and redirects are not followed.
- **A refusal is a status.** `403` when the call, the scope or the credential does not allow the request, and `502` when the credential has no secret or its provider failed. The text says which credential and why, and never shows a secret.
- **401.** When the service answers `401`, the host forgets the cached answer of a provider or command and tries once more with a new one.
- **Only calls.** A sandbox whose rules are calls cannot also have allow or deny rules yet. To add a credential to a request the sandbox makes itself, inspect the HTTPS rule (below).

## Adding a credential to an inspected rule

An allow rule with `inspect: true` ends the sandbox's TLS connection on the host, so the host sees the request and can add a header to it. `inject` names the credential:

```yaml
network:
  mode: rules
  rules:
    - name: model
      allow: https://api.example.org
      inspect: true
      methods: [POST]
      paths: [/v1/chat]
      inject: {credential: model-api}
```

Use it when a tool has to make its own request, such as an SDK that cannot use a base URL. See [opt-in HTTPS inspection](cdsbx-inspection.md) for what inspection requires and what it checks. With `inject`:

- The rule needs public DNS names on port 443 and cannot have `git` or `private`.
- The host refuses a request that brings its own `Authorization`, `Proxy-Authorization` or `Cookie`, so a sandbox cannot shadow or reveal the credential.
- The request is checked against the credential's scopes first, exactly like a call. A `401` makes the host forget a cached answer, and the next request asks again.

`inject` takes only `credential`. The credential says how the secret is sent.

## Define your own credential

A credential is an entry in `credentials.yaml`. You can write the file by hand, edit it with `cdsbx credential edit`, or use the commands. This file defines two credentials next to the built-in `github`:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/docs/schemas/credentials.schema.json
version: 1
kind: Credentials
credentials:
  model-api:
    description: The inference API of the team
    scopes: [POST https://api.example.org/v1/chat, GET https://api.example.org/v1/models]
    expires: 2027-06-30
  anthropic:
    env: ANTHROPIC_API_KEY
    auth: {header: x-api-key}
    scopes: [POST https://api.anthropic.com/v1/messages]
```

| Key | What it sets |
|---|---|
| `description` | What the credential is for. Shown by `cdsbx credential ls`. |
| `scopes` | Where the secret may be sent: `[METHODS ]https://HOST/PATH`, at most 32. Without scopes the secret may be sent to any address, with any method, and `cdsbx validate` warns about it. A provider can bring its own. |
| `env` | Take the secret from this environment variable of the process that runs the sandbox. |
| `provider` and `with` | Ask a provider for the secret, with its settings: `provider: gh`, `with: {hostname: github.example.org}`. |
| `command` and `format` | Ask a program for the secret: the program and its arguments, with no shell. `format` is `text` (the default) or `json`. |
| `ttl` | How long the answer of a provider or command is reused when the program does not say, such as `5m`. |
| `expires` | A reminder, `YYYY-MM-DD`, for a stored secret. The service decides when a token really stops working. |
| `auth` | How the secret is put on the request. See below. The default is `bearer`. |
| `allowHeaders` | With `auth: provider`: the headers the provider may set. The default is `[Authorization]`. |

A credential has at most one source: `env`, `provider`, `command` or none, which means the operating system's credential store. Name `scopes` for every source: without them the secret may go to any address, and `cdsbx validate` warns about it (`no-scopes`). A `provider` can bring its own.

```powershell
cdsbx credential add model-api --scope "POST https://api.example.org/v1/chat" --scope "GET https://api.example.org/v1/models"
cdsbx credential set model-api       # asks for the token without echo; or pipe it in with --stdin
cdsbx credential test model-api      # ok, and the names of the headers it would set
```

The definition never holds the secret. `cdsbx credential set` writes it to the operating system's credential store under the target `cdsbx:NAME`, and a rule reads the store on every request, so a rotated token works at once, without restarting anything.

### Where a secret comes from

| Source | Write | The secret is read | Rotate it by |
|---|---|---|---|
| The credential store | Nothing: no `env`, `provider` or `command` | On every request | `cdsbx credential set NAME`. Effective at once. |
| An environment variable | `env: NAME` | On every request, from the environment of the process that runs the sandbox (the desktop app or `cdsbx up`) | Starting that process with the new value. |
| A provider | `provider: NAME`, `with: {...}` | When the cached answer has run out, at most one request at a time per credential | Nothing to do: the provider knows when its token ends. |
| A command | `command: [program, args]` | As a provider, using `ttl` | Nothing to do. |

`cdsbx credential clear NAME` removes only the stored secret, and `cdsbx credential rm NAME` removes the definition and the stored secret (`--keep-secret` keeps it). `cdsbx reset` removes sandboxes and images but not `credentials.yaml`, provider files or stored secrets.

### Where a secret may go: scopes

A scope is `[METHODS ]https://HOST/PATH`. It is checked for every request, before the secret is fetched:

| Part | What it takes |
|---|---|
| `METHODS` | `GET`, `POST`, `PUT`, `PATCH` and `DELETE` joined with `\|`. Without methods a scope allows all five, which `cdsbx validate` warns about as broad. `HEAD` is never covered. |
| `HOST` | An exact lowercase name such as `api.github.com`, or `*.example.org` for every subdomain at any depth, never the apex itself. The port is always 443. |
| `PATH` | A [path pattern](cdsbx-yaml.md#paths-and-wildcards): `*` is one segment, a last `**` is everything below. A scope names a path, so write `/**` for a whole host. |

A credential is sent only inside its scopes, whatever a rule asks for, so a broad rule cannot leak a narrow credential to another API. A rule that asks for more than its credential allows is an error (`credential-scope`): `cdsbx credential check` finds it before anything runs, a start refuses it, and a request that got through anyway gets a `403` that says so. The check compares each method alone and a path with one scope at a time: two scopes of `GET` and `POST` together allow a call for `GET|POST`. A credential with no scopes at all may be sent to any address, with any method, so give every credential the scopes of what it is for.

### How the secret is sent: `auth`

| `auth` | What the host sends |
|---|---|
| `bearer` (the default) | `Authorization: Bearer SECRET` |
| `{basic: USERNAME}` | `Authorization: Basic base64(USERNAME:SECRET)` |
| `{header: NAME}` or `{header: NAME, prefix: "Token "}` | `NAME: PREFIXSECRET`, such as `x-api-key` for Anthropic or `PRIVATE-TOKEN` for GitLab |
| `provider` | The headers that the provider's JSON answer names, limited to `allowHeaders` |

The broker sets some headers itself, so no credential and no call can: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Expect`, `Cookie`, `Set-Cookie`, `Forwarded`, `Via`, `Accept-Encoding`, `Content-Encoding` and every `Proxy-*` and `X-Forwarded-*`. A secret is one word of printable characters without spaces (a `basic` secret may have spaces). The credential store takes at most 1280 characters and a program at most 8 KiB. Anything else is not sent.

## Providers

A provider is a program that prints a secret and, if it can, says how long the secret works. The built-in provider `gh` runs `gh auth token --hostname github.com`, so the token is as fresh as your GitHub CLI login and cdsbx never stores it. `cdsbx provider ls` lists the providers and `cdsbx provider show NAME` shows one.

You do not have to find the folder to add or change one. In the desktop, **Sandboxes > Credentials** has a **New provider** button and an **Edit** button on every provider. In a terminal, `cdsbx provider new NAME` and `cdsbx provider edit NAME` open the file in `$VISUAL` or `$EDITOR`. Both start from a text that passes every check, and nothing is saved until the file is valid.

To add your own, save a file as `providers/NAME.yaml` in the state folder. The file name and `name` must match, and a provider of the same name replaces a built-in one:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/docs/schemas/provider.schema.json
version: 1
kind: CredentialProvider
name: onepassword
description: A token read from 1Password.
command: [op, read, "{reference}"]
parameters:
  reference: op://Private/api-token/credential
format: text
ttl: 10m
maxTtl: 1h
scopes: [https://api.example.org/**]
check: [op, whoami]
setup: Install the 1Password CLI and run `op signin`.
```

A credential uses it, and can change its settings with `with`:

```yaml
version: 1
kind: Credentials
credentials:
  team-api:
    provider: onepassword
    with: {reference: op://Team/api/token}
    scopes: [GET https://api.example.org/v1/**]
```

| Key | What it sets |
|---|---|
| `name` | Required. The name a credential writes after `provider:`. It is the file name without `.yaml`. |
| `command` | Required. The program and its arguments, with no shell. `{reference}` is replaced by the parameter of that name. |
| `parameters` | Settings with their defaults. A credential changes them with `with`, and only these. |
| `format` | What the program prints: `text` (the default) or `json`. |
| `auth`, `allowHeaders` | How the secret is sent, unless a credential says otherwise. |
| `ttl`, `maxTtl` | How long an answer is reused when the program does not say (5 minutes by default), and the longest it is ever reused (1 hour by default). |
| `scopes` | Where the secret may be sent unless a credential says otherwise. |
| `check` | A program that exits `0` when the provider is ready, such as `gh auth status`. `cdsbx credential check` runs it, so a logged-out tool is a warning before any request fails. |
| `setup` | What to do when it is not ready. Shown when the program cannot be found. |

### Creating, changing and removing a provider

| Where | Create | Change | Remove |
|---|---|---|---|
| Desktop | **New provider** | **Edit**, which is **Customize** on a built-in provider | **Remove**, on a provider that has a file |
| Terminal | `cdsbx provider new NAME` | `cdsbx provider edit NAME` | `cdsbx provider rm NAME` |
| Script or agent | `cdsbx provider new NAME --file FILE` | `cdsbx provider edit NAME --file FILE` | `cdsbx provider rm NAME` |

`--file -` reads the file from standard input. Nothing is written when the file has an error, when `name` is not the file name or when it is bigger than 64 KiB, and there can be at most 64 provider files. A provider cannot be renamed by changing its `name`, because the file is named after it: create the new one and remove the old one. The desktop editor marks a changed `name:` as an error while you type. A save keeps the text that the file had before as `NAME.yaml.bak`. Editing a built-in provider starts from its text and saves a file of that name, which replaces the built-in one, and a new file named like a built-in provider says so. `provider rm` takes the file away and keeps it as `NAME.yaml.bak`, so the built-in provider of that name is in use again. A credential whose provider is gone gets no secret until the provider is defined again, and the desktop and `provider rm` name those credentials.

Only a plain setting name in braces, such as `{hostname}`, is a placeholder. The braces of a script, such as PowerShell's `{ ... }` and `@{ ... }`, or of a JSON text, are left as they are. A block of one bare word still reads as a placeholder, so write `{ break }` with spaces.

### Example: a token from Az PowerShell

On Windows the Azure CLI is a `.cmd` file, which the host does not run, so ask Az PowerShell instead. Sign in once with `Connect-AzAccount`. This provider starts `pwsh`, asks for an Azure Resource Manager token and says when it ends:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/docs/schemas/provider.schema.json
version: 1
kind: CredentialProvider
name: azure
description: An Azure access token from Az PowerShell.
command:
  - pwsh
  - -NoLogo
  - -NoProfile
  - -NonInteractive
  - -Command
  - |
    $ErrorActionPreference = 'Stop'
    $t = Get-AzAccessToken -ResourceUrl '{resource}'
    $token = if ($t.Token -is [securestring]) { [System.Net.NetworkCredential]::new('', $t.Token).Password } else { $t.Token }
    @{ version = 1; token = $token; expiresIn = [int]($t.ExpiresOn - [DateTimeOffset]::UtcNow).TotalSeconds } | ConvertTo-Json -Compress
parameters:
  resource: https://management.azure.com/
format: json
scopes:
  - GET https://management.azure.com/**
check: [pwsh, -NoLogo, -NoProfile, -NonInteractive, -Command, "if (Get-AzContext) { exit 0 } else { exit 1 }"]
setup: Run `Install-Module Az.Accounts`, then `Connect-AzAccount`.
```

```powershell
cdsbx provider new azure --file azure.yaml
cdsbx credential add arm --provider azure
cdsbx credential test arm        # ok, and the names of the headers it would set
```

The script is one word of the command, so it keeps its lines. Starting PowerShell and loading `Az.Accounts` takes 2 to 4 seconds, and longer on a cold start, while the host waits 10 seconds for a program. That cost is paid once per token, because the answer is reused until it ends, which is about an hour for Azure. Another resource, such as `https://graph.microsoft.com/`, is a `with: {resource: ...}` on the credential, together with scopes for its host.

### What a program prints

With `format: text` the program prints the token and a newline. With `format: json` it prints one document, and can say how long the token works and which headers to send:

```json
{"version": 1, "token": "...", "expiresIn": 3600}
{"version": 1, "headers": {"X-Api-Key": "..."}, "expiresAt": "2027-03-01T12:00:00Z"}
{"version": 1, "error": "login_required", "hint": "run `acme login`"}
```

- `token` is sent as the credential's `auth` says. `headers` needs `auth: provider`, and each name has to be in `allowHeaders`, which defaults to `[Authorization]`: a provider cannot set a header that nobody allowed.
- `expiresAt` (RFC 3339) or `expiresIn` (seconds) says when the token ends. The host stops using it a minute earlier, and never keeps it longer than `maxTtl`. Without either, `ttl` decides.
- A program that fails exits with a non-zero code. With `format: json` it can say why in `error` and `hint`, and the `hint` is shown to you.

The host runs the program without a shell and without a window, with its standard input closed. It reads at most 16 KiB from standard output, stops the program after 10 seconds and drops standard error, so a token in a log line is not kept either. The program is found by name on the `PATH` (absolute entries only, never the current folder) or by absolute path. On Windows only `.exe` and `.com` programs run, never a `.cmd` or `.bat` file, so start a script through its interpreter, such as `[pwsh, -NoProfile, -File, 'C:\tools\token.ps1']`. Only the host's files define providers: a profile or a sandbox cannot add one.

## Checking credentials

```powershell
cdsbx credential ls                      # every credential: source, state and what uses it
cdsbx credential show github             # scopes, auth, state and the profiles and sandboxes that name it
cdsbx credential check                   # every installed profile and saved sandbox
cdsbx credential check cdsbx.yaml        # one file
cdsbx validate cdsbx.yaml --check-credentials
```

| State in `credential ls` | What it means |
|---|---|
| `ready` | A secret is stored, or the environment variable is set. |
| `missing` | There is no secret yet. The row says what to do, such as `cdsbx credential set NAME`. For a provider or command it says the program is not installed. |
| `unchecked` | A provider or command that is installed. Asking it runs a program, so `cdsbx credential test NAME` does that. |
| `invalid` | The definition cannot be used, for example it names a provider that does not exist. |
| `error` | The credential store or the program failed. |

`credential check` and `validate --check-credentials` read the rules written in the file and say, for each credential they name:

| Finding | Severity | What to do |
|---|---|---|
| `credential-unknown` | Error | No file defines the name. `cdsbx credential add NAME`, or fix the typo. |
| `credential-unusable` | Error | The definition is broken. The message says why. |
| `credential-scope` | Error | The credential does not allow what the rule sends. A start refuses the sandbox, the desktop does not save the profile, and the host would answer those requests with a `403`. Widen the scopes or narrow the rule. |
| `credential-secret-missing`, `credential-provider-missing` | Warning | This host has no secret, or does not have the program. The file is fine, the host is not ready. |
| `credential-provider-not-ready` | Warning | The provider's `check` program failed, for example `gh` is logged out. The message says what to do. |
| `credential-expired` | Warning | The `expires` reminder has passed. |

Missing secrets are warnings because the same profile runs on other hosts, where the secret is somebody else's business. Use `--deny-warnings` to fail on them as well. `cdsbx validate` alone never looks at the host, and `cdsbx validate credentials.yaml` checks the file itself, including a credential that names no scopes (`no-scopes`, a warning). `cdsbx network inspect NAME` shows the credentials a sandbox names, each with its state.

**Where the names come from.** cdsbx builds its list of credentials from the YAML it already has: the built-in names, `credentials.yaml` and the rules of every profile and saved sandbox. It never lists the contents of Credential Manager or the Keychain. A secret is looked up by name, one at a time, when there is a reason to warn. The same index gives editors their suggestions: while you type `credential:`, the names already used in the file you are editing come first, then the ones used in your other profiles and sandboxes, then the rest.

## In the desktop app

**Sandboxes > Credentials** lists every credential the host knows, so most of the above can be done without a terminal.

| Column | What it shows |
|---|---|
| Secret from | The credential store, an environment variable, a provider or a command, and how the secret goes on the request: `bearer`, `basic` or a header. |
| Allowed requests | The scopes, such as `GET\|POST https://api.github.com/**`. |
| Used by | The profiles and saved sandboxes whose rules name the credential. The list comes from the YAML only; the store is never listed. |
| State | Ready, or what is missing: No secret (store one), Not set (an environment variable), Not ready (the provider's or command's program is not installed), Not checked (a program that has not been asked yet), Invalid or Error. These are the `ready`, `missing`, `unchecked`, `invalid` and `error` of `cdsbx credential ls`. A reminder shows when `expires` has passed. |

Each row offers the actions that make sense for it. **Store the secret** asks for the secret once in a masked field and hands it straight to Credential Manager or the Keychain; it is never shown again. **Test** asks for the secret now and lists the names of the headers it would send. You can remove the stored secret, edit the credential and remove it. **New credential** opens a form for where the secret comes from, how it is sent and where it may go, and shows the YAML it writes as you type. **Where it may be sent** has a row for each scope: switch on the methods that may be used (with none on, every method is allowed) and write the address, which is the `https://HOST/PATH` of a scope. **Edit YAML** opens the whole `credentials.yaml` in the YAML editor, which marks mistakes the way `cdsbx validate` does and saves a file only when it has no errors.

The providers are listed below the table, with whether their program is installed. **New provider** opens a starter file in the YAML editor, and each provider has **Edit**, which is **Customize** for a built-in one: it saves a file that replaces the built-in provider and is marked **Replaces built-in**. **Remove** is there for a provider that has a file. It keeps the file as `NAME.yaml.bak`, brings the built-in provider of that name back and asks first, naming the credentials that use it. A provider file that cannot be used is listed with its error and an **Edit the file** button. The folder that holds the files is one click away.

The form and the row actions write `credentials.yaml` in canonical form, like `credential add`. **Edit YAML** keeps your text, comments included, and the version it replaces is kept as `credentials.yaml.bak`. The form cannot show a credential whose command has a script of several lines: the page says so, and **Edit YAML** keeps the script.

In a profile, the **Calls** section has a card for each `call:` rule: the credential, the addresses with their methods and their `*` and `**`, the name (`CDSBX_NAME_BASE`, and `CDSBX_NAME_URL` when the name stands for one exact address), the query parameters and the headers.

- **Credential picker.** The credential is chosen from a list, not typed. When the call has an address, the credentials that allow it come first. Within each group, the ones that this profile uses come first, then the ones that the host defines, then names that only other profiles use. Each entry shows its state, what it is, who uses it and what it allows, and says **Allows these requests** or **Does not allow these requests**. Type in the box to filter the list, or to use a name that nothing defines yet, for a profile that you share with a computer that does. Picking a credential names a call that has no name yet after it: `model-api` becomes `MODEL_API`. When another call already has that name for a different host, starting from a scope gives the call its host as well, so the second address of `github` is `GITHUB_UPLOADS`: calls that share a name share a host.
- **Addresses.** A call has a row for each address: switch on the methods that may be used and write the address. Methods typed in front of the address, as in YAML (`GET|POST https://...`), are picked for you. **Add address** adds a row on the host that the call has, and a row can be removed while another is left. The YAML shown under the card becomes a list as soon as there are several addresses.
- **Start from the scopes.** A call that has no address yet gets the scopes that the credential has on its first host as its addresses, when you pick the credential. A scope that names no method starts with `GET`, so that the other methods are switched on on purpose. The other scopes are offered as **Add from where the credential may be sent**: one on the host of the call adds a row, and one on another host adds a call of its own with the same credential. What you have written is never widened. Then narrow the paths and the methods down to what the sandbox needs.
- **A call stays inside its credential.** An address that the credential does not allow is marked on its row, and the profile cannot be saved until it is narrowed or the scopes are widened. The same goes for an inspected rule that adds a credential. The app checks against the credentials that this computer defines: a credential that it does not know is left to the computer that runs the sandbox, and nothing is checked while `credentials.yaml` cannot be read.
- **Notes and trying.** A note says when the name is not defined or has no secret yet. A card also says when another call has its name but another host or credential. **Try a request** says whether one of the addresses lets a request through, and why not, before anything runs. A new card stays calm until you have left an address or the name, so an empty call is not shown as a mistake.

An inspected HTTPS rule has the same credential picker under **More**. **Sandboxes > Logs** shows the name of the credential that a request used, never the secret.

## Windows and macOS

The YAML, the commands and the rules are the same on both. The store and the folder differ:

| | Windows | macOS |
|---|---|---|
| Secrets | Credential Manager: a generic credential with the target `cdsbx:NAME`, the secret as its password | The login Keychain: a generic password with the service `cdsbx:NAME` and the account `cdsbx` |
| State folder | `%LOCALAPPDATA%\cdsbx` | `~/Library/Application Support/cdsbx` |
| Add a secret by hand | **Credential Manager > Windows Credentials > Add a generic credential**, or `cmdkey /generic:cdsbx:NAME /user:cdsbx /pass:SECRET` | **Keychain Access**, or `security add-generic-password -U -s cdsbx:NAME -a cdsbx -w` |
| Programs | `.exe` and `.com` on the `PATH` | Executables on the `PATH` |

On macOS cdsbx reaches the Keychain only through Apple's `security` tool. An item that `cdsbx credential set` or `security` created never asks for permission. An item that was made in Keychain Access makes macOS ask once whether `security` may use it: choose **Always Allow**. A secret there is 1 to 1280 printable ASCII characters, and each request that uses a stored secret runs `security` once.

On macOS an app that was started from the Dock has a shorter `PATH` than a terminal, so Homebrew's `gh` may not be found. Give the provider the absolute path of its program, such as `/opt/homebrew/bin/gh`, if `cdsbx credential test` says a program is not installed.

## Keeping secrets safe

- **The sandbox never holds a secret.** A call keeps the request on the host. An injected header is added on the host. No secret enters a sandbox, an environment variable, a log, an error message or a plan.
- **Scopes are checked for every request**, against the canonical form of the method, host and path, so a credential cannot be sent where its file does not say, and an escaped or dotted path cannot sneak out of a scope.
- **A credential without scopes can go anywhere.** It may be sent to any address, with any method, so a profile that somebody else wrote can send it to any host that it names. `cdsbx validate` warns about it (`no-scopes`). Give every credential the scopes of what it is for.
- **A broken `credentials.yaml` fails closed.** Nothing is presented until it is fixed, so a half-read file cannot bring back a broader credential. A broken provider file only takes away the credentials that use it.
- **The host's files decide.** Credentials and providers are defined on the host, never in a profile, a sandbox or a repository's YAML, so a project cannot grant itself a secret. Builds (`build.network`) never use credentials.
- **A sandbox can use what it is granted.** Any code in the sandbox can make the requests its rules allow and incur their costs. Grant a token that has the least privilege, and narrow the scopes to the operations that are needed.
- **The store belongs to your Windows or macOS user.** Other software running as you can read it, as it can read any of your credentials. Rotate or delete a secret in the store, or with `cdsbx credential clear`, when access should end.

## Errors and what to do

| What the sandbox or the command says | What happened | What to do |
|---|---|---|
| `credential NAME is not defined` | A rule names a credential that no file defines. | `cdsbx credential ls`, then `cdsbx credential add NAME`, or fix the typo. |
| `credential NAME does not allow GET https://...` | The rule asks for more than the credential's scopes allow. The sandbox does not start and the desktop does not save the profile. | Widen the scopes, or narrow the rule. `cdsbx credential check` finds it before you run. |
| `credential NAME has no secret` | Nothing is stored, or the variable is not set. | `cdsbx credential set NAME`, or start the process with the variable. |
| `NAME is not installed or not on the PATH` | A provider's program is not there. | Install it. For `github`, install the GitHub CLI and run `gh auth login`. |
| `the program exited with code 1` | The program ran and failed, for example `gh` is logged out. | Run `cdsbx credential test NAME`, then what its `hint` says. |
| `credentials.yaml is not usable` | The file is broken, so nothing is presented. | `cdsbx validate credentials.yaml` names the line. |
| The service answers `401` | The token was revoked or has run out. The host has dropped what it cached. | Fix the login, or `cdsbx credential set NAME` with a new token. |

## The commands

| Command | What it does |
|---|---|
| `cdsbx credential ls [--json]` | Lists every credential. |
| `cdsbx credential show NAME [--json]` | Shows one credential and what uses it. |
| `cdsbx credential add NAME --scope SCOPE ...` | Defines a credential. Add `--env VAR`, `--provider NAME --with KEY=VALUE`, or `-- PROGRAM ARGS` for the source, `--auth bearer\|provider\|basic:USER\|header:NAME` with `--prefix TEXT`, `--description`, `--ttl`, `--expires YYYY-MM-DD` and `--replace` to change an existing one. |
| `cdsbx credential edit` | Opens `credentials.yaml` in `$VISUAL` or `$EDITOR`. The file is checked before it is saved, and the old one is kept as `credentials.yaml.bak`. |
| `cdsbx credential set NAME [--stdin]` | Stores the secret in the credential store. It is asked for without echo, or read from standard input. |
| `cdsbx credential clear NAME` | Removes only the stored secret. |
| `cdsbx credential rm NAME [--keep-secret]` | Removes the definition and the stored secret. |
| `cdsbx credential test NAME [--json]` | Asks for the secret now and says whether it works. It prints the names of the headers it would send, never a secret. |
| `cdsbx credential check [FILE...] [--json] [--deny-warnings]` | Checks that the named credentials are defined, allowed and ready. |
| `cdsbx provider ls`, `cdsbx provider show NAME` | Lists the providers, or shows one. |
| `cdsbx provider new NAME [--file FILE\|-]` | Creates `providers/NAME.yaml`. Without `--file` it opens a starter file in `$VISUAL` or `$EDITOR`, and nothing is saved until the file is valid. |
| `cdsbx provider edit NAME [--file FILE\|-]` | Changes a provider's file. For a built-in provider it starts from the built-in text and saves a file that replaces it. |
| `cdsbx provider rm NAME` | Takes the file away and keeps it as `NAME.yaml.bak`. A built-in provider of that name is in use again. |
| `cdsbx validate FILE --check-credentials` | Validates the file, then checks its credentials like `credential check`. |

`credential add` and `credential rm` write `credentials.yaml` in canonical form, which drops comments (the schema line stays) and puts keys in a fixed order. Use `credential edit` to keep yours. In the desktop, **Sandboxes > Credentials** has both: the form and the row actions write the canonical form, and **Edit YAML** keeps your text. The rule editors let you pick a credential from a list.

### Editor support

Both files have a JSON Schema, so an editor with the YAML language server (such as VS Code with the Red Hat YAML extension) completes keys and marks mistakes as you type. The first line of the examples above turns it on, and `cdsbx credential` writes it into `credentials.yaml` for you. `cdsbx schema credentials` and `cdsbx schema provider` print the same schemas, for editors and agents that work offline. The schemas know the shape of each key, the scope and path grammar, the headers the broker reserves, and which keys go together: one source per credential, `ttl` only for a program, `expires` only for a stored secret, `allowHeaders` only with `auth: provider`. `cdsbx validate` adds what a schema cannot say: whether a date exists, whether a `{placeholder}` is one of the `parameters`, and the warnings.
