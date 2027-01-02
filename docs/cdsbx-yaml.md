# cdsbx YAML at a glance

Every cdsbx file is plain YAML that you can write by hand, generate from an agent, or edit visually in **Sandboxes > Profiles** (the **Visual** and **YAML** tabs show the same document and translate changes both ways). One command checks all of it without starting anything:

```powershell
cdsbx init webapp --profile dev -o cdsbx.yaml   # a sandbox starter that already validates
cdsbx validate cdsbx.yaml             # errors and warnings with file:line:column, and a hint for each
cdsbx fmt cdsbx.yaml                  # only list them; exits 1 when there are any, so CI can use it as a check
cdsbx fmt --write cdsbx.yaml          # rewrite older spellings, keeping comments
cdsbx plan                            # the sandbox cdsbx.yaml resolves to, and where each value comes from
cdsbx schema profile > profile.schema.json   # JSON Schema for editors and agents
```

This page is the index: one table per kind of file, with links to the pages that go into depth.

## Four kinds of file

| File | Starts with | Used for | In depth |
|---|---|---|---|
| Sandbox | `version: 1` and `kind: Sandbox` | One sandbox: profile, resources, workspace, mounts, network, published ports and idle timers. Usually `cdsbx.yaml` in a project. | [Project file](cdsbx-profiles.md#project-file-a-private-working-directory-for-each-project) |
| Profile | `version: 1` and `kind: Profile` | A reusable environment that sandboxes and other profiles extend. | [Profiles](cdsbx-profiles.md) |
| Network policy | `mode:` (or `network:`) | Only the network, shared between sandboxes with `--firewall FILE`. The same block is the `network:` of a sandbox or profile. `cdsbx init network` prints one. | [Network policies](cdsbx-firewall.md), [sets](cdsbx-sets.md) |
| Verification recipes | `version: 1` and `verification:` | `containerdesktop.yaml` at a project's Git root: named test runs in a clean VM that an MCP client can ask for. | [Verification recipes](mcp.md#verification-recipes-full-edition) |

`cdsbx validate`, `fmt`, `schema` and `init` support the first three. `validate` and `schema` also cover the two host files below. Use `cdsbx plan` for a sandbox and `cdsbx profile plan` for a profile. Container Desktop reads `containerdesktop.yaml` when an agent lists or runs recipes.

Two more files belong to the host rather than to a project, because a project must never be able to grant itself a secret. Both are checked by `cdsbx validate` (by `kind:`), and each has its own JSON Schema.

| File | Starts with | Used for | In depth |
|---|---|---|---|
| `credentials.yaml` | `version: 1` and `kind: Credentials` | The credentials that rules name with `credential:`: where each may be sent, how it is presented and where its secret comes from. Never holds a secret. It lives in the cdsbx state folder and is managed by `cdsbx credential`. | [Credentials and calls](cdsbx-credentials.md) |
| `providers/NAME.yaml` | `version: 1` and `kind: CredentialProvider` | A program that fetches a token and says how long it works. `gh`, for the GitHub CLI, is built in. | [Providers](cdsbx-credentials.md#providers) |

## Pages and MCP topics

An MCP client paired with Container Desktop reads the same pages with `get_documentation`.

| Topic | Page | `get_documentation` topic |
|---|---|---|
| This overview | [cdsbx YAML at a glance](cdsbx-yaml.md) | `cdsbx-yaml` |
| Profiles, sandboxes and inheritance | [cdsbx profiles](cdsbx-profiles.md) | `cdsbx-profiles` |
| Network policies and rules mode | [Network policies and firewall](cdsbx-firewall.md) | `cdsbx-network` |
| Named domains, networks and pinned feeds | [Sets and pinned feeds](cdsbx-sets.md) | `cdsbx-sets` |
| Credentials, calls and providers | [Credentials and calls](cdsbx-credentials.md) | `cdsbx-credentials` |
| `containerdesktop.yaml` | [Verification recipes](mcp.md#verification-recipes-full-edition) | `verification-recipes` |
| Published ports, publish authentication and idle timers | [Local TCP publishing](cdsbx-ports.md) | |
| The `cdsbx` command | [cdsbx](cdsbx.md) | |

## A sandbox: `kind: Sandbox`

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/docs/schemas/sandbox.schema.json
version: 1
kind: Sandbox
name: webapp
profile: dev
resources: {cpus: 2, memory: 4GiB}
workspace: {source: ., mode: copy}
mounts:
  - {source: ../shared-docs, target: /mnt/docs, mode: read-only}
network:
  mode: rules
  rules:
    - allow: https://registry.npmjs.org
publish:
  - {host: 8080, guest: 3000}
publishAuth: {8080: webapp-key}
idle: {pause: 15m, stop: 2h}
```

| Field | What it sets |
|---|---|
| `version`, `kind` | Required: `1` and `Sandbox`. |
| `name` | Required. Lowercase letters, digits and `-`, up to 48 characters. `cdsbx up`, `attach` and the desktop use it. |
| `profile` | Required. `base`, `dev`, `docker` or a profile you built. The sandbox inherits its resources, runtime, environment, network and required endpoints. |
| `resources` | `cpus` (1 to 64), `memory` and `disk` (`4GiB`, or MiB as a bare number). Each overrides the profile's value; the others are inherited. |
| `runtime` | `command` (a list of arguments), `user` (`user` or `root`), `workdir` (an absolute Linux directory) and `agent`. |
| `environment` | Non-secret variables, merged over the profile's by name. |
| `workspace` | `{source, mode}`: a folder relative to this file, shown at `/workspace`. `mode` is `copy` (the tracked files, private to the sandbox), `clone` (the copy plus its Git history), `read-only` or `read-write` (the live folder). |
| `mounts` | More live folders: a list of `{source, target, mode}`, with `mode` `read-only` or `read-write`. An agent can use a sandbox with live folders only if its profile sets `runtime.liveMounts`, and a profile can limit where they may come from with `runtime.liveMountPaths`. See [folder access](#folder-access). |
| `network` | What the sandbox can reach: a [network policy](#four-network-modes). Omit it to inherit the profile's. A rules-mode profile is a ceiling that the sandbox can only narrow. |
| `lockdown` | `true` refuses every grant: no network, live folders or published ports. A `copy` or `clone` workspace still works. |
| `publish` | Ports on the Windows loopback address: a list of `{host, guest}`, at most 32. `protocol` can only be `tcp`. |
| `publishAuth` | `{HOST_PORT: ALIAS}`: a connection to that published port must first prove it knows the Windows credential `cdsbx:publish:ALIAS`. See [publish authentication](cdsbx-ports.md#publish-authentication). |
| `idle` | `{pause, stop}`: [idle timers](#idle-timers). Both are off when omitted. |
| `lifecycle` | The older spelling of `idle`. It still loads, with a warning, and `cdsbx fmt --write` rewrites it. Write one of the two. |

`runtime.liveMounts`, `runtime.liveMountPaths`, `runtime.disposableJobs`, `runtime.toolsInside`, `build`, `mcpServers` and `requiredHttps` belong in a profile; a sandbox file that sets them is refused.

### Folder access

`copy` and `clone` give the sandbox its own copy: what it changes stays on its private disk until you export it. `read-only` and `read-write` share the live Windows folder, including hidden and untracked files, and `read-write` changes Windows files at once. The same words are used everywhere: `workspace.mode`, `mounts[].mode`, `runtime.liveMounts`, `cdsbx create --mode` and the access part of `--mount HOST,GUEST,read-only`. `ro` and `rw` still load, with a warning.

`runtime.liveMounts` says who may share live folders through a profile. `deny` keeps them out of the desktop app and away from agents: the sandbox editor offers no live folder for that profile, and an agent is refused a sandbox that has one. It is not a lock. You can still create such a sandbox with `cdsbx create --mount` or a `mounts:` list, and `runtime.liveMountPaths` still limits where those folders may come from. `lockdown: true` is the hard stop: it refuses every live folder, however it was asked for.

### Idle timers

`idle` pauses or stops a sandbox that nothing is using. A duration is a whole number followed by `s`, `m`, `h` or `d`, such as `90s`, `15m`, `2h` or `1d`. `pause` must be shorter than `stop`.

- **What counts as use.** A running foreground command (`attach`, `shell`, `exec` or a desktop terminal), even when it is quiet; an open connection to a published port; a new control request, such as `resume`; and requests to or replies from a guest MCP server. Processes that run in the guest on their own, guest MCP servers waiting for work, their log output and outbound network traffic do not count. The idle time is measured from the last use.
- **`pause: D`** freezes the CPUs once the sandbox has been idle for `D`. Memory and processes stay, and published ports close. A paused sandbox resumes with `cdsbx resume NAME`, with **Resume** in **Sandboxes > Instances**, or when an agent sends a request to one of its guest MCP servers. A connection to a published port does not wake it.
- **`stop: D`** stops the sandbox once it has been idle for `D`, counted from the last use and including the time it spent paused. It is not an uptime limit: a sandbox in use is never stopped. The private disk, with its workspace copy, stays; running processes end. `cdsbx up` starts it again.
- **`stopAfter: D`**, in the older `lifecycle:` block, is exactly `idle: {stop: D}`, and `lifecycle: {idle: {after: D, action: pause}}` is `idle: {pause: D}`.
- The timers run while the sandbox runs under a supervisor (`cdsbx up`, `cdsbx start` or the desktop), for named sandboxes only, not for a disposable `cdsbx run`. `cdsbx create --idle-pause-secs` and `--idle-stop-secs` set the same timers from the command line.

## A profile: `kind: Profile`

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/docs/schemas/profile.schema.json
version: 1
kind: Profile
name: node-tools
extends: dev
build:
  packages: [nodejs, npm]
  network:
    mode: allowlist
    domains: [dl-cdn.alpinelinux.org]
runtime:
  command: [/bin/sh, -i]
network:
  mode: rules
  rules:
    - allow: https://registry.npmjs.org
```

| Field | What it sets |
|---|---|
| `version`, `kind`, `name` | Required: `1`, `Profile` and a lowercase name. |
| `extends` | The parent: `base`, `dev`, `docker` or a profile you built. |
| `description` | What the profile is for. |
| `resources`, `runtime`, `environment`, `lockdown` | As in a sandbox; sandboxes and child profiles inherit them. `runtime` also takes `liveMounts` (`deny`, `read-only` or `read-write`), `liveMountPaths` (the folders live folders must be or be inside, such as `[C:\work]`), `disposableJobs` and `toolsInside`. |
| `network` | The network of its sandboxes. In rules mode it is a ceiling that sandboxes and child profiles can only narrow. |
| `build` | `packages`, `npm`, `pypi` and `commands`, run in that order in a builder VM, with their own `network` and `environment`. See [Packages and build commands](cdsbx-profiles.md#packages-and-build-commands). |
| `mcpServers` | Stdio MCP servers in the guest, by name: `command`, `args`, `env`, `cwd` and `description`. |
| `requiredHttps` | Exact names the profile needs over HTTPS. Every network below it must allow them. |

`cdsbx profile init NAME --extends dev` prints a starter with these options as comments. The [profiles page](cdsbx-profiles.md#how-permissions-and-inheritance-work) explains each field and how inheritance works.

## Four network modes

A network policy is a file of its own or the `network:` block of a sandbox or profile.

| `mode` | What it gives the sandbox |
|---|---|
| `none` | No network adapter. This is the default. |
| `allowlist` | HTTPS to the listed domains. Nothing else. |
| `denylist` | HTTPS to the public internet except the listed domains. |
| `rules` | An ordered list of allow and deny rules over names, addresses, protocols and ports, with optional inspection, limits, expiry and tests. Everything no rule allows is blocked. |

`rules` replaces the former `hybrid`, `brokered`, `firewall` and `services` modes. Old files still load. The visual editor offers the old modes only to files that already use them. See [migrating](#migrating-from-the-retired-modes).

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

`dns` is `off` (the default: no resolver in the guest, names go through the broker), `policy` (a resolver that answers only names the rules allow) or `open` (unfiltered DNS through Windows). `true` and `false` are older spellings of `open` and `off`. See [DNS and transparent applications](cdsbx-firewall.md#dns-and-transparent-applications).

### Allowing every address

```yaml
mode: rules
rules:
  - deny: any://192.168.0.0/16
  - deny: any://tracker.example
  - allow: any
```

`allow: any` opens every IPv4 and IPv6 address and port directly (`0.0.0.0/0` and `::/0`), with no name checks, so put the denies you need next to it. It never overrides the host's own limits: loopback, link-local, cloud metadata, multicast and the other reserved ranges stay blocked, and private networks stay unreachable unless a rule grants them with `private: true`. There is no `default: allow` in rules mode, which is why the policy always reads as what it permits.

### Calling HTTPS operations

```yaml
network:
  mode: rules
  rules:
    - call: GET https://api.github.com/repos/*/*/issues/**   # the built-in github credential
      as: GITHUB
      credential: github
    - call: POST https://api.example.org/v1/chat             # a credential you define
      as: MODEL
      credential: model-api
```

A `call` lets the sandbox make one kind of HTTPS request, with no tunnel and no network of its own. The sandbox gets `$CDSBX_GITHUB_BASE` and `$CDSBX_MODEL_BASE` (and `$CDSBX_MODEL_URL` for a call that is one exact address), talks plain HTTP to the host, and never holds the token. The host checks the method, path and query, checks that the credential may be sent there, adds it and makes the request. `github` is built in and asks the GitHub CLI for your login, so it works after `gh auth login`. `model-api` is yours: `cdsbx credential add model-api --scope "POST https://api.example.org/v1/**"` and `cdsbx credential set model-api`. One credential serves any number of calls. See [credentials and calls](cdsbx-credentials.md) for providers, scopes, the commands and the rest. For now a sandbox with calls cannot also have allow or deny rules.

### Paths and wildcards

Calls, credential scopes and the `paths:` of HTTP rules match a request path with the same small pattern language. There are two wildcards and nothing else:

- `*` is exactly one path segment: any name between two slashes. It is never empty and never contains a slash.
- `**` is everything below, and is only ever the last segment. It matches the folder itself too: `/v1/**` matches `/v1`, `/v1/`, `/v1/models` and `/v1/a/b/c`.

| Pattern | Matches | Does not match |
|---|---|---|
| `/v1/models` | `/v1/models` | `/v1/models/x`, `/v1/Models`, `/v1/models/` |
| `/v1/*` | `/v1/models`, `/v1/x` | `/v1`, `/v1/`, `/v1/models/x` |
| `/v1/*/items` | `/v1/a/items` | `/v1/items`, `/v1/a/b/items`, `/v1/a/items/` |
| `/v1/**` | `/v1`, `/v1/`, `/v1/a`, `/v1/a/b/c` | `/v2/a`, `/v1x` |
| `/repos/*/*/issues/**` | `/repos/o/r/issues`, `/repos/o/r/issues/1/comments` | `/repos/o/issues`, `/repos/o/r/pulls` |
| `/**` | every path, `/` included | |

Where you can write one:

| Where | Example | Notes |
|---|---|---|
| `call:` | `call: GET\|POST https://api.github.com/repos/*/*/issues/**` | One exact host. Only the path takes wildcards. A list names several addresses on that host. |
| `scopes` of a credential | `GET https://api.github.com/repos/*/*/issues/**` | The host may be `*.example.org` for every subdomain, never the apex. Without methods a scope allows all five. |
| `paths:` of an HTTP or inspected rule | `paths: [/v1/**]` | The same patterns. |

- **A wildcard is a whole segment.** `/admin*` and `/v1/*.json` are errors: a partial wildcard is where a filter for `/admin` lets `/administrator` through. Write `/admin` and `/admin/**`.
- **`**` comes last.** `/**/x` is an error. Write `/*/x`, or `/x/**` for everything below.
- **Case counts.** `/v1/models` does not match `/v1/Models`. Deny rules ignore case, so `/Admin` cannot slip past `deny /admin`.
- **A trailing slash is part of the path.** `/x/` is not `/x`. Use `/x/**` for both and what is below.
- **The query is not part of the path.** A call lists the parameters the sandbox may add in `query:`, and scopes and `paths:` never look at the query.
- **What is matched is the canonical path.** Escapes of letters, digits and `- . _ ~ :` are decoded, so `/v1/%6Dodels` is `/v1/models`. A path with an escaped `/` or `\`, a `.` or `..` segment (escaped too), an empty segment (`//`) or a control character matches nothing and is refused, so the path that is checked is the path that is sent. Any other escape stays, so `/v1/my%20file.txt` is matched by `*` and `**`, never by a literal.
- **A literal is made of letters, digits and `. _ ~ : -`.** A pattern has no `%`, `?`, `#`, `\`, spaces or `//`.

Unlike a shell or `.gitignore` glob, a trailing `/*` is one segment and not everything below: write `/**` for that.

Examples for GitHub:

| You want | Write |
|---|---|
| Read the issues of one repository | `GET https://api.github.com/repos/qxsch/ContainerDesktop/issues/**` |
| Read the issues of any repository | `GET https://api.github.com/repos/*/*/issues/**` |
| Only the list of issues, not one issue | `GET https://api.github.com/repos/*/*/issues` |
| One issue by its number | `GET https://api.github.com/repos/*/*/issues/*` |
| Read and write the comments of any issue | `GET\|POST https://api.github.com/repos/*/*/issues/*/comments` |
| The authenticated user | `GET https://api.github.com/user` |

`cdsbx validate` says which segment a bad pattern breaks and what to write instead, and `cdsbx credential check FILE` says when a call asks for more than its credential's scopes allow.

## Verification recipes: `containerdesktop.yaml`

```yaml
version: 1
verification:
  test:
    profile: dev
    workspace: copy
    timeout: 15m
    network: {mode: none}
    steps:
      - name: Unit tests
        run: [/bin/sh, -ec, 'make test']
    artifacts: [reports/]
```

| Field | What it sets |
|---|---|
| `version` | Required: `1`. |
| `verification` | Required: at least one recipe, by a name of 1 to 100 printable characters. |
| `profile` | The profile the clean VM starts from: `base`, `dev`, `docker` or one you built, without live folders or published ports. |
| `workspace` | Always `copy`. The run chooses the committed `head` or the tracked `working-tree` files. |
| `timeout` | The longest the run may take, up to `2h`. |
| `network` | `mode: none`, `allowlist`, or `rules` with `domains` only (HTTPS to those names, at most 32). Offline when omitted. |
| `steps` | 1 to 32 steps, each a `name` and a `run` argument list. They run in order; the first one that exits non-zero fails the run and ends it. |
| `artifacts` | Up to 16 relative files or folders to export for review after the run. |

The file must be a regular file of at most 64 KiB. An error names the line and column and keeps the parser's message, for example:

```text
Invalid containerdesktop.yaml at line 7, column 5: verification.test: unknown field `step`, expected one of `profile`, `workspace`, `timeout`, `network`, `steps`, `artifacts`
```

The [verification recipes guide](mcp.md#verification-recipes-full-edition) shows how an agent runs and compares them.

## One spelling for each value

| Value | Write | Still read, with a warning |
|---|---|---|
| DNS in a network policy | `dns: off`, `policy` or `open` | `dns: false` and `dns: true` |
| Folder access | `read-only`, `read-write` | `ro`, `rw` |
| Idle timers of a sandbox | `idle: {pause: 15m, stop: 2h}` | `lifecycle: {idle: {pause, stop}}`, `lifecycle: {idle: {after, action}}` and `lifecycle: {stopAfter}` |
| Network mode | `rules` | `hybrid`, `brokered`, `firewall`, `services` |

`cdsbx validate` warns about older DNS, folder and timer spellings (`deprecated-spelling` or `deprecated-key`). `cdsbx fmt --write` rewrites them, keeping comments. Changing only these spellings preserves the resolved sandbox and its approval. If an inline layout is ambiguous, put the settings on separate lines and try again.

## Checking a file

`cdsbx validate` reports every problem at once in the form `file:line:column: severity[code]: message` and a hint when it knows the fix, for example a misspelled key or a missing `private: true`. Use `--format json` for scripts and agents, `--format github` for annotations in Actions, `--format sarif` for code scanning and `--deny-warnings` to fail on retired spellings. `--resolve` also resolves the file against the installed runtime.

```powershell
cdsbx validate cdsbx.yaml --deny-warnings
cdsbx validate cdsbx.yaml --check-credentials   # also: are the credentials the rules name defined, allowed and ready on this host?
cdsbx network explain policy.yaml          # what the policy allows, with the native rule budget
cdsbx network test https://api.github.com/ -f policy.yaml
```

It needs no runtime and tells the kinds apart by `kind:`. A file without `kind` that has sandbox or profile keys gets `missing-kind` and the line to add, instead of being read as a network policy. With `--json`, each file is `{file, kind, ok, diagnostics}` and each finding is `{path, line, col, code, message, hint, severity}`, where `path` is the YAML path such as `mounts[0].mode` and `hint` is present only when there is one:

```json
[{"file": "cdsbx.yaml", "kind": null, "ok": false, "diagnostics": [{"path": "", "line": 1, "col": 1, "code": "missing-kind", "message": "this file has no `kind`", "hint": "add `kind: Sandbox` after `version: 1`", "severity": "error"}]}]
```

Add `tests:` to a file and `cdsbx validate` runs them too, so a policy that stops allowing what it promised never ships. The visual editor shows the same findings under the form and under the YAML editor.

For completion and inline errors in an editor, start the file with a `# yaml-language-server: $schema=` line, as every `cdsbx init` and `cdsbx profile init` starter does. `cdsbx schema sandbox` (or `profile`, `network`, `credentials`, `provider`) generates JSON Schema from the Rust input types, including the YAML shorthand. A test keeps the published [sandbox](schemas/sandbox.schema.json), [profile](schemas/profile.schema.json), [network](schemas/network.schema.json), [credentials](schemas/credentials.schema.json) and [provider](schemas/provider.schema.json) schemas in sync. The network schema accepts a bare policy or a `network:` wrapper with an optional `version: 1`. The credentials and provider schemas belong to the host files `credentials.yaml` and `providers/NAME.yaml`; `cdsbx credential` writes the schema line into `credentials.yaml` for you. Use `cdsbx validate` as well for checks such as comparing idle durations, evaluating policy tests, and the few rules a schema cannot say, such as whether a date exists.

### Previewing a sandbox

`cdsbx plan` resolves the file against its profile and the installed runtime and prints the sandbox it would start, without starting it. Each value says where it comes from: `set here`, `from PROFILE` or `default` (the base image's). It checks the file first and stops on errors. The plan hash goes to standard error, for `cdsbx up --approve HASH`. Shortened:

```text
version: 1
kind: Sandbox
name: webapp                             # set here
profile: dev                             # set here
resources:
  cpus: 2                                # default
  memory: 4GiB                           # set here
  disk: 8GiB                             # default
runtime:
  command: [/bin/sh, -i]                 # set here
workspace:
  source: 'C:\src\webapp'                # set here
  mode: copy                             # set here
network:
  mode: rules                            # set here
  dns: 'off'                             # default
  rules:
    - {action: allow, domains: [registry.npmjs.org], name: rule 0, protocol: https} # set here
  # Broker: allow https registry.npmjs.org port 443 [rule 0]
idle:
  pause: 15m                             # set here
  stop: 2h                               # set here
```

`cdsbx plan --json` prints `{file, name, profile, base, effective, sources, network, approved, planSha256, config}`. `effective.network` contains the resolved policy, including DNS and the expanded rules in enforcement order (broker, then native). `sources` records each path, including `network.dns` and `network.rules[0]`, as `here`, `profile`, `default` or `organization`. Inherited denies stay visible when the project narrows a grant. Call-only policies list the calls instead and have no DNS option. `network` is the summary in words; `config` is the full internal configuration used for approval.

## Migrating from the retired modes

| Before | Now |
|---|---|
| `mode: hybrid` | `mode: rules`. Nothing else changes. |
| `mode: brokered` with rules | `mode: rules`. Keep the rules; `default: deny` is implied and can be removed. |
| `mode: brokered` with `default: allow` | `allow: tcp://any:80,443` as the last rule, with the denies before it. It connects directly instead of through the broker. |
| `mode: firewall` | `mode: rules`, and give every IP rule explicit `destinations` (`any` for all addresses). `dns: true` becomes `dns: open` and `dns: false` becomes `dns: off`. |
| `mode: services` | `call:` rules. |

`cdsbx fmt --write` renames `hybrid`, `advanced`, `brokered` and `firewall` to `rules` when the rewritten file validates. It stops and says why when a rule needs a decision from you, such as a firewall rule without destinations. Convert `services` to `call:` rules by hand. Review the resulting plan before approving a change of mode.
