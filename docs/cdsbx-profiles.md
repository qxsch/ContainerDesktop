# Building and using cdsbx profiles

A **profile** is a reusable Linux environment. A **sandbox** is one private instance of it. Building a profile once lets you start many sandboxes without reinstalling its tools. A named sandbox keeps its own changes when you stop it; a `run` discards them.

The full installer provides `base` (small Alpine environment), `dev` (adds Git and curl) and `docker` (private Docker Engine, 4 CPUs, 8 GiB RAM and a 32 GiB sparse disk). **There are no built-in agents, vendor permissions or downloaded agent catalogs.** `ghcp`, `claude` and every other example name below are names you choose. You own the YAML, choose the parent, and decide which software and destinations to trust.

See [installation and isolation](cdsbx.md), [firewall rules](cdsbx-firewall.md), [local builds](cdsbx-builder.md) and [port publishing](cdsbx-ports.md). Use PowerShell with the full-edition `cdsbx.exe` and its matching runtime. Profiles are experimental.

## Start here: a completely offline profile

Save this as `hello.yaml`. It needs neither a package registry nor an account.

```yaml
version: 1
kind: Profile
name: hello
extends: dev
resources:
  memory: 1GiB
environment:
  GREETING: Hello
runtime:
  command: [/bin/sh, -ec, 'echo "$GREETING from Linux"; git --version']
lockdown: true
```

```powershell
cdsbx profile plan .\hello.yaml
cdsbx profile build .\hello.yaml
cdsbx run --profile hello
cdsbx run --profile hello -- /bin/ls /sys/class/net
```

`plan` shows exactly what you are being asked to approve. `build` asks before registering the profile. The first `run` uses `runtime.command`. The second replaces it for that invocation; you should see only `lo`, the guest's internal loopback interface. A recipe without build steps reuses its parent's image.

**`lockdown: true` means no virtual NIC, no live host mounts, no published ports and no online build.** It is inherited and cannot be switched off by a child. A private workspace copy is still possible; omit `workspace` to share nothing. For a disconnected guest with a specifically published local port, use `network: {mode: none}` instead of lockdown.

## Attach one tool to different parents

Start a recipe with `cdsbx profile init ghcp --extends docker > ghcp.yaml`, or save the example below. It illustrates how to install a user-selected npm tool and declare the exact HTTPS hosts it needs. The **build** VM can fetch Alpine packages and npm dependencies. The **running** sandbox does not inherit those registry permissions.

```yaml
version: 1
kind: Profile
name: ghcp
extends: docker
description: My development environment with Copilot CLI
build:
  network:
    mode: allowlist
    domains: [dl-cdn.alpinelinux.org, registry.npmjs.org]
  packages: [bash, nodejs, npm, openssl, ripgrep]
  npm: ['@github/copilot']
runtime:
  command: [copilot]
  agent: GitHub Copilot CLI
requiredHttps:
  - github.com
  - api.github.com
  - api.githubcopilot.com
  - api.individual.githubcopilot.com
  - api.business.githubcopilot.com
  - api.enterprise.githubcopilot.com
```

```powershell
cdsbx profile plan .\ghcp.yaml
cdsbx profile build .\ghcp.yaml
cdsbx profile build .\ghcp.yaml --extends dev --name ghcp-dev
cdsbx profile ls
cdsbx profile inspect ghcp
cdsbx create assistant --profile ghcp --workspace . --mode copy
cdsbx start assistant
cdsbx attach assistant
```

The first build is **docker → ghcp**. It keeps the private engine and Docker's resource defaults. The second is **dev → ghcp-dev**: the very same recipe, without Docker. `--extends` can also name an installed custom profile. Omit `extends` from the file to require the person building it to select a parent. `--name` controls the registered name, not the executable. Building a different recipe under an existing name replaces that registration after approval; it never upgrades a running sandbox in place.

**Do not treat the example host list as a universal vendor allowlist.** `github.com` hosts GitHub's device-flow sign-in (`/login/*`), `api.github.com` the account and Copilot token APIs (`/user`, `/copilot_internal/*`), and `api.githubcopilot.com` plus `api.{individual,business,enterprise}.githubcopilot.com` serve inference for each plan. This is the same list the editor's **GitHub Copilot CLI** preset adds to `requiredHttps`, and it also opens an offline or allowlist runtime network to them. Telemetry (`collector.github.com`, `copilot-telemetry.githubusercontent.com`) and experimentation (`default.exp-tas.com`) are left out and are denied. GHE.com data residency uses `SUBDOMAIN.ghe.com` and its subdomains instead. Enterprise routing, login redirects, update checks and package installation can require other hosts. Check [GitHub's allowlist](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference) and [Linux prerequisites](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli) first. Review denials, then add just the destinations you need to the correct section. For a company registry, use its hostname and set `build.environment.NPM_CONFIG_REGISTRY` to its HTTPS URL. Do not put credentials in URLs or environment variables.

For a different agent, change the install instructions, command and required hosts. For example, this separate user recipe illustrates an npm-based Claude Code environment. Confirm current [installation](https://code.claude.com/docs/en/setup) and [network requirements](https://code.claude.com/docs/en/network-config) for your provider and authentication method. Nothing in `cdsbx` interprets the tool name.

```yaml
version: 1
kind: Profile
name: claude
extends: dev
resources: {memory: 4GiB}
build:
  network: {mode: allowlist, domains: [dl-cdn.alpinelinux.org, registry.npmjs.org]}
  packages: [bash, nodejs, npm, ripgrep]
  npm: ['@anthropic-ai/claude-code']
runtime:
  command: [claude]
  agent: Claude Code
requiredHttps: [api.anthropic.com, claude.ai]
```

Sign in **inside the named sandbox** if the vendor supports it. The tool and other code with access to its files can read any login state it saves there. Never sign in during a profile build: files left by build commands become part of the shared image. Neither Git history nor live directories should be assumed secret-free.

## Declare the agent and its MCP servers

`runtime.command` is **how the agent is called**: the exact argument list that `cdsbx attach NAME` and **Agents → ① Agent inside → Launch agent** run inside the VM. The desktop shows it next to the launch button so it can be copied. `runtime.agent` names the agent and marks the profile for ①. Without it, `runtime.command` is just the sandbox's default command and the profile is not offered for ①.

`mcpServers` lists stdio MCP servers installed in the image. Container Desktop can forward their tools to an external agent in **③ Tools inside** without installing anything on the host:

```yaml
version: 1
kind: Profile
name: repo-agent
extends: dev
build:
  network: {mode: allowlist, domains: [dl-cdn.alpinelinux.org, registry.npmjs.org]}
  packages: [bash, nodejs, npm, ripgrep]
  npm: ['@modelcontextprotocol/server-filesystem']
runtime:
  command: [/bin/bash, -l]
  agent: Repository shell
  liveMounts: read-only
mcpServers:
  files:
    description: Read and edit /workspace
    command: mcp-server-filesystem
    args: [/workspace]
    env: {NODE_ENV: production}
```

| Workflow | Profile or sandbox requirements |
|---|---|
| ① Agent inside | `runtime.agent` and `runtime.command`. Not available for temporary job VMs. Live host mounts need `runtime.liveMounts`. |
| ② Disposable jobs | A profile without live mounts, published ports or a workspace. Any base works, including `base`, `dev` and `docker`. Turn it off with `runtime.disposableJobs: false`. |
| ③ Tools inside | A persistent sandbox. Any profile works; `mcpServers` adds forwarded guest tools. Live host mounts need `runtime.liveMounts`. Turn it off with `runtime.toolsInside: false`; the profile then cannot declare `mcpServers`. |

The **Profiles** page shows ①②③ per profile and explains why a workflow is unavailable. The editor validates the recipe while you type.

**Live host mounts and agents.** A sandbox created with `--mount` or a live workspace (`--mode read-only|read-write`) shares Windows folders with the guest. Any command the agent runs can read them and, if writable, change files that later run on Windows, such as Git hooks or build scripts. Agent access (① and ③) to such a sandbox is therefore denied unless its profile opts in with `runtime.liveMounts`: `deny` (default), `read-only` (every mount must be read-only) or `read-write`. The setting is copied into each sandbox when it is created, so recreate a sandbox after changing it. It is inherited by child profiles, cannot be set in a project file and cannot be combined with `lockdown`. Workspace copies are not live mounts and need no opt-in.

**Keep live folders in certain places.** `runtime.liveMountPaths` is an optional list of fully qualified folders. Without it a sandbox can share any folder. With it, every live host folder of the profile's sandboxes, read-only and read-write alike, must be one of the listed folders or inside one:

```yaml
version: 1
kind: Profile
name: work-folders
extends: dev
runtime:
  liveMounts: read-write
  liveMountPaths:
    - C:\work
    - D:\reference
```

With `C:\work` the folders `C:\work`, `C:\work\shop` and `C:\work\shop\web` are allowed, but `C:\works`, `C:\workstation` and `D:\work` are not: folders are compared name by name, not letter by letter, and Windows paths ignore case. The list covers `mounts`, a live workspace (`read-only` or `read-write`) and **Add folder** in the New sandbox dialog, which lists the allowed folders and opens its folder chooser in the first one. A copy or clone workspace is not a live mount and is not limited. The check runs when the sandbox is created, after links and junctions are resolved, so a link inside `C:\work` that leads elsewhere does not get out.

Write each folder fully qualified: with a drive (`C:\work`, `C:/work`) or a leading `/` (`/Users/me/work`), without `..`, wildcards or network shares, and at most 32 of them. A Windows path never matches on macOS, and the other way around, so a profile shared between both can list one folder for each. In YAML write a Windows path plain or in single quotes; in double quotes every backslash has to be doubled. A profile that extends another can only narrow its parent's folders, and keeps them when it lists none. Like `runtime.liveMounts` the list is copied into each sandbox when it is created, so recreate a sandbox after changing it. The profile editor shows the list under **Agent & runtime** as **Only inside these folders**, with **Browse…** to pick a folder in the system folder chooser.

**Guest MCP discovery.** With a ③ sandbox running, **Discover** reads (but does not execute) these definitions inside the guest, in this order of precedence:

1. Servers added manually in the desktop.
2. The profile's `mcpServers`.
3. `/etc/cdsbx/mcp.d/*.json` (image-wide, e.g. written by `build.commands`).
4. `~/.config/cdsbx/mcp.d/*.json` (the guest user).
5. `.mcp.json` in the working directory (`mcpServers`).
6. `.vscode/mcp.json` in the working directory (`servers`).

The `mcp.d` files use the `.mcp.json` format: `{"mcpServers": {"name": {"command": "...", "args": [], "env": {}, "cwd": "/workspace"}}}`. Names use 1–24 lowercase letters, digits or `-`; a duplicate name is shadowed by the higher-precedence definition. HTTP/SSE servers and VS Code `${input:...}` placeholders are listed as unsupported. Executables on `PATH` named `mcp-server-*`, `*-mcp` or `*-mcp-server` are only suggestions; add one explicitly to use it.

**All discovered servers and tools are forwarded by default; opt out per server or per tool.** Only opt-outs and manually added servers are saved, so new tools appear automatically. They are forwarded as `guest_<server>_<tool>` and refreshed when a server reports a changed tool list. Forwarded tools are equivalent to `sandbox_exec`, which a handed-over sandbox always grants: opting out limits what the agent sees, it is not a security boundary. The VM, its network policy and the host transfer folders are. Treat guest tool output as untrusted. Guest servers start on demand, stop after 10 idle minutes and when the sandbox stops, and do not keep an idle sandbox awake.

## Restrict HTTPS to one operation instead of an entire domain

Normal HTTPS tunnels are encrypted: allowing `github.com` allows more than its login path. For a client whose request URL you control, use a **call** rule instead. There is no general-purpose tunnel: the host constructs one HTTPS request to the configured destination, method and path. The guest cannot supply a different host, URL, unlisted query parameter or authorization header. This is not transparent to arbitrary vendor clients.

```yaml
version: 1
kind: Profile
name: model-client
extends: dev
network:
  mode: rules
  rules:
    - call: POST https://api.example.org/v1/inference
      as: MODEL
      credential: work
```

Replace the example destination with your trusted API. `as` names the variable the guest receives (`CDSBX_MODEL_BASE`, and `CDSBX_MODEL_URL` for a call that is one exact address). `credential` names a credential that the **host** defines, and is **never a token**. The path can use `*` (one segment) and `**` (everything below), so `/v1/**` covers a whole API; see [paths and wildcards](cdsbx-yaml.md#paths-and-wildcards). A call can also be a list of addresses on the same host, which share the credential and the variable. A sandbox with calls cannot also have allow or deny rules yet, and the former `mode: services` spelling still loads with a warning.

Define the credential once on the host and reuse it in any number of calls and profiles. `github` is built in and uses the login of the GitHub CLI. For your own:

```powershell
cdsbx credential add work --scope "POST https://api.example.org/v1/**"
cdsbx credential set work          # asks for the token without echo and keeps it in Credential Manager or the Keychain
cdsbx credential check             # is everything that profiles and sandboxes name defined, allowed and ready?
```

The scope says where the token may be sent, so a broad rule cannot leak it to another API. See [credentials and calls](cdsbx-credentials.md) for sources such as environment variables and programs, the commands and the errors. Credentials are external to cdsbx and are not deleted by `reset`.

Inside the guest, use `curl --noproxy '*' -d '{}' "$CDSBX_MODEL_URL"`. The URL is an ephemeral capability for this VM’s permitted operation. Do not print it, save it to a shared directory or forward it. The internal HTTP hop goes only to the host broker; the broker validates TLS upstream. It accepts `GET`, `POST`, `PUT`, `PATCH` and `DELETE` as the call lists them, with a fixed-length body of at most 4 MiB, forwards only `Accept`, `If-None-Match` and `Content-Type`, follows no redirects and returns the response body. Only grant access to services you trust not to reflect authentication information. Any code in this VM may exercise the granted operation and incur costs. Service access is not available to profile builds.

## Mix domain and IP grants on any base

This user-defined profile inherits Docker's 8 GiB default and permits GitHub HTTPS plus a single private PostgreSQL endpoint. There are no new build steps or implicit registry permissions. Use `extends: dev` instead if Docker is not needed.

```yaml
version: 1
kind: Profile
name: project-tools
extends: docker
requiredHttps: [github.com]
network:
  mode: rules
  dns: policy
  transparent: true
  rules:
    - allow: https://github.com
    - allow: tcp://10.20.40.15:5432
      private: true
    - deny: any://192.168.0.0/16
  tests:
    - {request: "https://github.com/", expect: allow}
    - {request: "tcp://10.20.40.15:5432", expect: allow}
    - {request: "tcp://10.20.40.15:22", expect: deny}
```

Save as `project-tools.yaml`, review `cdsbx profile plan .\project-tools.yaml`, then run `cdsbx profile build .\project-tools.yaml` and `cdsbx create work --profile project-tools`. No agent is implied. To place an agent on this base, include all its runtime endpoints in the parent's ceiling first. Set package access separately under `build.network`. Builders cannot use runtime service credentials, inspected credential injection, host/peer access or named audit journals.

The two allow rules above are **independent**. Putting `domains` and `destinations` in the same rule instead restricts where that name can resolve and grants no direct IP access. See the [rules guide](cdsbx-firewall.md#rules-mode) for DNS options, expiry, quotas, inspection and example policies, and [YAML at a glance](cdsbx-yaml.md) for the shorthand. Check any file with `cdsbx validate`.

## Packages and build commands

In **Profiles > New profile > Build**, installation always runs in this order, regardless of the order of keys in YAML: **Alpine packages → npm packages → PyPI packages → build commands**. The Alpine step automatically adds `nodejs` and `npm` for npm packages and `python3` and `py3-pip` for PyPI packages. You can still list these prerequisites explicitly to pin their versions.

Enter PyPI requirements separated by spaces or Enter. Commas stay inside a requirement such as `requests[socks]>=2,<3`. The builder installs packages in `/opt/cdsbx-pypi` and puts its `bin` directory first on the default build and runtime `PATH`. If you set your own `PATH`, include that directory or use the full executable path. Packages without compatible wheels may require additional Alpine build tools.

Use **Add command** for each step after package installation. Move rows up or down to change their order. Each row is a program and its arguments, not a shell script: `python3 -c 'import requests'` becomes `[python3, -c, 'import requests']`. For pipes or redirection, use the guest shell explicitly, e.g. `/bin/sh -ec 'echo ready > /etc/motd'`.

The visual editor selects **Allowlist** for new profiles. The builder stays offline until you add a host or select a policy that grants access. Enter the hosts you need, pick from the suggestions, or choose **Custom** to edit just the contents of `build.network`, starting with `mode:`. Do not include the `build:` or `network:` keys in that editor. For example, the following **profile options** let the builder install and check a Python package without enabling runtime networking:

```yaml
build:
  pypi: [requests==2.32.5]
  commands:
    - [python3, -c, 'import requests']
  network:
    mode: rules
    rules:
      - allow: https://dl-cdn.alpinelinux.org
      - allow: https://pypi.org
      - allow: https://files.pythonhosted.org
network:
  mode: none
```

## How permissions and inheritance work

| Field | What it does |
|---|---|
| `version`, `kind`, `name` | Use `1`, `Profile`, and a lowercase name up to 48 characters using letters, digits and `-`. Built-in names cannot be replaced. |
| `extends` | Use one installed parent. The resolved parent is captured at build time. A later parent update requires rebuilding the child to pick it up. |
| `resources` | Override individual `cpus`, `memory`, `disk` values; omitted values are inherited. Sizes use `MiB` or `GiB`; bare integers are MiB. The host must be able to supply the requested resources. |
| `build.packages`, `build.npm`, `build.pypi`, `build.commands` | Run in this order in the builder only. Package entries are strings. Each command is a list of arguments, e.g. `[['/bin/sh', '-ec', 'mkdir -p /opt/tools']]`. Use exact package versions where possible. |
| `build.network`, `build.environment` | Builder-only grants and non-secret settings. The builder defaults to offline and never inherits runtime network permissions, workspaces, live mounts or login state. In rules mode, `{mode: rules, dns: open, rules: [{allow: any}]}` allows public addresses with unfiltered DNS while building. Private and reserved networks stay blocked. |
| `runtime.command` | Default argument list for `run` and `attach`. `start` boots a VM; `attach` starts the configured command, not a replay of a previous terminal. |
| `runtime.agent` | Display name (up to 64 characters) of the agent that `runtime.command` launches. Marks the profile for ① Agent inside. Requires an effective `runtime.command`. Inherited by children. |
| `runtime.liveMounts` | Profiles only. `deny` (default), `read-only` or `read-write`: which live folders the [New sandbox dialog](cdsbx.md#installed-with-the-windows-x64-full-edition) allows and whether agents (① and ③) may use sandboxes with those mounts. Rejected with `lockdown`. |
| `runtime.liveMountPaths` | Profiles only. Optional list of fully qualified folders; every live host folder, read-only and read-write alike, must be one of them or inside one (`C:\work` allows `C:\work\shop`, not `C:\works`). Omit it to allow any folder. A child can only narrow its parent's folders. |
| `runtime.disposableJobs`, `runtime.toolsInside` | Profiles only. `false` turns off ② Disposable jobs or ③ Tools inside; omitted values are inherited and a child can set `true` again. Jobs from a profile with ② off are refused, including previously granted ones. ③ is copied into each sandbox when it is created, so recreate a sandbox after changing it. With ③ off, `mcpServers` is rejected. |
| `mcpServers` | Up to 16 stdio MCP servers by name (1–24 lowercase letters, digits or `-`), each with `command` and optional `args`, `env`, absolute `cwd` and `description`. Merged by name across parents. Not started during builds. |
| `runtime.user`, `runtime.workdir` | Guest `user` or `root`, and an absolute Linux directory. Default directory `/workspace`. Docker access is effectively guest root. |
| `environment` | Non-secret guest environment values, merged by key. Quote strings like `"1"`. Plans, records and inspection output are not secret stores. |
| `requiredHttps` | Exact DNS names, not URLs, paths, wildcards or IP addresses. Requirements accumulate across parents. They declare mandatory HTTPS on port 443, not a guarantee that a service is online. |
| `network` | Omit to inherit. An explicit policy replaces grants, subject to any rules-mode ceiling and mandatory denies. For an implicit offline or simple allowlisted parent, newly required HTTPS names are included in the proposed allowlist before approval. |
| `lockdown` | Inherited hard restriction. An incompatible request fails instead of silently granting access. |

**A rules-mode parent is an upper bound, not a default to override.** Each layer ([organization](cdsbx-managed.md), profile, project, CLI) can narrow its grants but cannot remove inherited denies, disable required logging or switch to a different online mode. Explicitly narrowing rules mode to `none` prevents a later layer from reopening networking. This differs from a built-in base's initial offline default. `network apply` and temporary grants also respect the saved profile/project restrictions.

For example, a profile can require `login.example.org` and additionally permit `*.example.org`. To specify the network yourself, include all mandatory endpoints in the effective policy:

```yaml
version: 1
kind: Profile
name: login-client
extends: dev
requiredHttps: [login.example.org]
network:
  mode: allowlist
  domains: [login.example.org, api.example.org]
```

An explicit `network: {mode: none}`, a conflicting deny, a missing required domain or an IP-only firewall is rejected for that profile. `--network none` and `--lockdown` do **not** bypass the check. To work offline without a tool's network requirements, use its parent or a separate offline profile. `*.example.org` matches subdomains, not `example.org` itself. A permitted endpoint can receive data; a firewall cannot tell whether an authorized API call was intended by you.

## Project file: a private working directory for each project

Save `cdsbx.yaml` at the root of a Git repository. Relative paths resolve from this file, not the shell's current directory. This example uses `dev` so it works without either of the agent recipes above.

```yaml
version: 1
kind: Sandbox
name: webapp
profile: dev
resources: {cpus: 2, memory: 2GiB, disk: 8GiB}
workspace: {source: ., mode: copy}
runtime:
  command: [/bin/sh, -i]
network:
  mode: none
publish:
  - {host: 8080, guest: 3000, protocol: tcp}
idle: {pause: 15m, stop: 2h}
```

```powershell
cdsbx plan
cdsbx up
cdsbx attach
cdsbx diff webapp
cdsbx export webapp --to .\review
cdsbx down
```

`plan` prints the sandbox the file resolves to, each value marked as set here, inherited from the profile or a default, and `up` asks you to approve exactly that plan. `idle` pauses the sandbox after 15 idle minutes and stops it after two idle hours; see [idle timers](cdsbx-yaml.md#idle-timers) for what counts as idle.

`up` creates or restarts the named VM. `attach` runs its configured command. No web server is installed by this example; start your own service on guest port 3000 before browsing to `http://127.0.0.1:8080`. `down` stops the VM and releases memory without removing its private disk. `pause` keeps RAM and processes; `stop` does not keep processes.

`copy` imports tracked working files once, excluding `.git` and untracked files. `clone` additionally includes the commit history reachable from `HEAD`; use a Git-capable parent and select the repository root. The guest can make private commits. `cdsbx bundle webapp --to .\changes.bundle` exports guest `HEAD` to a **new** file; review it before importing commits. `diff` and `export` operate on working files, not Git history. Never import untrusted Git objects into a privileged repository without review.

`read-only` and `read-write` (formerly `ro` and `rw`, still read with a warning) expose a **live** directory, including hidden and untracked files. `read-write` changes Windows files immediately. Use separate mounts for additional directories. This example needs `docs` and `output` folders next to the file:

```yaml
version: 1
kind: Sandbox
name: shared-folders
profile: dev
mounts:
  - {source: ./docs, target: /mnt/docs, mode: read-only}
  - {source: ./output, target: /mnt/results, mode: read-write}
```

Treat a repository's YAML as untrusted. Check resolved host paths, the base image, build commands, credential references, agents, ports and network grants. Approval is tied to the resolved configuration and project file path, **not** the contents of files shared with the VM. A changed configuration requires another review. `up` refuses to silently replace a different configuration. Export any work, stop the old VM, then use `cdsbx rebuild --yes` only if its private disk can be discarded. Use `-f PATH` for a different project file.

For VS Code Remote-SSH, install and configure your own SSH server in a guest profile, use key-based access, generate unique host keys **after** creating each sandbox, and publish its loopback port (for example `--publish 2222:22`). `cdsbx ssh-config webapp` prints an OpenSSH entry using the published port. Review it, add it to your SSH configuration and verify the guest's host key before connecting. The command does not copy host keys, start an SSH server or enable agent forwarding.

For unattended execution, review the plan once and pass its exact printed SHA-256 via `--approve HASH` to `profile build` or `up`. Do not blindly pipe untrusted plan output into approval. A changed plan will fail. The hash is an approval identifier, not a signature from a trusted publisher.

## Updating and removing profiles

```powershell
cdsbx profile lock ghcp > ghcp.lock.yaml
cdsbx profile update ghcp
cdsbx image ls
cdsbx df
cdsbx profile rm ghcp
cdsbx prune --dry-run
cdsbx prune --unused --older-than 7d
```

The lock report identifies the runtime, parent, build commands, plan and resulting image. It is an audit record, not a package-manager lock or an importable recipe. Unpinned package names can resolve differently on a future rebuild. `profile update` rereads the original local recipe and rebuilds; ordinary launches never update packages. Keep the source YAML outside the managed state directory.

Removing a registration does not delete sandboxes made from it. `prune` removes only unreferenced local images. `df` shows logical bytes including sparse disk capacity, not actual NTFS allocation. `cdsbx reset` removes all managed user state including sandboxes, images, profiles, templates and approvals, but keeps the installed runtime and your external YAML files.
