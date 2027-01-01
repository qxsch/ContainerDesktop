# cdsbx: Windows microVMs (experimental)

> **Experimental.** `cdsbx.exe` comes bundled with the Windows x64 full edition of Container Desktop only, never with the UI-only edition or Windows ARM64. Commands, options, profiles and on-disk state may change between releases without a migration path.

`cdsbx.exe` runs Linux commands in their own Windows Hypervisor Platform (WHP) partitions. It does not call Docker Desktop, `nvx.exe`, the Container Desktop UI or a WSL distribution at runtime. There is no account, background service or automatic download on the launch path. The VMM is a separate process; the CLI is **not** a single-file distribution.

Use an ordinary container when a shared Linux kernel, shared engine and the normal container network are acceptable. A microVM costs more memory and startup time but gives each environment its own kernel, writable state, network boundary and optionally its own Docker daemon. A writable Windows share still grants access to real files. Prefer copying a small project or mounting it read-only.

## Installed with the Windows x64 full edition

The desktop UI and CLI use the same per-user inventory. In **Sandboxes > Profiles**, extend `base`, `dev` or `docker`, choose resource limits and optionally add [profile YAML](cdsbx-profiles.md) for packages, commands and networking. Review the resolved runtime and builder permissions before saving. Built-ins are read-only. Editing a custom profile saves a local recipe without rewriting an external YAML file or changing existing instances. Deleting the registration does not erase disks or prune cached images.

Use **Sandboxes > Instances** to search and filter VMs, create a private disk from a profile, copy an optional Git workspace, inspect permissions, start, pause, resume, stop or delete. Stop an instance before changing its CPUs, RAM or idle timers. If both timers are set, pause must come before stop. These edits preserve the disk, workspace and live folders; create a new instance to change the disk size, base profile or folder mappings. VMs started here run under the desktop supervisor until stopped or the app quits. Deleting a stopped VM permanently discards its private changes. An active [MCP job](mcp.md) owns its temporary VM; stopping the job discards that VM instead of saving it for later.

In **New sandbox > Host folders**, choose **Add folder** to share an existing local folder at `/workspace` or below `/mnt`. The desktop requires the selected profile to set [`runtime.liveMounts`](cdsbx-profiles.md#declare-the-agent-and-its-mcp-servers) to `read-only` or `read-write`. Each folder defaults to read-only. Only a `read-write` profile allows **Read-write**, which lets the sandbox change or delete host files immediately. Unlike a Git copy, a live folder includes hidden and untracked files. A Git copy already uses `/workspace`, so put additional folders below `/mnt`. Review the **READ** and **WRITE** paths before creating the sandbox. If the profile also lists `runtime.liveMountPaths`, each folder has to be one of those folders or inside one: the dialog lists them, opens the folder chooser in the first and refuses a folder outside them.

Open **Sandboxes > Agents** for [three agent workflows](mcp.md#three-ways-to-sandbox-an-agent-full-edition). Launch an agent from a profile recipe in an interactive terminal, allow a paired agent to create disposable jobs from specific profiles, or choose **Tools inside** to [export a private MCP file](mcp.md#hand-over-one-sandbox-to-an-agent-full-edition) for a persistent sandbox. The latter is also available under **Instances > Inspect**. Command execution in that VM is always enabled. Grant other tools individually, including uploads and downloads with separate host base directories. Forward the MCP servers installed in that VM; all discovered tools are enabled until you opt out. Revoke the key from the same view.

The x64 full MSI installs `cdsbx.exe` in `<install>\bin` (usually `C:\Program Files\Container Desktop\bin`), which it adds to the system `PATH`, and its runtime in `<install>\bin\cdsbx-runtime`. The runtime's third-party notices are in `<install>\licenses\cdsbx`, and its source links are in `<install>\licenses\sources.txt`. This MSI enables Windows Hypervisor Platform (`HypervisorPlatform`) if needed, even when WSL 2 is already installed. Restart Windows before using `cdsbx` if setup requests it. If setup cannot enable it, installation still completes; enable it as described below.

Then, in a new console:

```powershell
cdsbx --help
cdsbx doctor --boot
cdsbx run -- /bin/echo hello
```

Use `--help` after a command or subcommand, for example `cdsbx network --help` or `cdsbx network apply --help`.

Each user's sandboxes, templates and pool state live in `%LOCALAPPDATA%\cdsbx`. Stop named sandboxes and `cdsbx pool serve` before upgrading or uninstalling, because the installer cannot replace a running `openvmm.exe`. An update changes the runtime, so the next `--launch auto` cold boots and `cdsbx prepare` captures new templates. Before uninstalling, use the full reset to remove all sandboxes, active guests, Docker images and volumes, templates, snapshots and pool state:

```powershell
cdsbx reset
```

It asks you to type `RESET` before continuing; `cdsbx reset --yes` is for explicitly approved scripts. This deletes per-user state but keeps the installed executable and runtime, which the uninstaller removes.

## Requirements and building from source

Use Windows x64 with a compatible CPU, hardware virtualization, WHP and a local NTFS volume that supports hard links and sparse files. If Windows is itself a VM, the outer host must expose nested virtualization. Docker inside the Linux guest uses Linux namespaces, not another hypervisor. If WHP is missing, enable `HypervisorPlatform` in an elevated PowerShell session and restart Windows when requested. A successful boot, not just the Windows feature flag, establishes host compatibility.

Build requirements: PowerShell 7.4+, Git, Windows Rust stable with the MSVC build tools, `curl.exe`, and WSL 2 with a distribution named `Ubuntu`. The build compiles both Linux kernels and uses maximum EROFS LZMA compression for the profile images; the first build can take several minutes and uses several GiB of free space. Image decompression trades guest CPU time for installer size. LZMA uses one 8 MiB dictionary stream per guest to cap its memory overhead.

```powershell
rustup target add x86_64-unknown-linux-musl
wsl -d Ubuntu -u root -- apt-get update
wsl -d Ubuntu -u root -- apt-get install -y build-essential flex bison bc libssl-dev libelf-dev cpio erofs-utils libncurses-dev kmod rsync dwarves
.\scripts\cdsbx\build.ps1
$sbx = (Resolve-Path .\target\release\cdsbx.exe).Path
& $sbx doctor --boot
& $sbx run -- /bin/echo hello
```

Keep `target\release\cdsbx.exe` and the entire sibling `target\release\cdsbx-runtime` directory together. `CDSBX_RUNTIME` overrides that directory. `CDSBX_HOME` overrides the private state directory, normally `%LOCALAPPDATA%\cdsbx`. Opening a host creates its state directories. Do not point it at an existing project or a shared location. The examples below use `$sbx`; with the full edition installed, run `cdsbx` instead.

`doctor --profile docker --boot` also checks the Docker runtime and starts its engine. `doctor` and `prepare` hash the selected pack files against `runtime.json`; ordinary launches trust that installed manifest for speed. It detects accidental mismatches, not malicious replacement of the pack and manifest. Protect both. Stop named guests and the pool before replacing the runtime. Use `-RebuildKernel` or `-RebuildImages` after editing their recipes or pins. Recreate affected templates after a rebuild.

## Profiles and launch modes

**[Build your first YAML profile](cdsbx-profiles.md)** to add tools, an agent of your choice, required HTTPS hosts or custom resources to any of the following built-in environments. [Local image building](cdsbx-builder.md) happens inside a separate guest; build permissions are independent of runtime permissions. `cdsbx reset` removes locally built profiles, images and project approvals along with the sandbox state.

| `--profile` | vCPUs | RAM | Named disk capacity | Guest |
|---|---:|---:|---:|---|
| `base` (default) | 1 | 512 MiB | 2 GiB | Alpine, BusyBox, unprivileged user |
| `dev` | 2 | 2 GiB | 8 GiB | Also Git and curl, unprivileged user |
| `docker` | 4 | 8 GiB | 32 GiB | Guest root, private Docker Engine, Buildx and Compose |

`run` discards its writable layer on exit. Base and dev use RAM; Docker uses a disposable sparse ext4 disk. `create` allocates a named sparse disk and does not boot anything. The read-only system layer is shared, not the writable layer. The command starts in `/workspace`. Arguments after `--` are an argv, not a shell string; use `/bin/sh -ec '…'` for shell syntax. Guest status is propagated; the CLI reports its own failures on stderr with status 125.

```powershell
& $sbx prepare base
& $sbx run --launch restore -- /bin/echo hello
& $sbx prepare dev --network
& $sbx bench --launch cold --runs 100 --json
& $sbx bench --launch restore --runs 100 --json
```

`prepare` captures a clean platform before attaching any project, working disk or workload. Memory files can be as large as the profile's RAM. Keep these local, private and on the same volume as the run directories. Offline and networked templates are separate. Each restore creates a new partition with a new activation transaction, repaired clock, reseeded entropy and fresh identity. A template is **not** a checkpoint of a user's running VM.

`--launch auto` tries an eligible pool slot, then a compatible local template, otherwise a cold boot. A missing or changed runtime identity does not permit using an old template. Invalid snapshots and activation failures are errors; a command is never automatically replayed. Explicit `cold`, `restore` and `pool` do not substitute other launch paths.

For the lowest first-command latency, run `& $sbx pool serve` in a separate terminal. This opts into one ready, offline base guest with no filesystem grants. Each claim consumes the guest once. The pool refills after handoff and replaces unused slots after five minutes. Ctrl+C stops the pool. `bench --launch pool` waits for a ready slot outside each sample and reports that wait separately; this measures hits, not burst throughput. `bench --exec demo` measures a running named guest. Timings include starting a new Windows CLI process and measure first output and exit separately. The benchmark verifies `hello` and counts failures and timeouts.

## Persistent work and filesystem access

```powershell
& $sbx create demo --profile dev --workspace . --mode copy
& $sbx start demo
& $sbx exec demo -- /bin/sh -ec 'echo hello > note.txt'
& $sbx shell demo
# Exit the shell or use a second console.
& $sbx diff demo
& $sbx export demo --to .\review
& $sbx pause demo
& $sbx inspect demo --json
& $sbx resume demo
& $sbx stop demo
& $sbx ls
& $sbx rm demo --yes
```

`pause` freezes the workload cgroup, including an active command, the private engine and its normal containers. The kernel, control agent and assigned RAM remain live. `resume` continues those processes; it cannot prevent network timeouts. This is a resource control, not a security boundary against guest root. `stop` releases the VM and RAM, retaining the disk but not processes, `/tmp` or `/run`. `rm --yes` permanently deletes the stopped sandbox and its unexported work.

`start` launches an on-demand supervisor for the named sandbox, including its network gateway and [published ports](cdsbx-ports.md). It returns after startup; no permanent Windows service is installed. Use `exec`, `shell`, `pause`, `resume` or `stop` from another console. After abrupt termination, `inspect` checks the saved worker identity; `stop` or the next `start` reconciles an exited worker.

`shell NAME` opens an interactive `/bin/sh` in the running sandbox. Type `exit` to leave the shell without stopping the sandbox.

`exec` allocates a guest terminal when both its stdin and stdout are consoles, so full-screen programs such as `top`, `htop` or `vi` work and follow window resizes. Redirect or pipe either stream to get plain pipes with separate stdout and stderr instead.

`upload NAME LOCAL GUEST` copies one local file into a running sandbox and `download NAME GUEST LOCAL` copies one guest file out; both print the path written. A directory target keeps the source file name, an existing file is replaced, and the result only appears once the copy is complete. Transfers are binary-safe and work without `--workspace` or `--mount`. Uploads are sent in 24 KiB pieces, so they suit configuration files and build artifacts rather than large datasets.

```powershell
& $sbx upload demo .\tool.tar.gz /tmp/
& $sbx download demo /workspace/report.pdf .\
```

`--workspace PATH` defaults to `copy`: import existing Git-tracked regular files from the selected directory, not `.git`, untracked files or the user's home. Tracked secrets are still included. The baseline is captured at `create`; changes persist privately across restarts. `diff` reports added, modified and deleted paths by content, not Git patches. `export` writes the complete workspace to a **new** directory. File transfer is limited to 1 GiB and 50,000 entries; links, devices, ambiguous Windows names and collisions are refused. It is not a metadata-preserving backup.

```powershell
& $sbx run --workspace C:\src\app --mode read-only -- /bin/ls -la
& $sbx run --mount 'C:\src\app,/mnt/input,read-only' --mount 'C:\build-output,/mnt/output,read-write' -- /bin/sh -ec 'cp /mnt/input/README.md /mnt/output/'
```

`read-only` and `read-write` (formerly `ro` and `rw`, still accepted) mount existing local directories live using virtio-fs, including untracked and hidden files. `--mount` defaults to read-only and accepts `/workspace` or a path below `/mnt`. Writable grants take effect immediately with the worker's Windows permissions. Do not share a drive, the runtime, sandbox state, credentials or overlapping writable paths. Keep source directories and their parents stable during setup; do not allow another process to swap links or directories during import or launch.

## Network boundary

The built-in profiles default to `--network none`: no virtual adapter, but Linux loopback still works. `--publish 8080:3000` lets Windows connect to a guest service through the VM channel without enabling outbound networking. `--lockdown` also forbids published ports and live mounts. Custom profiles can declare required HTTPS hosts; conflicting overrides are rejected. `allowlist` and `denylist` require one or more `--domain` rules. Exact names are case-insensitive. `*.example.org` matches subdomains, **not** the apex; add that separately. A denylist permits other public domains, so use an allowlist for untrusted projects.

```powershell
& $sbx run --profile dev --network allowlist --domain example.org -- curl -fsS https://example.org
& $sbx run --profile dev --network denylist --domain example.com --domain '*.example.com' -- curl -fsS https://example.org
```

In `allowlist` and `denylist` modes, OpenVMM allows only the designated proxy endpoint, not arbitrary outbound connections, Windows loopback, inbound listeners or direct DNS. The Windows broker accepts HTTPS CONNECT to port 443, checks the requested DNS name and TLS ClientHello SNI, resolves once and connects to a vetted public IPv4 address. It rejects literal IPs and private, link-local, metadata and other special ranges. Tools must honor the proxy environment. Plain HTTP, SSH, UDP, general DNS, IPv6 destinations and Windows port forwarding are not supported in these two modes.

The `rules` mode combines names and addresses in one ordered list: HTTPS, plain HTTP methods and paths, raw TCP and explicit private-network grants through the Windows broker, and IP, CIDR, TCP, UDP and ICMP rules natively in OpenVMM. Each rule is one line, such as `allow: https://github.com` or `deny: any://192.168.0.0/16`. For example, allow HTTPS to GitHub and direct TCP to one database while denying other destinations. See [YAML at a glance](cdsbx-yaml.md). Use a profile's `network:` block or `--firewall FILE`. Check a file with `cdsbx validate FILE`, review `cdsbx network explain FILE` and simulate decisions with `cdsbx network test URL -f FILE`. Changing a rules policy requires a stopped VM.

Rules mode can provide [filtered DNS and transparent TCP](cdsbx-guest-network.md) for applications and Docker containers. IP denies also apply to resolved addresses, but **direct IP grants are independent of domain restrictions**. Only rules-mode brokers check that a Windows loopback client belongs to the assigned VM worker. Use [authenticated publishing](cdsbx-ports.md#publish-authentication) to protect inbound ports separately.

HTTPS is opaque unless you explicitly enable [inspection](cdsbx-inspection.md) for specific names. For HTTPS operations that need a token, see [call rules](cdsbx-profiles.md#restrict-https-to-one-operation-instead-of-an-entire-domain) and [credentials](cdsbx-credentials.md): the host keeps the token, checks where it may be sent and adds it, and the sandbox never holds it. `github` works out of the box after `gh auth login`. No policy prevents data transfer to permitted services or identifies all relays. `cdsbx network block --all` abruptly stops networked or published VMs in the current state directory; `cdsbx network unblock --all` permits future starts.

## Private Docker

```powershell
& $sbx prepare docker --network
& $sbx run --profile docker --network allowlist --domain registry-1.docker.io --domain auth.docker.io --domain production.cloudfront.docker.com -- docker run --rm hello-world
```

Registries may redirect to additional domains. Approve only the endpoints you need. For repeated work, create a named Docker sandbox and run `docker build`, `docker compose` or a Linux Testcontainers client **inside** it. The engine starts on first execution and stores its data on the private Linux disk. It uses `/run/docker.sock` in the guest, never the host engine or Docker context. A Docker published port is local to the guest, not Windows. A container's own tools may need explicit proxy variables. Docker access grants root-equivalent control of that VM; the host-side network and filesystem grants, not the guest agent, are the host boundary.

## Embedding and validation

Depend on `crates/cdsbx` with `default-features = false` to omit the CLI, console and signal handler. Open `cdsbx::Host` with an explicit state root and runtime directory. Use `plan_profile` and `plan` to show resolved grants before `build_profile` or `create`; `explain` returns the same plan with where each value comes from, as `cdsbx plan` prints it. Pass `Config` and a `Streams` implementation to `run` or `exec`, and keep the `Guard` returned by `start_supervised` or networked `start` alive until the VM exits. These APIs block; run them off the UI thread. The embedding application need not launch `cdsbx.exe`. `cdsbx-protocol` owns bounded frames; `cdsbx-spec` owns the YAML shorthand, schema and findings (`cdsbx::validate::check(text)` checks a file without a runtime); `cdsbx-init` is the static Linux PID 1, not a Windows command.

```powershell
cargo test --locked -p cdsbx -p cdsbx-protocol -p cdsbx-spec
cargo check --locked -p cdsbx --lib --no-default-features
cargo check --locked -p cdsbx-init --target x86_64-unknown-linux-musl
$env:CDSBX_RUNTIME = (Resolve-Path .\target\release\cdsbx-runtime).Path
cargo test --locked -p cdsbx --test whp -- --ignored --test-threads=1
```

The ignored tests need real WHP, sufficient memory and storage, Git and a built pack. Some require public HTTP/HTTPS and package access. The authenticated peer test creates a randomly named session-only test credential in Windows Credential Manager and deletes it on teardown. The Docker bridge and Compose fixtures build local images from scratch without contacting a registry.

This uses the preview [NVX library and matched OpenVMM release](https://github.com/microsoft/nvx/tree/ce29402fe272736fb2edb30e6e27a1ea84d7794e). `backend\versions.json` pins the upstream artifacts. `scripts\cdsbx\build.ps1` builds the runtime on Windows through WSL or directly on Linux. `kernel.sh` applies the matching NVX patches to Linux 7.3.7, and `images.sh` builds Alpine EROFS layers with additional packages from the configured Alpine repositories. Those repository packages can change between builds, so each build records exactly what it used.

## Full installer packaging

Only the full edition MSI carries cdsbx; never add it to the UI-only MSI (`tauri.conf.json`). The release workflow builds the runtime on Linux with `build.ps1 -Runtime backend/dist/bin/cdsbx-runtime -Licenses backend/dist/licenses`. Then, only for the full edition on Windows, `scripts\cdsbx\stage.ps1` builds `cdsbx.exe` into `backend\dist\bin`, checks the runtime against `runtime.json` and appends the runtime's source links to `licenses\sources.txt`. `tauri.full.conf.json` bundles `backend\dist`; the UI-only configuration bundles none of it.

`-Licenses` writes `licenses\cdsbx`: NVX's license, third-party notices, source manifest and provenance for `openvmm.exe`, `vmlinux` and the Alpine guest; the Linux license and the configurations of both kernels; and `packages.txt` with every Alpine package in each image. Its source links cover this repository's commit, NVX, OpenVMM and Linux, plus the Docker Engine, Compose and Buildx in the Docker image. For each Alpine package, they include the aports recipe, upstream sources, Alpine mirror copies and patches. The release attaches the combined list as `ContainerDesktop-<version>-sources.txt`. See [NVX distribution requirements](https://github.com/microsoft/nvx/blob/ce29402fe272736fb2edb30e6e27a1ea84d7794e/doc/distribution.md) and [backend/THIRD-PARTY.md](../backend/THIRD-PARTY.md).
