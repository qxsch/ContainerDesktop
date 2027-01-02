# <img src="ui/assets/logo.svg" alt="" width="40" height="40" align="absmiddle"> Container Desktop

[Website and downloads](https://containerdesktop.qxs.ch/) | [Privacy policy](PRIVACY.md)

An open-source desktop UI for your local container engine, built to feel like Docker Desktop without the account prompts and without any AI assistant. It talks to the standard Docker Engine API (moby/dockerd), so everything that works with Docker Desktop keeps working: `docker`, `docker compose`, `docker buildx`, VS Code dev containers, Testcontainers.

The whole stack is Rust: a Tauri 2 shell, a backend crate on [bollard](https://github.com/fussybeaver/bollard), and a [Leptos](https://leptos.dev/) frontend compiled to WebAssembly.

## Two editions

Both are built from the same code and look the same. Pick the one that fits where you are:

**Start small: the UI edition.** Already running [Rancher Desktop](https://rancherdesktop.io/) with the dockerd (moby) engine, or Docker Desktop? Install the small UI edition on top of it and keep the engine you have. Container Desktop starts and stops Rancher Desktop for you and shows its WSL limits and disks; installing, updating and configuring the engine stays with you.

**Unified stack: the full edition.** Want one installer and nothing else? The full edition brings the UI and its own engine: Docker Engine in a WSL 2 distribution, with the `docker` CLI, Compose, buildx and multi-platform builds on the `PATH`. The app sets the engine up on first start, keeps images, containers and volumes on their own data disk, and updates engine and UI together. On Windows x64 it also bundles [cdsbx](docs/cdsbx.md), an experimental microVM CLI.

| | UI edition | Full edition |
| --- | --- | --- |
| Windows installer | `ContainerDesktop-<version>-<arch>-ui.msi` | `ContainerDesktop-<version>-<arch>-full.msi` |
| Engine | One you install yourself: Rancher Desktop with dockerd (moby), or Docker Desktop | Built in: Docker Engine in WSL 2 |
| `docker` CLI, Compose, buildx | From your engine | Included, on the system `PATH` |
| `cdsbx` microVM CLI and Sandboxes pages (experimental) | Not included | Windows x64 only |
| Updates | The app updates itself; the engine updates on its own | App and engine update together |
| Good for | Trying it next to the setup you already have | One stack for everything, with no other engine to install |

Choose `x64` for Intel/AMD PCs or `arm64` for Windows on Arm. Both editions install to the same place and share the upgrade code, so installing the other edition's MSI switches editions in place. Windows ARM64 has native app, MCP adapter, CLI and WSL engine builds, but no Windows ARM64 microVM runtime.

Both editions also run on **macOS** (Apple silicon and Intel), as disk images: the UI edition for Docker Desktop, Rancher Desktop, Colima or OrbStack, and a full edition whose engine runs in a Lima VM on Apple's Virtualization framework. See [macOS](#macos).

### Install with winget

```powershell
winget install qxsch.ContainerDesktop        # full edition
winget install qxsch.ContainerDesktop.UI     # UI edition
```

winget only installs: the app updates itself from then on, so `winget upgrade --all` leaves it alone. The two packages correspond to the two editions. Installing one replaces the other; they are never installed side by side. When the full edition turns on Virtual Machine Platform (and Windows Hypervisor Platform on x64), winget reports success without asking for a restart; restart Windows before starting the app.

## What it does

<table>
<tr>
<td width="50%" valign="top"><b>Overview</b><br>Live CPU, memory, network and disk I/O for the engine and every container, with top consumers, storage and an activity feed.<br><br><a href="docs/img/overview.png"><img src="docs/img/overview.png" alt="Overview"></a></td>
<td width="50%" valign="top"><b>Compose-aware containers</b><br>Projects are grouped, with start, stop and restart per project. Tick a project, a range (Shift-click) or everything, and delete them in one go.<br><br><a href="docs/img/containers-select.png"><img src="docs/img/containers-select.png" alt="Containers grouped by Compose project, with several selected"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>New container</b><br>Image, ports, volumes and Windows folders, environment, network, restart policy and limits. A missing image is pulled with progress.<br><br><a href="docs/img/new-container.png"><img src="docs/img/new-container.png" alt="New container dialog"></a></td>
<td width="50%" valign="top"><b>Logs</b><br>Streaming logs that recognise JSON, logfmt, stack traces and severities, with level counts, <code>key=value</code> filters, follow, wrap and timestamps.<br><br><a href="docs/img/drawer-logs.png"><img src="docs/img/drawer-logs.png" alt="Container logs"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Terminal</b><br>A real shell in the container (xterm.js over <code>docker exec</code>): bash if the image has it, otherwise sh.<br><br><a href="docs/img/drawer-terminal.png"><img src="docs/img/drawer-terminal.png" alt="Container terminal"></a></td>
<td width="50%" valign="top"><b>Files</b><br>Browse, upload, download and edit files in containers and volumes.<br><br><a href="docs/img/drawer-files.png"><img src="docs/img/drawer-files.png" alt="Container file browser"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Stats</b><br>CPU, memory, network and disk I/O charts for each container.<br><br><a href="docs/img/drawer-stats.png"><img src="docs/img/drawer-stats.png" alt="Container stats"></a></td>
<td width="50%" valign="top"><b>Image layers</b><br>Walk an image layer by layer, from the Dockerfile step to the files it added, changed or deleted.<br><br><a href="docs/img/image-layers.png"><img src="docs/img/image-layers.png" alt="Image layers"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Networks</b><br>Create, inspect, connect and prune networks, with subnets, gateways and Compose projects at a glance.<br><br><a href="docs/img/networks.png"><img src="docs/img/networks.png" alt="Networks"></a></td>
<td width="50%" valign="top"><b>Azure site-to-site (experimental)</b><br>Connect a Docker network to an Azure virtual network over a VPN tunnel, with traffic, DNS and snippets ready to paste.<br><br><a href="docs/img/azure.png"><img src="docs/img/azure.png" alt="Azure site-to-site connection"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Builds and cache</b><br>Build a folder with the stages and build arguments of its Dockerfile, every step live with cache hits and timings, and a history to rebuild from. Every buildx builder with its platforms, and the build cache with what it holds and how much you can prune.<br><br><a href="docs/img/builds.png"><img src="docs/img/builds.png" alt="Builds and cache"></a></td>
<td width="50%" valign="top"><b>Kubernetes</b><br>An opt-in single-node k3s cluster: pods, deployments, services and nodes, logs, scale, apply YAML and kubeconfig merge.<br><br><a href="docs/img/kubernetes.png"><img src="docs/img/kubernetes.png" alt="Kubernetes"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Engine and resources (full edition)</b><br>Start, stop and reset the built-in backend, set WSL memory, CPU and swap limits, and see how full the data disk is.<br><br><a href="docs/img/resources-full.png"><img src="docs/img/resources-full.png" alt="Resources in the full edition"></a></td>
<td width="50%" valign="top"><b>A data disk that grows with you</b><br>It starts with a 32 GiB limit and only takes the space it uses. Raise the limit any time; it is never lowered.<br><br><a href="docs/img/grow-disk.png"><img src="docs/img/grow-disk.png" alt="Increase the data disk limit"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Disk space warnings</b><br>A banner on every page when the data disk or the Windows drive runs low, one click away from more space.<br><br><a href="docs/img/disk-warning.png"><img src="docs/img/disk-warning.png" alt="Data disk almost full warning"></a></td>
<td width="50%" valign="top"><b>Updates built in</b><br>Release notes in the app. Update now fetches the installer of your edition, checks its SHA-256 and installs it.<br><br><a href="docs/img/update.png"><img src="docs/img/update.png" alt="Update with release notes"></a></td>
</tr>
<tr>
<td width="50%" valign="top"><b>UI edition with Rancher Desktop</b><br>Start and stop Rancher Desktop from the app, with the same limits and disk views.<br><br><a href="docs/img/resources-ui.png"><img src="docs/img/resources-ui.png" alt="Resources in the UI edition with Rancher Desktop"></a></td>
<td width="50%" valign="top"><b>Settings</b><br>Engine selection, a dark, light or system theme with accent colours, tray behaviour and compatibility checks.<br><br><a href="docs/img/settings.png"><img src="docs/img/settings.png" alt="Settings"></a></td>
</tr>
</table>

And a few more things:

- **Lives in the tray.** The icon shows whether the engine runs, closing the window keeps the app running, and live statistics pause while the window is hidden (both can be turned off in Settings).
- **Launch at login.** Turn this on or off in **Settings > Desktop app** for your account. It is off by default and independent of the tray and update settings. Windows **Apps > Startup** and macOS **General > Login Items** can override it. On macOS use the signed app in Applications.
- **Engine selection.** Choose a Docker context in **Settings** or use **Automatic** to try the CLI context first and fall back to another reachable engine. A missing explicit context never falls back to a different daemon. Switching engines clears open resource views and selections, not a transfer already running on the old engine.
- **[Container actions](#creating-containers-and-volumes).** Rename, change restart policy, edit configuration with a preview, duplicate, commit as an image or export the filesystem. Compose services link back to their project for editing.
- **[Debug shells and GPUs](#debug-shells-and-gpus).** Open a temporary shell alongside a running Linux container, including distroless images. Check NVIDIA compatibility, select devices for containers and chart utilization and memory.
- **[Local images](#local-images).** Pull, retag, save or load TAR archives, pin images against pruning, compare two images and follow a file across layers.
- **[Volume recovery](docs/volumes.md).** Clone volumes, import or export archives, restore save points and schedule compressed or encrypted backups to a local folder or an OCI registry.
- **[Registries and publishing](docs/registries.md).** In **Images > Registries**, browse Docker Hub, GHCR, Microsoft Artifact Registry, Quay.io or private registries. Inspect tags, platforms, files and OCI artifacts without importing the image. Publish from **Images > Local**. Use session credentials or configured Docker and cloud credential helpers, and manage mirrors for the built-in engine in Settings.
- **[Image updates](docs/image-updates.md).** **Images > Updates** asks each registry whether a local tag points at a newer image (without pulling, and without counting against Docker Hub's pull limit), verifies Cosign key and keyless signatures against the signers you trust, and shows the packages and vulnerabilities of each image. Every pull that replaces an image keeps the older one for 7 days, to compare with and roll back to.
- **[Proxies and certificates](docs/engine-network.md) (full edition).** In **Settings**, give the built-in engine an HTTP and HTTPS proxy, a bypass list and your company's CA certificates. On Windows and macOS new containers can get the proxy variables and the CA bundle too.
- **[Keyboard first](docs/keyboard.md).** `Ctrl+K` (`⌘K` on macOS) opens the command palette for pages, resource actions and controls on the current screen. `g` then a letter goes to a page, `?` lists the shortcuts, rows open with `Enter` and dialogs keep focus until they close. See the [WCAG 2.2 AA conformance report](docs/accessibility.md).
- **Container connections.** The Containers list counts the TCP connections each container has open right now, incoming and outgoing. Click the count (or open the drawer's **Connections** tab) to see who connected to the container and whom it connected to: a graph with callers on the left and callees on the right, and lists with the protocol (named by its well-known port, otherwise the port number), state, how often and when it was last seen. Related protocols share one arrow, up to three per arrow, such as `{http, https}`; many arrows between the same two containers fan out so their arrowheads and labels never overlap. Connections are read from each container's `/proc/<pid>/net/tcp` and `tcp6` every 2 seconds, together with the live statistics and paused with them, by a small helper container (`cd-connections`: busybox in the engine's PID namespace, running as `nobody` with no network, no capabilities and a read-only file system). Connections not seen again for 48 hours are forgotten; the rest are kept in `connections.json` in the app's data folder across restarts. Very short connections that open and close between two samples can be missed, and containers on the host network are not tracked.
- **[MCP integration](docs/mcp.md).** Use the optional local stdio server with GitHub Copilot, Claude Code or another client. All MCP access requires a token. Read bundled guides, diagnose shared Compose projects, inspect existing reports and review changes in the desktop.
- **[Sandbox agents](docs/mcp.md#three-ways-to-sandbox-an-agent-full-edition) (full edition).** Launch your own agent inside a sandbox and interact in a terminal, preapprove disposable jobs for selected profiles, or give an external agent tools for one persistent sandbox, including the MCP servers installed inside it. Recipes declare the agent's launch command and guest MCP servers, and the Profiles page shows which workflow each profile fits. Command execution is always on for that sandbox. Grant uploads and downloads independently with separate host folders.
- **Compose applications.** Deploy a compose file, or YAML written in the app, after a validated preview of its services, ports and volumes. The editor for written YAML has line numbers and colours, suggests keys, choices and the names of the file's own services, networks, volumes and secrets, and marks the lines that the Compose Specification rejects, such as a service that waits for one the file does not define. Each application shows its services with scaling, merged logs, its compose file and live progress of up, pull, build, recreate and down. An application that is down stays listed while its compose file is on this machine, ready to bring up again.
- **Image details and security.** Click an image to open its details on the right: how its containers start, its layers and files, the packages Syft found (export them as SPDX) and the Trivy and Grype findings, each on its own or combined. **Scan** runs all three; a scanner that is missing downloads its pinned release first, checked against its SHA-256 (a copy on `PATH` works too). On Windows ARM64 only Syft has a managed download; put compatible Trivy and Grype executables on `PATH`. Results are kept per image in `%LOCALAPPDATA%\dev.qxsch.containerdesktop\insights` (the 200 images scanned last), so the Images list shows each image's worst findings and the **Security** page sums them up: severity mix, riskiest images, most affected packages, package ecosystems, detection overlap, severity agreement, scan coverage and the top advisories, plus a Markdown report to copy.
- **Reading scan results.** Each tab counts one finding per advisory ID and package name, using the highest reported severity in that view. Switch to **Raw matches** to see each scanner record, including repeats from the same scanner. Expand a row to compare the original ratings, package versions and fixes. An upstream fix does not guarantee an update for your distribution. Missing evidence in older reports is not inferred. Detection overlap counts findings reported by both scanners; severity agreement compares their highest ratings on just those shared findings.
- **[Sandboxes](docs/cdsbx.md) (full edition).** Manage profiles and private Linux microVMs in separate searchable tables. Review the resolved permissions before creating a sandbox, pause or resume it, and change resources while stopped without losing the private disk.
- **[Kubernetes](#kubernetes).** Browse built-in and custom resources on the local k3s cluster, preview YAML edits, inspect events and metrics, open a pod shell, forward a port or manage Helm charts and releases.
- **Tables that fit.** Columns shrink before a table scrolls sideways; drag a header edge to resize a column, double-click it to fit the window again.
- **No Docker Desktop needed.** The UI also runs against mock data (see Demo mode), which is where these screenshots come from.

## Architecture

```mermaid
flowchart LR
    UI["ui/ (Leptos, WASM)"] -- "invoke + events" --> Shell["src-tauri/ (Tauri 2)"]
    Shell --> Engine["crates/engine (bollard)"]
    Engine -- "named pipe / WSL socket" --> RD["Rancher Desktop dockerd"]
    Engine -- "\\.\pipe\docker_engine (full edition)" --> Relay["relay"]
    Relay -- "Hyper-V socket" --> Own["container-desktop WSL distro: dockerd"]
    Engine -- "spawns" --> CLI["docker buildx ls"]
    UI --- Models["crates/models (shared wire types)"]
    Shell --- Models
    Engine --- Models
```

- `crates/models` holds the serde types shared by the backend and the UI, so the wire format is checked by the compiler on both ends.
- `crates/engine` wraps the Docker API: connection discovery, container and image operations, a stats sampler that fans out to the UI, a TCP connection tracker, log streaming, the engine event stream and buildx builder discovery.
- `crates/mcp` builds the `cd-mcp.exe` stdio adapter for both installers. `crates/automation` owns the desktop broker, permissions, diagnostics and, with the `sandbox` feature, isolated jobs.
- `src-tauri` exposes the engine as Tauri commands and pushes `cd://stats`, `cd://connections`, `cd://status`, `cd://engine-event`, `cd://changed`, `cd://logs`, `cd://exec` (terminal output), `cd://kube`, `cd://rd` (Rancher Desktop) and `cd://update` events. It also owns the tray icon, the updater and the Windows notifications.
- `ui` is the Leptos client-side-rendered app, built with Trunk. `ui/src/api.rs` is the only place that touches Tauri, and falls back to `ui/src/demo.rs` when it runs in a plain browser.

CPU percentages follow `docker stats` (per core, so a container can exceed 100%). Host-wide charts divide by the number of CPUs.

### The full edition's backend

The full edition is detected at run time: its installer carries `backend\manifest.json` next to the app. The engine lives in `crates/engine/src/backend`, the guest side in `backend\`.

- **Distribution.** `backend\Dockerfile` builds a small Alpine root file system with Docker's native static engine (dockerd, containerd, runc), BuildKit, QEMU user emulation for other processors (including arm64 on x64 and amd64 on ARM64), and `cd-init`, which starts everything. It writes that file system onto an 8 GiB ext4 system disk, a dynamic VHDX of about 320 MiB (110 MiB compressed in the installer). On first start the app unpacks it and registers it in place as the `container-desktop` WSL distribution (`wsl --import-in-place`), which takes a few seconds. Versions, checksums and the system disk size are pinned in `backend\versions.json`. The installer's `licenses` folder holds the license and NOTICE files of everything bundled, and `sources.txt` with links to the source code of all of it at the versions shipped, which every release also carries; see [backend/THIRD-PARTY.md](backend/THIRD-PARTY.md).
- **Emulators.** `cd-init` registers the QEMU emulators with the kernel at every start and takes them back when the engine stops, so `docker run --platform linux/arm64` and multi-platform builds keep working after an update or a reset of the system disk, even while other WSL distributions keep WSL running.
- **Two disks.** The ext4 system disk (`%LOCALAPPDATA%\dev.qxsch.containerdesktop\wsl\container-desktop\ext4.vhdx`) holds only what the installer ships and is replaced on every update. Images, containers, volumes, build cache and `/etc/docker/daemon.json` live on the data disk `wsl\data.vhdx`: a dynamic VHDX labelled `cd-engine-data`, attached with `wsl --mount --vhd --bare` and mounted over `/var/lib/docker` and `/etc/docker`. New data disks use Btrfs for [volume snapshots](docs/volumes.md#btrfs-snapshots); existing ext4 disks stay ext4. If the WSL kernel lacks Btrfs, run `wsl --update`. The disk is detached whenever the engine stops, so you can back it up or swap it by copying the file. Neither disk needs administrator rights.
- **Disk space.** The data disk starts with a limit of 32 GiB; the file on Windows grows only as data is written, up to that limit. The Resources page shows how full it is and offers "Increase limit…" at any time (64, 128 or 256 GiB, or any size up to 64 TiB). Raising the limit restarts a running engine for a few seconds and grows the file system on the next start; limits can only grow. The running engine checks disk space every two minutes, even when live statistics are paused in the tray. When the data disk is at least 90% full or has less than 5 GiB left, or the Windows drive that holds it has less than 10 GiB free, Container Desktop shows a warning on every page and sends a Windows notification. The build cache is capped at 20 GB (BuildKit garbage collection in a new data disk's `daemon.json`).
- **Engine socket.** A relay in the app serves `\\.\pipe\docker_engine` on Windows and forwards it to dockerd over a Hyper-V socket. On the way it rewrites Windows bind paths: `C:\x`, `c:/x`, `\\?\C:\x`, and `\\wsl$\container-desktop\x` or `\\wsl.localhost\...` become the Linux paths the engine can see (`/mnt/c/x`, `/x`), in `-v` binds and in `--mount`.
- **CLI.** The installer puts `docker.exe` (with the Windows credential helper) in `<install>\bin` and adds that folder to the system `PATH`, so every new console finds it. Compose and buildx are in `<install>\bin\cli-plugins`, which the app registers in `cliPluginsExtraDirs` of `~\.docker\config.json`. On the first start the app also creates the Docker context `container-desktop` and makes it current; a later `docker context use` of yours is kept.
- **Networking.** Published ports reach Windows `localhost` through WSL. `host.docker.internal` resolves to the Windows host's address on the WSL network (NAT mode), so containers reach Windows services that listen on all interfaces; services that listen on `127.0.0.1` only are not reachable that way.

## Requirements

- UI-only edition: Windows 11 with an external Docker-compatible engine, for example Docker Desktop or [Rancher Desktop](https://rancherdesktop.io/) 1.25 or newer set to **dockerd (moby)**. Rancher Desktop's own Kubernetes can stay disabled; the app brings its own opt-in cluster.
- Full edition: Windows 10 2004 (build 19041) or newer with hardware virtualization enabled. The full MSI enables Virtual Machine Platform for WSL 2 and, on x64 only, Windows Hypervisor Platform for `cdsbx` as needed. It installs modern WSL machine-wide if missing. The Windows 10 inbox WSL alone lacks `wsl --mount`, which the data disk needs.
- To build: Rust stable with the WebAssembly target: `rustup target add wasm32-unknown-unknown`
- `cargo install tauri-cli trunk`

Rancher Desktop does not need to be on `PATH` for the app itself: the backend looks for the `docker` CLI on `PATH` first and then in the Rancher Desktop and Docker Desktop install locations.

For unattended deployment, run the full MSI elevated (for example, as SYSTEM with `msiexec /i <full.msi> /qn /norestart`). Handle exit code `3010` by restarting Windows before first use. If the WSL service is absent, setup downloads Microsoft's matching x64 or ARM64 WSL MSI from [Microsoft's GitHub releases](https://github.com/microsoft/WSL/releases) and verifies its SHA-256 against `backend\versions.json`. For offline deployment, preinstall the WSL MSI. These steps are optional: if setup cannot turn on the Windows features or install WSL, it still installs the app and writes the reason to `cd-wsl-*.log` in the installer's temporary directory (`C:\Windows\SystemTemp` or `C:\Windows\Temp` for a per-machine install). The app then offers **Install WSL** on the Resources page. The app registers its own distribution on first launch as the signed-in user, without changing the default distribution. Uninstalling Container Desktop leaves WSL and the enabled Windows features in place.

## macOS

The same app, built for macOS 13 or newer on Apple silicon and Intel Macs. Everything in [What it does](#what-it-does) works the same, except that the Sandboxes pages need Apple silicon and macOS 14; the other differences are where the engine runs and how the app is installed and updated.

| | UI edition | Full edition |
| --- | --- | --- |
| Disk image | `ContainerDesktop-<version>-macos-<arm64\|x64>-ui.dmg` (about 4 MB) | `ContainerDesktop-<version>-macos-<arm64\|x64>-full.dmg` (about 135 MB) |
| Engine | One you run yourself: Docker Desktop, Rancher Desktop with dockerd (moby), Colima, OrbStack | Built in: Docker Engine in a Lima VM (Apple Virtualization framework) |
| `docker` CLI, Compose, buildx | From your engine | Included, linked into `~/.container-desktop/bin` |
| Memory and CPU limits | Rancher Desktop's, through `rdctl`; other engines keep theirs in their own settings | The VM's, on the Resources page |
| `cdsbx` and the Sandboxes pages | A separate download of the CLI for Apple silicon: [cdsbx for macOS](macos/cdsbx/README.md) | Included on Apple silicon ([how it works](macos/cdsbx/README.md#how-the-microvms-work)), linked into `~/.container-desktop/bin` |

Download the disk image from the [releases](https://github.com/qxsch/ContainerDesktop/releases) and drag the app to Applications.

Or install it with [Homebrew](https://brew.sh). Use the full names; Homebrew asks you to trust the tap for the short ones:

```sh
brew install --cask qxsch/tap/container-desktop-ui     # UI edition
brew install --cask qxsch/tap/container-desktop-full   # full edition
brew install qxsch/tap/cdsbx                           # cdsbx, Apple silicon, macOS 14 or newer
```

The UI edition used to be called `qxsch/tap/container-desktop`. If you installed it under that name, run `brew trust --cask qxsch/tap/container-desktop-ui` once, so that Homebrew can update it.

The app updates itself either way; Homebrew will only install it. A release built with the Apple secrets (see [CI and releases](#ci-and-releases)) is signed with a Developer ID and notarized, so it opens without a warning. Without them the app is signed ad hoc and Gatekeeper refuses it the first time: open System Settings > Privacy & Security and click Open Anyway, or run `xattr -dr com.apple.quarantine "/Applications/Container Desktop.app"`. macOS no longer offers right-click > Open for this.

**The full edition's engine.** On the first start the app creates a Lima VM from a pinned Debian 13 cloud image, which it downloads once (about 340 MB) and checks against the SHA-512 in its manifest; a build made with `--bundle-image` carries the image and needs no download. The guest script `backend/macos/cd-provision` installs Docker's static Linux engine from the app at every boot of the VM and starts it. It takes about a minute the first time and a few seconds afterwards. Everything lives in `~/.container-desktop`:

- **Two disks.** The VM (`lima/container-desktop`) holds only the system and is replaced whole when an update brings a newer one, or on a system only reset. Images, containers, volumes, the build cache and `/etc/docker/daemon.json` are on the data disk `lima/_disks/cd-data/datadisk`, a sparse disk that takes only the space it uses; its limit starts at 32 GiB and can be raised on the Resources page, like on Windows. New data disks use Btrfs for [volume snapshots](docs/volumes.md#btrfs-snapshots); existing ext4 disks are not converted. A full reset deletes both.
- **Engine socket and CLI.** The app relays `~/.container-desktop/docker.sock` to Lima's forwarded engine socket, applying optional network defaults to new containers. On the first start the app creates the Docker context `container-desktop` and makes it current, registers the bundled Compose and buildx in `cliPluginsExtraDirs`, and links `docker` and `docker-credential-osxkeychain` into `~/.container-desktop/bin` (and into `/usr/local/bin` when that folder is writable and has no `docker` yet). Add `~/.container-desktop/bin` to your `PATH` when no other `docker` is on it.
- **Folders.** Your home folder, `/Volumes` and the temporary folders under `/var/folders` are shared with the VM at the same paths (virtiofs), so `-v ~/project:/src`, Compose bind mounts, dev containers and Testcontainers work as with Docker Desktop.
- **Networking.** Published ports reach `localhost` on the Mac, and `host.docker.internal` reaches the Mac.
- **Other processors.** With Rosetta installed (`softwareupdate --install-rosetta`), `linux/amd64` containers and builds run on Apple silicon. QEMU, which the VM installs once in the background, adds `arm`, `arm64` (on Intel Macs), `riscv64`, `ppc64le` and `s390x`.
- **Limits.** Memory and CPUs of the VM are set on the Resources page; "Automatic" is half the CPUs and a quarter of the memory (2 to 8 GiB). Quitting the app stops the VM, and with it the containers.

**Notifications** about updates and low disk space need your permission; macOS asks for it the first time there is one. Change it later in System Settings > Notifications > Container Desktop. The update notification has an **Update now** button, and a click on it opens what's new.

**Updates** work as on Windows, with the disk image of the Mac's processor and edition: the app downloads it to its cache folder, checks its size and SHA-256 against the release, quits, and a helper copies the new app over the installed one and starts it again. When the app's folder is not writable without an administrator, the disk image opens in the Finder instead so you can drag the app to Applications.

**Build it.** The UI edition needs only `cargo tauri build`, which makes `target/release/bundle/dmg/*.dmg` (Tauri picks up `src-tauri/tauri.macos.conf.json` on a Mac). The full edition needs its tools in `backend/dist-macos` first:

```sh
scripts/fetch-macos-tools.sh                 # Lima, docker CLI, Compose, buildx, the Linux engine, notices (checksums verified)
scripts/fetch-macos-tools.sh --bundle-image  # the same, with the VM's system image in the app (about 340 MB more)
cargo tauri build --config src-tauri/tauri.macos.full.conf.json
```

That build has no Sandboxes pages. On Apple silicon, build the full edition with them through `macos/cdsbx/scripts/build.sh -Licenses` and then `macos/release/build-full.sh`, which puts the macOS version of `cdsbx` in a copy of the workspace.

For a development build of the full edition without bundling, set `CD_BACKEND_DIR=backend/dist-macos/backend`, `CD_LIMA_DIR=backend/dist-macos/lima` and `CD_CLI_DIR=backend/dist-macos/bin` before `cargo tauri dev`; `CD_HOME` moves `~/.container-desktop` elsewhere. `cargo run -p cd-engine --example backendprobe -- start` drives the same backend without the UI.

## Standalone microVM CLI (experimental)

[cdsbx.exe](docs/cdsbx.md) runs a separate Linux kernel per sandbox on Windows Hypervisor Platform. It supports disposable or persistent guests, fast restores, pause/resume, explicit filesystem sharing, [host-enforced firewall policies](docs/cdsbx-firewall.md) and an optional private 8 GiB Docker guest. Networking is off by default. [Write the YAML in one line per rule](docs/cdsbx-yaml.md) and check it with `cdsbx validate`, or edit it visually in the desktop. [Build your own YAML profiles](docs/cdsbx-profiles.md) on top of any installed profile, including Docker. No agent software or vendor allowlists are preinstalled. It is experimental: commands, options and on-disk state may change between releases.

`cdsbx.exe` comes bundled with the Windows x64 full edition only. That MSI installs it in `<install>\bin`, on the system `PATH`, with its runtime in `<install>\bin\cdsbx-runtime`; neither the UI-only MSI nor the Windows ARM64 MSI includes it. It uses the `HypervisorPlatform` feature enabled by the x64 full installer, not WSL or the app at run time. The desktop embeds the same Rust library for sandbox and verification jobs instead of forking the CLI.

## Run it

```powershell
cargo tauri dev
```

This starts `trunk serve` for the frontend (port 1420), builds the Rust backend and opens the window. Changes to the UI crate and the stylesheets reload automatically.

### Demo mode

```powershell
cd ui
trunk serve
```

Open http://127.0.0.1:1420 in a browser. Without the Tauri bridge the UI uses the mock backend in `ui/src/demo.rs`, with separate inventories for two engine contexts. A "Demo data" badge in the status bar tells you it is mock data. Use `?edition=full` for the built-in engine and Sandboxes demo or `?edition=full&disk=full` to try the disk warning. The demo has a `distroless-api` container and two simulated GPUs; try `?gpu=none`, `?gpu=noruntime` or `?gpu=nodevice` for compatibility failures. Registry, archive and cluster operations in a browser are simulations; never enter real credentials in the demo.

### Installer

```powershell
cargo tauri build
```

On x64 this produces the UI-only MSI under `target\release\bundle\msi`. The x64 full edition needs the backend in `backend\dist` first (a Docker engine with buildx on the build machine, any edition of this app will do, and for cdsbx the WSL distribution `Ubuntu` with the build tools listed in [docs/cdsbx.md](docs/cdsbx.md)):

```powershell
pwsh -File backend\build-rootfs.ps1          # backend\dist\backend: system disk and manifest
pwsh -File scripts\fetch-cli-tools.ps1       # backend\dist\bin: docker.exe, Compose, buildx, credential helper (checksums verified)
pwsh -File scripts\cdsbx\build.ps1 -Runtime backend\dist\bin\cdsbx-runtime -Licenses backend\dist\licenses   # experimental cdsbx runtime and its notices
pwsh -File scripts\cdsbx\stage.ps1           # backend\dist\bin\cdsbx.exe, and the runtime's source links in licenses\sources.txt
cargo tauri build --config src-tauri\tauri.full.conf.json
```

For **Windows ARM64**, install the MSVC ARM64 build tools. Use a clean `backend\dist` and a builder that can run `linux/arm64` for the full edition. Build either installer under `target\aarch64-pc-windows-msvc\release\bundle\msi`:

```powershell
rustup target add aarch64-pc-windows-msvc
cargo tauri build --target aarch64-pc-windows-msvc   # UI only

pwsh -File backend\build-rootfs.ps1 -Arch arm64
pwsh -File scripts\fetch-cli-tools.ps1 -Arch arm64
cargo tauri build --target aarch64-pc-windows-msvc --config src-tauri\tauri.full.conf.json --config src-tauri\tauri.full.arm64.conf.json
```

All MSIs install per machine with the usual wizard, and:

- close a running Container Desktop before they copy files, and offer to launch the app when they finish;
- upgrade an older version in place (the upgrade code stays the same) and refuse to downgrade;
- add Start menu and desktop shortcuts, and register in Apps and Features.

The full MSI also installs the backend and the CLIs next to the app (`docker` and, on x64, the experimental `cdsbx`), adds `<install>\bin` to the system `PATH` (removed again on uninstall) and refuses Windows builds older than 19041. For a development build of the full edition without installing, set `CD_BACKEND_DIR` to `backend\dist\backend` and `CD_CLI_DIR` to `backend\dist\bin` before `cargo tauri dev`. Uninstalling leaves the WSL distribution and the data disk in `%LOCALAPPDATA%\dev.qxsch.containerdesktop\wsl`; a full reset on the Resources page removes them first. It also leaves cdsbx's sandboxes and templates in `%LOCALAPPDATA%\cdsbx`; run `cdsbx reset` before uninstalling to stop all microVMs and delete every sandbox disk, Docker image and volume, profile template, snapshot and pool slot. The command prompts for `RESET`; `cdsbx reset --yes` is for explicitly approved scripts. It keeps the installed executable and runtime for the uninstaller to remove.

The UI-only edition does not bundle an engine or cdsbx. The wizard artwork is generated by `src-tauri\installer\make-art.ps1` (Windows PowerShell 5.1), and the extra WiX parts and texts live in `src-tauri\installer` (`full.wxs` and `en-US.full.wxl` for the full edition). The MSIs are not code-signed, so Windows SmartScreen may warn on first run.

### Updates

**Managed deployments:** Pass `DISABLEAUTOUPDATECHECK=1` to either the UI-only or full MSI to start the app with automatic update checks off for all users. For example, from an elevated prompt:

```powershell
msiexec.exe /i "ContainerDesktop-1.0.0-x64-full.msi" /qn /norestart DISABLEAUTOUPDATECHECK=1
```

Use the filename of the MSI you downloaded. Include the switch on each upgrade to keep checks off. Omitting it or setting it to `0` makes automatic checks start enabled. In **Settings**, **Disable update check** and **Enable update check** change only the current session. Quitting and reopening the app restores the installer default; closing to the tray does not. **Check for updates** always works and does not turn automatic checks back on.

By default, the app checks only the [release GitHub marks as Latest](https://github.com/qxsch/ContainerDesktop/releases/latest) a few seconds after startup, then every 22 hours plus a random delay of up to two hours (time asleep counts). It never offers drafts, releases marked as pre-releases, or tags that are not stable `MAJOR.MINOR` or `MAJOR.MINOR.PATCH` versions. If Latest is ineligible or lacks the matching MSI and checksum, the app offers nothing rather than searching older releases. If GitHub can't be reached, the check fails silently: the app keeps what it last knew and asks again at the next scheduled time.

Stable and pre-release builds both get an offer only when Latest has a `vMAJOR.MINOR` or `vMAJOR.MINOR.PATCH` tag and is strictly newer. Versions are compared component by component: `v0.80` means `0.80.0`, which is newer than `0.8.0`. If you publish `v0.81.0` as a pre-release and later promote that same tag, testers already running `0.81.0` won't be prompted to reinstall it, while users on older versions will be offered the update. Testers on newer builds only get an update when a stable Latest has a higher version.

When there is a newer version, the window shows a banner whose What's new button opens the release notes, the tray menu gets an "Update to version X…" entry, and Windows shows a notification with Update now and What's new buttons. The notification uses the Start menu shortcut that the MSI creates for the app's name and icon, and a new one replaces the last. "Check for updates" in Settings restarts the schedule if automatic checks are enabled; when it finds a newer version it shows the banner and the notification the same way.

Nothing is installed until you choose Update now. Each edition updates only to the matching processor and edition (`-x64-ui.msi`, `-x64-full.msi`, `-arm64-ui.msi` or `-arm64-full.msi`). The app downloads the MSI to `%LOCALAPPDATA%\dev.qxsch.containerdesktop\updates`, checks its size and SHA-256 against the release, and closes while Windows Installer runs with a progress bar after the UAC prompt. A hidden helper waits for the installer, deletes the downloaded MSI and starts the app again, which then reports the result. In the full edition, the first start after an update replaces the system disk and keeps the data disk, so images, containers and volumes stay. Versions up to 0.5.1 have no updater, and 0.6.0 and 0.7.0 look for the installer names used before 0.8.0, so they are not offered 0.8.0 or later; install a newer MSI over them once.

## CI and releases

Releases are built by two independent workflows, one per system. Each attaches its own files, and either can be started or repeated alone. **To release**, raise the version on `main` (below), then run Actions > Prepare release with the tag, wait until both builds have attached their files to the draft, edit its notes and publish it. That way nobody sees a release without its downloads. The Windows toolchain setup is in `.github\actions\setup-windows`, the macOS one in `.github/actions/setup-macos`.

When bumping the workspace version in the repository, run `.\scripts\set-version.ps1 -Tag v1.0.0` with the intended tag, then `cargo update --workspace` and commit `Cargo.toml` and `Cargo.lock` together. CI and the Windows x64 full edition's `cdsbx` runtime build use `--locked` and cannot repair a stale lockfile.

- `ci.yml` runs on pull requests and on pushes to `main`: the tests, a WebAssembly check, both backend system disks and their notices, and the Windows ARM64 installers. It inspects the packaged executables, disk and manifest, checks that neither ARM64 edition carries the x64 sandbox runtime and that no packaged program needs the Visual C++ runtime, which Windows does not include (`scripts\check-msi-runtime.ps1`; `release-windows.yml` checks every MSI the same way). It publishes no release. The Mac tests are skipped when a change cannot affect macOS, and on `main` when the pull request passed them with exactly the same files.
- `prepare-release.yml` ("Prepare release") checks that `Cargo.toml` and `Cargo.lock` have the version, creates the tag on `main` and a draft release with generated notes, and starts the two builds for it:

  ```powershell
  gh workflow run prepare-release.yml -f tag=v1.0.0
  ```

- `release-windows.yml` ("Release Windows") and `release-macos.yml` ("Release macOS") build a release. They also start when a GitHub release is published, and stop at once when all its files are there. So a release published directly for a semantic version tag (GitHub creates the tag if it does not exist) is built too, after everyone can see it. On Windows that is the UI and full MSIs for x64 and ARM64, each with a SHA-256 checksum, and the full editions' source links (`ContainerDesktop-1.0.0-sources.txt` for x64 and `ContainerDesktop-1.0.0-arm64-sources.txt` for ARM64); on macOS, the disk images and cdsbx (see below):

  ```powershell
  gh release create v1.0.0 --generate-notes
  ```

  Pushing a tag on its own does nothing. `scripts\set-version.ps1` accepts only stable `vMAJOR.MINOR` or `vMAJOR.MINOR.PATCH` tags and fills in a missing patch with zero. To test a release before production, publish the version you'll eventually promote, such as `v1.0.0`, with GitHub's pre-release flag (`gh release create v1.0.0 --prerelease`); GitHub's pre-release flag is separate from the tag. Promoting it later keeps the same version for the app and MSI. The release script limits major and minor to 255 and patch to 65535.

  To run one of them alone, use Actions > Release Windows or Release macOS > Run workflow, or for example:

  ```powershell
  gh workflow run release-macos.yml -f tag=v1.0.0                  # a trial: files only as workflow artifacts
  gh workflow run release-macos.yml -f tag=v1.0.0 -f attach=true   # builds the release's tag again and replaces its files
  ```

  When only some jobs of a run failed, "Re-run failed jobs" on that run is quicker, because finished jobs are kept. Neither workflow touches winget or Homebrew.

  What is the same for all or rarely changes is not built repeatedly: the UI is compiled once per workflow on Linux (`build-ui.yml`), and the Linux kernels of cdsbx are kept as artifacts for 90 days and reused until their recipe or pinned version changes (`.github/actions/reuse-artifact`).

- `release-macos.yml` builds the four disk images and [cdsbx for macOS](macos/cdsbx/README.md) (`cdsbx-1.0.0-macos-arm64.tar.gz`) on two Macs, one per processor; `-f processor=arm64` or `x64` builds for one of them only. The kernels and images of cdsbx come from an arm64 Linux runner, since GitHub's macOS runners cannot run VMs. With these repository secrets it signs with a Developer ID and notarizes, through `.github/actions/apple-signing`; without them it signs ad hoc:

  | Secret | What it is |
  | --- | --- |
  | `APPLE_CERTIFICATE` | The Developer ID Application certificate with its private key, exported from Keychain Access as `.p12`, in base64 (`base64 -i cert.p12 \| pbcopy`) |
  | `APPLE_CERTIFICATE_PASSWORD` | The password chosen for that `.p12` |
  | `APPLE_API_KEY_P8` | An App Store Connect API key with the Developer role (Users and Access > Integrations): the contents of `AuthKey_XXXX.p8` |
  | `APPLE_API_KEY` | That key's ID |
  | `APPLE_API_ISSUER` | The issuer ID shown above the keys table |

  The repository variable `APPLE_SIGNING_IDENTITY` picks one identity when the certificate holds several. The full edition's bundled tools (Lima, the docker CLI, Compose, buildx) are signed by `macos/release/sign-tools.sh`, keeping their entitlements, and each disk image is notarized and stapled by `macos/release/notarize.sh`.
- `retry-macos.yml` restarts jobs that GitHub interrupted, only those and up to 12 attempts: a minute after GitHub had no free Mac or an internal error. Apple silicon Macs are the scarce ones, so from the second attempt on the Mac jobs run on Intel Macs, which build the same files. Until they succeed, a release can lack its macOS downloads. Real failures and cancelled or replaced runs are left alone.
- `homebrew.yml` updates the Homebrew tap (the repository variable `HOMEBREW_TAP`, by default `qxsch/homebrew-tap`) to the Latest release, and only when you run it by hand, after the macOS assets are attached. It writes the casks and the formula from `macos/homebrew/templates`, checks them with `brew style` and `brew audit`, and pushes them with the `HOMEBREW_TAP_DEPLOY_KEY` secret, the private half of an SSH key whose public half is a deploy key with write access on the tap. A dry run writes them as a workflow artifact. The casks pass Gatekeeper only when the disk images are notarized, and Homebrew's own cask list (`brew install --cask container-desktop`, without the tap) accepts only notarized apps.
- `pins.yml` runs `scripts\check-pins.ps1` on pull requests: it compares the WSL, Trivy, Grype and Syft releases pinned in `backend\versions.json` with their latest stable releases and warns, with the new asset and SHA-256, when a pin is behind. It never fails the check.
- `winget.yml` submits the Latest release to [winget](#install-with-winget), and only when you run it by hand (Actions, winget, Run workflow, or `gh workflow run winget.yml`). It takes the release GitHub marks as Latest, the same one the in-app updater offers, so never a draft, a pre-release or a stable release published with `--latest=false`. It requires both x64 editions and includes each ARM64 edition present, so older x64-only releases still work. It checks each MSI against its `.sha256` file, the digest GitHub recorded for the asset and the tag's version. `scripts\winget\manifests.ps1` then writes the manifests of `qxsch.ContainerDesktop` and `qxsch.ContainerDesktop.UI` and validates them against winget's manifest schema, and `scripts\winget\submit.ps1` opens a pull request in [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) for each with a pinned `wingetcreate`. It skips any version winget-pkgs already has, has an open pull request for or has a newer version than, so a second run submits nothing twice. The winget-pkgs moderators review each pull request, a package's first one more closely. Select `dry_run` to check everything and upload the manifests as an artifact without submitting. Set `package` to one edition to submit only that one, for example `gh workflow run winget.yml -f package=qxsch.ContainerDesktop`.

  Both default-locale manifests must link to the [product privacy policy](PRIVACY.md) on `main`, not to a release tag. The generator checks this in addition to the schema.

  The pull requests come from the account of the classic personal access token in the `WINGET_TOKEN` repository secret, which needs only the `public_repo` scope (wingetcreate does not support fine-grained tokens). The Microsoft Open Source enterprise, which owns winget-pkgs, rejects classic tokens of its members that live longer than 8 days, so a member creates a 7-day token at https://github.com/settings/tokens/new?scopes=public_repo right before running the workflow and stores it with `gh secret set WINGET_TOKEN --repo qxsch/ContainerDesktop`; an expired or rejected token fails the run with that reason before anything is submitted. To submit by hand instead, download the run's `winget-manifests-<version>` artifact, set `WINGET_CREATE_GITHUB_TOKEN` and run `pwsh -File scripts\winget\submit.ps1 -Manifests <folder>`.

## Verify the engine

`scripts\verify-engine.ps1` checks that the engine behind the UI is a drop-in for Docker Desktop: CLI, buildx, Compose, port publishing, `host.docker.internal`, Windows bind mounts in both directions, an image build, a Compose project, multi-platform support, the VS Code Dev Containers extension and `docker` on `PATH`. It works with both editions and removes everything it creates.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-engine.ps1
```

## Moving over from Docker Desktop

- Rancher Desktop with moby exposes the same Docker Engine API, and ships `docker`, `docker compose` and `docker buildx`. Your `compose.yaml` files and Dockerfiles do not change.
- Docker Desktop leaves a `desktop-linux` context and builder behind. Remove them once you have uninstalled it: `docker context rm desktop-linux`. Until then, the Builds page shows the builder as unreachable.
- `~\.docker\config.json` should keep `"credsStore": "wincred"`. If an old Docker Desktop entry (`desktop`) is still configured, pulls fail with a missing credential helper.
- Rancher Desktop's default builder reports `linux/amd64` only. For multi-platform images, register QEMU once and create a dedicated builder (the Builds page has copy-ready commands):

  ```powershell
  docker run --privileged --rm tonistiigi/binfmt --install all
  docker buildx create --name multiarch --driver docker-container --use
  docker buildx build --platform linux/amd64,linux/arm64 -t myimage .
  ```

- VS Code dev containers use the `docker` CLI on your `PATH`, so the Dev Containers extension works unchanged. Dev containers show up in the container list with a "dev container" badge.

## Local images

Use **Images > Local > Pull image** for a name, tag or digest. **Load TAR** imports Docker image archives, including gzip, xz, bzip2 and zstd where supported by the engine. Loading can reassign existing tags. The row menu can pull again, retag, save all the image's tags to a TAR, load the image into Kubernetes or pin it. Select several images to save one archive or change their pins together. Pull, save and load jobs stay visible across pages and can be cancelled; cancellation does not undo changes the engine has already applied. A pull that moves a tag to a different image keeps the older one for 7 days, and the app's prunes leave it alone; **Images > Updates** rolls the tag back to it. See [Image updates, signatures and rollback](docs/image-updates.md).

Pins follow the immutable image ID on that engine endpoint, not a tag that may move. They protect against the app's dangling and unused image prunes, not an explicit deletion or a prune outside the app. With pins, the app removes eligible images individually and estimates reclaimed bytes.

Select two images and choose **Compare** to see changes from the first to the second in table order. The drawer also offers a second-image picker. Compare layers, saved package and vulnerability reports, or a UTF-8 text file line by line (up to 1 MiB and 2,000 lines per side). **Files** links a path to its history across layers. **Layers** shows how much uncompressed file content remains visible and how much was replaced or deleted; the difference is not disk space a prune can reclaim.

The **Overview** publishing checks are advisory, not a certification. Optional `dive` and `dredge` executables on `PATH` provide another view of efficiency and file changes. Dive reads the exported image archive; Dredge uses local image IDs on the selected engine. See [Registries and publishing](docs/registries.md) to inspect remote images or push a local one.

## Creating containers and volumes

The Containers page has a **New container** button (it is also in the empty state). The Images page has a **Run** action on every tagged image that opens the same dialog with the image filled in, and the Volumes page has **New volume**.

- The image field suggests the images on this machine and says whether the image is already here or has to be pulled first. A missing image is pulled before the container is created, with a progress bar for bytes and layers. If you close the dialog meanwhile, the container is still created when the pull is done.
- Ports, volumes and folders, and environment variables are rows you add. Leave the host port empty for a random one; a host address such as `127.0.0.1` keeps the port to this machine.
- A **Folder** mount takes a Windows path such as `C:\Users\you\project` and mounts it through `/mnt/c/...`, the view of the disk that the Rancher Desktop engine has. A **Volume** mount picks an existing volume, or creates one on the spot with "+ New volume…".
- "More options" holds the entrypoint, working directory, user, memory and CPU limits, labels, GPU access and "Pull the newest image first". The command is split like a shell does, so `sh -c 'echo hello'` works.
- "Keep a terminal open" is `docker run -it`, and "Remove it when it stops" is `--rm` (it cannot be combined with a restart policy).
- When the container is created but cannot start (for example because the host port is taken), it is removed again, so the next try can use the same name. Untick "Start it right after creating it" to only create it.

Open **More actions** on a container or use its **Config** tab. Rename, restart policy and nonzero CPU or memory limits can be applied in place. **Edit configuration** shows which changes require a replacement, including clearing a limit. Compose services are edited through Compose; the app blocks recreation when it cannot safely reproduce advanced settings such as multiple networks, custom endpoints or inherited mounts.

**Recreate** stages a new container from the image, not the original writable layer. For a running container the original is stopped during the switch and removed after startup checks. If startup fails, the app attempts to restore the original. A stopped original stays as a renamed backup with automatic restart disabled. Volumes are not deleted, but writes to shared mounts are not rolled back. **Duplicate** resets published host ports to random and defaults to stopped when sharing writable mounts.

Use **Commit as image** with a new tag before recreating if you need to keep writable files and configuration. Docker briefly pauses a running container during commit. **Export filesystem** saves a flattened TAR to Downloads without overwriting an existing file. Neither action backs up mounted volumes. Both may include sensitive files; an exported filesystem is not an image archive for **Load TAR**.

The New volume dialog takes an optional name (the engine picks one when it is empty), a driver, driver options and labels. Open a volume to browse its files, create save points, back it up or set a schedule. **Volumes > Save points** and **Volumes > Backups** can recover data even after the source volume is deleted. See [Volume recovery](docs/volumes.md) for restore modes and how to handle running applications.

### Debug shells and GPUs

Open **Terminal** on a running Linux container. If the container has no shell, the terminal offers debug setup automatically. You can also choose **Debug** next to **New session** and switch back with **Normal shell**. **Open debug shell** starts a temporary helper (`busybox:latest` by default, or a trusted image with `sh` and `sleep`) and pulls it first if necessary. The helper shares the target's process namespace and normally its network. It does not join the host network. Privileged containers and containers using a shared or host PID namespace are not supported. The helper runs as root with `SYS_PTRACE`; it can affect the target and its mounts, including shared host folders. Closing the shell removes the helper, not changes you made.

**Overview** checks the connected Linux engine for NVIDIA support. The engine needs a compatible GPU, driver and NVIDIA Container Toolkit or CDI configuration; none of these are installed by the app. Support is not guaranteed on the built-in Alpine engine. If a runtime is detected, or you choose **Check for a GPU**, the app tests `nvidia-smi` in a temporary BusyBox container. **More options > GPU** defaults to none. Select all devices, a count or specific GPUs. Changes require recreation; custom device configurations are retained rather than overwritten.

On a Mac, **Overview** shows the Mac's own GPU instead when the engine runs on the same Mac: its load and the memory in use, for all apps together. macOS reports no temperature or power without administrator rights. Linux containers cannot use Apple's GPU, because macOS gives virtual machines no access to it; run AI models on the Mac itself and call them from containers through `host.docker.internal`. A remote engine with an NVIDIA GPU works as described above.

GPU utilization and memory are **whole-device readings**, including other applications such as those running on the Windows host under WSL 2. **Given to** lists up to four running containers per GPU, not a ranking by usage. A hidden helper samples every two seconds while a GPU view is active. A container's **Stats** tab only shows a device chart for an unambiguous, exclusive container assignment; shared devices are explained rather than counted more than once.

## Azure site-to-site networks (experimental)

Azure site-to-site support is experimental: its behavior and requirements may change between releases.

A Docker network can be joined to an Azure virtual network over a site-to-site VPN, so containers reach private Azure resources (private endpoints, VMs, databases) at their private addresses. It is opt-in per network: tick **Azure** when you create a network, or use the Azure column on the Networks page. Nothing runs until you connect a network.

Need a gateway first? Follow the [Azure VPN Gateway setup guide](docs/azure-vpn-gateway.md) for stable public IPs or the [WireGuard relay setup guide](docs/azure-wireguard-relay.md) for changing public IPs.

- **Sign-in.** Use [Az PowerShell](https://learn.microsoft.com/powershell/azure/install-azure-powershell) and `Connect-AzAccount`. Discovery uses `Az.Accounts` and ARM. Azure-assisted WireGuard enrollment also uses `Az.Compute` in the selected context.
- **VPN Gateway** joins an existing route-based gateway using IKEv2. It creates this machine's local network gateway and connection in Azure. The last disconnect offers to remove both. Use a stable public egress IP for this mode.
- **WireGuard** is for changing public IPs and corporate NAT pools. Choose a tagged Azure VM with an assigned public IPv4 address. The app registers the local peer's public key and Docker subnet, not a Linux login. It does not create a VM. See [provisioning and operating the relay](scripts/wireguard/README.md).
- **One gateway per Azure VNet.** `cd-s2s-<vnet>` runs the tunnel and one DNS listener per configured Docker bridge in the engine's host network namespace with `NET_ADMIN` and `/dev/net/tun`. The image is built on first use. Keys and configuration are root-only files in the gateway's Docker volume, not environment variables. Anyone with Docker administration rights can access that volume. Start or stop all gateways from **Containers → Networking** or the tray. Stopping the container stops both the tunnel and its DNS listeners; it does not change Azure.
- **DNS.** WireGuard defaults to the relay's private address. Replace it with an Azure DNS Private Resolver inbound address or other DNS servers reachable through the tunnel. Set one address per line. The gateway forwards UDP and TCP queries from a stable Docker bridge address, so changing upstreams does not require recreating clients. Docker's embedded resolver still handles service names. New containers created by the app and unambiguous single-network requests through the full edition's proxy default to this address. Explicit DNS wins. For other engines, direct sockets and existing workloads, use the displayed Docker, Compose or devcontainer settings at creation time. Existing containers with different DNS need one redeploy. Removing the listener requires migrating its clients first.

**Routing is bidirectional.** Only connect trusted Docker bridges and Azure networks: services listening on container IPs can be reached from the approved Azure prefixes even without publishing host ports. Use Azure network security groups and workload firewalls to restrict access. Local and remote IPv4 ranges must not overlap. The WireGuard relay must have a return route from each participating Azure workload subnet.

### Behind a corporate NAT

**WireGuard** initiates outbound UDP to the relay on port 51820, keeps the mapping alive every 25 seconds and learns the authenticated peer's new endpoint. No inbound port forwarding is needed on the desktop. This is a separate transport, not a mode of Microsoft's VPN Gateway.

**VPN Gateway** answers IKE only from the registered public address. When a NAT selects a different address for every connection, the following retries are best effort:

- After about 8 seconds without any answer the tunnel starts over from a new local port, which is a new connection for the NAT, up to three times (four attempts in total). The Networks page keeps showing the attempt. After the last one it stops with "gave up" and the tunnel container keeps running.
- With a pool of 8 addresses and one of them registered, each attempt has a 1 in 8 chance, so four attempts connect about 41% of the time. **Try again** starts another round of attempts, and **Detect** shows the address Azure sees right now. A machine with a fixed public address connects on the first attempt.
- Azure answering without accepting the tunnel (a wrong pre-shared key, or address ranges that differ from Azure's) is not retried. Use **Tunnel logs** to diagnose it.
- A tunnel that was up and drops gets 188 seconds of patience on its last connection before the NAT is asked for another address, because an outage is not a rejection.


## Managed identities

Assign an Entra ID service principal to a running container on the **Identities** page, and the container gets tokens from `http://169.254.169.254/metadata/identity/oauth2/token`, as on an Azure VM. The client secret stays on your computer and is renewed automatically. See [Managed identities for containers](docs/managed-identities.md) for setup and limitations.

## Kubernetes

Kubernetes is off until you enable it on the Kubernetes page. It runs as one k3s container (`cd-k3s`) with one data volume (`cd-k3s-data`), publishes the API on `127.0.0.1:6443`, ingress on `8880`/`8443` and NodePorts `30000-30009`, and writes its kubeconfig to `~\.kube\container-desktop.yaml`. Merging it into `~\.kube\config` is optional; the first merge keeps a backup as `config.cd-backup`. "Remove completely" deletes the container, the volume and the kubeconfig entries, and optionally the k3s images.

**Resources** discovers listable API kinds, including custom resources, on that cluster. Choose an object for **Describe**, UID-specific **Events** or **Edit YAML**. Secrets show metadata only. Preview an edit with a server dry run, then replace the same object at the same resource version. Reopen it if it changed. Use **Apply YAML** for new resources or multiple documents. Both editors check every document against the Kubernetes 1.34 schema of its `kind`, suggest keys and values, and mark the lines that are wrong, such as a selector that none of the labels of the pod template match. **Metrics** needs the Kubernetes Metrics API and groups pod CPU and memory usage by workload.

Pod terminals use the cluster's own `kubectl` and require `/bin/sh` in the selected container. Forwarding TCP ports from pods and services requires `kubectl` on the desktop's `PATH`. Forwards listen only on `127.0.0.1` and stop on cluster stop, removal or upgrade, engine switch or disconnect, or app exit.

**Helm** uses `helm` on the desktop's `PATH`. Add public HTTPS chart repositories, refresh their indexes, search charts and install or upgrade with values. Open release history to roll back or uninstall. The app stores its own repository configuration and indexes under `~/.kube/container-desktop-helm`. Host tools use the app's verified kubeconfig and `container-desktop` context, not your current CLI context. Only use trusted charts and review values before submitting them; Helm stores release values in the cluster.

### Versions and upgrades

- The version list comes from the [k3s release channel feed](https://update.k3s.io/v1-release/channels), the same feed k3s uses for its own upgrades. It offers the newest release of the three most recent minor versions and recommends the `stable` channel, so new k3s releases show up without an app update.
- The list is cached for a day in the app cache folder (`%LOCALAPPDATA%\dev.qxsch.containerdesktop\k3s-releases.json`); "Check now" asks the feed again. When the feed cannot be reached, the page uses the last download, or the list built into the app, and says so.
- The request uses the Windows certificate store and the proxy from `HTTPS_PROXY` or the Windows internet settings. Proxy auto-config (PAC) scripts are not evaluated; in that case the cached or built-in list is used.
- When a newer version exists, the page offers an upgrade: the newest patch of the cluster's minor version and the newest release of the next minor version. Kubernetes supports upgrading one minor version at a time and no downgrades, and the app enforces both.
- An upgrade replaces the container on the same data volume, so workloads, volumes, certificates and kubeconfigs are kept. It waits until the node reports the new version. If the new version does not come up, the previous container is restored.

The Kubernetes page requests the release feed directly. Image pulls, including the k3s image, go through the container engine and its proxy settings. Other features such as update checks, tool downloads and registry browsing use their own connections.

## Resources and the engine

- The Resources page edits the `[wsl2]` section of `%USERPROFILE%\.wslconfig` (memory, processors, swap, `autoMemoryReclaim`, `sparseVhd`) and keeps comments and settings it does not know. The first save keeps a backup as `.wslconfig.cd-backup`. Changes apply after WSL restarts; "Save and restart engine" stops the engine, runs `wsl --shutdown` and starts it again.
- Rancher Desktop is started and stopped with its own `rdctl`. Stopping it stops every container.
- On macOS the page sets the memory and CPUs of the full edition's VM (they apply when it starts next, or right away with "Save and restart engine"), or Rancher Desktop's through `rdctl set`, which restarts its VM. Engines such as Docker Desktop, Colima or OrbStack keep their limits in their own settings.
- The full edition starts its backend with the app and shows its state, disks and versions on the Resources page. Reset asks which kind: **System only reset** replaces the system disk and starts the engine again, keeping images, containers, volumes and `daemon.json` (the fix for a broken system); **Full reset** also deletes the data disk, and with it everything the engine stored.

## Repository layout

```
crates/models    shared serde types
crates/cdsbx     the experimental cdsbx microVM CLI and the library behind it (full edition only);
                 cdsbx-protocol is its host-guest protocol, cdsbx-init its Linux guest agent
crates/cdsbx-spec the sandbox YAML as data: rule shorthand, canonical network form, schema and findings
                 shared by the CLI (validate, fmt, schema, init), the engine and the visual editor
crates/engine    Docker Engine API client, stats, logs, events, buildx discovery, files, exec, networks,
                 container and volume creation, Azure site-to-site tunnel, k3s cluster and release feed,
                 Rancher Desktop control, .wslconfig, the full edition's backend (backend/: WSL distro,
                 data disk, pipe relay, path rewrite, CLI setup on Windows; lima.rs on macOS)
src-tauri        Tauri 2 shell, commands, tray, updater and notifications; tauri.full.conf.json and
                 installer/full.wxs make the full edition's MSI, tauri.macos*.conf.json the disk images
backend          the full edition's engine: Dockerfile, guest scripts (rootfs/), pinned versions, build script, third-party notices and source links;
                 macos/cd-provision sets up the macOS edition's Lima VM
ui               Leptos frontend (components, pages, charts, demo backend, CSS design system)
ui/src/editor    the YAML editor (line numbers, colours, line alerts, suggestions) and what it checks: sandbox
                 recipes, Compose files and Kubernetes manifests; schemas/ holds the JSON Schemas of the
                 last two (Apache-2.0), generated by scripts/yaml-schemas.py
ui/assets/xterm  xterm.js 5.5.0 (MIT), vendored
scripts          engine verification, release version from a tag, CLI download for the full edition
                 (fetch-cli-tools.ps1 on Windows, fetch-macos-tools.sh on macOS);
                 scripts/cdsbx builds and stages cdsbx with its runtime; scripts/winget writes and
                 submits the winget manifests
macos            cdsbx for macOS (macos/cdsbx: its VMM, macOS backend and build, applied to a copy of
                 crates/cdsbx), release signing and notarization (macos/release), Homebrew templates
                 (macos/homebrew)
docs             cdsbx guide (cdsbx.md); docs/img holds the README screenshots (demo mode, light theme)
.github          CI, release (Windows, macOS), homebrew and winget workflows, shared Windows and macOS
                 toolchain setup and Apple signing (actions/apple-signing)
```

## Not built yet

- Full edition: `host.docker.internal` for Windows services that listen on `127.0.0.1` only, and in WSL's mirrored networking mode
- macOS: notarized builds

## License

Apache-2.0, see [LICENSE](LICENSE). Not affiliated with Docker, Inc. or SUSE.
