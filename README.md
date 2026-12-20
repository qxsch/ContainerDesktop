# Container Desktop

An open-source desktop UI for your local container engine, built to feel like Docker Desktop without the account prompts and without any AI assistant. It runs on top of [Rancher Desktop](https://rancherdesktop.io/) (moby/dockerd) and talks to the standard Docker Engine API, so everything that works with Docker Desktop keeps working: `docker`, `docker compose`, `docker buildx`, VS Code dev containers, Testcontainers.

The whole stack is Rust: a Tauri 2 shell, a backend crate on [bollard](https://github.com/fussybeaver/bollard), and a [Leptos](https://leptos.dev/) frontend compiled to WebAssembly.

## What it does

| Area | Features |
| --- | --- |
| Overview | Live CPU, memory, network and disk I/O for the whole engine and per container, stacked resource chart, top consumers, storage breakdown, engine activity feed |
| Containers | Compose projects grouped with bulk start, stop, restart and delete, filters, ports as clickable chips, live stats per row, and a New container dialog (ports, volumes and Windows folders, environment, network, restart policy, limits; a missing image is pulled with progress) |
| Container drawer | Overview, streaming logs (search, follow, wrap), terminal (xterm.js over `docker exec`), file browser with editing, per-container stats charts, full config, networks and mounts. The drawer is resizable. |
| Files | Browse and preview files in containers, volumes and images; edit text files in running containers and in volumes; browse an image layer by layer with added, changed and deleted files marked |
| Images, volumes | Usage, size and attachment counts, prune and remove with confirmation, Compose project labels, load an image into the Kubernetes cluster, run a container from an image in one click, create volumes |
| Networks | Create (driver, subnet, gateway, IP range, internal, attachable, IPv6, labels), inspect, connect and disconnect containers with alias and fixed IP, prune, opt-in Azure site-to-site VPN per network |
| Builds and cache | Every buildx builder with driver, BuildKit version and platforms, build cache usage and prune, multi-arch setup tips, unreachable builders flagged |
| Kubernetes | Opt-in single-node k3s cluster: enable, start, stop, upgrade, remove completely. Pods, deployments, services and nodes with logs, scale, restart, delete, apply YAML, NodePort links and kubeconfig merge |
| Resources | Start and stop Rancher Desktop, engine usage, WSL memory, CPU and swap limits (`.wslconfig`), virtual disks |
| Settings | Engine selection, theme and accent colour (the native title bar follows the theme), close to tray, pause live statistics while in the tray, compatibility signals |

The app lives in the tray: the icon shows whether the engine is running, and closing the window keeps the app running unless you turn that off in Settings. While the window is hidden in the tray the app stops sampling live statistics (turn that off in Settings if you want the tray tooltip to keep updating); they resume as soon as the window is shown again.

The container, image, volume and network tables fit the window: columns shrink towards a minimum before the table scrolls sideways, and long names are cut off with the full name on hover. Drag a column edge in the header to resize it (double-click it to fit the window again); the table then scrolls inside its box, with the header pinned. Column widths reset when you switch pages. To delete several containers, images or volumes at once, tick their boxes (Shift-click ticks a range, the header box ticks everything listed, a compose project's box ticks all its containers) and choose Delete in the bar at the bottom; one confirmation lists them all.

The UI never needs a Docker Desktop installation. It also runs against mock data (see Demo mode) so you can work on the design without an engine.

## Architecture

```mermaid
flowchart LR
    UI["ui/ (Leptos, WASM)"] -- "invoke + events" --> Shell["src-tauri/ (Tauri 2)"]
    Shell --> Engine["crates/engine (bollard)"]
    Engine -- "named pipe / WSL socket" --> RD["Rancher Desktop dockerd"]
    Engine -- "spawns" --> CLI["docker buildx ls"]
    UI --- Models["crates/models (shared wire types)"]
    Shell --- Models
    Engine --- Models
```

- `crates/models` holds the serde types shared by the backend and the UI, so the wire format is checked by the compiler on both ends.
- `crates/engine` wraps the Docker API: connection discovery, container and image operations, a stats sampler that fans out to the UI, log streaming, the engine event stream and buildx builder discovery.
- `src-tauri` exposes the engine as Tauri commands and pushes `cd://stats`, `cd://status`, `cd://engine-event`, `cd://changed`, `cd://logs`, `cd://exec` (terminal output), `cd://kube`, `cd://rd` (Rancher Desktop) and `cd://update` events. It also owns the tray icon, the updater and the Windows notifications.
- `ui` is the Leptos client-side-rendered app, built with Trunk. `ui/src/api.rs` is the only place that touches Tauri, and falls back to `ui/src/demo.rs` when it runs in a plain browser.

CPU percentages follow `docker stats` (per core, so a container can exceed 100%). Host-wide charts divide by the number of CPUs.

## Requirements

- Windows 11 with [Rancher Desktop](https://rancherdesktop.io/) 1.25 or newer, container engine set to **dockerd (moby)**. Rancher Desktop's own Kubernetes can stay disabled; the app brings its own opt-in cluster.
- Rust stable with the WebAssembly target: `rustup target add wasm32-unknown-unknown`
- `cargo install tauri-cli trunk`

Rancher Desktop does not need to be on `PATH` for the app itself: the backend looks for the `docker` CLI on `PATH` first and then in the Rancher Desktop and Docker Desktop install locations.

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

Open http://127.0.0.1:1420 in a browser. Without the Tauri bridge the UI uses the mock backend in `ui/src/demo.rs`: nine containers in two Compose projects, a dev container, images, volumes, networks, builders and live-looking metrics. A "Demo data" badge in the status bar tells you it is mock data.

### Installer

```powershell
cargo tauri build
```

Produces a Windows MSI under `target\release\bundle\msi`. It installs per machine with the usual wizard, and:

- closes a running Container Desktop before it copies files, and offers to launch the app when it finishes;
- upgrades an older version in place (the upgrade code stays the same) and refuses to downgrade;
- adds Start menu and desktop shortcuts, and registers in Apps and Features.

Rancher Desktop is a prerequisite and is not bundled. The wizard artwork is generated by `src-tauri\installer\make-art.ps1` (Windows PowerShell 5.1), and the extra WiX parts and texts live in `src-tauri\installer`. The MSI is not code-signed, so Windows SmartScreen may warn on first run.

### Updates

The app looks for a newer [release](https://github.com/qxsch/ContainerDesktop/releases) a few seconds after it starts, then every 22 hours plus a random delay of up to two hours (time asleep counts). It ignores drafts and pre-releases, and offers a release only once the release workflow has attached its MSI and checksum. If GitHub can't be reached, the check fails silently: the app keeps what it last knew and asks again at the next scheduled time.

When there is a newer version, the window shows a banner whose What's new button opens the release notes, the tray menu gets an "Update to version X…" entry, and Windows shows a notification with Update now and What's new buttons. The notification uses the Start menu shortcut that the MSI creates for the app's name and icon, and a new one replaces the last. "Check for updates" in Settings asks again at any time and restarts the schedule; when it finds a newer version it shows the banner and the notification the same way.

Nothing is installed until you choose Update now. The app downloads the MSI to `%LOCALAPPDATA%\dev.qxsch.containerdesktop\updates`, checks its size and SHA-256 against the release, and closes while Windows Installer runs with a progress bar after the UAC prompt. A hidden helper waits for the installer, deletes the downloaded MSI and starts the app again, which then reports the result. Versions up to 0.5.1 have no updater; install a newer MSI over them once.

## CI and releases

Two workflows run on Windows runners, sharing the toolchain setup in `.github\actions\setup-windows`:

- `ci.yml` runs on pull requests and on pushes to `main`: the tests and a check that the UI crate compiles for WebAssembly. It builds nothing to ship.
- `release.yml` ships a version, and only when you publish a GitHub release. Create a release for a semantic version tag (GitHub creates the tag if it does not exist) and the workflow builds the MSI and attaches it, with a SHA-256 checksum, to that release:

  ```powershell
  gh release create v1.0.0 --generate-notes
  ```

  Pushing a tag on its own does nothing. The tag sets the app version for the exe, the Settings page and the MSI, so there is no version to edit by hand. `scripts\set-version.ps1` validates the tag first: `vMAJOR.MINOR.PATCH` with an optional numeric pre-release (`v1.0.0-1`). Windows Installer limits major and minor to 255 and patch to 65535. Run the workflow manually with a version for a dry run that uploads the MSI as a workflow artifact and touches no release.

## Verify the engine

`scripts\verify-engine.ps1` checks that the engine behind the UI is a drop-in for Docker Desktop: CLI, buildx, Compose, port publishing, `host.docker.internal`, Windows bind mounts in both directions, an image build, a Compose project, multi-platform support and the VS Code Dev Containers extension. It removes everything it creates.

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

## Creating containers and volumes

The Containers page has a **New container** button (it is also in the empty state). The Images page has a **Run** action on every tagged image that opens the same dialog with the image filled in, and the Volumes page has **New volume**.

- The image field suggests the images on this machine and says whether the image is already here or has to be pulled first. A missing image is pulled before the container is created, with a progress bar for bytes and layers. If you close the dialog meanwhile, the container is still created when the pull is done.
- Ports, volumes and folders, and environment variables are rows you add. Leave the host port empty for a random one; a host address such as `127.0.0.1` keeps the port to this machine.
- A **Folder** mount takes a Windows path such as `C:\Users\you\project` and mounts it through `/mnt/c/...`, the view of the disk that the Rancher Desktop engine has. A **Volume** mount picks an existing volume, or creates one on the spot with "+ New volume…".
- "More options" holds the entrypoint, working directory, user, memory and CPU limits, labels and "Pull the newest image first". The command is split like a shell does, so `sh -c 'echo hello'` works.
- "Keep a terminal open" is `docker run -it`, and "Remove it when it stops" is `--rm` (it cannot be combined with a restart policy).
- When the container is created but cannot start (for example because the host port is taken), it is removed again, so the next try can use the same name. Untick "Start it right after creating it" to only create it.

The New volume dialog takes an optional name (the engine picks one when it is empty), a driver, driver options and labels.

## Azure site-to-site networks

A Docker network can be joined to an Azure virtual network over a site-to-site VPN, so containers reach private Azure resources (private endpoints, VMs, databases) at their private addresses. It is opt-in per network: tick **Azure** when you create a network, or use the Azure column on the Networks page. Nothing runs until you connect a network.

- **Sign-in.** Container Desktop signs in through [Az PowerShell](https://learn.microsoft.com/powershell/azure/install-azure-powershell): PowerShell 7 with the Az module (only `Az.Accounts` is used), then `Connect-AzAccount`. The app asks the module for short-lived Azure Resource Manager tokens of the context you pick, never sees credentials and leaves your default context untouched. The dialog shows the commands when something is missing.
- **Gateway.** It joins an existing route-based VPN gateway (any SKU, Basic included). Policy-based gateways are not supported, and it never creates Azure infrastructure.
- **What it creates in Azure.** Only this machine's local network gateway and one connection to the gateway you chose, both tagged `ContainerDesktop`. Disconnecting a network removes its subnet from the local network gateway; disconnecting the last one offers to delete the connection and the local network gateway as well.
- **What it runs here.** One privileged container, `cd-s2s`, in the engine's host network namespace, with one IKEv2 connection per gateway. The WSL kernel has no ESP support, so strongSwan's userspace IPsec carries the traffic through a TUN device, only for the subnets of the connected Docker networks and the Azure ranges you list. The image `container-desktop/s2s` is built on first use (it pulls `debian:trixie-slim` and installs strongSwan from the Debian mirrors), and the pre-shared keys live in the container's environment. Removing the last connection removes the container and its image.
- **DNS.** Docker has no DNS setting per network, so containers get their DNS servers when they are created, for example the inbound endpoint of an Azure DNS Private Resolver so that private endpoints resolve to private addresses. The dialog shows copy-ready snippets for `docker run --dns`, `compose.yaml` and `devcontainer.json`. Containers that already run keep their DNS until they are recreated.

### Behind a corporate NAT

Azure answers IKE only from the public address that the local network gateway holds, and a local network gateway holds exactly one address, not a range. When the network picks the public address of every new connection from a pool, only the connections that happen to leave from the registered address get an answer, so the tunnel retries on its own, but only when Azure does not answer at all:

- After about 8 seconds without any answer the tunnel starts over from a new local port, which is a new connection for the NAT, up to three times (four attempts in total). The Networks page keeps showing the attempt. After the last one it stops with "gave up" and the tunnel container keeps running.
- With a pool of 8 addresses and one of them registered, each attempt has a 1 in 8 chance, so four attempts connect about 41% of the time. **Try again** starts another round of attempts, and **Detect** shows the address Azure sees right now. A machine with a fixed public address connects on the first attempt.
- Azure answering without accepting the tunnel (a wrong pre-shared key, or address ranges that differ from Azure's) is not retried. The page says "stuck" and the logs of `cd-s2s` tell why.
- A tunnel that was up and drops gets 188 seconds of patience on its last connection before the NAT is asked for another address, because an outage is not a rejection.

### Limits

- One supervisor watches the whole tunnel. With several gateways the tunnel counts as up when any connection is up, so a gateway that never answers is not retried separately, and a restart (Try again, or changing a network) restarts every connection.

## Kubernetes

Kubernetes is off until you enable it on the Kubernetes page. It runs as one k3s container (`cd-k3s`) with one data volume (`cd-k3s-data`), publishes the API on `127.0.0.1:6443`, ingress on `8880`/`8443` and NodePorts `30000-30009`, and writes its kubeconfig to `~\.kube\container-desktop.yaml`. Merging it into `~\.kube\config` is optional; the first merge keeps a backup as `config.cd-backup`. "Remove completely" deletes the container, the volume and the kubeconfig entries, and optionally the k3s images.

### Versions and upgrades

- The version list comes from the [k3s release channel feed](https://update.k3s.io/v1-release/channels), the same feed k3s uses for its own upgrades. It offers the newest release of the three most recent minor versions and recommends the `stable` channel, so new k3s releases show up without an app update.
- The list is cached for a day in the app cache folder (`%LOCALAPPDATA%\dev.qxsch.containerdesktop\k3s-releases.json`); "Check now" asks the feed again. When the feed cannot be reached, the page uses the last download, or the list built into the app, and says so.
- The request uses the Windows certificate store and the proxy from `HTTPS_PROXY` or the Windows internet settings. Proxy auto-config (PAC) scripts are not evaluated; in that case the cached or built-in list is used.
- When a newer version exists, the page offers an upgrade: the newest patch of the cluster's minor version and the newest release of the next minor version. Kubernetes supports upgrading one minor version at a time and no downgrades, and the app enforces both.
- An upgrade replaces the container on the same data volume, so workloads, volumes, certificates and kubeconfigs are kept. It waits until the node reports the new version. If the new version does not come up, the previous container is restored.

The feed is the only internet request the app itself sends, and only while the Kubernetes page is open. Image pulls, including the k3s image, go through the container engine and its proxy settings.

## Resources and Rancher Desktop

- The Resources page edits the `[wsl2]` section of `%USERPROFILE%\.wslconfig` (memory, processors, swap, `autoMemoryReclaim`, `sparseVhd`) and keeps comments and settings it does not know. The first save keeps a backup as `.wslconfig.cd-backup`. Changes apply after WSL restarts; "Save and restart engine" stops Rancher Desktop, runs `wsl --shutdown` and starts it again.
- Rancher Desktop is started and stopped with its own `rdctl`. Stopping it stops every container.

## Repository layout

```
crates/models    shared serde types
crates/engine    Docker Engine API client, stats, logs, events, buildx discovery, files, exec, networks,
                 container and volume creation, Azure site-to-site tunnel, k3s cluster and release feed,
                 Rancher Desktop control, .wslconfig
src-tauri        Tauri 2 shell, commands, tray, updater and notifications
ui               Leptos frontend (components, pages, charts, demo backend, CSS design system)
ui/assets/xterm  xterm.js 5.5.0 (MIT), vendored
scripts          engine verification, release version from a tag
.github          CI and release workflows, shared Windows toolchain setup
```

## Not built yet

- Launch at login
- Alternative engine backends

## License

Apache-2.0, see [LICENSE](LICENSE). Not affiliated with Docker, Inc. or SUSE.
