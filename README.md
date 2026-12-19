# Container Desktop

An open-source desktop UI for your local container engine, built to feel like Docker Desktop without the account prompts and without any AI assistant. It runs on top of [Rancher Desktop](https://rancherdesktop.io/) (moby/dockerd) and talks to the standard Docker Engine API, so everything that works with Docker Desktop keeps working: `docker`, `docker compose`, `docker buildx`, VS Code dev containers, Testcontainers.

The whole stack is Rust: a Tauri 2 shell, a backend crate on [bollard](https://github.com/fussybeaver/bollard), and a [Leptos](https://leptos.dev/) frontend compiled to WebAssembly.

## What it does

| Area | Features |
| --- | --- |
| Overview | Live CPU, memory, network and disk I/O for the whole engine and per container, stacked resource chart, top consumers, storage breakdown, engine activity feed |
| Containers | Compose projects grouped with bulk start, stop, restart and delete, filters, ports as clickable chips, live stats per row |
| Container drawer | Overview, streaming logs (search, follow, wrap), per-container stats charts, full config, networks and mounts |
| Images, volumes, networks | Usage, size and attachment counts, prune and remove with confirmation, Compose project labels |
| Builds and cache | Every buildx builder with driver, BuildKit version and platforms, build cache usage and prune, multi-arch setup tips, unreachable builders flagged |
| Settings | Engine selection, theme and accent colour, compatibility signals |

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
- `src-tauri` exposes the engine as Tauri commands and pushes `cd://stats`, `cd://status`, `cd://engine-event`, `cd://changed` and `cd://logs` events.
- `ui` is the Leptos client-side-rendered app, built with Trunk. `ui/src/api.rs` is the only place that touches Tauri, and falls back to `ui/src/demo.rs` when it runs in a plain browser.

CPU percentages follow `docker stats` (per core, so a container can exceed 100%). Host-wide charts divide by the number of CPUs.

## Requirements

- Windows 11 with [Rancher Desktop](https://rancherdesktop.io/) 1.25 or newer, container engine set to **dockerd (moby)**. Kubernetes can stay disabled.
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

Produces an NSIS installer under `target\release\bundle\nsis`.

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

## Repository layout

```
crates/models    shared serde types
crates/engine    Docker Engine API client, stats, logs, events, buildx discovery
src-tauri        Tauri 2 shell and commands
ui               Leptos frontend (components, pages, charts, demo backend, CSS design system)
scripts          engine verification
```

## Not built yet

- Terminal into a container (exec with xterm.js)
- Kubernetes page for a disposable cluster (kind or k3d), opt-in and fully removable
- Resource limits page for WSL2 (`.wslconfig`: CPUs, memory, swap)
- Starting and stopping Rancher Desktop from the app
- Tray icon and launch at login
- Alternative engine backends

## License

Apache-2.0, see [LICENSE](LICENSE). Not affiliated with Docker, Inc. or SUSE.
