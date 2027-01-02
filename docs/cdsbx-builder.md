# Building local cdsbx profile images

A **profile** selects a bundled guest (`base`, `dev` or `docker`) and the settings for running it. A **managed image** is a read-only Linux filesystem built locally from that guest or an earlier image. For example, install tools once on top of `docker`, then give each sandbox the tools and its own private Docker engine. There is no built-in list of agents.

Building uses the same Windows Hypervisor Platform (WHP) runtime as [ordinary sandboxes](cdsbx.md). End users need neither WSL nor a host Docker engine. Use a matching executable and runtime pack: the guest agent implements the image transfer protocol and the bundled Alpine images include `erofs-utils`.

## Build once, run offline

The profile loader is responsible for resolving parents, reviewing commands, obtaining approval and choosing a **separate build network policy**. `Host::build_image(&self, config: &Config, commands: &[Vec<String>]) -> anyhow::Result<String>` is the blocking library call after approval. Each step is an argument vector, not a host command or implicit shell. Use `/bin/sh -ec` explicitly for guest shell syntax.

```rust
use cdsbx::{Config, Host, Policy, Profile};

fn install_tools(host: &Host) -> anyhow::Result<()> {
    let build = Config {
        profile: Profile::Dev,
        network: Policy::Allowlist(vec!["dl-cdn.alpinelinux.org".into()]),
        ..Default::default()
    };
    let steps = [
        vec!["apk".into(), "add".into(), "--no-cache".into(), "nodejs".into(), "npm".into()],
        vec!["node".into(), "--version".into()],
    ];
    let id = host.build_image(&build, &steps)?;
    let sandbox = Config {
        profile: Profile::Dev,
        image: Some(id),
        user: Some("user".into()),
        workdir: Some("/workspace".into()),
        network: Policy::None,
        ..Default::default()
    };
    host.create("offline-tools", sandbox)
}
```

This creates a stopped sandbox. Start it and execute `node --version` to use the installed tools with no network adapter. Pass the same runtime configuration to `Host::run` instead for a disposable sandbox. Build settings do not implicitly grant network access, set environment variables or select a user in future runs.

To add another layer, supply the first ID in the next build's `Config.image` and keep the same `Config.profile`. Changing `profile` would select a different guest kernel or Docker behavior and is rejected. An image ID is never a filename, a URL or a registry name. The new image contains the complete merged filesystem; running it does not require the parent to remain on disk.

## What commands can use

- **Files:** No host workspace, live mounts or host Docker socket. The builder rejects `Config.workspace` and `Config.mounts`, even read-only mounts. `/workspace` is a normal guest directory. Write installed executables to paths such as `/usr/local/bin`; `/tmp` and `/run` are temporary. A later workspace mount can hide files baked into `/workspace`.
- **User and directory:** Builds default to guest `root` so `apk add` works. `Config.user` can explicitly select `user` (UID/GID 1000) or `root`. Runtime defaults are `user` for `base` and `dev`, `root` for `docker`. `Config.workdir` defaults to `/workspace` and must be an existing, accessible absolute guest directory without `.` or `..` components. Each step starts there; a shell `cd` or `export` affects only that step.
- **Environment:** `Config.env` supplies literal command variables on top of the guest `PATH`, `HOME` and `TERM`, not the Windows environment. Variable names use ASCII letters, digits and underscores and cannot begin with a digit. The gateway sets its proxy variables when networking is enabled. Command overrides do not configure `dockerd`. The builder does not start the Docker daemon; a sandbox launched with `Profile::Docker` starts its own engine on first execution.
- **Network:** Offline is the default. `build.network` may use [rules-mode policies](cdsbx-firewall.md#rules-mode), including policy DNS and transparent TCP. Named audit journals, host and peer grants, runtime service grants and inspected credential injection are not available in builds.
- **npm:** Profile recipes with `build.npm` automatically install `nodejs` and `npm` from Alpine before installing npm packages globally. Allow the Alpine mirror, package registry and download/redirect domains in the **build** policy. Set `npm_config_registry` in the build environment to use an approved HTTPS mirror. Windows npm settings and credentials are not copied.
- **PyPI:** [Profile recipes](cdsbx-profiles.md#packages-and-build-commands) with `build.pypi` install Python and pip from Alpine, create a virtual environment and install requirements into it after npm packages and before user commands. Allow the Alpine mirror, `pypi.org` and `files.pythonhosted.org` in `build.network`, or set `build.environment.PIP_INDEX_URL` to an approved HTTPS index and allow its download hosts instead of the public Python hosts.

Review the entire recipe, including downloaded tools and package lifecycle scripts. Commands can change the system and send data to permitted destinations. Never put secrets in steps, environment variables, npm configuration or files intended for publication. Commands may save them in the filesystem or print them on failure; named sandbox settings are stored locally. The builder reports the failing step, exit status and up to the last 8 KiB of output for a nonzero exit.

## Isolation, reproducibility and cleanup

1. The host checks the bundled runtime against `runtime.json`. It hashes the builder format, runtime identity, build configuration (including parent ID, sorted environment and policy) and ordered argv steps to identify a recipe. A matching, verified result returns immediately without running commands or contacting repositories.
2. On a miss, a cold-booted, disposable microVM receives only the selected read-only root, a fresh sparse ext4 upper disk and the approved build gateway, if any. Steps share filesystem changes and run sequentially without a terminal. A failed step stops the build. Execution and sealing have a combined 30-minute deadline.
3. The guest stops remaining workloads and seals the merged root with `mkfs.erofs` using LZ4 compression, a fixed timestamp and a fixed filesystem UUID. The live `/dev`, `/sys`, `/proc`, `/run` and `/tmp` mounts are not copied. Each launch generates fresh `/etc/machine-id` and `/etc/hosts`. The scratch disk needs room for both changed files and the compressed result.
4. The guest checks the image with `fsck.erofs` and streams bounded binary frames to the host. The host verifies the received file against the guest's SHA-256, requires a clean shutdown, removes the scratch disk and atomically publishes the image and manifest together. Failed builds discard staging files and do not create a cache entry.

Pin package versions and verify downloaded artifacts in the recipe. A cache hit reuses the original bytes; it does not check for updates. A clean build is not necessarily bit-for-bit reproducible if network responses, package versions, random data, application timestamps or logs change. Remove transient caches and logs within the recipe if needed. Leave the guest's startup and image-building tools installed if deriving further images.

The returned 64-character lowercase ID is the SHA-256 of `images\<id>\manifest.json` under the private `Host` root. The manifest contains the profile, recipe digest and SHA-256 of `root.erofs`, not the recipe text. The host checks the manifest and image bytes before reuse. This detects corruption, not a hostile replacement of the entire private store and its references. Keep the store private. `auto` cold boots managed roots; explicit `pool` and `restore` cannot substitute a bundled root or reuse its disk geometry. Named sandboxes keep only their own writes on their private disk. Disposable runs discard theirs.

`Host::list_images()` returns published IDs. `Host::image_modified(id)` reports the artifact's modification time, not last use. Before calling `Host::remove_image(id)`, hold the profile registry lock and check that no profile, pending operation or sandbox still references it. Builds and individual image removals are serialized. A full `cdsbx reset` also removes managed images and any interrupted staging directories, but not the installed runtime.

## Developer verification

Rebuild the runtime after changing the guest agent or image recipe. [Source build requirements](cdsbx.md#requirements-and-building-from-source) apply to maintainers, not to profile users.

```powershell
.\scripts\cdsbx\build.ps1 -RebuildImages
$env:CDSBX_RUNTIME = (Resolve-Path .\target\release\cdsbx-runtime).Path
cargo test --locked -p cdsbx -p cdsbx-protocol -p cdsbx-spec
cargo test --locked --release -p cdsbx --test whp -- built_ --ignored --test-threads=1
```

The WHP cases use private temporary stores. The package cases need HTTPS access to Alpine and npm or PyPI. For credential-free HTTPS test mirrors, set `CDSBX_TEST_NPM_REGISTRY` to the npm registry URL or `CDSBX_TEST_PYPI_INDEX` to the Python index URL. List any additional comma-separated download domains in `CDSBX_TEST_NPM_DOMAINS` or `CDSBX_TEST_PYPI_DOMAINS`, respectively. These test-only variables do not change product network permissions.
