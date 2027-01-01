# cdsbx for macOS

`cdsbx` runs each sandbox in its own Linux micro-VM. On Windows that VM runs on Microsoft NVX and OpenVMM (WHP).
On macOS it runs on Apple's Virtualization framework. The CLI, profiles and network policies are the same; see
[the cdsbx documentation](../../docs/cdsbx.md).

Apple silicon only for now.

## How the microVMs work

A microVM is a real virtual machine with its own Linux kernel, cut down to what one sandbox needs: no BIOS, no graphics,
no emulated legacy hardware. That is why it starts in about 0.3 seconds and still isolates like a VM, while a container
shares its kernel with every other container.

Three layers make one. Only the lower two differ between the systems:

| Layer | Windows | macOS |
|---|---|---|
| Sandbox tool: profiles, policies, workspaces, broker | `cdsbx` | `cdsbx`, the same code |
| Virtual machine monitor (VMM): one process per VM that gives it memory, disks and connections | OpenVMM, through Microsoft NVX | `cdsbx-vmm`, a small Swift program on Apple's Virtualization framework |
| Hypervisor: the part of the system that runs guest code directly on the processor | Windows Hypervisor Platform | Apple's hypervisor, built into macOS |

OpenVMM's place is taken by Apple's own framework, so macOS needs no extra hypervisor, driver or administrator rights.
NVX has no macOS or arm64 backend, which is why OpenVMM is not used here.

```mermaid
flowchart TB
    U["cdsbx or the app's Sandboxes page"] --> V["cdsbx-vmm<br/>one process per sandbox"]
    V --> F["Apple Virtualization framework"] --> H["macOS hypervisor"]
    H --> G
    subgraph G["microVM"]
        K["own Linux kernel"] --> I["cdsbx-init"] --> W["your command, shell or private Docker"]
    end
    G -- "vsock: commands, output, network" --> V
    V -- "only what the policy allows" --> N["Internet"]
```

What happens on `cdsbx run -- COMMAND`:

1. `cdsbx` checks the profile and policy and starts `cdsbx-vmm`.
2. `cdsbx-vmm` creates the VM with a read-only system disk (shared by all sandboxes), an empty private disk for changes
   and the folders you share, if any.
3. The kernel boots straight into `cdsbx-init`, which runs the command and streams its output over vsock, a direct
   channel between the VM and the Mac that is not a network.
4. The command ends, the VM powers off and its private disk is deleted. A named sandbox (`cdsbx create`) keeps it.

The VM has no network card. Its traffic goes over vsock to `cdsbx-vmm`, which checks every connection against the policy
([Network enforcement](#network-enforcement)). If the process that owns a sandbox ends, `cdsbx-vmm` stops the VM.

`cdsbx pool serve` keeps one VM booted and waiting, so the next command only has to be handed over (about 34 ms).

The full edition's Docker engine is separate: one long-running Linux VM, managed by Lima on the same Apple framework, in
which all your containers run. A microVM is made for a single sandbox and usually lives briefly.

## Separation from the Windows code

Everything for macOS lives in this directory. The repository's own sources are not modified:

- [`scripts/build.sh`](scripts/build.sh) copies `crates/cdsbx`, `cdsbx-init`, `cdsbx-protocol` and `cdsbx-spec` into
  `target/cdsbx-macos/src`, adds [`overlay/`](overlay) and applies [`patches/macos.patch`](patches/macos.patch) to
  that copy only.
- The patch is kept small: it selects the macOS backend (`crate::host`) and replaces the Windows-only stubs.
- [`scripts/wording.py`](scripts/wording.py) rewords messages and help text in the copy (macOS, the Virtualization
  framework and `cdsbx-vmm` instead of Windows, WHP and OpenVMM). The build reports any phrase that no longer
  matches, so upstream wording changes are noticed.
- After changing the copy, run [`scripts/refresh-patch.sh`](scripts/refresh-patch.sh) to regenerate the patch.

| Windows | macOS | Where |
|---|---|---|
| `openvmm.exe` on WHP | `cdsbx-vmm` on Virtualization.framework | [`vmm/`](vmm) (Swift) |
| NVX host API (`nvx::host`) | `crate::vz` with the same subset | [`overlay/crates/cdsbx/src/vz`](overlay/crates/cdsbx/src/vz) |
| NVX guest link | vsock (link 1024, activation 1025, capture 1026, exit 1027) | [`overlay/.../platform/vz.rs`](overlay/crates/cdsbx-init/src/guest/platform/vz.rs) |
| OpenVMM NIC with native firewall | TUN `eth0` in the guest; the VMM enforces policy (TCP via vsock 1030, UDP/DNS/ICMP via 1031) | [`vmm/network.swift`](vmm/network.swift), [`.../vz/net.rs`](overlay/crates/cdsbx-init/src/guest/platform/vz/net.rs) |
| Host interface address check for rules-mode brokers | `getifaddrs` | [`vz/interfaces.rs`](overlay/crates/cdsbx/src/vz/interfaces.rs) |
| TCP owner table check for rules-mode brokers | `proc_pidfdinfo` socket attribution of the VMM | [`vz/owner.rs`](overlay/crates/cdsbx/src/vz/owner.rs) |
| DPAPI | AES-256-GCM with a per-user `protect.key` (0600) in `~/Library/Application Support/cdsbx` | [`vz/secret.rs`](overlay/crates/cdsbx/src/vz/secret.rs) |
| Credential Manager | Login Keychain generic passwords, through `/usr/bin/security` | [`credentials/os/keychain.rs`](overlay/crates/cdsbx/src/credentials/os/keychain.rs) |
| WinHTTP proxies and PAC | The Mac's network settings and PAC through CFNetwork | [`policy/upstream/system_mac.rs`](overlay/crates/cdsbx/src/policy/upstream/system_mac.rs) |
| SSPI Negotiate | Kerberos through the GSS framework | [`policy/upstream/kerberos.rs`](overlay/crates/cdsbx/src/policy/upstream/kerberos.rs) |
| `.Enterprise` and `.GroupPolicy` roots | Roots in the admin trust settings | [`policy/upstream/roots_mac.rs`](overlay/crates/cdsbx/src/policy/upstream/roots_mac.rs) |
| Policy in `HKLM` | Managed preferences for `dev.qxsch.cdsbx` | [`policy/managed/mac.rs`](overlay/crates/cdsbx/src/policy/managed/mac.rs) |
| Event Log | Unified log | [`policy/log/unified.rs`](overlay/crates/cdsbx/src/policy/log/unified.rs) |
| Job objects | Owner-pid watch in the VMM | [`vmm/main.swift`](vmm/main.swift) |
| `%LOCALAPPDATA%\cdsbx` | `~/Library/Application Support/cdsbx` or `CDSBX_HOME` | |
| x86_64 runtime | arm64 kernel (Apple Containerization config plus cdsbx features), Alpine aarch64 EROFS images | [`scripts/`](scripts), [`versions.json`](versions.json) |

## Build

Requirements: Xcode command line tools, Rust with the `aarch64-unknown-linux-musl` target, and Apple's
[`container`](https://github.com/apple/container) CLI (`container system start`), which serves as the Linux box
that builds the kernel and images.

```sh
macos/cdsbx/scripts/build.sh
target/cdsbx-macos/release/cdsbx doctor
target/cdsbx-macos/release/cdsbx run -- /bin/echo hello
```

The runtime (`cdsbx-vmm`, kernels, initramfs, EROFS images, `runtime.json`) is written to `cdsbx-runtime/` next to
the binary. `cdsbx-vmm` is ad-hoc signed with the `com.apple.security.virtualization` entitlement; set
`CDSBX_SIGN_IDENTITY` to sign with a Developer ID.

## Release

```sh
macos/cdsbx/scripts/build.sh -Licenses       # also writes the third-party notices to target/cdsbx-macos/licenses
macos/cdsbx/scripts/package.sh 1.0.0         # target/cdsbx-macos/dist/cdsbx-1.0.0-macos-arm64.tar.gz and .sha256
```

`build.sh` signs `cdsbx` and `cdsbx-vmm` with the hardened runtime: ad hoc, or with `CDSBX_SIGN_IDENTITY="Developer ID
Application: NAME (TEAM)"` and a secure timestamp. It signs before `runtime.json` records the VMM's digest, so a release
sets the identity for the build, not for packaging. `package.sh` checks the signatures and, with `APPLE_API_KEY`,
`APPLE_API_ISSUER` and `APPLE_API_KEY_PATH`, notarizes the package through `macos/release/notarize.sh`.

`build.sh -LinuxParts` builds only the kernels, images and (with `-Licenses`) notices, on a Mac or on arm64 Linux with
Docker; a later `build.sh` on a Mac reuses them, because the stamps hash the recipes' contents. The workflow
`.github/workflows/release-macos.yml` works this way: GitHub's macOS runners cannot run VMs, so Apple's `container` tool
does not run there. Once the tap is
published, Homebrew installs the package with `brew install qxsch/tap/cdsbx` (`macos/homebrew`).

## Test

```sh
CARGO_TARGET_DIR=target/cdsbx-macos/cargo cargo test --release --manifest-path target/cdsbx-macos/src/Cargo.toml --workspace
macos/cdsbx/scripts/smoke.sh    # real VMs: run, mounts, warm pool and every network mode
macos/cdsbx/scripts/vm-tests.sh # real VMs: the tests of crates/cdsbx/tests/whp.rs, written for Windows
```

`ports::tests::inbound_open_requires_a_local_accept_and_revoke_closes_the_stream` fails on macOS: it accepts
immediately after `connect`, and macOS makes a loopback connection acceptable slightly later. It passes with a
20 ms pause; published ports work.

Measured on an Apple silicon Mac (512 MiB `base` profile):

| Launch | First output (p50) |
|---|---|
| cold boot | ~315 ms |
| restore from template | ~325 ms |
| warm pool (`cdsbx pool serve`) | ~34 ms |

## Network enforcement

The VM has no virtual NIC. The guest's `eth0` is a TUN device whose traffic init hands to `cdsbx-vmm` over vsock,
and `cdsbx-vmm` applies the sandbox's native rules (from `NetworkPolicy::native_egress_rules`) to every flow, as
OpenVMM does on Windows. Deny rules come first, then allow rules, then the default. A rule the VMM cannot parse
stops the VM from starting rather than being ignored.

- The gateway `10.0.0.1` answers DNS on port 53 through the Mac's resolver and stands for the Mac's loopback on
  other ports, but only where the rules allow it. A broker's port is always reachable.
- No other destination in `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/3` or the guest's `/24` is reachable, whatever
  the rules say.
- A rules-mode broker refuses DNS answers that point at one of the Mac's own addresses, even under a private grant.
- Each sandbox may have up to 1024 TCP streams, 256 UDP sessions and 64 pings at a time. IPv4 fragments are dropped.
- Only init may hold the packet channel or report the exit status: it connects from a reserved vsock port, which
  needs `CAP_NET_BIND_SERVICE`. This keeps unprivileged workloads out. A root workload (`user: root`, or the
  `docker` profile by default) controls the guest, as on Windows, but the VMM still checks every flow.

## Credentials

The secret of a [named credential](../../docs/cdsbx-credentials.md) is a Keychain generic password with the service `cdsbx:NAME` and the account `cdsbx`; an authenticated published port uses `cdsbx:publish:ALIAS`. `cdsbx credential set NAME` stores it. To store one by hand:

```sh
security add-generic-password -U -s cdsbx:NAME -a cdsbx -w
```

cdsbx reaches the Keychain only through Apple's `security` tool, by its absolute path. An item that `security` created trusts it, so no Keychain prompt appears and a rebuilt cdsbx needs no new grant. An item that Keychain Access created trusts that app instead: macOS asks once whether `security` may use it, and **Always Allow** ends the question. A secret is given to `security -i` on its input, never as an argument that another process could read, and is read back to make sure the Keychain kept it whole. Here a secret is 1 to 1280 printable ASCII characters. A request that uses a stored secret runs `security` once; a provider's token, such as the built-in `github` credential's, is kept until it expires.

## Differences from Windows

- `auth: ntlm` for upstream proxies is refused with a clear error: it needs Windows and IPsec.
- A denied TCP connection is reset after the guest connects, rather than dropped; the guest never reaches the
  destination.
