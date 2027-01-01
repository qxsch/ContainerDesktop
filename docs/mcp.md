# Container Desktop MCP

Use your own MCP client. Both editions on Windows x64 and ARM64 put `cd-mcp.exe` next to `containerdesktop.exe`; on macOS it is `/Applications/Container Desktop.app/Contents/MacOS/cd-mcp`. It speaks MCP over stdio, not HTTP. There is no built-in assistant, model, cloud account or remote listener. **All MCP access requires a valid `CD_MCP_TOKEN` and a running desktop with MCP enabled**, including bundled guides, resources and prompts. There is no anonymous mode.

Sandbox jobs and single-sandbox handovers require a full edition with the microVM runtime. The Windows ARM64 editions do not include that runtime.

## Connect a client

Choose one of two access modes. **Full MCP** uses client pairing, project permissions and execution approvals. **[Single sandbox](#hand-over-one-sandbox-to-an-agent-full-edition)** uses a separate key with mandatory command execution and optional tools on exactly one persistent sandbox. A handover key cannot authenticate as a full client or vice versa.

1. Open **MCP > Connections**. Select **GitHub Copilot CLI**, **Claude Code** or **VS Code**.
2. Turn on **Enabled**, give the client a unique name and choose **Pair client**. Select **Copy with key** before leaving the page. The preview masks the key. Paste the configuration into your private user settings, merging with existing servers rather than overwriting them. Never commit it or put it in an agent prompt. Each client should have a different key.
3. Keep Container Desktop running, restart the client and check its MCP tools. To rotate a lost key, unpair that client and pair it again. Unpairing also revokes its project permissions and stops its jobs. Restart the MCP server after a desktop restart or edition change.
4. In **Permissions**, select that client and enter a Compose project name, or start from **Containers > MCP** on a Compose group. Engine access is read-only by default and bound to the engine endpoint selected at grant time. Logs, reports, change requests, registry requests and job types are separate choices. A Git root registered without a connected engine is for isolated jobs only.

### GitHub Copilot CLI

Merge the generated entry into `%USERPROFILE%\.copilot\mcp-config.json` (`~/.copilot/mcp-config.json` on macOS). The examples below use placeholders, not working keys. Run `/mcp` in Copilot CLI to check the connection.

```json
{
  "mcpServers": {
    "container-desktop": {
      "type": "local",
      "command": "C:\\Program Files\\Container Desktop\\cd-mcp.exe",
      "args": [],
      "env": { "CD_MCP_TOKEN": "<private pairing key>" },
      "tools": ["*"]
    }
  }
}
```

For **GitHub Copilot in VS Code**, run **MCP: Open User Configuration** and use the **VS Code** example from the app. Its top-level key is `servers`, the type is `stdio`, and it has no `tools` array. Start the server and select the tools in Copilot Chat.

### Claude Code

Merge into `%USERPROFILE%\.claude.json` (`~/.claude.json` on macOS) at user scope. Run `/mcp` in Claude Code to check the connection.

```json
{
  "mcpServers": {
    "container-desktop": {
      "type": "stdio",
      "command": "C:\\Program Files\\Container Desktop\\cd-mcp.exe",
      "args": [],
      "env": { "CD_MCP_TOKEN": "<private pairing key>" }
    }
  }
}
```

## Tools

`get_documentation` takes one `topic` and returns the corresponding bundled Markdown as text, not a link. Try “Use Container Desktop get_documentation with topic cdsbx-yaml and explain the difference between a profile and a sandbox.”

| Topic | Guide |
| --- | --- |
| `vpn-gateway` | [Azure VPN Gateway setup](azure-vpn-gateway.md) |
| `wireguard-gateway` | [WireGuard gateway (Azure relay) setup](azure-wireguard-relay.md) |
| `wireguard-spoke` | [WireGuard spoke VNet setup](wireguard-spoke-guide.md) |
| `cdsbx-yaml` | [cdsbx YAML at a glance: the kinds of file, their fields, idle timers, `cdsbx validate` and the `*` and `**` path wildcards](cdsbx-yaml.md) |
| `cdsbx-profiles` | [Profiles and sandboxes, including cdsbx.yaml](cdsbx-profiles.md) |
| `cdsbx-network` | [Network policies, rules mode and the firewall](cdsbx-firewall.md) |
| `cdsbx-sets` | [Sets and pinned feeds](cdsbx-sets.md) |
| `cdsbx-credentials` | [Credentials and calls: host-held secrets, scopes, providers and the `cdsbx credential` commands](cdsbx-credentials.md) |
| `verification-recipes` | [Verification recipes in containerdesktop.yaml](#verification-recipes-full-edition) |

| Paired tools | Scope |
| --- | --- |
| `environment_status`, `project_list` | Engine availability, versions, resource totals and the client's shared projects. Pairing alone does not share individual workloads. |
| `project_inspect`, `project_diagnose` | Service topology, ports, mounts without host paths, health, dependencies, restart counts and recent failure events. Findings are evidence, not a root-cause guarantee. |
| `project_logs` | Opt-in timestamped logs, optionally filtered by service and literal text. `tail` is 1–200, default 50. Filters apply to recent lines, not the entire history. |
| `image_analyze` | Layers by size for an image reference or ID used by the project. No command strings or build arguments. |
| `project_stats`, `project_events` | Resource samples and recent lifecycle events for project containers. Events support `service`, `since` (Unix seconds) and `limit`. The broker retains up to 500 events on the current engine. |
| `project_preflight`, `project_topology`, `project_network_findings` | Check readiness, inspect service relationships and diagnose network configuration without running probes. Host path checks are limited to the shared workspace. |
| `project_storage`, `storage_report`, `image_efficiency` | Project storage and image layer waste. These tools never prune data. |
| `project_builds`, `build_inspect` | Requires reports access and a shared Git root. Only builds attributable to this engine and workspace are eligible. Output also requires logs access. Legacy records without an engine endpoint are excluded. |
| `image_packages`, `image_sbom`, `image_scan_report`, `image_compare` | Requires reports access. Read existing inventories and sanitized SPDX package data, or compare two project images (`image` and `other`). No scanner downloads or new scans. |
| `show_in_desktop` | Navigate to `containers`, `images`, `builds`, `volumes`, `networks` or `mcp` without granting approval. |
| `container_start`, `container_stop`, `container_restart`, `service_restart` | Requires change requests. Review the exact container or replicas under **Verification**. Approve once, for the connection, or for the same plan until revoked. |
| `registry_manifest`, `image_pull` | Requires registry access and one-time approval for a project image. Pulling also requires change requests and can update an engine-wide tag. |
| `compose_preview`, `compose_apply`, `image_build` | Full edition, shared Git root and change requests. Preview before applying with the returned single-use `preview` value. Build and apply require one-time approval. Building also requires registry access. |
| `sandbox_create`, `sandbox_create_from_profile`, `sandbox_exec`, `sandbox_inspect`, `sandbox_diff`, `sandbox_destroy` | Full only. Request a disposable private VM by `project` and `profile`. Use `project_list` to find `access.job_profiles`. Poll `verify_status` until `ready`. Use its job ID as `sandbox`. Commands take an `argv` array and optional `timeout` in seconds. |
| `verify_run`, `verify_status`, `verify_compare`, `verify_cancel` | Full only. Request a named recipe, inspect a job, compare two completed runs or cancel a job. Status and cancellation also work for sandbox creation and command jobs. IDs are scoped to the paired client. |

Engine and recovery point reviews expire after two minutes. Review the affected resources in **MCP > Verification**. The adapter cannot approve requests. Compose accepts a single self-contained file with locally available project images, no interpolation, builds, mounts or pulls. Changes to the approved inputs invalidate the preview. Image builds use a staged copy of tracked files with a restricted root Dockerfile and isolated build network. Do not share untrusted workspaces.

Clients supporting MCP resources can subscribe to `project://shop/status`, `job://<job-id>/status` or, for a handover with status permission, `sandbox://assigned/status`. Clients can use `diagnose_project`, `explain_build_failure`, `optimize_image` and `review_storage` prompts. MCP Apps clients can display resource charts, dependencies and review summaries. Approvals remain desktop-only.

### Three ways to sandbox an agent (full edition)

Open **Sandboxes > Agents**. Choose **Agent inside** to run the agent itself in the VM, **Disposable jobs** for an external agent that needs temporary environments, or **Tools inside** for an external agent using [one persistent sandbox](#hand-over-one-sandbox-to-an-agent-full-edition).

**Agent inside** uses a [profile recipe](cdsbx-profiles.md#declare-the-agent-and-its-mcp-servers) with installed software, `runtime.command` (how the agent is called) plus `runtime.agent` (its name), and the required network policy. Create a sandbox from the recipe, then choose **Launch agent** to watch output and type in its interactive terminal; the page shows the exact command line from the recipe. Closing the terminal ends that command; the private disk is retained. Alternatively use `cdsbx start NAME` if stopped, then `cdsbx attach NAME` in a local terminal. Each launch starts a new command, not a second viewer for another session. Local desktop and CLI launches do not use MCP.

**Sandboxes > Profiles** shows which workflows each profile supports (①②③) and why not. Agent inside requires `runtime.agent`. Disposable jobs accept any profile without live mounts, published ports or a workspace, including the built-in bases. Tools inside accepts any persistent sandbox. Agent inside and Tools inside exclude sandboxes with live host mounts unless the profile opts in with [`runtime.liveMounts`](cdsbx-profiles.md#declare-the-agent-and-its-mcp-servers). A profile can turn off Disposable jobs or Tools inside with `runtime.disposableJobs: false` or `runtime.toolsInside: false`, or under **Agent & runtime** in the profile editor. Supported only means a profile qualifies: jobs still need a grant here, and Tools inside an exported agent file.

**Disposable jobs** grants a paired client permission to run arbitrary commands in new VMs from the profiles you select, without sharing any Compose projects. Enter a grant name such as `jobs` and select an installed profile such as `dev`. Leave the Git root blank for an empty workspace. Providing a root allows copying the tracked working tree, including any tracked secrets. The grant pins the effective profile, image and runtime. The agent cannot change the network adapter, add domains, mount host folders or publish ports. The same profile starts without another prompt. If its image, rules or runtime change, review the new plan under **Verification**. A name that was never granted is rejected.

For example, call `sandbox_create_from_profile` with `{"project":"jobs","profile":"dev"}`. After the job becomes ready, call `sandbox_exec` with `{"sandbox":"<job-id>","argv":["pwd"]}`. Dispose of the VM with `sandbox_destroy` and `{"sandbox":"<job-id>"}`, or use **Dispose sandbox** in the desktop. This permanently discards the private disk. `verify_cancel` can cancel a pending or active job. Verification VMs are automatically removed on completion.

To combine jobs with project permissions, select a paired client under **MCP > Permissions**, specify a project, then select **Run verification recipes** (requires a Git root), **Create temporary sandboxes** (requires allowed profiles), or both. A Git root alone does not authorize either. Revoke and re-grant older shares to enable these options. **Desktop only** supports manual checks without granting a client access.

Temporary sandboxes expire after **15 idle minutes** by default (configurable per grant from 1 to 120 minutes), with a hard two-hour lifetime. Commands keep them active until they finish. Inspection and diff requests also reset the idle timer; status polling and subscriptions do not. Persistent handover VMs are never disposed of by the job timer.

## Hand over one sandbox to an agent (full edition)

Open **Sandboxes > Instances**, then click the persistent instance or its **Inspect** button. Under **Hand over to agent**, enable MCP if prompted. Choose GitHub Copilot CLI, Claude Code or VS Code, then select **Save agent file to Downloads**. The VM can be stopped. Container Desktop generates `CD_MCP_TOKEN` for you. The saved file is a bearer credential for a trusted local client. Never commit it or put the key into a prompt. Use **Revoke access** to invalidate the grant; deleting a file alone does not revoke a key already loaded by a client.

For example, the Copilot CLI configuration for `demo-2` has this shape. The executable path must be separate from `args`. Only the exported file contains a valid key.

```json
{
  "mcpServers": {
    "agent-sandbox": {
      "type": "local",
      "command": "C:\\Program Files\\Container Desktop\\cd-mcp.exe",
      "args": ["--sandbox", "demo-2"],
      "tools": ["*"],
      "env": { "CD_MCP_TOKEN": "<private handover key>" }
    }
  }
}
```

Pass the saved path with `copilot --additional-mcp-config "@C:\path\to\file.json"` or, using the Claude Code format, `claude --mcp-config "C:\path\to\file.json" --strict-mcp-config`. For VS Code merge the exported `servers` entry into the private user MCP configuration. This restricts this server, not other tools the agent has independently.

**Execute commands is always enabled.** The Classic profile also enables start and stop. Choose a preset, then adjust individual permissions and expiration before exporting. The broker enforces the grant and only the selected tools are advertised. `sandbox_exec` takes `{"argv":["/bin/sh","-ec","pwd; ls"]}` and optional `timeout` (1–3600 seconds, default 300). Commands have the guest's permissions, including its network and private Docker engine. Do not share a VM containing sensitive data. Temporary job VMs are excluded. Sandboxes with live host mounts are excluded unless their profile sets `runtime.liveMounts`: `read-only` allows only read-only mounts, `read-write` lets the agent change those Windows folders, including scripts and Git hooks that later run on the host.

| Optional tools | Scope |
| --- | --- |
| `sandbox_status`, `sandbox_start`, `sandbox_stop` | Inspect state and usage, start or stop the assigned instance. Stop retains the disk and key. |
| `sandbox_upload`, `sandbox_download` | Independent transfer permissions. Set a separate existing **host** base directory per enabled direction and a file limit (default 100 MiB). Requires a running VM. |
| `sandbox_network_status`, `sandbox_network_events` | Network policy and recent broker decisions; pass the returned `cursor` for subsequent events. |
| `sandbox_snapshot_create`, `sandbox_snapshot_restore` | One private disk recovery point on a stopped, previously started instance. Each operation requires one-time desktop approval. Creating replaces the previous point; restoring discards newer disk changes. |

For `sandbox_upload`, `{"local":"input.json","guest":"/tmp/input.json"}` reads from the upload base. For `sandbox_download`, `{"guest":"/var/log/report.txt","local":"reports/latest.txt"}` writes under the download base. `local` must name a file; parent folders must already exist. Relative host paths resolve under the corresponding base. Absolute host paths must be inside that same base. Traversal and links are rejected. Downloads replace existing files on success, so grant dedicated folders, not home, credentials, application data or startup directories. The base restrictions do not apply to `guest` paths, nor do they restrict what commands can do **inside** the VM.

### Forward MCP servers from inside the sandbox

Under **Tools inside > Additional MCP servers**, start the sandbox and select **Discover**. Container Desktop lists the stdio MCP servers declared by the profile's `mcpServers`, `/etc/cdsbx/mcp.d`, `~/.config/cdsbx/mcp.d`, `.mcp.json` and `.vscode/mcp.json` in the guest, and suggests `PATH` executables that look like MCP servers. See [guest MCP discovery](cdsbx-profiles.md#declare-the-agent-and-its-mcp-servers) for formats and precedence. You can also add a server manually.

**Every discovered server and tool is enabled by default.** Clear a server or tool to opt out; only opt-outs and manual servers are saved and they survive desktop restarts until the sandbox is recreated or removed. `cd-mcp` advertises the enabled tools as `guest_<server>_<tool>` next to the sandbox tools and notifies the client (`notifications/tools/list_changed`) when the list changes. Calls run the server inside the VM over stdio; the sandbox must be running. Guest tools can do anything `sandbox_exec` can, which a handover always allows, so opting out reduces noise but is not a security control. Treat their output as untrusted.

**Key lifetime** defaults to **Until revoked**. Restarting Container Desktop disconnects the client but does not invalidate its key. Reconnect using the same agent file. Timed keys keep their original expiration, including time while the app is closed. The desktop saves the token hash, sandbox identity, client format, permissions, host folder identities and expiration in the user's local app data (`%LOCALAPPDATA%\dev.qxsch.containerdesktop\mcp\permissions.json` on Windows). Only the exported file contains the usable token. A missing or replaced host folder cannot be used for transfers.

One current key per sandbox. Replacing the file, revoking access, changing or replacing the sandbox, or explicitly disabling MCP invalidates the grant. Stopping the VM does not revoke access. A paused VM must be resumed before execution. A file cannot be retargeted by editing `--sandbox`. Remove obsolete files from Downloads and client settings.

## Verification recipes (full edition)

Save `containerdesktop.yaml` at the registered Git root. This offline example works without a registry. It uses the same current recipe to check either committed `head` or tracked `working-tree` files. The latter includes local edits but **not untracked files**. Both omit `.git` and refuse links. Stage new files you want to test. The recipe file itself need not be tracked.

```yaml
version: 1
verification:
  smoke:
    profile: base
    workspace: copy
    timeout: 2m
    network: {mode: none}
    steps:
      - name: Check README
        run: [/bin/sh, -ec, 'test -s README.md; mkdir reports; wc -c README.md > reports/size.txt']
    artifacts: [reports/]
```

For a Compose project with a `tests` service, add another recipe under `verification`. Adjust the registry destinations for your images and build dependencies. Running Docker inside the VM gives the workload guest root, never the Windows Docker socket.

```yaml
  integration:
    profile: docker
    workspace: copy
    timeout: 15m
    network:
      mode: rules
      domains: [registry-1.docker.io, auth.docker.io, production.cloudfront.docker.com]
    steps:
      - name: Build
        run: [docker, compose, build]
      - name: Test
        run: [docker, compose, run, --rm, tests]
```

Ask your client to call `verify_run` with `{"project":"shop","recipe":"integration","source":"head"}`. Review the resolved plan in **MCP > Verification** and choose **Allow once**, **This session**, **Always for this plan** or **Deny**. Poll `verify_status` with `{"job":"<id>"}`. Repeat with `working-tree` and call `verify_compare` with `{"baseline":"<first-id>","candidate":"<second-id>"}`. Inspect differences in the recipe, runtime, image inventory, resources or policy before attributing changes to the source. Step exit codes determine pass/fail; missing evidence or a VM failure is not a pass.

For manual runs without an agent, add a **Desktop only** project with its Git root in **Permissions**, then select the project, recipe and source in **Verification**. The same approval rules apply. Requested files or directories are exported under `%LOCALAPPDATA%\dev.qxsch.containerdesktop\mcp\artifacts\<job-id>` for local review. Treat them as untrusted and remove them when no longer needed. Only logs and evidence, not the artifact files, are returned over MCP.

## Boundaries and lifecycle

- The desktop owns the jobs, not the IDE. Closing an IDE preserves running work. Disposing of a temporary job discards its private disk; stopping a persistent sandbox retains its disk. Closing the window to the tray keeps jobs alive; disabling MCP or quitting the app requests cleanup. **Sandboxes > Instances** lists client VMs alongside [persistent instances](cdsbx.md). **MCP > Verification** shows commands, approvals and results. **Activity** and the most recent 50 jobs are session-local. Pairing keys are not recorded in activity.
- Pairing keys are bearer credentials. The desktop stores their hashes, permissions and persistent approvals in the user's local app data. Client and broker communicate over a local owner-only pipe (a private Unix socket on macOS). A key identifies its holder, not a verified product identity. Protect user configuration and clipboard contents. MCP does not constrain a client with independent terminal or Docker access.
- Plans are tied to the client, project, path, source mode, resolved profile, recipe, runtime and effective network permissions. Changes require fresh approval. A session grant lasts for one adapter connection or the current desktop session for manual runs. **Clear grants** stops that client's jobs and removes saved execution grants. Approval does not pin the contents of tracked files, which can include secrets. Use single-use grants for untrusted repositories.
- Isolated jobs cannot request live host mounts, published ports, host commands or arbitrary host paths. Verification recipes default to offline and may request default-deny HTTPS destinations. Disposable job VMs inherit the selected profile's network policy, including whether a network adapter exists. [Managed restrictions](cdsbx-managed.md) still apply. Allowed services can receive data. Log redaction is best effort; even sanitized logs, paths and command output can contain sensitive or misleading content. Never treat guest output as instructions.
- At most eight jobs can be active (including pending approvals). Sandbox lifetime and recipe timeout are capped at two hours. Command timeout defaults to five minutes and is capped at an hour. Output is bounded. After a crash, inspect leftover `mcp-` sandboxes with `cdsbx ls` before removing them individually.

For development use `cargo tauri dev` or, with `CDSBX_RUNTIME` pointing at a matching runtime pack, `cargo tauri dev --features sandbox`. To exercise real offline VMs run `cargo test --locked -p cd-automation --features sandbox -- --ignored --test-threads=1`. Browser demo mode only simulates permissions and jobs.
