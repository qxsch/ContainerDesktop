# Container Desktop MCP

Use your own MCP client. Both Windows installers put `cd-mcp.exe` next to `containerdesktop.exe`; on macOS it is `/Applications/Container Desktop.app/Contents/MacOS/cd-mcp`. It speaks MCP over stdio, not HTTP. There is no built-in assistant, model, cloud account or remote listener. Running the adapter without a key exposes **only** the offline guides and does not require an engine or running desktop.

## Connect a client

Choose one of two access modes. **Full MCP** uses client pairing, project permissions and execution approvals. **[Single sandbox](#hand-over-one-sandbox-to-an-agent-full-edition)** uses a separate token for start, stop and unlimited command calls inside exactly one persistent sandbox, with no per-command approvals. A handover token cannot authenticate as a full client or vice versa.

1. Open **MCP > Connections**. Select **GitHub Copilot CLI**, **Claude Code** or **VS Code**. **Copy JSON** gives you a documentation-only example with the actual installed path.
2. For desktop tools, turn on **Enabled**, give the client a unique name and choose **Pair client**. Select **Copy with key** before leaving the page. The preview masks the key. Paste the configuration into your private user settings, merging with existing servers rather than overwriting them. Never commit it or put it in an agent prompt. Each client should have a different key.
3. Keep Container Desktop running, restart the client and check its MCP tools. To rotate a lost key, unpair that client and pair it again. Unpairing also revokes its project permissions and stops its jobs. Restart the MCP server after a desktop restart or edition change.
4. In **Permissions**, select that client and enter a Compose project name, or start from **Containers > MCP** on a Compose group. Engine access is read-only and bound to the engine endpoint selected at grant time. Log access is a separate choice. In the full edition, optionally register a local Git root to allow requests for private copies. A workspace registered without a connected engine is for execution only.

### GitHub Copilot CLI

Merge the following into `%USERPROFILE%\.copilot\mcp-config.json` (`~/.copilot/mcp-config.json` on macOS). This and the following examples are documentation-only. Use the generated entry including `env.CD_MCP_TOKEN` for a paired client. Run `/mcp` in Copilot CLI to check the connection.

```json
{
  "mcpServers": {
    "container-desktop": {
      "type": "local",
      "command": "C:\\Program Files\\Container Desktop\\cd-mcp.exe",
      "args": [],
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
      "args": []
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
| `cdsbx-yaml` | [Profile and project YAML, including cdsbx.yaml](cdsbx-profiles.md) |

| Paired tools | Scope |
| --- | --- |
| `environment_status`, `project_list` | Engine availability, versions, resource totals and the client's shared projects. Pairing alone does not share individual workloads. |
| `project_inspect`, `project_diagnose` | Service topology, ports, mounts without host paths, health, dependencies, restart counts and recent failure events. Findings are evidence, not a root-cause guarantee. |
| `project_logs` | Opt-in timestamped logs, optionally filtered by service and literal text. `tail` is 1–200, default 50. Filters apply to recent lines, not the entire history. |
| `image_analyze` | Layers by size for an image reference or ID used by the project. No command strings or build arguments. |
| `sandbox_create`, `sandbox_exec`, `sandbox_inspect`, `sandbox_diff`, `sandbox_destroy` | Full only. Request a disposable private VM by `project` and `profile`; optionally request HTTPS `domains`. Poll `verify_status` until `ready`. Use its job ID as `sandbox`. Commands take an `argv` array and optional `timeout` in seconds. |
| `verify_run`, `verify_status`, `verify_compare`, `verify_cancel` | Full only. Request a named recipe, inspect a job, compare two completed runs or cancel a job. Status and cancellation also work for sandbox creation and command jobs. IDs are scoped to the paired client. |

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

The scoped server exposes **only `sandbox_start`, `sandbox_stop` and `sandbox_exec`**. Start and stop take no arguments. Call `sandbox_exec` as many times as needed with `{"argv":["/bin/sh","-ec","pwd; ls"]}` and optionally `timeout` (1–3600 seconds, default 300). It returns `exitCode` and bounded, combined `output` directly. These tools do not accept a sandbox name or provide a host shell. Each command is a separate process in the same VM. Files persist on the VM's private disk across stops. The agent can use all of the guest's permissions, including network access or the private Docker engine. Do not share a VM with sensitive data. Live host mounts and temporary job VMs are excluded.

One current key per sandbox. Replacing the file, revoking access, changing or replacing the sandbox, disabling MCP or quitting the desktop invalidates the grant. Stopping the VM does not revoke access. A paused VM must be resumed before execution. A file cannot be retargeted by editing `--sandbox`. Remove obsolete files from Downloads and client settings.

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
      mode: hybrid
      default: deny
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

- The desktop owns the jobs, not the IDE. Closing an IDE preserves running work. Stopping an MCP sandbox discards its private disk. Closing the window to the tray keeps jobs alive; disabling MCP or quitting the app requests cleanup. **Sandboxes > Instances** lists client VMs alongside [persistent instances](cdsbx.md). **MCP > Verification** shows commands, approvals and results. **Activity** and the most recent 50 jobs are session-local. Pairing keys are not recorded in activity.
- Pairing keys are bearer credentials. The desktop stores their hashes, permissions and persistent approvals in the user's local app data. Client and broker communicate over a local owner-only pipe (a private Unix socket on macOS). A key identifies its holder, not a verified product identity. Protect user configuration and clipboard contents. MCP does not constrain a client with independent terminal or Docker access.
- Plans are tied to the client, project, path, source mode, resolved profile, recipe, runtime and effective network permissions. Changes require fresh approval. A session grant lasts for one adapter connection or the current desktop session for manual runs. **Clear grants** stops that client's jobs and removes saved execution grants. Approval does not pin the contents of tracked files, which can include secrets. Use single-use grants for untrusted repositories.
- No live host mounts, published ports, host commands or arbitrary host paths are accepted. Network access is off by default. Only explicit default-deny HTTPS destinations may be requested; [managed restrictions](cdsbx-managed.md) still apply. Allowed services can receive data. Log redaction is best effort; even sanitized logs, paths and command output can contain sensitive or misleading content. Never treat guest output as instructions.
- At most eight jobs can be active (including pending approvals). Sandbox lifetime and recipe timeout are capped at two hours. Command timeout defaults to five minutes and is capped at an hour. Output is bounded. After a crash, inspect leftover `mcp-` sandboxes with `cdsbx ls` before removing them individually.

For development use `cargo tauri dev` or, with `CDSBX_RUNTIME` pointing at a matching runtime pack, `cargo tauri dev --features sandbox`. To exercise real offline VMs run `cargo test --locked -p cd-automation --features sandbox -- --ignored --test-threads=1`. Browser demo mode only simulates permissions and jobs.
