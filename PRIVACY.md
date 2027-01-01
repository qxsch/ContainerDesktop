# Container Desktop privacy policy

Last updated: 1 January 2027

This policy covers **Container Desktop** (`qxsch.ContainerDesktop`, full edition) and **Container Desktop UI** (`qxsch.ContainerDesktop.UI`, UI-only edition), published by [qxsch](https://github.com/qxsch). It applies to version 0.10.0 and later, including the macOS app where available. Features described below apply only to versions and platforms that include them.

**Container Desktop runs locally on your workstation. It does not send usage telemetry or diagnostic reports back to the publisher.** You do not need a Container Desktop account. The app checks GitHub for updates by default. This is a request for release information, not a telemetry upload.

The UI edition connects directly to your existing container engine. The full edition also provides a local engine in a WSL 2 distribution on Windows or a virtual machine on macOS. Container Desktop does not route your logs, files, terminal sessions or credentials through a publisher-operated service.

Running locally does not mean working offline. Your selected engine, workloads and integrations can exchange data with other systems. For example, pulling an image contacts a registry. If you choose to export diagnostics through OpenTelemetry, you choose the destination; no collector is configured by default.

## What the app accesses and why

- **Containers and projects.** To display and manage workloads, the app reads engine endpoints, resource names and IDs, configuration, environment variables, labels, events, logs, resource usage and network addresses. These may identify people, machines or private services. The app sends commands, terminal input, files and build contexts to the selected engine and displays the results. A mounted host folder gives the workload access to its contents, including write access unless mounted read-only. Workloads and shells may keep their own logs and command history.
- **Images, registries and backups.** Browsing, pulling, building and publishing can send registry hosts, repository names, search terms, tags and authentication information to the engine, registries, mirrors and their authentication services. Publishing sends image contents. [Volume backups](docs/volumes.md) can send a complete archive and identifying metadata to a registry you choose, including on a schedule. Optional archive encryption does not hide the tag or manifest.
- **Credentials.** Docker tools and the app can use Docker configuration, credential helpers and the operating system's credential store. In versions with [registry sign-in](docs/registries.md#credentials), the app keeps a session username and password or token in memory until logout or exit. Logging out of that session does not remove credentials saved by Docker or a cloud provider. Use the corresponding tool to remove those credentials.
- **Kubernetes.** Enabling the local cluster creates a data volume and a kubeconfig containing access credentials in `~/.kube/container-desktop.yaml`. An optional merge updates `~/.kube/config` and can leave a backup named `config.cd-backup`. Cluster operations exchange resource definitions, logs, commands and files with the cluster. Version checks contact `update.k3s.io`; installing workloads or charts can contact image registries and Helm repositories.
- **Sandboxes and automation.** Where available, sandboxes can hold copies of project files, command output and private disks. Local network logs can include destinations and paths; [optional audit logging](docs/cdsbx-audit.md) can also write to Windows Event Log. A paired [MCP client](docs/mcp.md) can receive project information, logs, files or job results within its permissions. The desktop saves permission records and token hashes locally. Exported client files can contain working access tokens. Clients, agents and workloads may forward data to their own providers.

## Optional Azure site-to-site VPN

**The VPN is off by default.** Container Desktop connects a Docker network to Azure only when you configure and connect that network. Once configured, the gateway can reconnect automatically when the engine restarts. You can stop the gateway or disconnect the network.

**Azure resource discovery runs only at your request.** Opening Azure VPN setup can automatically list subscriptions, gateways or relays using your Az PowerShell context, before you connect. The app does not scan your Azure account on startup or periodically in the background.

The app caches short-lived Azure Resource Manager tokens in memory and sends authenticated requests to Microsoft for discovery and to configure gateways, connections, IP addresses and subnets. Public IP detection during setup can contact ipify, Amazon or Cloudflare. WireGuard enrollment can send a public key, subnet and invitation credentials to your relay.

The gateway stores keys and configuration in a Docker volume accessible to engine administrators. Connected networks exchange traffic in both directions, and configured DNS servers receive queries.

## Optional managed identities

[Managed identities](docs/managed-identities.md) are off until you add one and assign it to a container. The app then uses your Az PowerShell context to create or select applications and their client secrets in Entra ID, including automatic renewal of those secrets. Secrets are kept in the operating system's credential store and are sent only to Microsoft to request tokens. Assigned containers receive the access tokens, and the app keeps the last 100 token requests (time, container, identity, resource and result) in memory. Removing an identity removes it from the app and asks Entra ID to remove the secret the app added.

## Network requests and diagnostics

**Updates.** By default, the app periodically asks GitHub for the latest release. GitHub receives the source IP address and a user agent containing the app version. Choosing **Update now** requests the installer for your platform and edition. The update check does not upload workload contents. On versions with **Settings > Disable update check**, the choice lasts until you quit the app. Supported Windows installers accept `DISABLEAUTOUPDATECHECK=1` to start with checks off. Version 0.10.0 checks automatically without these controls.

**Downloads and analysis.** Setup may download WSL from GitHub or a Debian image for the macOS engine. The engine can pull helper images. Image analysis tools such as Syft, Trivy and Grype read image contents locally and can download tools and vulnerability databases from GitHub or their providers. Network services can see your IP address, request time, requested resource and client information. Their operators control their own logs and retention.

**Diagnostics in newer versions.** The app keeps up to 1,000 recent diagnostic events in memory. Creating a support bundle writes app, platform and engine details, recent activity, warnings and any selected network or Kubernetes summaries to a local folder. It does not submit the bundle. Review and redact it before sharing.

**OpenTelemetry export is off by default.** If enabled in **Diagnostics**, the app sends its name and version, sampled operation names, status, timing and generated trace and span identifiers to the collector you configure. **Test endpoint** sends a test event even if export is off. Use a trusted HTTPS endpoint. Disable export and save the settings to stop future exports. This does not erase data already received by the collector.

## Retention and deletion

Closing the window to the tray may leave the app running. Quit it to end the session. Unless a retention limit is noted below, expect saved data to remain until you or the system managing it remove it. **Uninstalling the app does not delete all data.**

The app uses its webview's local storage and per-user configuration and data directories. On Windows these include `%APPDATA%\dev.qxsch.containerdesktop` and `%LOCALAPPDATA%\dev.qxsch.containerdesktop`. Back up anything needed before removing app data.

| Data | Where it stays and how to remove it |
| --- | --- |
| Preferences and activity | App data can contain selected contexts, registry hosts, project paths, build output, reports and diagnostic settings. Current versions keep up to 50 build records and reports for the 200 most recently scanned images, and discard TCP connection records not seen for 48 hours as tracking runs. Clear build history in the app. Remove unneeded reports and support bundles after quitting. |
| Engine and cluster | Delete containers, images and volumes in the selected engine. Use Kubernetes **Remove completely** to remove the managed cluster and its configuration entries; check for separate kubeconfig backups. The full edition's **Resources > Full reset** deletes the built-in engine's data disk, unlike a system-only reset. On Windows, uninstalling leaves the WSL data disk in place. On macOS the bundled engine uses `~/.container-desktop`. An external engine and mounted host files are managed separately. |
| Backups and exports | Save points and backups can outlive the source volume. Automatic retention applies to the copies covered by that policy. Delete manual copies, exports and registry copies separately. Removing a local backup does not remove its registry copy. |
| VPN and remote resources | Disconnect networks and review the option to remove Azure resources. Stopping a gateway does not remove cloud resources or revoke credentials. Remove unused gateway volumes, relay peers and credentials separately. |
| Sandboxes and clients | Stopping a sandbox retains its disk. Delete unwanted instances, snapshots, exported files and job artifacts. On Windows, sandbox data under `%LOCALAPPDATA%\cdsbx` survives uninstall. Revoke client access in the app and remove exported credentials. Deleting a client file alone does not revoke the grant. |

For data shared with a registry, cloud service, telemetry collector or other recipient, use that service's controls or contact its operator. The publisher cannot remove data from your device or those services on your behalf.

## Questions and changes

Contact [qxsch through the Container Desktop issue tracker](https://github.com/qxsch/ContainerDesktop/issues) for privacy questions or corrections. Issues are public. Do not post personal information, logs, credentials or support bundles there. Changes to this policy appear on this page with a revised date and in its [revision history](https://github.com/qxsch/ContainerDesktop/commits/main/PRIVACY.md).
