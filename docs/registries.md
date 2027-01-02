# Registries and publishing

Open **Images → Registries**. Browsing runs from the desktop over HTTPS, even with no engine connected. Choose a registry or add a hostname such as `registry.example.com:5000`. **Settings → Registry** manages the same hosts and credentials. **Check health** tests the registry's `/v2/` endpoint, not permission to read or write a particular image.

| Registry | Browse | Example repository |
|---|---|---|
| Docker Hub | Enter a namespace, such as `library` for official images. | `library/nginx` |
| GitHub Container Registry | Enter an organization or user. | `devcontainers/base` |
| Microsoft Artifact Registry | Browse the registry catalog. | `dotnet/runtime` |
| Quay.io | Enter a namespace. | `prometheus/prometheus` |
| Private or cloud registry | Add its HTTPS host. Browsing requires the registry to support and allow the Docker v2 catalog. | `team/web` |

Docker Hub, GitHub and Quay namespace listings use public provider APIs, without registry credentials. If listing is unavailable, restricted or rate-limited, enter the repository directly and select **List tags** or enter a known tag or SHA-256 digest and select **Inspect**. The repository field excludes the registry, tag and digest.

## Credentials

**Use Docker** is the default. The desktop reads the Docker configuration (`DOCKER_CONFIG` or `~/.docker`), selecting the per-registry `credHelpers` entry, global `credsStore` or existing `auths` entry in that order. For example, sign in with your cloud provider and configure its Docker credential helper for the exact ECR or Google Artifact Registry hostname. For Azure Container Registry, add the `<name>.azurecr.io` host and use existing Docker credentials or a session login. The app doesn't install helpers, change Docker's credentials or start a cloud CLI sign-in.

**Log in** uses a username and password or token for the selected host until the app exits. A public `/v2/` endpoint may defer checking credentials until repository access. **Log out / anonymous** discards the session login and bypasses Docker credentials for that host until you select **Use Docker** or restart the app. Saved registry preferences contain hostnames only. Removing a custom host clears the app's override, not the Docker login.

Browsing supports Basic and Bearer authentication over HTTPS. Token endpoints must be on the registry origin, except for Docker Hub's `auth.docker.io/token`. Blob redirects use fresh HTTPS requests without registry credentials. Docker identity tokens are for engine transfers only; use a session token or anonymous access to browse. Authenticated transfers require a local engine socket or named pipe. The selected engine handles the transfer and uses its own network, trust and mirror settings. Image pulls and pushes, pulls for a new container and [volume backup transfers](volumes.md#backups) use the selected host's credential mode. MCP pulls stay anonymous.

## Inspect and transfer

**Inspect** reads manifest metadata and, for a single image, the config. Select an index entry to inspect a platform or attached attestation. **Find artifacts** lists OCI referrers for the displayed digest and checks legacy Cosign signature and attestation tags. The browser shows metadata and text payloads without verifying them. To verify the Cosign signatures of local images, and of the images an update would bring, against signers you trust, use [Images → Updates](image-updates.md#signatures).

Choose a platform, then **Browse image filesystem** to download all its layers and see the paths left after overwrites and deletions. Filter by path, or choose **Browse files** on a single tar or gzip layer to see only its changes, including whiteouts. **Preview** downloads the file's source layer again to read a regular text file up to 64 KiB. No layers are imported, extracted to disk or run. Per layer the limits are 128 MiB compressed, 512 MiB expanded, 50,000 entries and 4 MiB of paths. The merged view allows up to 128 layers, 512 MiB compressed, 1 GiB expanded, 100,000 entries and 8 MiB of paths in total. Artifact previews are limited to 4 MiB and metadata responses to 8 MiB. Zstd layers are unsupported.

**Pull** imports the selected tag or SHA-256 digest into the connected engine. It shares the [local image](../README.md#local-images) pull dialog and job progress. Hide the dialog to keep working or cancel the pull. Switching engines leaves the job on its original engine.

To publish, open **Images → Local**, choose the image's **Push to a registry** action, select the destination registry and enter a repository and tag. Confirm the full destination. Publishing may replace an existing remote tag; it refuses to overwrite another local image's tag. A new local destination tag remains even if the upload fails.

## Docker Hub mirrors

In **Settings → Docker Hub mirrors**, load the current list from the running built-in engine. Enter one trusted HTTPS origin per line, in priority order, or clear the list to remove mirrors. Health checks run from the desktop. **Save mirrors** updates only `registry-mirrors` in the guest's `/etc/docker/daemon.json` after daemon validation. Stop and start the built-in engine in **Resources** to apply the changes. External engines must be configured separately.

A mirror or private registry behind a TLS-inspecting proxy, or with a certificate from an internal CA, needs that CA in **Settings → Proxies and certificates**, which also sets the engine's HTTP proxy. See [Proxies and certificates](engine-network.md).
