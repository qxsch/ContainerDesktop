# Proxies and certificates (full edition)

Behind a corporate proxy or a TLS-inspecting firewall, the built-in engine needs the proxy to pull images and the company's root certificate to trust what the proxy presents. Set both in **Settings → Proxies and certificates** (or choose **Engine proxy and certificates** in the command palette). The card appears when the built-in engine of the full edition is running. An external engine, such as Rancher Desktop or Docker Desktop, is configured in its own settings.

## What you can set

- **HTTP proxy** and **HTTPS proxy**: `http://`, `https://` or `socks5://` with a host and an optional port and `user:password@`, without a path, for example `http://proxy.corp.example:8080`. **Same as HTTP** copies the first into the second. The address must be reachable from the engine's VM.
- **Bypass the proxy for**: hosts, domains starting with a dot (`.corp.example`), IP ranges (`10.0.0.0/8`) and `*`, separated by commas.
- **Trusted CA certificates**: paste PEM certificates or import `.crt`, `.pem` or `.cer` files. The table shows each certificate's subject, issuer, expiry (with a warning 30 days before) and SHA-256 fingerprint. Only certificates are accepted, up to 64, and each is stored once.
- **Pass the proxy to new containers** and **Trust these certificates in new containers** (Windows only, see below).

**Save** checks the input, writes it to the data disk and validates the engine's configuration with `dockerd --validate` before anything is replaced. The settings apply when the engine starts next; the card says so and offers **Restart engine**, which stops the engine and starts it again. Every running container stops during the restart.

## Where it goes

Everything is kept on the data disk, so updates and a **System only reset** keep it; a **Full reset** deletes it.

| Setting | Stored in | Used by |
|---|---|---|
| Proxies | the `proxies` section of `/etc/docker/daemon.json` (`http-proxy`, `https-proxy`, `no-proxy`); other keys of the file are left alone | dockerd's own traffic: pulls, pushes and logins |
| Certificates | `/etc/docker/container-desktop/ca/<sha256>.crt` | At each start the guest copies them to `/usr/local/share/ca-certificates` and runs `update-ca-certificates`, so dockerd trusts them for registries and mirrors |
| New containers | `/etc/docker/container-desktop/network.json` | The engine's Windows pipe, when the engine starts |

`docker info` shows the engine's proxies with any password masked. The password itself is stored in plain text in `daemon.json`, and containers that get the proxy see it in their environment. Prefer a proxy that authenticates the machine, or one without credentials.

## New containers (Windows)

On Windows the full edition's engine is reached through a named pipe that the app serves. Every new container created through it (by the `docker` CLI, Compose, the app or VS Code Dev Containers) can get:

- **the proxy**: `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, in upper and lower case, unless the container sets either spelling itself;
- **the certificates**: the engine's CA bundle, public roots plus your certificates, mounted read-only at `/etc/ssl/certs/ca-certificates.crt`, with `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` pointing at it. A container that mounts something at that path, or at `/etc/ssl/certs`, `/etc/ssl` or `/etc`, keeps its own, and variables it sets win.

Existing containers are not changed; create them again to pick up new settings. Programs with their own trust store, such as Java's `cacerts`, still need the certificate added in the image.

Not covered:

- `RUN` steps of `docker build`. Pass `--build-arg HTTP_PROXY=…`, or set `proxies` in `~/.docker/config.json`, which the `docker` CLI passes to builds and to containers it starts.
- Containers created by the k3s cluster and clients that reach the engine's socket inside WSL directly rather than through the pipe.

## macOS

On macOS the engine and its pulls use the proxy and certificates the same way. New containers are not changed, because Lima forwards the engine's socket to the Mac untouched, so the two switches are off. Set `proxies` in `~/.docker/config.json` to have the `docker` CLI pass the proxy to new containers and builds, and mount certificates yourself where a container needs them.

## Related settings

- [Docker Hub mirrors](registries.md#docker-hub-mirrors) are on the same Settings page and stored in the same `daemon.json`.
- These settings are the engine's. The app's own connections (update checks, registry browsing, tool downloads and the Kubernetes release feed) don't use them.
