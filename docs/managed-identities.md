# Managed identities for containers

Container Desktop can answer the Azure [managed identity token endpoint](https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/how-to-use-vm-token#get-a-token-using-http) for Linux containers, so code written for a VM's system-assigned identity runs unchanged on your workstation. Each assigned container gets tokens of an Entra ID service principal.

## Set up

1. Sign in with [Az PowerShell](https://learn.microsoft.com/powershell/azure/install-azure-powershell): `Connect-AzAccount`.
2. Open **Identities** (below Networks) and choose **Add identity**. Pick the Az context, then create a new service principal or choose an existing application. Your account needs permission to register applications or to add credentials to the chosen one.
3. Give the service principal the Azure roles your containers need, for example with `New-AzRoleAssignment`. Container Desktop does not assign roles.
4. In **Containers** on the same page, pick the identity for a running container. The assignment follows the container name, so a recreated container keeps it.

## Use it in a container

```sh
curl -H "Metadata: true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F"
```

Azure SDKs using `ManagedIdentityCredential` or `DefaultAzureCredential` call the same address. The request needs the `Metadata: true` header. `client_id` and `object_id` are accepted when they match the assigned identity; `msi_res_id` is not. A container without an identity gets `400 {"error":"invalid_request","error_description":"Identity not found"}`. Errors from Entra ID are passed on with their message.

## How it works

While at least one container has an identity, the app runs a small server (`cd-imds`, from `crates/imds-agent`) as a process in the built-in engine's VM: the `container-desktop` WSL distribution on Windows, the Lima VM on macOS. It is not a container and does not show up in Docker. It redirects `169.254.169.254:80` from containers to itself and passes each request to the app over its standard input and output. The app finds the caller by its private IP address and requests the token from Entra ID with the service principal's secret. The server holds no credentials, and stops when nothing is assigned or the app quits.

The secret never enters a container, its environment or the engine. It is kept in your operating system's credential store; names, IDs and assignments are in `identities.json` in the app's data folder.

## Secrets

Each secret is valid for 30 days. The app renews it 5 days before it expires and removes the previous one it added. Renewal needs the app to be running and the Az context to still be signed in; a failure is shown on the identity. **Renew** does it immediately. Removing an identity removes the secret from Entra ID; for applications created here you can also delete the application.

## Limitations

- Identities work only with Container Desktop's built-in engine (full edition), while it is the selected engine. Docker Desktop, Rancher Desktop and remote engines are not supported.
- Tokens are only available while Container Desktop runs (closing the window to the tray is fine).
- Containers with `host` or `none` networking cannot be assigned, and containers only on `--internal` networks have no route to the endpoint.
- The caller is identified by IP address. A container with the `NET_RAW` capability (Docker's default) could spoof the address of another container on the same bridge network. Put containers with different identities on separate networks, or drop `NET_RAW`, if you do not trust all of them.
- Only system-assigned style requests for the VM endpoint are emulated. App Service, Arc and workload identity protocols are not.
