# Container Desktop WireGuard relay

Use a dedicated Linux relay in the Azure VNet. The VM provides WireGuard and forwards DNS to Azure's `168.63.129.16` **from inside the VNet**. Link any required private DNS zones to this VNet. The desktop does not need a static public IP. The VM, disk, static public IP and traffic incur Azure charges.

## Provision

Use PowerShell 7.2 or later, Az.Accounts, Az.Compute, Az.Network and Az.Resources. Sign in with `Connect-AzAccount`, check `Get-AzContext` and create the target resource group first. The script uses the current subscription. Preview with `-WhatIf`, then remove that switch to deploy.

```powershell
.\scripts\wireguard\New-WireGuardRelay.ps1 `
    -ResourceGroupName rg-hub -Location switzerlandnorth `
    -VNetCidr 10.74.0.0/16 -VmSize Standard_B2ts_v2 `
    -DockerAddressPool 172.29.0.0/16 -AllowSelfUserCreation -WhatIf
```

This creates a VNet with separate `/24` relay and workload subnets. For an existing VNet, supply the ID, an empty dedicated relay subnet and one or more workload subnet IDs **instead of** `-VNetCidr`:

```powershell
$vnet = Get-AzVirtualNetwork -ResourceGroupName rg-hub -Name hub
.\scripts\wireguard\New-WireGuardRelay.ps1 `
    -ResourceGroupName rg-hub -Location $vnet.Location `
    -VNetId $vnet.Id -RelaySubnetName relay `
    -WorkloadSubnetId ($vnet.Subnets | Where-Object Name -eq apps).Id `
    -DockerAddressPool 172.29.0.0/16 -AllowSelfUserCreation -WhatIf
```

Reserve a non-overlapping private Docker address pool, `/16` through `/30`. The script uses the first assignable address in the relay subnet, enables NIC and Linux forwarding, and routes the pool via that address on the selected workload subnets. It refuses to replace another route table. Review existing routes, peering, NSGs and subnet policies before deploying. The relay NIC opts into [Private Link forwarding without SNAT](https://learn.microsoft.com/azure/private-link/private-link-disable-snat); changing this tag on an existing NIC can reset existing private endpoint connections. Re-running with the same settings preserves peer keys but restarts the relay services.

## Enroll

Create a unique Docker bridge inside the pool, for example `docker network create --subnet 172.29.10.0/24 orders`. In **Networks → Connect to Azure → WireGuard**, select the subscription and relay. Confirm its VNet, Docker pool and forwarding settings. IP and DNS discovery require read access to the VM, instance view, NIC, public IP and VNet. `containerdesktop=wireguardrelay` on the VM enables discovery. The script also publishes `wgpool` and `wgpublickey` as non-secret metadata. Never put private keys or passwords in tags.

- **Azure access:** `-AllowSelfUserCreation` installs `cd-wg-onboard` and sets `wgcreateusers=true`. Only use this with trusted operators who already have permission to run elevated [Azure VM Run Command](https://learn.microsoft.com/azure/virtual-machines/linux/run-command). The tag does not grant permission. The desktop sends the public key and subnet to a fixed helper. No public SSH or enrollment port is required.
- **Use credentials:** specify `-EnrollmentDnsLabel <unique-label>` when provisioning to enable Caddy HTTPS enrollment on TCP 443 with the Azure public DNS name. This requires public certificate issuance and renewal. Supply `-SshPublicKey` for private administrative access; the script does not open public SSH or enable password sign-in. From a trusted private admin session on the relay, run `sudo /usr/local/sbin/cd-wg-peer invite alice 172.29.10.0/24`. Deliver the generated 15-minute invitation password securely. The user enters `alice` and the invitation password after verifying the HTTPS hostname. Never enter a VM or Azure password. The invitation binds to the first public key and exact subnet; retries with that same key are allowed until expiry.

The two switches can be combined. Without a supplied SSH key, administer through Azure. Each local VNet gateway uses one key for its attached Docker prefixes. A second device must not claim an existing prefix. The server refuses overlaps and denies peer-to-peer forwarding. Use `sudo wg show cdwg allowed-ips` on the relay to inspect assignments. `sudo /usr/local/sbin/cd-wg-peer remove 172.29.10.0/24 <client-public-key>` revokes just that subnet. A local-only disconnect does not release its remote assignment.

## Check connectivity

Check the gateway handshake and traffic in **Networks**, then check a private service by its usual FQDN. For a Blob private endpoint, link `privatelink.blob.core.windows.net` to the hub and query `<account>.blob.core.windows.net`. A private address plus a valid TLS handshake demonstrates the private path; access to data still requires storage authorization. To check the reverse direction, connect from a VM on a routed workload subnet to a test service listening on the container IP. Do not assume a handshake alone proves both directions.

The opt-in `cargo test -p cd-engine --test wireguard -- --ignored --nocapture` test performs a real enrollment. Set `CD_TEST_RELAY_ID` to the full VM resource ID in the default Az subscription, `CD_TEST_ENGINE` to the Docker endpoint, and `CD_TEST_BRIDGE` to a dedicated bridge name. It leaves the attachment available for bidirectional tests; disconnect it explicitly to revoke it.
