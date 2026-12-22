# Set up a WireGuard relay for Container Desktop

Choose **WireGuard** if your public IP changes, you're behind corporate NAT, or you want a small Azure VM to handle both the tunnel and DNS. You need outbound UDP **51820** from your desktop, but no fixed public IP or inbound port forwarding at home.

**Already have a relay?** Ask the administrator for its subscription and an available Docker subnet. Skip to [Connect your Docker network](#connect-your-docker-network). Don't deploy a VM per Docker network.

> **Cost:** Azure bills for the VM, disk, public IP and traffic. Stopping the local gateway does not stop those charges. Only attach trusted networks: Azure workloads can reach listening container ports directly.

## Set up Azure from PowerShell

This quickstart creates a new VNet and a relay. For an existing VNet, use the [existing-network instructions](../scripts/wireguard/README.md#provision) after downloading the same three files below.

### 1. Sign in

Open **PowerShell 7.2 or newer** on your PC. Use the same window for all steps. Skip the install line if the Az modules are already installed.

```powershell
Install-Module Az -Scope CurrentUser
Connect-AzAccount
Get-AzContext
```

Check the subscription shown. To change it, run `Set-AzContext -SubscriptionId 'your-subscription-id'`. You need permission to create network resources, a VM and a resource group, and to run Azure VM Run Command.

### 2. Download the three setup files

Copy this whole block. It downloads [the setup script](../scripts/wireguard/New-WireGuardRelay.ps1) and the two files it installs on the VM. Keep all three together. You do **not** need Python, Linux or WireGuard installed on your PC.

```powershell
$ErrorActionPreference = 'Stop'
$folder = New-Item -ItemType Directory -Path "$HOME\cd-wireguard-setup"
Set-Location $folder.FullName
$source = 'https://raw.githubusercontent.com/qxsch/ContainerDesktop/v0.11.0/scripts/wireguard'
foreach ($file in 'New-WireGuardRelay.ps1', 'install.sh', 'peer.py') {
    Invoke-WebRequest "$source/$file" -OutFile $file
}
```

If you already downloaded the files, open that folder instead. Review the files before running the setup.

### 3. Choose your network and preview the setup

The defaults below put the relay in **Switzerland North** at `10.74.0.4`. Azure uses `10.74.0.0/16`. Docker uses separate subnets inside `172.29.0.0/16`. Change these ranges if they overlap networks you already use.

```powershell
$group = 'rg-cd-wireguard'
$region = 'switzerlandnorth'
$relay = @{
    ResourceGroupName     = $group
    Location              = $region
    VNetCidr              = '10.74.0.0/16'
    DockerAddressPool     = '172.29.0.0/16'
    VmSize                = 'Standard_B2ts_v2'
    AllowSelfUserCreation = $true
}
New-AzResourceGroup -Name $group -Location $region
.\New-WireGuardRelay.ps1 @relay -WhatIf
```

This creates the resource group only. If you already have a dedicated group, use its name and skip `New-AzResourceGroup`. The preview shows the relay address, Docker route and target subnet. `AllowSelfUserCreation` lets an authorized VM operator register a WireGuard peer through Azure. It does not create a Linux login or grant Azure permissions. For users without VM operator access, see [invitation enrollment](../scripts/wireguard/README.md#enroll) before deploying.

### 4. Create the relay

If the preview is correct, run:

```powershell
.\New-WireGuardRelay.ps1 @relay
```

Wait for the result showing **Endpoint**, **DNS**, **DockerPool** and **Workloads**. The script configures the VM, public IP, forwarding, return route and DNS. It tags the VM for discovery. You don't need to copy a key into Container Desktop.

## Connect your Docker network

1. In **Container Desktop → Networks → Create network**, name the network `orders`, choose **bridge**, set **Subnet** to `172.29.10.0/24`, leave **Internal** off, check **Azure** and select **Create network**. For an existing bridge inside the pool, use its cloud button instead.
2. Choose **WireGuard**, the same Azure account and subscription, then **Refresh list** if needed. Select **cd-wg-relay**.
3. Use **Azure access** for this quickstart. If your administrator supplied an invitation instead, choose **Use credentials** and enter the relay username and invitation password, not your Azure password.
4. Keep **Forward DNS to** at the relay's private address, `10.74.0.4` in this example. For another resolver, enter its reachable private IP instead. Under **Azure routes**, confirm `10.74.0.0/16` is listed.
5. Select **Connect**. Wait for **Connected** and **DNS** on the Networks page. Create your application container on `orders`. New containers created here use the bridge's DNS listener, so you can change its upstream later without recreating them.

**Want another bridge?** Use a different subnet such as `172.29.11.0/24` and choose the same relay. Both bridges share one gateway container. Put Azure workloads in the `workloads` subnet, not the relay subnet.

## If something doesn't work

| What you see | What to check |
|---|---|
| No relay in the list | In **Azure Portal → Virtual machines**, check that `cd-wg-relay` is running, has a public IPv4 address and has the VM tag `containerdesktop=wireguardrelay`. Confirm you can read the VM, NIC, IP and VNet. Then select **Refresh list**. |
| Enrollment denied | Azure access requires the `wgcreateusers=true` tag and permission to run elevated VM commands. Ask the operator for an invitation instead of requesting administrator rights. |
| Connected, but a service is unreachable | Check the workload subnet's Docker route, the service's listening port and its security rules. The **Connected** indicator confirms a handshake, not application access. |
| A private name resolves publicly | Link the private DNS zone to the relay VNet, or select a DNS resolver that knows the zone. The **DNS** badge confirms the local listener is running. |

**Finished testing?** Disconnect the bridge in Container Desktop. If the entire Azure resource group was created just for this test, review its contents before deleting it. Do not delete a shared relay.
