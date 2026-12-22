# Set up Azure VPN Gateway for Container Desktop

Choose **VPN Gateway** if your internet connection has a stable public IPv4 address. If your company sends connections through several public IPs, use the [WireGuard relay guide](azure-wireguard-relay.md) instead.

**Already have a route-based VPN gateway?** Skip to [Connect your Docker network](#connect-your-docker-network). Don't create a second gateway.

Choose **one** setup option below. PowerShell creates a new network from scratch. The Azure Portal option also works with an existing network. Both finish in Container Desktop.

> **Cost and time:** Azure bills for the gateway and public IP even when your desktop is offline. [Check pricing](https://azure.microsoft.com/pricing/details/vpn-gateway/) before deploying. Creation can take 45 minutes or longer. Use a network you trust: Azure workloads can connect directly to listening container ports.

## Option A: Set up Azure from PowerShell

Open **PowerShell 7.2 or newer** on your PC. You need permission to create a resource group and network resources. Run each block in the same window.

### 1. Sign in

If you already use Azure PowerShell, skip the install line.

```powershell
Install-Module Az -Scope CurrentUser
Connect-AzAccount
Get-AzContext
```

Check the subscription shown. If it's wrong, run `Set-AzContext -SubscriptionId 'your-subscription-id'` before continuing.

### 2. Download the setup script and preview the plan

[View the script](../scripts/New-VpnGateway.ps1) or download it into a new folder with the following block. Change the region or network if needed. The example uses a new Azure network `10.80.0.0/16`. It must not overlap your Docker networks, office network or other VPNs.

```powershell
$ErrorActionPreference = 'Stop'
$folder = New-Item -ItemType Directory -Path "$HOME\cd-vpn-setup"
Set-Location $folder.FullName
Invoke-WebRequest 'https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/scripts/New-VpnGateway.ps1' -OutFile .\New-VpnGateway.ps1

$group = 'rg-cd-vpn'
$region = 'switzerlandnorth'
$network = '10.80.0.0/16'
.\New-VpnGateway.ps1 -ResourceGroupName $group -Location $region -VNetCidr $network -WhatIf
```

`-WhatIf` shows the subscription and resources without creating them. The quickstart accepts a private `/16` and reserves separate subnets for workloads and the gateway. If you've already downloaded the file, use that folder instead of creating it again.

### 3. Create the gateway

Review the downloaded script. If the preview looks right, create a **new, dedicated** resource group and run the setup. If your administrator supplied an empty group, set `$group` to its name and skip the first line.

```powershell
New-AzResourceGroup -Name $group -Location $region
.\New-VpnGateway.ps1 -ResourceGroupName $group -Location $region -VNetCidr $network
```

Leave the window open until it says **Ready**. You now have `cd-vpn-vnet`, the public IP `cd-vpn-ip` and the gateway `cd-vpn-gateway`. Go straight to [Connect your Docker network](#connect-your-docker-network).

## Option B: Set up Azure in the portal

1. In [Azure Portal](https://portal.azure.com), open **Virtual networks**. Select your existing VNet, or choose **Create** and make `cd-vpn-vnet` in **Switzerland North** with address space `10.80.0.0/16` and workload subnet `10.80.1.0/24`.
2. Open the VNet → **Subnets → + Subnet**. Choose **Virtual Network Gateway** as the subnet purpose. Keep the exact name `GatewaySubnet`. Use an unused `/27` or larger, for example `10.80.255.0/27`. Do not attach a network security group to this subnet. If the subnet already exists, reuse it.
3. Open **Virtual network gateways → Create** and enter the following settings.

| Field | Choose |
|---|---|
| Name | `cd-vpn-gateway` |
| Region and virtual network | The same region and VNet as above |
| Gateway type / VPN type | **VPN** / **Route-based** |
| SKU / generation | **VpnGw1AZ** / **Generation 1** |
| Public IP | **Create new**, `cd-vpn-ip`, Standard, static IPv4 |
| Active-active mode / BGP | **Disabled** for both |

4. Select **Review + create → Create**. Wait for provisioning to show **Succeeded**. Do not manually create the local network gateway or connection; Container Desktop handles those.

## Connect your Docker network

1. In **Container Desktop → Networks**, choose the cloud button on an existing user-defined bridge. For a new one, choose **Create network**, name it `orders`, select **bridge**, enter `172.29.10.0/24` under **Subnet**, leave **Internal** off, check **Azure** and select **Create network**.
2. Choose **VPN Gateway**, the Azure account and subscription you used above. Select **Refresh list** if the list is empty, then choose `cd-vpn-gateway`.
3. Under **Azure routes**, confirm the Azure network is listed. Under **This machine's public address**, use your site's public egress IP, **not** the Azure gateway IP. If detection shows multiple addresses, confirm the VPN egress IP with your network team.
4. **Forward DNS to** is optional. For private names, enter a reachable DNS forwarder or Azure DNS Private Resolver **inbound** address. The VPN gateway itself isn't a DNS server.
5. Select **Connect**. Wait for **Connected** on the Networks page. Start a container on `orders` and check a private service you know is running. The tunnel can be connected even when a workload firewall blocks the service.

**Nothing appears?** Check the selected subscription, gateway provisioning state, public IP and permission to read the gateway and VNet. Policy-based gateways are not supported. **No answer?** Check that the site's public address is stable and outbound IKE/IPsec NAT traversal is allowed. **Finished testing?** Disconnect in Container Desktop first. If you created a disposable group, review its contents before deleting it in Azure to stop ongoing charges.
