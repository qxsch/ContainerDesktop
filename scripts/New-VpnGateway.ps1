#Requires -Version 7.2
#Requires -Modules Az.Accounts, Az.Network, Az.Resources
<#
.SYNOPSIS
Creates a new VNet and route-based Azure VPN gateway for Container Desktop.
.DESCRIPTION
Use an existing resource group and an unused private /16. This quickstart
does not change an existing VNet or create the site's VPN connection.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $ResourceGroupName,
    [Parameter(Mandatory)] [string] $Location,
    [string] $VNetCidr = '10.80.0.0/16'
)
$ErrorActionPreference = 'Stop'
$subscription = (Get-AzContext).Subscription
if (!$subscription.Id) { throw 'Run Connect-AzAccount first.' }
if ($VNetCidr -notmatch '^(10\.(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.0\.0/16$') {
    throw 'Choose an unused private /16 network, for example 10.80.0.0/16.'
}
$prefix = $Matches[1]
$Location = $Location.Replace(' ', '').ToLowerInvariant()
$target = "$($subscription.Name) ($($subscription.Id)) / $ResourceGroupName / $Location"
$plan = "Create cd-vpn-vnet ($VNetCidr), Standard public IP cd-vpn-ip and billable VpnGw1AZ gateway cd-vpn-gateway"
if (!$PSCmdlet.ShouldProcess($target, $plan)) { return }

Get-AzResourceGroup -Name $ResourceGroupName | Out-Null
$conflicts = Get-AzResource -ResourceGroupName $ResourceGroupName | Where-Object Name -in 'cd-vpn-vnet','cd-vpn-ip','cd-vpn-gateway'
if ($conflicts) { throw "Already present: $($conflicts.Name -join ', '). Check the existing deployment before continuing." }

$region = @{ ResourceGroupName = $ResourceGroupName; Location = $Location }
Write-Host "Creating the VNet and its two subnets in $target..."
$subnets = @(
    New-AzVirtualNetworkSubnetConfig -Name workloads -AddressPrefix "$prefix.1.0/24"
    New-AzVirtualNetworkSubnetConfig -Name GatewaySubnet -AddressPrefix "$prefix.255.0/27"
)
$vnet = New-AzVirtualNetwork @region -Name cd-vpn-vnet -AddressPrefix $VNetCidr -Subnet $subnets
$subnet = Get-AzVirtualNetworkSubnetConfig -VirtualNetwork $vnet -Name GatewaySubnet
$ip = New-AzPublicIpAddress @region -Name cd-vpn-ip -Sku Standard -AllocationMethod Static -IpAddressVersion IPv4
$config = New-AzVirtualNetworkGatewayIpConfig -Name gateway -SubnetId $subnet.Id -PublicIpAddressId $ip.Id
Write-Host 'Creating the Azure VPN gateway. This can take 45 minutes or more.'
$gateway = New-AzVirtualNetworkGateway @region -Name cd-vpn-gateway -GatewayType Vpn -VpnType RouteBased `
    -GatewaySku VpnGw1AZ -VpnGatewayGeneration Generation1 -IpConfigurations $config -EnableBgp $false
if ($gateway.ProvisioningState -ne 'Succeeded') { throw "Gateway state: $($gateway.ProvisioningState). Check the deployment in Azure." }
Write-Host 'Ready. In Container Desktop, select VPN Gateway, refresh the list and choose cd-vpn-gateway.'
