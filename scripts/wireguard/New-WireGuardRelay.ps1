#Requires -Version 7.2
#Requires -Modules Az.Accounts, Az.Compute, Az.Network, Az.Resources
<#
.SYNOPSIS
Creates a Container Desktop WireGuard and DNS relay in the current Az subscription.
.DESCRIPTION
Use a new VNet or supply an empty, dedicated relay subnet and workload subnets
in an existing VNet. Never replaces a workload's existing route table.
Use -AllowSelfUserCreation for trusted VM operators and/or -EnrollmentDnsLabel
for a public HTTPS enrollment endpoint with single-use invitations.
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName='New')]
param(
    [Parameter(Mandatory)] [string] $ResourceGroupName,
    [Parameter(Mandatory)] [string] $Location,
    [Parameter(Mandatory, ParameterSetName='New')] [string] $VNetCidr,
    [Parameter(Mandatory, ParameterSetName='Existing')] [string] $VNetId,
    [Parameter(Mandatory, ParameterSetName='Existing')] [string] $RelaySubnetName,
    [Parameter(Mandatory, ParameterSetName='Existing')] [string[]] $WorkloadSubnetId,
    [Parameter(Mandatory)] [string] $DockerAddressPool,
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{1,48}[a-zA-Z0-9]$')] [string] $Name = 'cd-wg-relay',
    [string] $VmSize = 'Standard_B2ts_v2',
    [switch] $AllowSelfUserCreation,
    [ValidatePattern('^[a-z][a-z0-9-]{2,60}[a-z0-9]$')] [string] $EnrollmentDnsLabel,
    [string] $SshPublicKey
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Location = $Location.Replace(' ', '').ToLowerInvariant()
$subscription = (Get-AzContext).Subscription.Id
if (!$subscription) { throw 'Run Connect-AzAccount first.' }
if (!$AllowSelfUserCreation -and !$EnrollmentDnsLabel) { throw 'Specify -AllowSelfUserCreation or -EnrollmentDnsLabel.' }

function Read-Network([string]$Prefix) {
    if ($Prefix -notmatch '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') { throw "Invalid IPv4 prefix: $Prefix" }
    $bits = [int]$Matches[2]
    $ip = [ipaddress]$Matches[1]
    if ($bits -lt 1 -or $bits -gt 30 -or $ip.AddressFamily -ne 'InterNetwork') { throw "Invalid IPv4 range: $Prefix" }
    $bytes = $ip.GetAddressBytes()
    [array]::Reverse($bytes)
    $start = [long][BitConverter]::ToUInt32($bytes,0)
    $count = 1L -shl (32-$bits)
    if ($start % $count -or "$ip/$bits" -cne $Prefix) { throw "Use a canonical network prefix: $Prefix" }
    @{ Start=$start; End=$start+$count-1; Bits=$bits }
}
function IPv4([long]$Number) {
    $bytes = [BitConverter]::GetBytes([uint32]$Number)
    [array]::Reverse($bytes)
    ([ipaddress]::new($bytes)).ToString()
}
function Subnet([string]$Id) {
    $s = @($vnet.Subnets | Where-Object Id -eq $Id)
    if ($s.Count -ne 1 -or $s[0].Name -in 'GatewaySubnet','AzureFirewallSubnet','AzureBastionSubnet','RouteServerSubnet') {
        throw "Not an eligible subnet in the selected VNet: $Id"
    }
    $s[0]
}

$pool = Read-Network $DockerAddressPool
if ($DockerAddressPool -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)' -or $pool.Bits -lt 16) {
    throw 'Reserve a private Docker pool between /16 and /30.'
}
$existing = $PSCmdlet.ParameterSetName -eq 'Existing'
$rg = @{ResourceGroupName=$ResourceGroupName}
$resources = @(Get-AzResource @rg)
$owner = "cd-wg-$Name"
$tags = @{cdRelayOwner=$owner}
$vnetName = "$Name-vnet"
if ($existing) {
    if ($VNetId -notmatch "^/subscriptions/$subscription/resourceGroups/([^/]+)/providers/Microsoft.Network/virtualNetworks/([^/]+)$") {
        throw 'Supply a VNet resource ID in the selected subscription.'
    }
    $vnet = Get-AzVirtualNetwork -ResourceGroupName $Matches[1] -Name $Matches[2]
    if ($vnet.Location -ne $Location) { throw 'Location must match the existing VNet.' }
    $relay = Subnet "$VNetId/subnets/$RelaySubnetName"
    if (!$WorkloadSubnetId.Count -or $WorkloadSubnetId -contains $relay.Id) { throw 'Choose separate workload subnets.' }
    $ranges = @($vnet.AddressSpace.AddressPrefixes | Where-Object { $_ -notmatch ':' })
    $relayCidr = @($relay.AddressPrefix)[0]
} else {
    $space = Read-Network $VNetCidr
    if ($space.Bits -gt 23) { throw 'Use a /23 or larger address space for two /24 subnets.' }
    $ranges = @($VNetCidr)
    $relayCidr = "$(IPv4 $space.Start)/24"
    $appsCidr = "$(IPv4 ($space.Start + 256))/24"
    $RelaySubnetName = 'relay'
    $VNetId = "/subscriptions/$subscription/resourceGroups/$ResourceGroupName/providers/Microsoft.Network/virtualNetworks/$vnetName"
    $WorkloadSubnetId = @("$VNetId/subnets/workloads")
}
$relaySpace = Read-Network $relayCidr
if ($relaySpace.Bits -gt 29) { throw 'Relay subnet must be /29 or larger.' }
$private = IPv4 ($relaySpace.Start + 4)
foreach ($prefix in $ranges) {
    $r = Read-Network $prefix
    if ($r.Start -le $pool.End -and $pool.Start -le $r.End) { throw "Docker pool overlaps $prefix." }
}
$routeId = "/subscriptions/$subscription/resourceGroups/$ResourceGroupName/providers/Microsoft.Network/routeTables/$Name-rt"
if ($existing) {
    foreach ($id in $WorkloadSubnetId) {
        $s = Subnet $id
        if ($s.RouteTable -and $s.RouteTable.Id -ne $routeId) { throw "Refusing to replace the route table on $id." }
    }
    if ($relay.RouteTable -or $relay.Delegations.Count -or ($relay.IpConfigurations | Where-Object { $_.Id -notlike "*/networkInterfaces/$Name-nic/ipConfigurations/*" })) {
        throw 'Choose a dedicated, non-delegated relay subnet without a route table.'
    }
}
$names = @($Name,"$Name-nic","$Name-nsg","$Name-ip","$Name-rt")
if (!$existing) { $names += $vnetName }
foreach ($item in $resources | Where-Object Name -in $names) {
    if ($item.Tags.cdRelayOwner -ne $owner) { throw "Refusing to adopt $($item.ResourceId)." }
}
if (!$PSCmdlet.ShouldProcess("$subscription / $ResourceGroupName ($Location)", "Create or repair $Name ($VmSize), public IP, WireGuard/DNS on $private, route $DockerAddressPool on $($WorkloadSubnetId -join ', ')")) { return }

$create = @{ResourceGroupName=$ResourceGroupName; Location=$Location; Tag=$tags; Force=$true}
if ($resources.Name -contains "$Name-rt") {
    $rt = Get-AzRouteTable @rg -Name "$Name-rt"
    if ($rt.Routes.Count -ne 1 -or $rt.Routes[0].AddressPrefix -ne $DockerAddressPool -or $rt.Routes[0].NextHopIpAddress -ne $private) {
        throw 'The existing relay route differs. Review it before changing prefixes.'
    }
} else {
    $route = New-AzRouteConfig -Name docker -AddressPrefix $DockerAddressPool -NextHopType VirtualAppliance -NextHopIpAddress $private
    $rt = New-AzRouteTable @create -Name "$Name-rt" -Route $route
}
if (!$existing) {
    if ($resources.Name -contains $vnetName) {
        $vnet = Get-AzVirtualNetwork @rg -Name $vnetName
        if ($vnet.AddressSpace.AddressPrefixes -notcontains $VNetCidr) { throw 'Existing VNet has a different address space.' }
    } else {
        $subnets = @(
            New-AzVirtualNetworkSubnetConfig -Name relay -AddressPrefix $relayCidr
            New-AzVirtualNetworkSubnetConfig -Name workloads -AddressPrefix $appsCidr -RouteTable $rt
        )
        $vnet = New-AzVirtualNetwork @create -Name $vnetName -AddressPrefix $VNetCidr -Subnet $subnets
    }
    $relay = Subnet "$VNetId/subnets/relay"
}
$rules = @(New-AzNetworkSecurityRuleConfig -Name WireGuard -Direction Inbound -Priority 110 -Access Allow -Protocol Udp -SourceAddressPrefix Internet -SourcePortRange '*' -DestinationAddressPrefix $private -DestinationPortRange 51820)
# Forwarded packets retain their original addresses, not the NIC's address.
$rules += New-AzNetworkSecurityRuleConfig -Name ToDocker -Direction Inbound -Priority 130 -Access Allow -Protocol '*' -SourceAddressPrefix $ranges -SourcePortRange '*' -DestinationAddressPrefix $DockerAddressPool -DestinationPortRange '*'
$rules += New-AzNetworkSecurityRuleConfig -Name FromDocker -Direction Outbound -Priority 130 -Access Allow -Protocol '*' -SourceAddressPrefix $DockerAddressPool -SourcePortRange '*' -DestinationAddressPrefix $ranges -DestinationPortRange '*'
$ipOpts = @{}
if ($EnrollmentDnsLabel) {
    $ipOpts.DomainNameLabel = $EnrollmentDnsLabel
    $rules += New-AzNetworkSecurityRuleConfig -Name Enrollment -Direction Inbound -Priority 120 -Access Allow -Protocol Tcp -SourceAddressPrefix Internet -SourcePortRange '*' -DestinationAddressPrefix $private -DestinationPortRange 443
}
if ($resources.Name -contains "$Name-ip") {
    $pip = Get-AzPublicIpAddress @rg -Name "$Name-ip"
    if ([string]$pip.DnsSettings.DomainNameLabel -ne $EnrollmentDnsLabel) { throw 'Public DNS label differs from the existing deployment.' }
} else {
    $pip = New-AzPublicIpAddress @create @ipOpts -Name "$Name-ip" -AllocationMethod Static -Sku Standard
}
if ($resources.Name -contains "$Name-nsg") {
    $nsg = Get-AzNetworkSecurityGroup @rg -Name "$Name-nsg"
    $missing = @($rules | Where-Object { $_.Name -notin $nsg.SecurityRules.Name })
    if ($missing) {
        foreach ($rule in $missing) { $nsg.SecurityRules.Add($rule) }
        $nsg = $nsg | Set-AzNetworkSecurityGroup
    }
} else {
    $nsg = New-AzNetworkSecurityGroup @create -Name "$Name-nsg" -SecurityRules $rules
}
if ($resources.Name -contains "$Name-nic") {
    $nic = Get-AzNetworkInterface @rg -Name "$Name-nic"
    $cfg = $nic.IpConfigurations[0]
    if ($cfg.Subnet.Id -ne $relay.Id -or $cfg.PrivateIpAddress -ne $private -or $cfg.PublicIpAddress.Id -ne $pip.Id -or !$nic.EnableIPForwarding) { throw 'Existing NIC configuration differs.' }
} else {
    $nic = New-AzNetworkInterface @create -Name "$Name-nic" -SubnetId $relay.Id -PrivateIpAddress $private -PublicIpAddressId $pip.Id -NetworkSecurityGroupId $nsg.Id -EnableIPForwarding
}
if ($nic.Tag.disableSnatOnPL -ne 'true') {
    Update-AzTag -ResourceId $nic.Id -Operation Merge -Tag @{disableSnatOnPL='true'} | Out-Null
}
if ($resources.Name -notcontains $Name) {
    # Without an administrator-supplied key the VM is administered only through Azure.
    if (!$SshPublicKey) {
        $rsa = [Security.Cryptography.RSA]::Create(3072)
        try {
            $pub = $rsa.ExportParameters($false)
            $stream = [IO.MemoryStream]::new()
            foreach ($field in @([Text.Encoding]::ASCII.GetBytes('ssh-rsa'), $pub.Exponent, [byte[]](@(0) + $pub.Modulus))) {
                $stream.Write([BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder([int]$field.Length)))
                $stream.Write($field)
            }
            $SshPublicKey = 'ssh-rsa ' + [Convert]::ToBase64String($stream.ToArray())
        } finally { $rsa.Dispose() }
    }
    $cred = [pscredential]::new('cdadmin', (ConvertTo-SecureString ([guid]::NewGuid().ToString() + '!Aa1') -AsPlainText -Force))
    $vm = New-AzVMConfig -VMName $Name -VMSize $VmSize -Tags $tags |
        Set-AzVMBootDiagnostic -Disable |
        Set-AzVMOperatingSystem -Linux -ComputerName $Name -Credential $cred -DisablePasswordAuthentication |
        Add-AzVMSshPublicKey -KeyData $SshPublicKey -Path /home/cdadmin/.ssh/authorized_keys |
        Set-AzVMSourceImage -PublisherName Canonical -Offer ubuntu-24_04-lts -Skus server -Version latest |
        Set-AzVMOSDisk -Name "$Name-os" -CreateOption FromImage -StorageAccountType StandardSSD_LRS -DeleteOption Delete |
        Add-AzVMNetworkInterface -Id $nic.Id
    New-AzVM @rg -Location $Location -VM $vm -DisableBginfoExtension | Out-Null
}
$vm = Get-AzVM @rg -Name $Name
if ($vm.NetworkProfile.NetworkInterfaces[0].Id -ne $nic.Id) { throw 'Unexpected relay VM network interface.' }
$python = (Get-Content (Join-Path $PSScriptRoot 'peer.py') -Raw).Replace("`r",'')
$helper = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($python))
$setup = (Get-Content (Join-Path $PSScriptRoot 'install.sh') -Raw).Replace("`r",'').Replace('__HELPER__',$helper)
$params = @{pool=$DockerAddressPool; address=$private; ranges=($ranges -join ','); self=[string][int]$AllowSelfUserCreation.IsPresent; domain=[string]$pip.DnsSettings.Fqdn}
if (!$params.domain) { $params.domain = 'off' }
$result = Invoke-AzVMRunCommand -ResourceId $vm.Id -CommandId RunShellScript -ScriptString $setup -Parameter $params
$messages = $result.Value.Message -join "`n"
if ($messages -notmatch '(?m)^CD_READY ([A-Za-z0-9+/]{43}=)\s*$') { throw "Relay setup did not confirm readiness: $messages" }
$serverKey = $Matches[1]
$changed = $false
foreach ($id in $WorkloadSubnetId) {
    $s = Subnet $id
    if (!$s.RouteTable) { $s.RouteTable = $rt; $changed = $true }
    elseif ($s.RouteTable.Id -ne $rt.Id) { throw "Unexpected route table on $id." }
}
if ($changed) { $vnet | Set-AzVirtualNetwork | Out-Null }
$tags.containerdesktop = 'wireguardrelay'
$tags.wgpool = $DockerAddressPool
$tags.wgpublickey = $serverKey
if ($AllowSelfUserCreation) { $tags.wgcreateusers = 'true' }
elseif ($vm.Tags.wgcreateusers) { Update-AzTag -ResourceId $vm.Id -Operation Delete -Tag @{wgcreateusers=$vm.Tags.wgcreateusers} | Out-Null }
Update-AzTag -ResourceId $vm.Id -Operation Merge -Tag $tags | Out-Null
[pscustomobject]@{VM=$vm.Id; VNet=$vnet.Id; Endpoint="$($pip.IpAddress):51820"; DNS=$private; DockerPool=$DockerAddressPool; PublicKey=$serverKey; Workloads=$WorkloadSubnetId}
