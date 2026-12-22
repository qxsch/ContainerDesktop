# Connect a spoke VNet to Docker through the existing WireGuard hub

**Azure Portal and Container Desktop 0.11.0**

```mermaid
flowchart LR
    D["Docker networks<br/>172.29.0.0/16"]
    W["WireGuard relay + DNS<br/>10.74.0.4"]
    H["Hub VNet<br/>10.74.0.0/16"]
    S["Example spoke VNet<br/>10.75.0.0/16"]

    D <-->|WireGuard| W
    W <--> H
    H <-->|VNet peering| S
```

**Before you start:** The existing relay VM `cd-wg-relay` allows only the hub range, `10.74.0.0/16`. Its administrator must also allow the spoke range in the relay's own forwarding policy. Neither Azure Portal nor Container Desktop 0.11.0 has a form for that setting. Confirm this prerequisite before expecting connectivity. Changing the Azure network security group alone does not change the relay's policy.

Use the existing gateway. Do not create another WireGuard connection. The example spoke is `spoke-vnet` with address space `10.75.0.0/16`. Replace both with your actual spoke values.

## 1. Find the spoke address range

**Azure Portal → Virtual networks → spoke-vnet → Address space**

1. Note the IPv4 address range of the spoke. Check that it does not overlap the hub `10.74.0.0/16` or the Docker pool `172.29.0.0/16`.
2. Open **Subnets**. Note the workload subnets that need Docker access and the route table and network security group assigned to each.

## 2. Connect the two VNets

**Azure Portal → Virtual networks → cd-wg-relay-vnet → Peerings → + Add**

If the peering already exists, open the existing links and check their settings instead of adding another pair.

| Setting | Select |
|---|---|
| Remote virtual network | `spoke-vnet` |
| Local peering link name | `hub-to-spoke` |
| Remote peering link name | `spoke-to-hub` |
| Allow virtual network access | Enabled on both sides |
| Allow `spoke-vnet` to receive forwarded traffic from `cd-wg-relay-vnet` | Enabled |
| Gateway transit and use of remote gateways | Leave off for this WireGuard connection |

Select **Add** or **Save**. Open **Peerings** on each VNet and confirm both links show **Connected**.

## 3. Route the spoke's Docker traffic to the relay

**Azure Portal → Virtual networks → spoke-vnet → Subnets → select a workload subnet → Route table**

Choose the matching case for each participating subnet:

- **No route table, same subscription and region as the hub:** If the existing hub table's routes are appropriate for this subnet, select `cd-wg-relay-rt` and **Save**. It already contains the Docker route. Skip to step 4.
- **A route table is already assigned:** Keep it. Open **Route tables → the assigned table → Routes**. Check which other subnets use it before editing. If the Docker route below already exists, leave it in place. If the same prefix points elsewhere, resolve the conflict before continuing.
- **No suitable table is available:** Open **Route tables → + Create**. Choose the spoke's subscription, resource group and region, name it `spoke-docker-rt`, then select **Review + create → Create**.

If the route is missing, open **Route tables → select the table → Routes → + Add**:

| Field | Enter or select |
|---|---|
| Route name | `docker` |
| Address prefix destination | **IP Addresses** |
| Destination IP addresses/CIDR ranges | `172.29.0.0/16` |
| Next hop type | **Virtual appliance** |
| Next hop address | `10.74.0.4` — the relay's private IP |

Save the route. For a newly created table, return to **Virtual networks → spoke-vnet → Subnets → workload subnet**, select the new **Route table** and **Save**. Repeat for the other participating subnets. Do not change the default route or attach this table to the hub's `relay` subnet.

## 4. Allow both directions in Azure

**Azure Portal → Network security groups → cd-wg-relay-nsg**

1. Open **Inbound security rules → ToDocker**. Set **Source** to **IP Addresses**. In **Source IP addresses/CIDR ranges**, keep the hub and append the spoke: `10.74.0.0/16,10.75.0.0/16`. Keep the destination `172.29.0.0/16`. Select **Save**.
2. Open **Outbound security rules → FromDocker**. Set **Destination** to **IP Addresses**. In **Destination IP addresses/CIDR ranges**, enter `10.74.0.0/16,10.75.0.0/16`. Keep the source `172.29.0.0/16`. Select **Save**.
3. Keep the existing priorities, protocols, ports and **Allow** actions. Leave the public **WireGuard** rule unchanged.
4. Open **Virtual machines → select the spoke VM → Networking → Network settings**. Check the security groups on both the subnet and the network interface. Allow only the required service ports from and to the Docker bridges: `172.29.10.0/24` and `172.29.11.0/24`. Do not open those ports to the internet.

## 5. Add the spoke to the existing desktop gateway

**Container Desktop → Networks → cd-wg-relay · WireGuard → cd-hubtest**

1. Select the **cd-hubtest** network chip on the gateway card. Alternatively, select **cd-wg-relay** in the network row's **Azure** column.
2. Under **Routing → Azure address ranges**, keep `10.74.0.0/16`. Add `10.75.0.0/16` on a separate line.
3. Under **Forward DNS to**, keep `10.74.0.4` or select **Use relay DNS**. If you use a different private resolver, keep its reachable inbound IP instead.
4. Select **Save changes**. Wait for **Connected** and **DNS** on the card.

The routes are shared by `cd-hubtest` and `cd-hubtest2`. Enter them once. DNS is configured separately for each bridge, so open **cd-hubtest2** to check its DNS setting too.

## 6. Link the private DNS zones you need

**Azure Portal → Private DNS zones → select the zone → Virtual network links → + Add**

| What should resolve? | Zone | Virtual network to link | Auto-registration |
|---|---|---|---|
| Spoke private endpoints from Docker | The existing private endpoint zone used by the spoke | `cd-wg-relay-vnet` | Off |
| The hub's existing Blob private endpoint from the spoke | `privatelink.blob.core.windows.net` in `hubtest` | `spoke-vnet` | Off |
| New spoke VM names from Docker | A separate private zone for VM names | `spoke-vnet` | On, if the spoke has no other registration zone |
| The same VM names through the hub resolver | The same VM-name zone | `cd-wg-relay-vnet` | Off |

For each missing link, enter a unique **Link name**, select the **Subscription** and **Virtual network**, set **Enable auto registration** as shown, and select **OK** or **Create**. Keep existing links. Do not duplicate the Blob zone.

For an existing storage account, open **Private DNS zones → privatelink.blob.core.windows.net → Recordsets**. Confirm that the **A** record matching your storage account name points to its private endpoint IP, for example `10.74.1.4`. If the spoke uses custom DNS, its resolver must also know the zone. Peering does not automatically publish Docker container names in Azure DNS.

## 7. Check the connection from the UI

**Check Azure's route:** In **Azure Portal → Virtual machines → running spoke VM → Networking → Network settings**, select the network interface. Open **Help → Effective routes**. Find `172.29.0.0/16` and confirm **Active → Virtual appliance → 10.74.0.4**.

**Check spoke → Docker:**

1. In **Container Desktop → Networks**, select the `cd-hubtest` row itself. Note the **IPv4** address of a running container with a known listening port.
2. If you need a temporary test service, open **Containers → New container**. Set **Image** to `nginx:alpine`, name it `cd-spoke-check`, select **Network → cd-hubtest**, leave host port mappings empty and select **Create and start**. Look up its **IPv4** address as above. Its service port is `80`.
3. In **Azure Portal → Network Watcher → Network diagnostic tools → Connection troubleshoot**, choose the running spoke VM as **Source**. Select **Specify manually** for the destination, enter the container's private IPv4 address, choose **TCP** and enter its service port. Select **Run diagnostic tests** and look for **Reachable**.
4. If you created the temporary service, remove only `cd-spoke-check` under **Container Desktop → Containers** when finished.

**Check Docker → spoke:** In **Container Desktop → Containers**, select an application already configured to contact a spoke service. Open **Logs** and look for a successful request to the spoke's private address or name. Container Desktop 0.11.0 has no general outbound connection-test button. If no application has made a request, this direction remains unverified.

**Connected** confirms the tunnel, not the entire route. **DNS** confirms the listener, not an individual lookup. If the tunnel is up but the spoke is unreachable, recheck the relay prerequisite, the spoke's effective route and the forwarded-traffic setting.
