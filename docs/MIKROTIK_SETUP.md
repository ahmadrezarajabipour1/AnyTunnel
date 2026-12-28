# MikroTik Setup Quick Reference

> For the full step-by-step installation, PEM SSH key guide, RouterOS v6/v7 rules, FastTrack exemptions, and troubleshooting, read [SETUP_AND_MIKROTIK_GUIDE.md](SETUP_AND_MIKROTIK_GUIDE.md).

PivoTunnel manages your **MikroTik Main Router** (and an optional **MikroTik Wi-Fi AP Router**) over key-based SSH. All IP addresses, SSH port/user, marks, and ISP interfaces are configurable inside the Web Console under **Settings → Configuration**, which also generates an exact RouterOS script for your saved topology.

---

## 1. Create Dedicated SSH User & Key Access (RouterOS)

Generate an RSA PEM keypair (`-m PEM`) on your workstation or gateway and import the public key to MikroTik for a dedicated management user (e.g., `pivotunnel`):

```routeros
/user add name=pivotunnel group=full
/user ssh-keys import public-key-file=mt_id_rsa.pub user=pivotunnel
```

Install the private key (`mt_id_rsa`) and host fingerprint (`known_hosts`) on your Linux gateway under `/opt/xray-panel/data/` (`chmod 0600`, owned by `xraypanel:xraypanel`), then click **Test Main SSH** inside **Settings → Configuration**.

---

## 2. IPIP Tunnels & Point-to-Point Links

For each ISP defined in PivoTunnel, create a matching IPIP tunnel between MikroTik and that ISP's `bind_ip` on the Linux gateway (`scripts/v2ray-tproxy.sh` creates the Linux side automatically from `network-config.json`):

```routeros
/interface ipip
add name=ipip-isp1 local-address=192.168.10.1 remote-address=192.168.10.11 mtu=1480
add name=ipip-isp2 local-address=192.168.10.1 remote-address=192.168.10.12 mtu=1480

/ip address
add address=10.250.1.1/30 interface=ipip-isp1
add address=10.250.2.1/30 interface=ipip-isp2
```

> Use **Generated MikroTik RouterOS Script** in **Settings → Configuration** to copy the exact commands matching your own IPs, subnets, and ISP names.

---

## 3. Policy Routing Marks, No-NAT & FastTrack Exemption

Each LAN device added in PivoTunnel gets a `/ip firewall mangle` `prerouting` routing-mark rule (`dst-address=!<lan-supernet>`) and a `postrouting` `RX:<name>` passthrough counter rule:

| Mark (Configurable) | Target |
| --- | --- |
| `<isp.vpn_mark>` (e.g. `VPN_ISP1`) | `<isp.tun_local_ip>` via `ipip-<id>` |
| `<isp.gw_mark>` (e.g. `GW_ISP1`) | `<isp.gw_ip>` (direct WAN modem/gateway) |
| `<gateway.default_mark>` (e.g. `UbuntuVPN`) | `<gateway.lan_ip>` |

**Important:**
1. Add `srcnat accept` (No-NAT) rules **before** your `masquerade` rule for traffic heading to `<gateway.lan_ip>` and out through `ipip-*` so Linux TPROXY and Xray see real client source IPs.
2. Add FastTrack exemption rules (`action=accept`) before `fasttrack-connection` in `/ip firewall filter` for traffic to/from `<gateway.lan_ip>` and `ipip-*` so packets are not pulled out of Mangle PBR.

---

## 4. Optional Features

- **Server Subnet ACL (`serverzone_acl_cidr`):** If set in Configuration (e.g. for an isolated server VLAN), PivoTunnel maintains the configured RouterOS address-list (`serverzone_acl_list`) so hosts in that range only get outbound access when enabled in the console.
- **Optional Wi-Fi AP Router (`ap_enabled`):** Configure a separate MikroTik AP host, interface (`wlan1`), SSH credentials (if different), and timezone to enable phone-style Wi-Fi station scanning/connecting and automatic RTC clock sync from the console.
