# PivoTunnel Complete Setup & MikroTik RouterOS Guide

This guide walks through deploying **PivoTunnel** from scratch on a new Linux gateway and configuring **MikroTik RouterOS (v6 & v7)** for multi-WAN policy routing, transparent Xray proxying (`TPROXY`), isolated modem/VLAN topologies, and optional Wi-Fi station uplink management.

---

## Table of Contents

1. [Topology Overview](#1-topology-overview)
2. [Linux Gateway Preparation (Ubuntu / Debian)](#2-linux-gateway-preparation-ubuntu--debian)
3. [SSH Key Generation & MikroTik Import](#3-ssh-key-generation--mikrotik-import)
4. [MikroTik Main Router Configuration (RouterOS v7 & v6)](#4-mikrotik-main-router-configuration-routeros-v7--v6)
5. [Multi-Subnet / VLAN WAN Modems](#5-multi-subnet--vlan-wan-modems)
6. [Optional: Secondary MikroTik Wi-Fi AP Router](#6-optional-secondary-mikrotik-wi-fi-ap-router)
7. [Optional: ServerZone ACL & Night-Link Scheduler](#7-optional-serverzone-acl--night-link-scheduler)
8. [Web Console First-Run Walkthrough](#8-web-console-first-run-walkthrough)
9. [Verification & Troubleshooting](#9-verification--troubleshooting)

---

## 1. Topology Overview

PivoTunnel operates as a **policy-routed transparent gateway** alongside your MikroTik router—it does **not** replace MikroTik as your DHCP server or main firewall.

```mermaid
flowchart LR
  C["LAN / Wi-Fi Clients"] --> MT["MikroTik Main Router<br/>Mangle PBR + FastTrack Exclusion"]
  MT -- "Direct Mark (GW_ISP1..N)" --> WAN["WAN Modems / Uplinks<br/>Same or Separate Subnets"]
  MT -- "IPIP Tunnel + VPN Mark<br/>(10.250.x.1 <-> 10.250.x.2)" --> LINUX["Linux PivoTunnel Gateway<br/>v2ray-tproxy.sh + Xray-core"]
  LINUX -- "Direct Bypass / Proxy Egress<br/>(via bind_ip -> ISP GW)" --> WAN
```

### Example Addressing Plan (Customize Everything in the Web Console)

Replace these example addresses with whatever fits your network:

| Component | Role | Example IP / Subnet |
| --- | --- | --- |
| Main LAN | Router + Linux Gateway network | `192.168.10.0/24` |
| MikroTik Main Router | Gateway, DHCP & PBR Mangle router | `192.168.10.1` |
| Linux Gateway (`eth0`) | PivoTunnel host primary LAN IP | `192.168.10.10` |
| Secondary Bind IPs on `eth0` | Per-ISP source bind + TPROXY listeners | `192.168.10.11` (`isp1`), `192.168.10.12` (`isp2`) |
| IPIP Point-to-Point Links | `isp1` / `isp2` MikroTik ↔ Linux tunnels | `10.250.1.0/30` (`.1`/`.2`), `10.250.2.0/30` (`.1`/`.2`) |
| ISP 1 Modem | Upstream WAN gateway (VLAN or bridged) | `192.168.1.1` |
| ISP 2 Modem | Second upstream WAN gateway | `192.168.2.1` |
| Optional Wi-Fi AP Router | Secondary MikroTik running station uplink | `192.168.10.2` (`wlan1`) |

> **All of these values** (IPs, interface names, `/30` subnets, marks, ports, and number of ISPs up to 16) are editable live inside **Settings → Configuration**.

---

## 2. Linux Gateway Preparation (Ubuntu / Debian)

Use a lightweight Ubuntu Server (22.04 / 24.04 LTS) or Debian 12+ host with a static LAN IP on the interface reachable by MikroTik (example: `192.168.10.10/24`, gateway `192.168.10.1`).

### 2.1 Install OS Packages & Xray-core

```bash
sudo apt-get update
sudo apt-get install -y python3 iproute2 iptables ethtool openssh-client dnsutils curl unzip systemd-timesyncd

# Install official Xray-core (places binary at /usr/local/bin/xray and geoip.dat / geosite.dat in /usr/local/share/xray/)
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
xray version
```

Make sure IP forwarding is enabled cleanly (PivoTunnel's `scripts/install.sh` and `scripts/v2ray-tproxy.sh` also configure sysctls automatically):

```bash
cat <<'EOF' | sudo tee /etc/sysctl.d/99-PivoTunnel.conf
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=0
net.ipv4.conf.default.rp_filter=0
EOF
sudo sysctl --system
```

### 2.2 Install PivoTunnel

```bash
git clone https://github.com/ahmadrezarajabipour1/PivoTunnel.git
cd PivoTunnel
sudo bash scripts/install.sh
```

What `scripts/install.sh` does:
1. Creates system user `xraypanel` and directories under `/opt/xray-panel/` and `/var/log/xray/`.
2. Copies `app/` to `/opt/xray-panel/app/`, `scripts/xray-apply` to `/usr/local/bin/xray-apply`, and `scripts/v2ray-tproxy.sh` to `/usr/local/sbin/v2ray-tproxy.sh`.
3. Installs least-privilege sudoers rules (`/etc/sudoers.d/xraypanel`) and systemd units (`xray-panel.service`, `xray.service`, `v2ray-tproxy.service`).
4. Auto-detects your gateway's primary NIC, LAN IP, and default gateway to seed `/opt/xray-panel/data/network-config.json` (only if not already present).
5. Enables and starts all three services.

### 2.3 Optional Environment Overrides

To run PivoTunnel on custom paths or ports, set environment variables in a systemd drop-in (`sudo systemctl edit xray-panel.service`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `PIVOTUNNEL_DATA_DIR` | `/opt/xray-panel/data` | Runtime JSON configs, auth hash, SQLite `stats.db`, SSH keys |
| `PIVOTUNNEL_PROFILES_DIR` | `/opt/xray-panel/profiles` | Stored Xray JSON profiles |
| `PIVOTUNNEL_NETWORK_CONFIG` | `<DATA_DIR>/network-config.json` | Active topology file |
| `PIVOTUNNEL_LISTEN_HOST` | `0.0.0.0` | HTTP bind address |
| `PIVOTUNNEL_PORT` | `8080` | Web console HTTP port |

---

## 3. SSH Key Generation & MikroTik Import

PivoTunnel manages RouterOS strictly via non-interactive SSH keys (`BatchMode=yes`, `StrictHostKeyChecking=yes`). Password SSH login is never used.

### 3.1 Generate an RSA Key in PEM Format (Compatible with RouterOS v6 & v7)

> RouterOS v6 only imports classic PEM-formatted RSA private/public keys cleanly (OpenSSH `BEGIN OPENSSH PRIVATE KEY` headers fail on older RouterOS builds). Using `-m PEM` works everywhere.

```bash
# On the Linux gateway (as root or temp directory):
ssh-keygen -t rsa -b 4096 -m PEM -N "" -f /tmp/mt_id_rsa -C "PivoTunnel-controller"
```

### 3.2 Upload & Import the Public Key on MikroTik

Copy `/tmp/mt_id_rsa.pub` to your MikroTik router (via SCP or WinBox Files) and run in MikroTik Terminal:

```routeros
# Create dedicated automation user (change name if desired to match Settings -> Configuration -> SSH User)
/user add name=pivotunnel group=full comment="PivoTunnel Automation"
/user ssh-keys import public-key-file=mt_id_rsa.pub user=pivotunnel

# Verify SSH service port (default 22, or your hardened port) and enable strong SSH crypto on v7
/ip service set ssh disabled=no port=22
# Optional (RouterOS v6.45+ / v7):
/ip ssh set strong-crypto=yes
```

### 3.3 Install Private Key & Known Hosts on Linux

```bash
sudo install -m 0600 -o xraypanel -g xraypanel /tmp/mt_id_rsa /opt/xray-panel/data/mt_id_rsa
rm -f /tmp/mt_id_rsa /tmp/mt_id_rsa.pub

# Record MikroTik host key fingerprint (repeat for Wi-Fi AP router if enabled)
sudo -u xraypanel ssh-keyscan -p 22 -H 192.168.10.1 | sudo tee /opt/xray-panel/data/known_hosts >/dev/null
sudo chown xraypanel:xraypanel /opt/xray-panel/data/known_hosts
sudo chmod 0600 /opt/xray-panel/data/known_hosts

# Test SSH directly as xraypanel before opening the UI:
sudo -u xraypanel ssh -i /opt/xray-panel/data/mt_id_rsa \
  -o UserKnownHostsFile=/opt/xray-panel/data/known_hosts \
  -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  -p 22 pivotunnel@192.168.10.1 "/system identity print"
```

> Note: PivoTunnel automatically includes compatibility flags (`HostKeyAlgorithms=+ssh-rsa`, `PubkeyAcceptedKeyTypes=+ssh-rsa`, `MACs=+hmac-sha1`) when needed for legacy RouterOS devices while keeping `StrictHostKeyChecking=yes`.

---

## 4. MikroTik Main Router Configuration (RouterOS v7 & v6)

Open **Settings → Configuration** in PivoTunnel to view a tailored RouterOS script generated from your saved settings. Below is the complete reference explaining **every required rule** and why it matters.

Replace:
- `192.168.10.1` → Main MikroTik LAN IP
- `192.168.10.10` → Linux PivoTunnel Gateway LAN IP
- `192.168.10.11`, `192.168.10.12` → Linux secondary bind IPs (`isp.bind_ip`)
- `192.168.1.1`, `192.168.2.1` → Upstream WAN modem gateways (`isp.gw_ip`)

### 4.1 Local Address-List (`LAN_Subnets` / RFC1918)

Keep local LAN-to-LAN traffic off policy routing marks:

```routeros
/ip firewall address-list
add list=PIVOTUNNEL_LAN address=192.168.0.0/16 comment="Private LAN RFC1918"
add list=PIVOTUNNEL_LAN address=10.0.0.0/8 comment="Private 10/8"
add list=PIVOTUNNEL_LAN address=172.16.0.0/12 comment="Private 172.16/12"
```

### 4.2 IPIP Tunnels & Point-to-Point Tunnel IPs

Linux creates the other end automatically when `v2ray-tproxy.service` runs. On MikroTik, create one IPIP tunnel per ISP:

```routeros
/interface ipip
add name=ipip-isp1 local-address=192.168.10.1 remote-address=192.168.10.11 mtu=1480 disabled=no comment="PivoTunnel ISP 1 Tunnel"
add name=ipip-isp2 local-address=192.168.10.1 remote-address=192.168.10.12 mtu=1480 disabled=no comment="PivoTunnel ISP 2 Tunnel"

/ip address
add address=10.250.1.1/30 interface=ipip-isp1 comment="PivoTunnel ISP 1 PTP"
add address=10.250.2.1/30 interface=ipip-isp2 comment="PivoTunnel ISP 2 PTP"
```

> Why `mtu=1480`? IPIP adds a 20-byte IP encapsulation header. Together with PivoTunnel's `TCPMSS --set-mss 1380` rule on Linux, TLS handshakes never stall over PPPoE/LTE uplinks.

### 4.3 Policy Routing Tables & Static Routes

#### Option A: RouterOS v7 (`/routing table` + `/ip route`)

```routeros
/routing table
add name=UbuntuVPN fib
add name=VPN_ISP1 fib
add name=VPN_ISP2 fib
add name=GW_ISP1 fib
add name=GW_ISP2 fib

/ip route
# Default Fallback Mark -> Linux Gateway Primary IP
add dst-address=0.0.0.0/0 gateway=192.168.10.10 routing-table=UbuntuVPN check-gateway=ping comment="PivoTunnel Default Mark"

# Per-ISP Proxy Marks -> Linux via IPIP Tunnel
add dst-address=0.0.0.0/0 gateway=10.250.1.2 routing-table=VPN_ISP1 comment="PivoTunnel VPN ISP 1"
add dst-address=0.0.0.0/0 gateway=10.250.2.2 routing-table=VPN_ISP2 comment="PivoTunnel VPN ISP 2"

# Per-ISP Direct Marks -> Modem Gateways Directly
add dst-address=0.0.0.0/0 gateway=192.168.1.1 routing-table=GW_ISP1 check-gateway=ping comment="PivoTunnel Direct ISP 1"
add dst-address=0.0.0.0/0 gateway=192.168.2.1 routing-table=GW_ISP2 check-gateway=ping comment="PivoTunnel Direct ISP 2"
```

#### Option B: RouterOS v6 (`/ip route` with `routing-mark`)

```routeros
/ip route
add dst-address=0.0.0.0/0 gateway=192.168.10.10 routing-mark=UbuntuVPN check-gateway=ping comment="PivoTunnel Default Mark"
add dst-address=0.0.0.0/0 gateway=10.250.1.2 routing-mark=VPN_ISP1 comment="PivoTunnel VPN ISP 1"
add dst-address=0.0.0.0/0 gateway=10.250.2.2 routing-mark=VPN_ISP2 comment="PivoTunnel VPN ISP 2"
add dst-address=0.0.0.0/0 gateway=192.168.1.1 routing-mark=GW_ISP1 check-gateway=ping comment="PivoTunnel Direct ISP 1"
add dst-address=0.0.0.0/0 gateway=192.168.2.1 routing-mark=GW_ISP2 check-gateway=ping comment="PivoTunnel Direct ISP 2"
```

### 4.4 Critical: Exempt PBR / PivoTunnel Traffic from FastTrack!

If your MikroTik firewall has `action=fasttrack-connection`, FastTracked packets **skip `/ip firewall mangle`**, breaking per-device routing and dropping return traffic from Linux!

Place these `accept` rules **immediately above** your `fasttrack-connection` rule in `/ip firewall filter`:

```routeros
/ip firewall filter
# 1. Exclude traffic originating from or destined to the Linux PivoTunnel Gateway & IPIP tunnels
add chain=forward action=accept src-address=192.168.10.10 place-before=0 comment="PivoTunnel: skip FastTrack from gateway"
add chain=forward action=accept dst-address=192.168.10.10 place-before=0 comment="PivoTunnel: skip FastTrack to gateway"
add chain=forward action=accept out-interface=ipip-isp1 place-before=0 comment="PivoTunnel: skip FastTrack ipip-isp1"
add chain=forward action=accept in-interface=ipip-isp1 place-before=0 comment="PivoTunnel: skip FastTrack ipip-isp1 return"
add chain=forward action=accept out-interface=ipip-isp2 place-before=0 comment="PivoTunnel: skip FastTrack ipip-isp2"
add chain=forward action=accept in-interface=ipip-isp2 place-before=0 comment="PivoTunnel: skip FastTrack ipip-isp2 return"

# 2. Exclude any connection/routing-marked packets from FastTrack (or add routing-mark=main to your fasttrack rule on v6/v7):
# Example existing fasttrack rule (modified to only fasttrack unmarked/main traffic if desired):
# add chain=forward action=fasttrack-connection connection-state=established,related routing-mark="" hw-offload=yes
```

> **Rule of thumb:** Always verify with `torch` or counters that FastTrack (`hw-offload` / dummy `fasttrack` rule) is not swallowing marked client traffic.

### 4.5 Critical: No-NAT (`srcnat accept`) Before Masquerade

When MikroTik forwards client packets over `ipip-*` or directly to `<gateway.lan_ip>`, **do NOT masquerade them**—otherwise Xray's `source` device rules and PivoTunnel's per-device `stats.db` telemetry will see MikroTik's IP instead of each device's LAN IP!

Place these `accept` rules **at the top** of `/ip firewall nat` (before any `masquerade` rule):

```routeros
/ip firewall nat
add chain=srcnat dst-address=192.168.10.10 action=accept place-before=0 comment="PivoTunnel: No-NAT toward Linux gateway"
add chain=srcnat out-interface=ipip-isp1 action=accept place-before=0 comment="PivoTunnel: No-NAT on ipip-isp1"
add chain=srcnat out-interface=ipip-isp2 action=accept place-before=0 comment="PivoTunnel: No-NAT on ipip-isp2"
```

Keep standard `masquerade` on your **WAN-facing** interfaces/modems so outbound traffic from both LAN direct devices and Linux Xray (`sendThrough` bind IPs) is NATed normally going out to the internet.

### 4.6 Per-Device Mangle Rules (Managed Automatically by PivoTunnel)

You do **not** create per-device Mangle rules manually. When you add or edit a device in PivoTunnel (**Devices → + Add Device**), PivoTunnel manages these two rules over SSH automatically:
1. `chain=prerouting src-address=<device-ip> dst-address-list=!PIVOTUNNEL_LAN action=mark-routing new-routing-mark=<VPN_ISP*|GW_ISP*|UbuntuVPN> passthrough=no comment=<DeviceName>`
2. `chain=postrouting dst-address=<device-ip> action=passthrough comment=RX:<DeviceName>` (used solely as a zero-overhead MikroTik byte counter for real-time speed & usage gauges)

---

## 5. Multi-Subnet / VLAN WAN Modems

Because every ISP in PivoTunnel specifies:
- `gw_ip`: Upstream modem IP
- `mt_host` (optional): Separate MikroTik router IP if that modem sits behind another RouterOS box
- `bind_ip`: Secondary IP assigned to the Linux NIC by `v2ray-tproxy.sh`
- `tun_subnet` / `tun_local_ip` / `tun_remote_ip`: Dedicated `/30` IPIP link

You can host WAN modems on separate VLANs, different physical router ports, or different RFC1918 subnets (e.g., `192.168.1.1` on `ether1`, `192.168.30.1` on a cellular/Wi-Fi bridge VLAN).

**Important for Multi-WAN Xray `sendThrough`:**
- When Xray sends traffic directly to `isp1` or proxies out over `isp1`, PivoTunnel uses `sendThrough: "<isp.bind_ip>"`.
- `scripts/v2ray-tproxy.sh` attaches an `ip rule from <isp.bind_ip> lookup <table_id>` whose default route goes via `<isp.gw_ip>` (or MikroTik gateway if upstream modem is on another VLAN).
- If `<isp.gw_ip>` is on a different L2 subnet from the Linux host (behind MikroTik), ensure MikroTik either:
  1. Bridges or routes the Linux `bind_ip` subnet cleanly toward the modem's interface/route table (e.g. a RouterOS mangle/routing-rule mapping `src-address=<isp.bind_ip>` → `routing-table=GW_ISP1`), **AND**
  2. Masquerades outbound traffic exiting toward each modem so the modem sees MikroTik's WAN interface IP on that modem's subnet!

---

## 6. Optional: Secondary MikroTik Wi-Fi AP Router

If one of your uplinks comes from a dedicated MikroTik Wi-Fi AP running in `station` / `station-pseudobridge` mode:
1. Enable **Dedicated Wi-Fi AP Router** in **Settings → Configuration**.
2. Set its LAN IP (`ap_host`), SSH port/user (leave `0`/empty to reuse main MikroTik credentials), Wi-Fi interface (`wlan1`), **Bind Wi-Fi Button to ISP Card** (`ap_isp_id`), and your local timezone (e.g., `Asia/Tehran` or `UTC` for battery-less MikroTik RTC clock sync).
3. Record its SSH host key in `/opt/xray-panel/data/known_hosts`:
   ```bash
   sudo -u xraypanel ssh-keyscan -p 22 -H 192.168.10.2 | sudo tee -a /opt/xray-panel/data/known_hosts >/dev/null
   ```
4. Click **Test AP SSH**. A compact Wi-Fi icon appears directly on that ISP card (or a standalone button if unbound) giving smartphone-like Quick Scan, 90-second non-blocking Background Deep Scan, Hidden SSID entry, and Saved Network Forget controls.

---

## 7. Optional: ServerZone ACL & Night-Link Scheduler

### Server / Restricted Subnet ACL (`serverzone_acl_cidr`)
If you run a dedicated VLAN/subnet (e.g., `192.168.20.0/24`) that should only reach the internet when explicitly added and enabled in PivoTunnel:
1. Set `MikroTik Internet ACL Range` to `192.168.20.0/24` and `Firewall Address-List Name` to `ServerZone_Internet_Allow`.
2. Add a MikroTik forward drop rule for that subnet unless the IP is in `ServerZone_Internet_Allow`:
   ```routeros
   /ip firewall filter
   add chain=forward src-address=192.168.20.0/24 src-address-list=!ServerZone_Internet_Allow out-interface-list=WAN action=drop comment="Block unapproved ServerZone hosts"
   ```

### Night-Link Manual Control (`night_links`)
If you disable PPPoE/LTE/tunnel interfaces automatically at midnight via `/system scheduler`, add those interface names (e.g., `pppoe-isp1`, `lte1`) under **Manual Night-Scheduler Interfaces** in **Settings → Configuration**. PivoTunnel exposes instant **Enable / Disable** controls on **Settings → Settings & Schedule**.

---

## 8. Web Console First-Run Walkthrough

1. Browse to `http://<LINUX-GATEWAY-IP>:8080/`.
2. Sign in with default password `admin1234`.
3. **Change Password immediately** under **Settings → Settings & Schedule → Change Console Password**.
4. Open **Settings → Configuration**:
   - Review Linux Gateway NIC/IP/ports, MikroTik SSH settings, and ISPs; click **Test Main SSH**.
   - Expand **Generated MikroTik RouterOS Script** and verify/apply any missing rules on MikroTik.
   - Click **Save & Apply to Xray + TPROXY**.
   - Optionally register a free [AbuseIPDB API v2](https://www.abuseipdb.com/account/api) key and click **Save & Test Key**.
5. Return to **Settings → Settings & Schedule → Enable Internet Providers (ISPs)**: check the ISPs you want selectable for devices & automatic failover, and click **Save Enabled ISPs**.
6. Go to **Profiles & Sites** (or **Subs** to import from a V2Ray subscription link), add at least one V2Ray config, activate it, and run **Compare All** across all ISPs.
7. Go to **Devices**, click **+ Add Device** (or quick-pick from RouterOS DHCP/ARP leases), choose **VPN** or **Direct**, enable **Auto-Switch Best ISP** or **Best Profile + ISP**, and choose whether **Direct Local Sites** bypasses the tunnel.
8. On LAN clients (or RouterOS DHCP Server Networks), set DNS server to `<LINUX-GATEWAY-IP>` (`port 53`) so Xray domain-level `direct-sites` routing works accurately without DNS leaks!

---

## 9. Verification & Troubleshooting

### Check Linux Services & TPROXY Rules

```bash
systemctl status xray-panel.service xray.service v2ray-tproxy.service
ip addr show dev eth0
ip -d link show | grep ipip
ip rule show
sudo iptables -t mangle -L V2RAY -vn
```

### Check Xray Config Validation Manually

```bash
sudo /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json
sudo tail -n 50 /var/log/xray/error.log
```

### Common Issues

| Symptom | Cause & Fix |
| --- | --- |
| **SSH timeout / Host key verification failed** | Ensure `mt_id_rsa` and `known_hosts` are `chmod 0600`, owned by `xraypanel:xraypanel`, contain the exact MikroTik IP/port (`[host]:port` if non-22), and use `-m PEM` RSA keys if running RouterOS v6. |
| **Device connects via VPN but speed stalls on TLS / HTTPS pages** | FastTrack is intercepting packets before Mangle/Return, or `mtu=1480` / `TCPMSS 1380` is missing on IPIP tunnels. Add the FastTrack exemption rules from Section 4.4 and restart `v2ray-tproxy.service`. |
| **All devices show under one IP or local bypass fails** | Missing `srcnat accept` (No-NAT) before `masquerade` in `/ip firewall nat`, OR client device is not using `<LINUX-GATEWAY-IP>` for DNS (so Xray never sees domains for `direct-sites` bypass). |
| **IP Quality Score shows Unknown AbuseIPDB** | Add a free API v2 key in **Settings → Configuration → AbuseIPDB** and click **Save & Test Key**. |

> For the full 8-scenario troubleshooting playbook (`fwmark 0x1` vs `mark=255`, Xray `26.11+` `allowInsecure` migration, RouterOS OOM prevention, `test-usage.json` inspection, and backup/recovery), see **[OPERATIONS_AND_TROUBLESHOOTING.md](OPERATIONS_AND_TROUBLESHOOTING.md)**.
