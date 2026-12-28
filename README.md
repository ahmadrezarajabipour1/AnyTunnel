# AnyTunnel

**AnyTunnel** is a configurable multi-WAN **Xray-core TPROXY Gateway** and **MikroTik Policy-Based Routing (PBR)** web management console built purely on the Python 3 standard library and a mobile-first, RTL-ready single-page web UI.

> **Persian Guide:** [docs/README.fa.md](docs/README.fa.md) · **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · **MikroTik Setup:** [docs/MIKROTIK_SETUP.md](docs/MIKROTIK_SETUP.md)

---

## Overview

AnyTunnel runs on a Linux host (Ubuntu/Debian) behind a MikroTik router and orchestrates per-device, per-ISP, and per-profile routing across **any number of WAN links** (ISP modems on the same or separate subnets/VLANs, and optional secondary MikroTik Wi-Fi AP uplinks) using **IPIP tunnels** and Linux **TPROXY**.

All gateway IPs, MikroTik SSH endpoints/names, optional Wi-Fi AP settings, and ISP definitions (`id`, label, modem IP, bind IP, TPROXY port, tunnel IPs, and MikroTik routing marks) are **fully editable directly in the Web Console** (`Settings -> Network, MikroTik & ISPs`), with an integrated **RouterOS script generator** tailored to your topology.

```mermaid
flowchart LR
  LAN["LAN / Wi-Fi Clients<br/>Any RFC1918 Subnets"] --> MT["MikroTik Main Router<br/>Mangle PBR (VPN_* / GW_* / Default Mark)"]
  MT -- "Direct (GW_*)" --> WAN["WAN Modems / Uplinks<br/>1..N ISPs across any subnets"]
  MT -- "IPIP Tunnels (10.250.x.0/30)" --> TPROXY["Linux Gateway<br/>v2ray-tproxy.sh (Dynamic TPROXY Ports)"]
  TPROXY --> XRAY["Xray-core<br/>Per-Device Full/Split Rules + sendThrough"]
  XRAY -- "Direct Bypass (direct-sites / geoip:ir)" --> WAN
  XRAY -- "Selected Proxy Outbound" --> WAN
```

---

## Key Features

- **Dynamic Network, MikroTik & ISP Configuration (`network-config.json`):**
  - Configure Linux gateway IP, NIC interface (`eth0`, `ens160`, etc.), TPROXY/DNS/SOCKS5 ports, optional `ServerZone` ACL CIDR, and default routing mark from the Web Console.
  - Configure Main MikroTik router name, IP/hostname, SSH port/user, optional **MikroTik Wi-Fi AP** router (separate host/credentials/interface/timezone), and optional **Night-Link** scheduled interfaces.
  - Add, rename, edit, or delete up to 16 ISPs — each with its own modem gateway IP (`gw_ip`, even on isolated subnets), optional per-ISP MikroTik ping host (`mt_host`), Linux `bind_ip`, TPROXY port, IPIP tunnel name/subnet, and RouterOS marks.
  - Live **RouterOS Script Generator** produces copy-pasteable MikroTik commands matching your saved layout, and **Save & Apply** regenerates Xray + restarts `v2ray-tproxy.service`.
- **Per-Device Multi-WAN & Profile Routing:** Assign each LAN device (or grouped multi-subnet IPs of the same device) to `VPN` or `Direct` mode, choose a specific ISP or `Auto`, and bind either the global active V2Ray profile or a dedicated per-device profile.
- **Per-Device Full-Tunnel vs. Direct-Bypass Toggle (`bypass_iran`):** Decide per device via a single switch whether regional/direct domains (`direct-sites.json`, `.ir`, `geoip:ir`) go **Direct** while foreign traffic uses the **Tunnel**, or **all** internet traffic goes through the **Tunnel**.
- **Auto-Switch (`auto_isp` / `auto_config`) + Active Tunnel Watchdog:**
  - Benchmarks profiles across all configured ISPs (`auto-test.json`) and reconciles devices immediately after speed tests finish, enforcing a **>= 15% speed advantage** threshold before switching configs while preventing dead-tunnel lockups.
  - Runs a lightweight 120-second watchdog checking active auto-routed `(profile, isp)` pairs (`with_speed=False`) with automatic fallback after 2 consecutive failures.
- **IP Quality & Disguise Evaluation:** Scores exit IPs across `ip-api.com`, `proxycheck.io`, Scamalytics fraud risk, AbuseIPDB v2, and DNSBL checks using the Linux gateway's runtime profile.
- **V2Ray Subscription Manager:** Telegram-folder-style group sidebar supporting `vless://`, `vmess://`, `trojan://`, `ss://`, and `wireguard://`, batch multi-ISP testing, filtering/sorting, and one-click profile import.
- **Optional MikroTik Wi-Fi AP Manager & Clock Sync:** Background 90-second deep scan, saved security-profile management, SSH ControlMaster multiplexing, and automatic timezone clock sync for battery-less MikroTik APs.
- **Real-Time Telemetry (`stats.db`):** SQLite-backed hourly/daily/weekly/monthly usage per device, per config, and per ISP with live speedometer gauges from Xray Stats API and MikroTik `RX:` counters.
- **Hardened Gateway Security:** Private-LAN enforcement + DNS-rebinding Host validation, PBKDF2-HMAC-SHA256 authentication, `HttpOnly; SameSite=Strict` cookies, constant-time CSRF tokens, and per-request CSP nonces.

---

## Repository Structure

```text
AnyTunnel/
├── app/
│   ├── server.py                  # ThreadingHTTPServer backend, MikroTik SSH, Xray & stats engine
│   └── index.html                 # Single-page RTL web console (mobile & desktop)
├── scripts/
│   ├── xray-apply                 # Generates /usr/local/etc/xray/config.json from network-config.json
│   ├── v2ray-tproxy.sh            # Dynamically configures IPIP tunnels, ip rules & iptables TPROXY/TCPMSS
│   └── install.sh                 # Idempotent Linux gateway installer with LAN auto-detection
├── deploy/
│   ├── systemd/                   # xray-panel.service, xray.service, v2ray-tproxy.service
│   └── sudoers/xraypanel          # Least-privilege sudoers policy for xraypanel user
├── config/                        # Sanitized example JSON templates (live secrets stay in /opt/xray-panel/data/)
├── docs/
│   ├── README.fa.md               # Complete Persian guide
│   ├── ARCHITECTURE.md            # Deep-dive packet flow, routing order & watchdog design
│   └── MIKROTIK_SETUP.md          # RouterOS main & AP configuration reference
├── tests/
│   └── test_anytunnel.py          # Unit tests for routing order, auto-switch, fallback & dynamic config
├── .github/workflows/ci.yml       # Syntax checks & unittest CI workflow
├── requirements.txt               # Pure Python 3 stdlib note & OS package list
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

---

## Quick Start (Ubuntu / Debian Gateway)

### Prerequisites

- Linux host (Ubuntu 20.04/22.04/24.04+) with `python3`, `iproute2`, `iptables`, `ethtool`, `openssh-client`, `dnsutils`, `curl`, and `xray` installed at `/usr/local/bin/xray`.
- MikroTik RouterOS (v6 or v7) with SSH key authentication enabled.

### Installation

```bash
git clone https://github.com/ahmadrezarajabipour1/AnyTunnel.git
cd AnyTunnel
sudo bash scripts/install.sh
```

`install.sh` detects your Linux host's primary interface, LAN IP, and default gateway IP to initialize `/opt/xray-panel/data/network-config.json`.

Next, install your MikroTik SSH private key and known hosts:

```bash
sudo install -m 0600 -o xraypanel -g xraypanel /path/to/mt_id_rsa /opt/xray-panel/data/mt_id_rsa
sudo install -m 0600 -o xraypanel -g xraypanel /path/to/known_hosts /opt/xray-panel/data/known_hosts
sudo systemctl restart xray-panel.service
```

1. Open `http://<your-linux-gateway-ip>:8080/` from your LAN.
2. Sign in with the initial password (`admin1234`) and **change it immediately** under **Settings → تغییر رمز عبور**.
3. Open **Settings → پیکربندی شبکه، روترهای میکروتیک و ISPها**, configure your MikroTik router(s) and WAN ISPs, click **ذخیره و اعمال روی Xray + TPROXY**, and apply the generated RouterOS commands on your MikroTik (see [docs/MIKROTIK_SETUP.md](docs/MIKROTIK_SETUP.md)).

---

## Verification & Tests

Run syntax checks and the unit test suite locally:

```bash
python3 -m py_compile app/server.py scripts/xray-apply tests/test_anytunnel.py
bash -n scripts/v2ray-tproxy.sh scripts/install.sh
python3 -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](LICENSE).
