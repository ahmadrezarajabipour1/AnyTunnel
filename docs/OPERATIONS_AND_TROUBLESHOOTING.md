# PivoTunnel Operations, Troubleshooting & Recovery Guide

> This English operations manual complements [SETUP_AND_MIKROTIK_GUIDE.md](SETUP_AND_MIKROTIK_GUIDE.md) and documents the live runtime architecture, systemd/file map, RouterOS stability safeguards, multi-protocol nuances, 8-scenario troubleshooting playbook, and full backup/recovery commands for **PivoTunnel** (`Xray-core` + `MikroTik`).

---

## 1. Multi-WAN Architecture & Packet Flow

```mermaid
flowchart LR
    Node["LAN / Wi-Fi Client\n(Any Configured Subnet)"] -->|"1. Outbound Packet"| MT["MikroTik Main Router\nMangle PBR + No-NAT + Skip FastTrack"]
    MT -->|"2a. Direct Route (GW_*)"| WAN["WAN Modems / Uplinks\nISP 1 .. ISP N"]
    MT -->|"2b. IPIP Tunnel + VPN_* Mark\n(10.250.x.0/30) or Default Mark"| UB["Linux PivoTunnel Gateway\nPrimary NIC IP + Per-ISP bind_ip"]
    UB -->|"3. iptables TPROXY -> table 100\nPorts 12341..1234N / 12345"| XR["Xray-core (26.11.x)\nDevice Rules + Direct/GeoIP + Proxy"]
    XR -->|"4. Egress via sendThrough\nwith sockopt.mark=255 (Anti-Loop)"| MT
    MT -->|"5. WAN Masquerade NAT"| INET["Internet / Proxy Server"]
    XR -.->|"6. Direct L2 Return Path\n(Asymmetric Return)"| Node
```

### Critical Architectural Rules
1. **Multi-ISP Egress via `IPIP` + `sendThrough`:**
   - Every ISP configured in `/opt/xray-panel/data/network-config.json` receives its own secondary bind IP on the Linux gateway NIC (`bind_ip`, e.g., `192.168.10.11`), a dedicated IPIP tunnel (`tun-<id>`, `/30` subnet), and a dedicated `TPROXY` port (`tproxy-<id>`).
   - Xray sets `sendThrough: "<isp.bind_ip>"` on that ISP's proxy and direct outbounds; `scripts/v2ray-tproxy.sh` installs matching source-based `ip rule` tables (`from <bind_ip>`) so egress leaves cleanly through the intended WAN gateway.
2. **Asymmetric Routing, No-NAT & MSS Clamping:**
   - MikroTik must place `accept` rules **above** `fasttrack-connection` and `drop invalid` in `/ip firewall filter` for traffic to/from the Linux gateway IP and `ipip-*` interfaces.
   - `/ip firewall nat` must have `srcnat action=accept` (No-NAT) rules **above** `masquerade` for traffic toward `<gateway.lan_ip>` and out `ipip-*` so Xray preserves real client source IPs for per-device rules and telemetry.
   - Linux keeps `rp_filter=0`, `send_redirects=0`, and `TCPMSS --set-mss 1380` alongside RouterOS `mtu=1480` on IPIP tunnels so TLS handshakes never stall over PPPoE or LTE links.
3. **Loop Prevention Trap (`fwmark 0x1` vs `mark=255`):**
   - Incoming `TPROXY` packets are marked `0x1` and routed locally to `table 100` (`local 0.0.0.0/0 dev lo`).
   - Outbound Xray sockets use `sockopt.mark = 255` (`0xff`).
   - **Common pitfall:** `255` (`0xff`) is an odd number (`0xff & 0x1 == 1`). If `ip rule` ever used a mask (`fwmark 0x1/0x1`), Xray's own outbound traffic would match `table 100`, loop infinitely, and fail with `network is unreachable`. `v2ray-tproxy.sh` strictly uses exact matching (`fwmark 0x1` without `/0x1`).
4. **NTP Clock Synchronization (VMess & Battery-less APs):**
   - VMess rejects connections if system clock drift exceeds 90 seconds; keep `systemd-timesyncd.service` active.
   - When an optional MikroTik Wi-Fi AP router (`ap_enabled`) is configured, PivoTunnel automatically synchronizes its RTC clock to `ap_clock_tz`.

---

## 2. Linux Gateway Services & File Map

### Network & Listening Ports (Configurable in **Settings → Configuration**)
- **Web Console:** `http://<gateway.lan_ip>:8080` (bilingual `en` default / `fa` RTL toggle; restricted to RFC1918/loopback LAN ranges with strict `Host` validation)
- **Default TPROXY Port:** `12345` + per-ISP TPROXY ports (e.g., `12341`, `12342`, …)
- **Local SOCKS5 Inbound:** `30808` | **Tunneled DNS Inbound:** `<gateway.lan_ip>:53` | **Xray Stats API:** `127.0.0.1:10085`

### Systemd Services (All `enabled` at boot)
| Service | Purpose | Unit / Script |
| --- | --- | --- |
| `xray.service` | Core Xray-core proxy engine | `/etc/systemd/system/xray.service` + `/etc/systemd/system/xray.service.d/` |
| `v2ray-tproxy.service` | Dynamic `tun-*`, `ip rule`, `table 100`, `iptables TPROXY/TCPMSS` setup | `/etc/systemd/system/v2ray-tproxy.service` & `/usr/local/sbin/v2ray-tproxy.sh` |
| `xray-panel.service` | **PivoTunnel** web console & automation backend (`xraypanel` user) | `/etc/systemd/system/xray-panel.service` |
| `netfilter-persistent.service` | Persistent host firewall (`INPUT DROP` outside LAN) | `/etc/iptables/rules.v4` & `/etc/iptables/rules.v6` |
| `systemd-timesyncd.service` | Automatic NTP clock synchronization | `/etc/systemd/timesyncd.conf` |

### Runtime File Map
- **Application:** `/opt/xray-panel/server.py` and `/opt/xray-panel/index.html` (`root:xraypanel`, `0640`)
- **Runtime Data (`/opt/xray-panel/data/`, owned by `xraypanel:xraypanel`):**
  - `network-config.json` — gateway NIC/IPs/ports, MikroTik main & AP SSH settings, night-links, and 1–16 ISPs
  - `device-routes.json` — per-device routing (`mode`, `isp`, `profile`, `auto_isp`, `auto_config`, `auto_profiles`, `bypass_iran`)
  - `direct-sites.json` — regional/direct domain bypass rules & `.ir` TLD toggle
  - `enabled-isps.json` — ISPs enabled for device selection and auto-failover
  - `auto-test.json` — scheduled benchmark interval & latest matrix (`tunnel_ok`, latency, exit IP, speed, cleanliness)
  - `v2ray-subs.json` — subscription groups and fetched nodes
  - `stats.db` — SQLite telemetry (`device_hourly`, `profile_hourly`, `isp_hourly`, `test_usage_hourly`, `counter_state`)
  - `test-usage.json` — automatically maintained JSON snapshot (`last_24h`, `last_7d`, `all_time`) of probe-only data usage per ISP and per tunnel (not shown in Web UI)
  - `abuseipdb.json` — AbuseIPDB API v2 key
  - `auth.json` & `sessions.json` — salted PBKDF2-SHA256 console password hash and active sessions (`0600`)
  - `mt_id_rsa`, `mt_id_rsa.pub`, `known_hosts` — PEM RSA SSH keypair and pinned MikroTik host fingerprints
- **System Scripts & Configs:**
  - `/usr/local/bin/xray-apply` — compiles active profile, per-device routes (`bypass_iran` & `dialerProxy` proxy chains), direct bypass rules, and pre-resolved VPN hosts into `/usr/local/etc/xray/config.json`
  - `/usr/local/sbin/v2ray-tproxy.sh` — sets up IPIP tunnels and Linux policy routing rules from `network-config.json`
  - `/usr/local/etc/xray/profiles/*.json` & `/usr/local/etc/xray/.active_profile`
  - `/etc/sysctl.d/` (`ip_forward=1`, `rp_filter=0`, `send_redirects=0`) & `/etc/sudoers.d/xraypanel`

---

## 3. MikroTik Stability & Operations Best Practices

- **Prevent RouterOS OOM Reboots on Low-RAM Devices (e.g., hEX 256 MB):**
  - Keep `/system logging action set memory memory-lines=1000` (avoid oversized in-memory log buffers).
  - Keep `/interface detect-internet set detect-interface-list=none lan-interface-list=none wan-interface-list=none internet-interface-list=none` to prevent continuous background probing packets.
  - Never leave `log=yes` enabled on high-throughput `/ip firewall filter` / `mangle` / `nat` rules.
- **Automated Device & Counter Rules:**
  - Each device manages both a `prerouting` `new-routing-mark` rule (`dst-address-list=!PIVOTUNNEL_LAN` or `!192.168.0.0/16`) and a lightweight `postrouting` `passthrough` counter rule (`comment="RX:<DeviceName>"`).
  - Devices spanning multiple local VLANs/subnets can share one console entry so all their IPs switch mode, ISP, and tunnel together.

---

## 4. Protocols, Speed-Test Efficiency & Hidden Test Usage Tracking

- **Supported Tunnel Protocols (Xray-core 26.11+):**
  - Raw Xray **JSON**, **WireGuard `.conf`** (`[Interface]`/`[Peer]`), and share links: `vless://`, `vmess://`, `trojan://`, `ss://`, `wireguard://`, **`hy2://` / `hysteria2://`** (including `obfs=salamander` via `finalmask`, `udphop`/`mport`, `up`/`down`, and `pinSHA256`), **`socks://` / `socks5://` / `socks4://`**, **`http://` / `https://`**, and multi-hop **Proxy Chains (`dialerProxy`)**.
  - Interactive **Manual Protocol Forms**, **Clipboard Paste**, **QR Image Decode** (where supported by browser `BarcodeDetector`), and **File Upload** (`.json,.txt,.conf`) are built directly into the **Add New Tunnel** dialog.
  - *(Note: `ssh`, `PingTunnel`, and `DNSTT` are not native Xray-core protocols and are not included without external sidecar binaries.)*
- **Data-Efficient Speed Benchmarking:**
  - Speed tests use **2 parallel streams**, capped at **~7 MB total** (`3.5 MB × 2`) and **max 4 seconds post-TTFB**.
  - Scheduled background **Auto-Test** runs speed downloads **only on enabled ISPs** and **active / device-candidate profiles**, keeping disabled ISPs ping-only (~15 KB/profile) to protect metered SIM data plans. Manual **Run Auto-Test Now** / **Compare All** actions still run full tests on demand.
- **Inspecting Probe-Only Consumption (No UI Clutter):**
  - Read the JSON summary or query `stats.db` directly over SSH:
    ```bash
    cat /opt/xray-panel/data/test-usage.json
    python3 -c 'import sys,json; sys.path.insert(0,"/opt/xray-panel"); import server; print(json.dumps(server.get_test_usage_report(hours=24), indent=2, ensure_ascii=False))'
    ```

---

## 5. 8-Scenario Troubleshooting Playbook

### 1. Device is enabled on MikroTik but has no internet or still shows direct WAN IP
1. Check Linux TPROXY packet counters:
   ```bash
   iptables -w -t mangle -nvL V2RAY
   ```
2. If counters stay `0`, traffic is not reaching Linux—verify on MikroTik:
   - The client uses MikroTik as its default gateway (not the ISP modem directly).
   - `new-routing-mark` in Mangle matches `/ip route` (`VPN_*`, `GW_*`, `UbuntuVPN`).
   - FastTrack exemption & No-NAT rules are placed **at the top** of `filter` and `nat`.
3. If counters increment but pages fail to load, inspect live Xray logs:
   ```bash
   journalctl -u xray -f --no-pager
   ```

### 2. All tunnels fail with `network is unreachable` in Xray logs
```bash
ip rule show
ip route get 1.1.1.1 mark 255
sudo systemctl restart v2ray-tproxy.service
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter
```
Confirm `ip route get 1.1.1.1 mark 255` exits via your primary NIC gateway (not `dev lo table 100`).

### 3. `allowInsecure` error when importing Hysteria2 or legacy JSON configs
In **`Xray 26.11+`**, `allowInsecure` was removed and fails `xray run -test` with exit code `23`. Remove `allowInsecure` and use `pinnedPeerCertSha256` (`pcs` / `pinSHA256`) or `verifyPeerCertByName` (`vcn`) instead. For `Hysteria2`, also ensure **UDP** traffic is allowed to the target port(s).

### 4. Only VMess profiles fail while VLESS/Trojan work
```bash
timedatectl status
sudo timedatectl set-ntp true && sudo systemctl restart systemd-timesyncd
```

### 5. Unexpected mobile/metered SIM data drain
Inspect probe-only usage in `/opt/xray-panel/data/test-usage.json` and check **Settings → Enable Internet Providers (ISPs)** so metered backup ISPs remain unchecked (scheduled Auto-Test skips download tests on disabled ISPs).

### 6. Banking or regional apps complain "Please turn off your VPN"
1. Verify the app's domains are listed and enabled under **Tunnels & Sites → Direct Sites**.
2. Verify the device has **Direct Local Sites (`bypass_iran`)** enabled under **Devices**.
3. Ensure the device uses `<gateway.lan_ip>` (`port 53`) for DNS so Xray sees domains accurately.

### 7. MikroTik reboots unexpectedly under load
Verify `memory-lines=1000`, `detect-internet=none`, and confirm `log=yes` is disabled on high-packet firewall rules.

### 8. Forgotten Web Console password
```bash
sudo rm -f /opt/xray-panel/data/auth.json /opt/xray-panel/data/sessions.json
sudo systemctl restart xray-panel.service
```
Sign in with `admin1234` and change it immediately under **Settings**.

---

## 6. Full Backup & Disaster Recovery

Create a complete archive of all active configurations, scripts, profiles, SSH keys, and telemetry databases:

```bash
sudo tar czf /root/pivotunnel-gateway-backup.tar.gz \
  /usr/local/etc/xray \
  /usr/local/bin/xray-apply \
  /usr/local/sbin/v2ray-tproxy.sh \
  /opt/xray-panel \
  /etc/systemd/system/xray-panel.service \
  /etc/systemd/system/v2ray-tproxy.service \
  /etc/systemd/system/xray.service \
  /etc/systemd/system/xray.service.d \
  /etc/sudoers.d/xraypanel \
  /etc/sysctl.d/99-PivoTunnel.conf \
  /etc/iptables/rules.v4 \
  /etc/iptables/rules.v6 \
  /etc/systemd/timesyncd.conf 2>/dev/null || true
```

To rebuild from scratch on a clean Ubuntu/Debian host:

```bash
git clone https://github.com/ahmadrezarajabipour1/PivoTunnel.git
cd PivoTunnel
sudo bash scripts/install.sh
```
