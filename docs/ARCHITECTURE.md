# PivoTunnel Architecture

## 1. Dynamic Network Addressing & IPIP Mapping (`/opt/xray-panel/data/network-config.json`)

Every gateway, MikroTik, and ISP parameter is loaded dynamically by `app/server.py`, `scripts/xray-apply`, and `scripts/v2ray-tproxy.sh` from `/opt/xray-panel/data/network-config.json` (override path via `PIVOTUNNEL_NETWORK_CONFIG`, data directory via `PIVOTUNNEL_DATA_DIR`, and HTTP listener via `PIVOTUNNEL_LISTEN_HOST` / `PIVOTUNNEL_PORT`).

Example mapping (2 default ISPs, expandable up to 16):

| ISP ID | Label | Gateway Bind IP | Tunnel Interface | Tunnel Subnet | TPROXY Port | MikroTik Mark (`VPN` / `Direct`) |
| --- | --- | --- | --- | --- | --- | --- |
| `isp1` | ISP 1 | `192.168.10.11` | `tun-isp1` | `10.250.1.0/30` | `12341` | `VPN_ISP1` / `GW_ISP1` |
| `isp2` | ISP 2 | `192.168.10.12` | `tun-isp2` | `10.250.2.0/30` | `12342` | `VPN_ISP2` / `GW_ISP2` |
| `auto` | Default Mark | `<gateway.lan_ip>` | `<gateway.iface>` | — | `<gateway.tproxy_port>` | `<gateway.default_mark>` |

Each ISP modem (`gw_ip`) may live in any subnet/VLAN reachable from its MikroTik router (`mikrotik.main_host`, or per-ISP `mt_host` if behind a separate MikroTik).

---

## 2. Xray Routing Rule Precedence (`scripts/xray-apply`)

`build_gateway_config()` orders routing rules deterministically to guarantee loop-free LAN access while honoring both per-device full-tunnel overrides and direct-site bypass:

1. **API & Local Loopback / LAN Direct:**
   - `inboundTag: ["api"]` → `api`
   - RFC1918 / loopback / multicast (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`) → `direct`
2. **Gateway DNS (`dns-in`, `socks` port `53`)** → `proxy`
3. **Full-Tunnel Per-Device Rules (`bypass_iran: false`):**
   - Placed **before** `direct_patterns` and `geoip:ir` so all non-LAN traffic for those devices goes through `dev_{profile}__{isp}` or `proxy-{isp}`.
4. **Global Direct Bypass (`direct-sites.json`):**
   - Enabled user domains + `regexp:.*\.ir$` + `geosite:category-ir` → `direct-{isp}` / `direct`
   - `geoip:ir` → `direct-{isp}` / `direct`
5. **Split-Tunnel Per-Device Rules (`bypass_iran: true`):**
   - Placed **after** direct bypass rules so foreign traffic uses `dev_{profile}__{isp}` while direct/local destinations bypass the tunnel.
6. **Per-ISP Default TPROXY & Fallback Rules:**
   - `tproxy-{isp}` port `53` → `proxy-{isp}`
   - `tproxy-{isp}` → `proxy-{isp}`
   - Final fallback (`tcp,udp`) → `proxy`

---

## 3. TCP MSS & DNS Stability

- **MSS Clamping (`scripts/v2ray-tproxy.sh`):** Clamps SYN MSS to `1380` on `<gateway.iface>`, `tun-+`, and `FORWARD` to prevent PMTU blackholes over PPPoE (`1492`) + IPIP (`1480`) + encrypted tunnel headers.
- **Bootstrap DNS Pre-Resolution (`scripts/xray-apply`):** Pre-resolves VPN server hostnames into `dns.hosts` before starting Xray, preventing `app/dns: returning nil` stalls on Xray startup.

---

## 4. Auto-Switch, 15% Config Threshold & Active Watchdog (`app/server.py`)

```mermaid
flowchart TD
  S["Scheduler / Manual Speed Test"] --> M["Test profiles x configured ISPs"]
  M --> R["reconcile_auto_isp_devices(force=True)"]
  WD["120s Watchdog (_check_active_auto_tunnels)"] --> F{"2 Consecutive Failures?"}
  F -- Yes --> R2["reconcile_auto_isp_devices(force=False)"]
  R --> H{"Current Route Working?"}
  H -- No --> SW["Switch immediately or _pick_fallback_route()"]
  H -- Yes --> C{"Config Changed?"}
  C -- Yes --> P15{">= 15% Faster?"}
  P15 -- Yes --> SW
  P15 -- No --> HOLD["Keep Current Config"]
  C -- No --> SW
```

---

## 5. HTTP API Summary

- **GET Endpoints:** `/api/auth/check`, `/api/status`, `/api/check-ip`, `/api/check-dns`, `/api/profiles`, `/api/profile`, `/api/logs`, `/api/mt/overview`, `/api/stats/live`, `/api/stats/summary`, `/api/mt/night-links`, `/api/mt/ap/wifi/status`, `/api/mt/ap/wifi/scan-state`, `/api/auto-test`, `/api/direct-sites`, `/api/settings/isps`, `/api/settings/network`, `/api/settings/abuseipdb`, `/api/subs`.
- **POST Endpoints (Auth + CSRF + `application/json`):** `/api/login`, `/api/logout`, `/api/change-password`, `/api/service`, `/api/profile/*`, `/api/auto-test/*`, `/api/direct-sites/*`, `/api/settings/isps`, `/api/settings/network`, `/api/settings/network/test-ssh`, `/api/settings/abuseipdb`, `/api/mt/device/*`, `/api/mt/reconcile`, `/api/mt/isp/test`, `/api/mt/night-links/set`, `/api/mt/ap/wifi/*`, `/api/subs/*`.
