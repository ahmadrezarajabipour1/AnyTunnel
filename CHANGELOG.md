# Changelog

All notable changes to **AnyTunnel** are documented in this file.

## [1.1.0] - 2026-12-28

### Added
- **Full Dynamic Network, MikroTik & ISP Configuration (`network-config.json`)**:
  - Added a complete Web Console editor under **Settings → Network, MikroTik & ISPs** to define Linux gateway IP/NIC/ports, MikroTik main SSH host/port/user, optional Wi-Fi AP router & timezone, optional Night-Link interfaces, and 1–16 custom ISPs across independent subnets.
  - Added `GET/POST /api/settings/network` and `POST /api/settings/network/test-ssh`, live **RouterOS script generator**, and one-click **Save & Apply** (`xray-apply` + `v2ray-tproxy.service`).
  - Updated `scripts/xray-apply`, `scripts/v2ray-tproxy.sh`, and `scripts/install.sh` to load topology dynamically and auto-detect host LAN settings during fresh installs.
- **Immediate Post-Speed-Test Auto-Switch with 15% Config Hysteresis**:
  - Added `POST /api/mt/reconcile` and `force` support on `reconcile_auto_isp_devices()` so devices with `auto_config`/`auto_isp` evaluate immediately after speed tests finish while requiring `>= 15%` speed gain before switching configs.

### Security
- Replaced hardcoded Host-header allowlist with dynamic RFC1918/LAN + configured gateway IP validation (`_enforce_lan`) so any private LAN works securely while blocking DNS rebinding.
- Sanitized all repository examples, defaults, and documentation for public open-source distribution.

## [1.0.0] - 2026-12-26

### Added
- Multi-WAN Xray TPROXY gateway + MikroTik PBR console, per-device `bypass_iran`, Subscription Manager, IP quality/AbuseIPDB/Scamalytics scoring, real-time SQLite traffic statistics, and security hardening.
