# Changelog

All notable changes to **PivoTunnel** are documented in this file.

## [1.2.1] - 2026-12-28

### Changed
- **Rebrand to `PivoTunnel`**: Renamed project, repository, web console defaults, scripts, environment variables (`PIVOTUNNEL_*`), tests (`tests/test_pivotunnel.py`), and documentation to **PivoTunnel** for global search uniqueness.

## [1.2.0] - 2026-12-28

### Added & Changed
- **Official Rename to `PivoTunnel`**: Standardized project naming across the repository, default gateway config, unit tests, installer, and documentation.
- **Dedicated Configuration View (`Settings → Configuration`)**: Reorganized the Settings tab into a clean primary Settings & Schedule view (`Enabled ISPs`, `Manual Night-Links`, `Auto-Test`, `Language`, `Password`) and a dedicated **Configuration** sub-view (`Network, MikroTik Routers & ISPs`, `AbuseIPDB API v2`, and `Server Ports & Endpoints`).
- **Full Bilingual Web Console (English Default + Persian RTL Toggle)**: Made `en` (`LTR`) the default console language for international users while keeping complete Persian (`fa`, `RTL`) translations selectable anytime via the header switcher or Settings.
- **Comprehensive English Setup & MikroTik Guide (`docs/SETUP_AND_MIKROTIK_GUIDE.md`)**: Documented clean Linux installation, PEM RSA SSH keys for RouterOS v6 & v7, IPIP tunnels, FastTrack exclusions, No-NAT rules, multi-subnet/VLAN modems, and troubleshooting.
- **Environment Overrides & CI Checks**: Added `PIVOTUNNEL_DATA_DIR`, `PIVOTUNNEL_PROFILES_DIR`, `PIVOTUNNEL_ACTIVE_MARKER`, `PIVOTUNNEL_NETWORK_CONFIG`, `PIVOTUNNEL_HTML_FILE`, `PIVOTUNNEL_LISTEN_HOST`, and `PIVOTUNNEL_PORT`; added duplicate HTML ID validation, JSON config validation, and Python 3.10/3.12 CI matrix.

## [1.1.0] - 2026-12-28

### Added
- **Full Dynamic Network, MikroTik & ISP Configuration (`network-config.json`)**:
  - Added a complete Web Console editor to define Linux gateway IP/NIC/ports, MikroTik main SSH host/port/user, optional Wi-Fi AP router & timezone, optional Night-Link interfaces, and 1–16 custom ISPs across independent subnets.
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
