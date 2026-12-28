#!/usr/bin/env bash
set -euo pipefail

# PivoTunnel installation / update script for Linux TPROXY Gateway
if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash scripts/install.sh" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[1/7] Checking prerequisites..."
missing=()
for bin in python3 ip iptables curl dig ssh; do
  command -v "$bin" >/dev/null 2>&1 || missing+=("$bin")
done
if (( ${#missing[@]} > 0 )); then
  echo "Warning: missing tools (${missing[*]}). Install packages: python3 iproute2 iptables ethtool openssh-client dnsutils curl" >&2
fi
if [[ ! -x /usr/local/bin/xray ]]; then
  echo "Warning: /usr/local/bin/xray not found yet. Install Xray-core to /usr/local/bin/xray before activating VPN profiles." >&2
fi

echo "[2/7] Ensuring system users and directories..."
id -u xraypanel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin xraypanel
id -u xray >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin xray

install -d -m 0750 -o root -g xraypanel /opt/xray-panel
install -d -m 0700 -o xraypanel -g xraypanel /opt/xray-panel/data
install -d -m 0755 -o root -g root /usr/local/etc/xray
install -d -m 0750 -o root -g xraypanel /usr/local/etc/xray/profiles

echo "[3/7] Installing application files..."
install -m 0640 -o root -g xraypanel "${REPO_DIR}/app/server.py" /opt/xray-panel/server.py
install -m 0640 -o root -g xraypanel "${REPO_DIR}/app/index.html" /opt/xray-panel/index.html
install -m 0755 -o root -g root "${REPO_DIR}/scripts/xray-apply" /usr/local/bin/xray-apply
install -m 0755 -o root -g root "${REPO_DIR}/scripts/v2ray-tproxy.sh" /usr/local/bin/v2ray-tproxy.sh

echo "[4/7] Installing sudoers rule..."
install -m 0440 -o root -g root "${REPO_DIR}/deploy/sudoers/xraypanel" /etc/sudoers.d/xraypanel
visudo -cf /etc/sudoers.d/xraypanel

echo "[5/7] Installing systemd units..."
install -m 0644 -o root -g root "${REPO_DIR}/deploy/systemd/v2ray-tproxy.service" /etc/systemd/system/v2ray-tproxy.service
install -m 0644 -o root -g root "${REPO_DIR}/deploy/systemd/xray.service" /etc/systemd/system/xray.service
install -m 0644 -o root -g root "${REPO_DIR}/deploy/systemd/xray-panel.service" /etc/systemd/system/xray-panel.service
systemctl daemon-reload

echo "[6/7] Bootstrapping initial configuration..."
if [[ ! -f /opt/xray-panel/data/network-config.json ]]; then
  cp "${REPO_DIR}/config/network-config.example.json" /opt/xray-panel/data/network-config.json
  python3 - /opt/xray-panel/data/network-config.json << 'PY'
import ipaddress, json, subprocess, sys

cfg_path = sys.argv[1]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

try:
    route = subprocess.check_output(["ip", "-o", "route", "show", "default"], text=True).strip().splitlines()[0]
    parts = route.split()
    gw_ip = parts[parts.index("via") + 1] if "via" in parts else ""
    iface = parts[parts.index("dev") + 1] if "dev" in parts else ""
    if iface:
        cfg["gateway"]["iface"] = iface
        addr_out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global"], text=True).strip().splitlines()[0]
        cidr_str = addr_out.split()[3]
        iface_ip = ipaddress.IPv4Interface(cidr_str)
        net = iface_ip.network
        lan_ip = str(iface_ip.ip)
        cfg["gateway"]["lan_ip"] = lan_ip
        cfg["gateway"]["subnet_cidr"] = str(net)
        base = int(iface_ip.ip)
        used = {lan_ip, gw_ip}
        for i, isp in enumerate(cfg.get("isps") or [], start=1):
            for offset in range(1, 20):
                cand = ipaddress.IPv4Address(base + offset)
                if cand in net and cand != net.broadcast_address and str(cand) not in used:
                    isp["bind_ip"] = str(cand)
                    used.add(str(cand))
                    break
    if gw_ip:
        cfg["mikrotik"]["main_host"] = gw_ip
except Exception:
    pass

with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
PY
  chown xraypanel:xraypanel /opt/xray-panel/data/network-config.json
  chmod 0640 /opt/xray-panel/data/network-config.json
fi
if [[ ! -f /opt/xray-panel/data/enabled-isps.json ]]; then
  install -m 0600 -o xraypanel -g xraypanel "${REPO_DIR}/config/enabled-isps.example.json" /opt/xray-panel/data/enabled-isps.json
fi
if [[ ! -f /opt/xray-panel/data/direct-sites.json ]]; then
  install -m 0640 -o xraypanel -g xraypanel "${REPO_DIR}/config/direct-sites.example.json" /opt/xray-panel/data/direct-sites.json
fi

echo "[7/7] Enabling services..."
systemctl enable v2ray-tproxy.service xray.service xray-panel.service
systemctl restart v2ray-tproxy.service
systemctl restart xray-panel.service

LAN_URL="$(python3 -c 'import json; c=json.load(open("/opt/xray-panel/data/network-config.json")); print(c["gateway"]["lan_ip"])' 2>/dev/null || echo "<server-ip>")"
echo ""
echo "PivoTunnel installed!"
echo "1) Open the Web Console: http://${LAN_URL}:8080/ (default password: admin1234 — change immediately in Settings)"
echo "2) Place your MikroTik SSH private key at /opt/xray-panel/data/mt_id_rsa and known_hosts at /opt/xray-panel/data/known_hosts"
echo "3) Configure your MikroTik routers & ISPs under Settings -> Configuration -> Network, MikroTik & ISPs, then apply the generated RouterOS script."
