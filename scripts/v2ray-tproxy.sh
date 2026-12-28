#!/usr/bin/env bash
set -euo pipefail

NETWORK_CONFIG_FILE="${PIVOTUNNEL_NETWORK_CONFIG:-/opt/xray-panel/data/network-config.json}"
MARK=0x1
TABLE=100

# Dynamically read gateway, MikroTik, and ISP tunnel layout from network-config.json
eval "$(python3 - "${NETWORK_CONFIG_FILE}" << 'PY'
import ipaddress, json, shlex, subprocess, sys

cfg_path = sys.argv[1]
data = {}
try:
    with open(cfg_path, "r", encoding="utf-8") as f:
        data = json.load(f) or {}
except Exception:
    data = {}

gw = data.get("gateway") or {}
mt = data.get("mikrotik") or {}

def detect_default_iface():
    try:
        out = subprocess.check_output(["ip", "-o", "route", "show", "default"], text=True).strip()
        for line in out.splitlines():
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except Exception:
        pass
    return "eth0"

iface = str(gw.get("iface") or "").strip() or detect_default_iface()
tproxy_port = int(gw.get("tproxy_port") or 12345)
main_mt_ip = str(mt.get("main_host") or "192.168.10.1").strip()
subnet_cidr = str(gw.get("subnet_cidr") or "192.168.10.0/24").strip()
try:
    prefix = ipaddress.IPv4Network(subnet_cidr, strict=False).prefixlen
except Exception:
    prefix = 24

raw_isps = data.get("isps") or [
    {
        "id": "isp1",
        "bind_ip": "192.168.10.11",
        "tproxy_port": 12341,
        "tun_name": "tun-isp1",
        "tun_local_ip": "10.250.1.2",
        "mt_host": "",
    },
    {
        "id": "isp2",
        "bind_ip": "192.168.10.12",
        "tproxy_port": 12342,
        "tun_name": "tun-isp2",
        "tun_local_ip": "10.250.2.2",
        "mt_host": "",
    },
]

isp_rows = []
for idx, it in enumerate(raw_isps, start=1):
    if not isinstance(it, dict):
        continue
    isp_id = str(it.get("id") or f"isp{idx}").strip()
    bind_ip = str(it.get("bind_ip") or "").strip()
    tp = int(it.get("tproxy_port") or (12340 + idx))
    tun_name = str(it.get("tun_name") or f"tun-{isp_id}")[:15].strip()
    tun_local = str(it.get("tun_local_ip") or f"10.250.{idx}.2").strip()
    remote_mt = str(it.get("mt_host") or "").strip() or main_mt_ip
    if bind_ip and tun_name and tun_local and remote_mt:
        isp_rows.append(f"{tun_name}|{bind_ip}|{tun_local}|{tp}|{remote_mt}")

print(f"IFACE={shlex.quote(iface)}")
print(f"TPROXY_PORT={tproxy_port}")
print(f"SUBNET_PREFIX={prefix}")
print("ISP_ROWS=(" + " ".join(shlex.quote(r) for r in isp_rows) + ")")
PY
)"

modprobe ipip || true

# Clear previously managed tun-* tunnels before recreating current ISP layout
while read -r existing_tun; do
  [[ -n "${existing_tun}" ]] && ip tunnel del "${existing_tun}" 2>/dev/null || true
done < <(ip -o link show type ipip 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -E '^tun-' || true)

setup_tun() {
  local name="$1" local_ip="$2" tun_ip="$3" remote_mt="$4"
  ip tunnel del "$name" 2>/dev/null || true
  ip tunnel add "$name" mode ipip local "$local_ip" remote "${remote_mt}" ttl 64
  ip link set "$name" mtu 1480 up
  ip addr replace "${tun_ip}/30" dev "$name"
}

for row in "${ISP_ROWS[@]}"; do
  IFS='|' read -r tun_name bind_ip tun_local tp_port remote_mt <<< "$row"
  ip addr replace "${bind_ip}/${SUBNET_PREFIX}" dev "${IFACE}" 2>/dev/null || ip addr add "${bind_ip}/${SUBNET_PREFIX}" dev "${IFACE}" 2>/dev/null || true
  setup_tun "${tun_name}" "${bind_ip}" "${tun_local}" "${remote_mt}"
done

sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
  echo 0 > "$f"
done
for f in /proc/sys/net/ipv4/conf/*/send_redirects; do
  echo 0 > "$f"
done

while ip rule del table ${TABLE} 2>/dev/null; do :; done
ip rule add fwmark ${MARK} table ${TABLE}
ip route replace local 0.0.0.0/0 dev lo table ${TABLE}

iptables -w -t mangle -F V2RAY 2>/dev/null || true
iptables -w -t mangle -D PREROUTING -j V2RAY 2>/dev/null || true
iptables -w -t mangle -N V2RAY 2>/dev/null || true

# Skip packets marked by Xray (0xff = 255) to prevent routing loops
iptables -w -t mangle -A V2RAY -m mark --mark 0xff -j RETURN

# Bypass local/LAN/private/multicast/broadcast destinations
iptables -w -t mangle -A V2RAY -d 127.0.0.0/8 -j RETURN
iptables -w -t mangle -A V2RAY -d 10.0.0.0/8 -j RETURN
iptables -w -t mangle -A V2RAY -d 172.16.0.0/12 -j RETURN
iptables -w -t mangle -A V2RAY -d 192.168.0.0/16 -j RETURN
iptables -w -t mangle -A V2RAY -d 169.254.0.0/16 -j RETURN
iptables -w -t mangle -A V2RAY -d 224.0.0.0/4 -j RETURN
iptables -w -t mangle -A V2RAY -d 255.255.255.255/32 -j RETURN

# Per-ISP IPIP tunnel TPROXY ports (must come BEFORE generic IFACE rules)
for row in "${ISP_ROWS[@]}"; do
  IFS='|' read -r tun_name bind_ip tun_local tp_port remote_mt <<< "$row"
  iptables -w -t mangle -A V2RAY -i "${tun_name}" -p tcp -j TPROXY --on-port "${tp_port}" --tproxy-mark ${MARK}/0xffffffff
  iptables -w -t mangle -A V2RAY -i "${tun_name}" -p udp -j TPROXY --on-port "${tp_port}" --tproxy-mark ${MARK}/0xffffffff
done

# Default TPROXY on primary interface
for net in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12; do
  iptables -w -t mangle -A V2RAY -s ${net} -p tcp -j TPROXY --on-port ${TPROXY_PORT} --tproxy-mark ${MARK}/0xffffffff
  iptables -w -t mangle -A V2RAY -s ${net} -p udp -j TPROXY --on-port ${TPROXY_PORT} --tproxy-mark ${MARK}/0xffffffff
done

iptables -w -t mangle -A PREROUTING -j V2RAY

# NIC ring buffers & queue length tuning
ethtool -G "${IFACE}" rx 4096 tx 4096 2>/dev/null || true
tc qdisc replace dev "${IFACE}" root fq 2>/dev/null || true
ip link set dev "${IFACE}" txqueuelen 5000 2>/dev/null || true
for row in "${ISP_ROWS[@]}"; do
  IFS='|' read -r tun_name _ <<< "$row"
  ip link show dev "$tun_name" >/dev/null 2>&1 && ip link set dev "$tun_name" txqueuelen 5000 2>/dev/null || true
done

# Clamp TCP MSS to 1380 (safe for PPPoE/LTE MTU 1492 & IPIP MTU 1480)
iptables -w -t mangle -D POSTROUTING -o "${IFACE}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380 2>/dev/null || true
iptables -w -t mangle -A POSTROUTING -o "${IFACE}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380
iptables -w -t mangle -D POSTROUTING -o tun-+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380 2>/dev/null || true
iptables -w -t mangle -A POSTROUTING -o tun-+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380
iptables -w -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380 2>/dev/null || true
iptables -w -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380
