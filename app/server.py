#!/usr/bin/env python3
"""Hardened mobile-first web console for managing Xray TPROXY gateway & MikroTik PBR."""
import base64
import concurrent.futures
import copy
import ctypes
import hashlib
import hmac
import importlib.machinery
import ipaddress
import json
import os
import re
import secrets
import select
import selectors
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
try:
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

DATA_DIR = os.environ.get("PIVOTUNNEL_DATA_DIR", "/opt/xray-panel/data")
PROFILES_DIR = os.environ.get("PIVOTUNNEL_PROFILES_DIR", "/usr/local/etc/xray/profiles")
ACTIVE_MARKER = os.environ.get("PIVOTUNNEL_ACTIVE_MARKER", "/usr/local/etc/xray/.active_profile")
AUTH_FILE = os.path.join(DATA_DIR, "auth.json")
SESSIONS_FILE = os.path.join(DATA_DIR, "sessions.json")
DEVICE_ROUTES_FILE = os.path.join(DATA_DIR, "device-routes.json")
AUTO_TEST_FILE = os.path.join(DATA_DIR, "auto-test.json")
DIRECT_SITES_FILE = os.path.join(DATA_DIR, "direct-sites.json")
BLOCKED_SITES_FILE = os.path.join(DATA_DIR, "blocked-sites.json")
ENABLED_ISPS_FILE = os.path.join(DATA_DIR, "enabled-isps.json")
NETWORK_CONFIG_FILE = os.environ.get("PIVOTUNNEL_NETWORK_CONFIG") or os.path.join(DATA_DIR, "network-config.json")
ABUSEIPDB_FILE = os.path.join(DATA_DIR, "abuseipdb.json")
SUBS_FILE = os.path.join(DATA_DIR, "v2ray-subs.json")
STATS_DB_FILE = os.path.join(DATA_DIR, "stats.db")
ALLOWED_AUTO_INTERVALS = (0, 5, 10, 15, 30, 60, 120)
BANDWIDTH_LIMIT_TIERS = (
    "1k", "2k", "4k", "8k", "16k",
    "32k", "64k", "128k", "256k", "512k",
    "1M", "2M", "4M", "8M", "16M", "32M", "64M", "100M", "0",
)
_BW_CANONICAL_MAP = {t.lower(): t for t in BANDWIDTH_LIMIT_TIERS if t != "0"}
MT_KEY = os.path.join(DATA_DIR, "mt_id_rsa")
MT_KNOWN_HOSTS = os.path.join(DATA_DIR, "known_hosts")
MT_HOST = "192.168.10.1"
MT_AP_HOST = ""
MT_PORT = "22"
MT_USER = "pivotunnel"
LAN_DNS_IP = "192.168.10.10"
TPROXY_PORT = 12345
SOCKS_PORT = 30808
NETFLOW_PORT = int(os.environ.get("PIVOTUNNEL_NETFLOW_PORT", "2055"))
TZSP_PORT = int(os.environ.get("PIVOTUNNEL_TZSP_PORT", "37008"))
XRAY_API_PORT = 10085
HTML_FILE = os.environ.get("PIVOTUNNEL_HTML_FILE", "/opt/xray-panel/index.html")
LISTEN_HOST = os.environ.get("PIVOTUNNEL_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("PIVOTUNNEL_PORT", "8080"))
SESSION_TTL = 30 * 24 * 3600
MAX_LOGIN_FAILS = 5
LOGIN_WINDOW_SEC = 300
LOGIN_LOCK_SEC = 300

ALLOWED_LAN_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
)

DEFAULT_NETWORK_CONFIG = {
    "gateway": {
        "name": "PivoTunnel",
        "lan_ip": "192.168.10.10",
        "iface": "eth0",
        "subnet_cidr": "192.168.10.0/24",
        "tproxy_port": 12345,
        "socks_port": 30808,
        "dns_port": 53,
        "xray_api_port": 10085,
        "serverzone_acl_cidr": "",
        "serverzone_acl_list": "ServerZone_Internet_Allow",
        "default_mark": "UbuntuVPN",
    },
    "mikrotik": {
        "main_name": "MikroTik Main",
        "main_host": "192.168.10.1",
        "ssh_port": 22,
        "ssh_user": "pivotunnel",
        "ap_enabled": False,
        "ap_name": "MikroTik Wi-Fi AP",
        "ap_host": "",
        "ap_ssh_port": 0,
        "ap_ssh_user": "",
        "ap_isp_id": "",
        "ap_iface": "wlan1",
        "ap_clock_tz": "UTC",
        "night_links": [],
    },
    "isps": [
        {
            "id": "isp1",
            "label": "ISP 1",
            "gw_ip": "192.168.1.1",
            "mt_host": "",
            "mt_ssh_port": 0,
            "mt_ssh_user": "",
            "bind_ip": "192.168.10.11",
            "tproxy_port": 12341,
            "tun_name": "tun-isp1",
            "tun_subnet": "10.250.1.0/30",
            "tun_local_ip": "10.250.1.2",
            "tun_remote_ip": "10.250.1.1",
            "gw_mark": "GW_ISP1",
            "vpn_mark": "VPN_ISP1",
        },
        {
            "id": "isp2",
            "label": "ISP 2",
            "gw_ip": "192.168.2.1",
            "mt_host": "",
            "mt_ssh_port": 0,
            "mt_ssh_user": "",
            "bind_ip": "192.168.10.12",
            "tproxy_port": 12342,
            "tun_name": "tun-isp2",
            "tun_subnet": "10.250.2.0/30",
            "tun_local_ip": "10.250.2.2",
            "tun_remote_ip": "10.250.2.1",
            "gw_mark": "GW_ISP2",
            "vpn_mark": "VPN_ISP2",
        },
    ],
}

ISP_INFO = {}
MARK_TO_MODE_ISP = {}
MODE_ISP_TO_MARK = {}
RESERVED_DEVICE_IPS = set()
NIGHT_LINK_IFACES = ()

_net_cfg_lock = threading.Lock()
_net_cfg_mtime_ns = None
_net_cfg_cached = None


def _is_valid_ipv4(val):
    try:
        ipaddress.IPv4Address(str(val or "").strip())
        return True
    except Exception:
        return False


def _is_valid_host(val):
    s = str(val or "").strip()
    if _is_valid_ipv4(s):
        return True
    return bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$", s))


def _validate_port(val, field_name):
    try:
        p = int(val)
    except Exception:
        raise ValueError(f"پورت {field_name} نامعتبر است")
    if not (1 <= p <= 65535):
        raise ValueError(f"پورت {field_name} باید بین 1 تا 65535 باشد")
    return p


def validate_network_config(raw):
    """Validate and normalize gateway, MikroTik, and ISP topology settings."""
    if not isinstance(raw, dict):
        raise ValueError("فرمت تنظیمات شبکه نامعتبر است")
    def_cfg = copy.deepcopy(DEFAULT_NETWORK_CONFIG)
    raw_gw = raw.get("gateway") if isinstance(raw.get("gateway"), dict) else {}
    raw_mt = raw.get("mikrotik") if isinstance(raw.get("mikrotik"), dict) else {}
    raw_isps = raw.get("isps") if isinstance(raw.get("isps"), list) else []

    lan_ip = str(raw_gw.get("lan_ip") or def_cfg["gateway"]["lan_ip"]).strip()
    if not _is_valid_ipv4(lan_ip):
        raise ValueError("آدرس IP گیت‌وی (lan_ip) نامعتبر است")
    iface = str(raw_gw.get("iface") or def_cfg["gateway"]["iface"]).strip()
    if not re.match(r"^[A-Za-z0-9._:-]{1,32}$", iface):
        raise ValueError("نام کارت شبکه لینوکس (iface) نامعتبر است")
    subnet_raw = str(raw_gw.get("subnet_cidr") or def_cfg["gateway"]["subnet_cidr"]).strip()
    try:
        subnet_net = ipaddress.IPv4Network(subnet_raw, strict=False)
    except Exception:
        raise ValueError("ساب‌نت شبکه گیت‌وی (subnet_cidr) نامعتبر است")
    tproxy_port = _validate_port(raw_gw.get("tproxy_port", def_cfg["gateway"]["tproxy_port"]), "TPROXY")
    socks_port = _validate_port(raw_gw.get("socks_port", def_cfg["gateway"]["socks_port"]), "SOCKS5")
    dns_port = _validate_port(raw_gw.get("dns_port", def_cfg["gateway"]["dns_port"]), "DNS")
    xray_api_port = _validate_port(raw_gw.get("xray_api_port", def_cfg["gateway"]["xray_api_port"]), "Xray API")
    if len({tproxy_port, socks_port, dns_port, xray_api_port}) != 4:
        raise ValueError("پورت‌های TPROXY، SOCKS5، DNS و Xray API نباید تکراری باشند")
    acl_cidr = str(raw_gw.get("serverzone_acl_cidr") or "").strip()
    if acl_cidr:
        try:
            acl_cidr = str(ipaddress.IPv4Network(acl_cidr, strict=False))
        except Exception:
            raise ValueError("ساب‌نت ServerZone ACL نامعتبر است")
    acl_list = str(raw_gw.get("serverzone_acl_list") or "ServerZone_Internet_Allow").strip()
    if not re.match(r"^[A-Za-z0-9._-]{1,48}$", acl_list):
        raise ValueError("نام لیست فایروال ServerZone ACL نامعتبر است")
    default_mark = str(raw_gw.get("default_mark") or "UbuntuVPN").strip()
    if not re.match(r"^[A-Za-z0-9_-]{1,32}$", default_mark):
        raise ValueError("نام routing-mark پیش‌فرض نامعتبر است")
    gw_name = (str(raw_gw.get("name") or "PivoTunnel").strip() or "PivoTunnel")[:40]
    gw_out = {
        "name": gw_name,
        "lan_ip": lan_ip,
        "iface": iface,
        "subnet_cidr": str(subnet_net),
        "tproxy_port": tproxy_port,
        "socks_port": socks_port,
        "dns_port": dns_port,
        "xray_api_port": xray_api_port,
        "serverzone_acl_cidr": acl_cidr,
        "serverzone_acl_list": acl_list,
        "default_mark": default_mark,
    }

    main_name = (str(raw_mt.get("main_name") or "MikroTik Main").strip() or "MikroTik Main")[:48]
    main_host = str(raw_mt.get("main_host") or def_cfg["mikrotik"]["main_host"]).strip()
    if not _is_valid_host(main_host):
        raise ValueError("آدرس روتر میکروتیک اصلی نامعتبر است")
    ssh_port = _validate_port(raw_mt.get("ssh_port", 22), "SSH میکروتیک")
    ssh_user = str(raw_mt.get("ssh_user") or "pivotunnel").strip()
    if not re.match(r"^[A-Za-z0-9._-]{1,32}$", ssh_user):
        raise ValueError("نام کاربری SSH میکروتیک نامعتبر است")
    ap_enabled = bool(raw_mt.get("ap_enabled", False))
    ap_name = (str(raw_mt.get("ap_name") or "MikroTik Wi-Fi AP").strip() or "MikroTik Wi-Fi AP")[:48]
    ap_host = str(raw_mt.get("ap_host") or "").strip()
    if ap_enabled and not _is_valid_host(ap_host):
        raise ValueError("با فعال‌سازی روتر اکسس‌پوینت، وارد کردن آدرس IP/هاست معتبر آن الزامی است")
    if ap_host and not _is_valid_host(ap_host):
        raise ValueError("آدرس روتر اکسس‌پوینت وای‌فای نامعتبر است")
    ap_ssh_port_raw = int(raw_mt.get("ap_ssh_port") or 0)
    ap_ssh_port = _validate_port(ap_ssh_port_raw, "SSH اکسس‌پوینت") if ap_ssh_port_raw else 0
    ap_ssh_user = str(raw_mt.get("ap_ssh_user") or "").strip()
    if ap_ssh_user and not re.match(r"^[A-Za-z0-9._-]{1,32}$", ap_ssh_user):
        raise ValueError("نام کاربری SSH اکسس‌پوینت نامعتبر است")
    ap_isp_id = str(raw_mt.get("ap_isp_id") or "").strip()
    ap_iface = str(raw_mt.get("ap_iface") or "wlan1").strip()
    if not re.match(r"^[A-Za-z0-9._ -]{1,32}$", ap_iface):
        raise ValueError("نام اینترفیس وای‌فای اکسس‌پوینت نامعتبر است")
    ap_clock_tz = str(raw_mt.get("ap_clock_tz") or "UTC").strip()
    if not re.match(r"^[A-Za-z0-9_/+-]{1,40}$", ap_clock_tz):
        raise ValueError("منطقه زمانی اکسس‌پوینت نامعتبر است")

    night_links = []
    seen_nl = set()
    for nl in (raw_mt.get("night_links") or []):
        if not isinstance(nl, dict):
            continue
        nm = str(nl.get("name") or "").strip()
        lbl = str(nl.get("label") or nm).strip()
        if not nm:
            continue
        if any(ch in nm for ch in ("\r", "\n", "\x00", '"', ";", "$", "\\")):
            raise ValueError(f"نام اینترفیس شبانه نامعتبر است: {nm}")
        if nm not in seen_nl:
            seen_nl.add(nm)
            night_links.append({"name": nm[:48], "label": (lbl or nm)[:64]})

    if not raw_isps:
        raise ValueError("حداقل یک ISP (لینک اینترنت) باید تعریف شده باشد")
    if len(raw_isps) > 16:
        raise ValueError("حداکثر ۱۶ ISP قابل تعریف است")

    isps_out = []
    seen_ids = set()
    seen_bind_ips = set()
    seen_ports = {tproxy_port, socks_port, dns_port, xray_api_port}
    seen_tuns = set()
    seen_marks = {default_mark}
    for idx, item in enumerate(raw_isps, start=1):
        if not isinstance(item, dict):
            raise ValueError("فرمت ردیف ISP نامعتبر است")
        isp_id = str(item.get("id") or "").strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9_-]{0,19}$", isp_id) or isp_id in ("auto", "all"):
            raise ValueError(f"شناسه ISP نامعتبر است (فقط حروف کوچک انگلیسی، عدد، _ و -): {isp_id or idx}")
        if isp_id in seen_ids:
            raise ValueError(f"شناسه ISP تکراری است: {isp_id}")
        seen_ids.add(isp_id)

        label = (str(item.get("label") or isp_id).strip() or isp_id)[:40]
        gw_ip = str(item.get("gw_ip") or "").strip()
        if not _is_valid_ipv4(gw_ip):
            raise ValueError(f"آدرس IP مودم/گیت‌وی برای {label} نامعتبر است")
        isp_mt_host = str(item.get("mt_host") or "").strip()
        if isp_mt_host and not _is_valid_host(isp_mt_host):
            raise ValueError(f"آدرس میکروتیک اختصاصی برای {label} نامعتبر است")
        isp_mt_port_raw = int(item.get("mt_ssh_port") or 0)
        isp_mt_port = _validate_port(isp_mt_port_raw, f"SSH {label}") if isp_mt_port_raw else 0
        isp_mt_user = str(item.get("mt_ssh_user") or "").strip()
        if isp_mt_user and not re.match(r"^[A-Za-z0-9._-]{1,32}$", isp_mt_user):
            raise ValueError(f"نام کاربری SSH برای {label} نامعتبر است")

        bind_ip = str(item.get("bind_ip") or "").strip()
        if not _is_valid_ipv4(bind_ip):
            raise ValueError(f"آدرس Bind روی گیت‌وی لینوکس برای {label} نامعتبر است")
        if bind_ip == lan_ip or bind_ip == main_host or bind_ip in seen_bind_ips:
            raise ValueError(f"آدرس Bind تکراری یا تداخلی برای {label}: {bind_ip}")
        seen_bind_ips.add(bind_ip)

        tp_port = _validate_port(item.get("tproxy_port"), f"TPROXY ({label})")
        if tp_port in seen_ports:
            raise ValueError(f"پورت TPROXY تکراری برای {label}: {tp_port}")
        seen_ports.add(tp_port)

        tun_name = str(item.get("tun_name") or f"tun-{isp_id}"[:15]).strip()
        if not re.match(r"^[A-Za-z0-9_-]{1,15}$", tun_name) or tun_name in seen_tuns:
            raise ValueError(f"نام اینترفیس تانل (حداکثر ۱۵ کاراکتر و یکتا) برای {label} نامعتبر است: {tun_name}")
        seen_tuns.add(tun_name)

        tun_local = str(item.get("tun_local_ip") or f"10.250.{idx}.2").strip()
        tun_remote = str(item.get("tun_remote_ip") or f"10.250.{idx}.1").strip()
        if not _is_valid_ipv4(tun_local) or not _is_valid_ipv4(tun_remote):
            raise ValueError(f"آدرس‌های IPIP تانل برای {label} نامعتبر است")
        tun_sub_raw = str(item.get("tun_subnet") or "").strip()
        if tun_sub_raw:
            try:
                tun_sub = str(ipaddress.IPv4Network(tun_sub_raw, strict=False))
            except Exception:
                raise ValueError(f"ساب‌نت تانل برای {label} نامعتبر است")
        else:
            tun_sub = str(ipaddress.IPv4Network(f"{tun_remote}/30", strict=False))

        gw_mark = str(item.get("gw_mark") or f"GW_{isp_id}").strip()
        vpn_mark = str(item.get("vpn_mark") or f"VPN_{isp_id}").strip()
        if not re.match(r"^[A-Za-z0-9_-]{1,32}$", gw_mark) or not re.match(r"^[A-Za-z0-9_-]{1,32}$", vpn_mark):
            raise ValueError(f"نام routing-mark برای {label} نامعتبر است")
        if gw_mark in seen_marks or vpn_mark in seen_marks or gw_mark == vpn_mark:
            raise ValueError(f"routing-mark تکراری برای {label}")
        seen_marks.add(gw_mark)
        seen_marks.add(vpn_mark)

        isps_out.append({
            "id": isp_id,
            "label": label,
            "gw_ip": gw_ip,
            "mt_host": isp_mt_host,
            "mt_ssh_port": isp_mt_port,
            "mt_ssh_user": isp_mt_user,
            "bind_ip": bind_ip,
            "tproxy_port": tp_port,
            "tun_name": tun_name,
            "tun_subnet": tun_sub,
            "tun_local_ip": tun_local,
            "tun_remote_ip": tun_remote,
            "gw_mark": gw_mark,
            "vpn_mark": vpn_mark,
        })

    if ap_isp_id and ap_isp_id not in seen_ids:
        ap_isp_id = ""

    return {
        "gateway": gw_out,
        "mikrotik": {
            "main_name": main_name,
            "main_host": main_host,
            "ssh_port": ssh_port,
            "ssh_user": ssh_user,
            "ap_enabled": ap_enabled,
            "ap_name": ap_name,
            "ap_host": ap_host,
            "ap_ssh_port": ap_ssh_port,
            "ap_ssh_user": ap_ssh_user,
            "ap_isp_id": ap_isp_id,
            "ap_iface": ap_iface,
            "ap_clock_tz": ap_clock_tz,
            "night_links": night_links,
        },
        "isps": isps_out,
    }


def _sync_runtime_network_globals(cfg):
    global MT_HOST, MT_AP_HOST, MT_PORT, MT_USER, LAN_DNS_IP, TPROXY_PORT, SOCKS_PORT, XRAY_API_PORT, NIGHT_LINK_IFACES
    gw = cfg["gateway"]
    mt = cfg["mikrotik"]
    MT_HOST = mt["main_host"]
    MT_AP_HOST = mt["ap_host"] if mt.get("ap_enabled") and mt.get("ap_host") else ""
    MT_PORT = str(mt["ssh_port"])
    MT_USER = mt["ssh_user"]
    LAN_DNS_IP = gw["lan_ip"]
    TPROXY_PORT = int(gw["tproxy_port"])
    SOCKS_PORT = int(gw["socks_port"])
    XRAY_API_PORT = int(gw["xray_api_port"])
    NIGHT_LINK_IFACES = tuple((x["name"], x["label"]) for x in (mt.get("night_links") or []))

    ISP_INFO.clear()
    MARK_TO_MODE_ISP.clear()
    MODE_ISP_TO_MARK.clear()
    RESERVED_DEVICE_IPS.clear()

    def_mark = gw["default_mark"]
    MARK_TO_MODE_ISP[def_mark] = ("vpn", "auto")
    MODE_ISP_TO_MARK[("vpn", "auto")] = def_mark

    RESERVED_DEVICE_IPS.update({gw["lan_ip"], mt["main_host"]})
    if mt.get("ap_host"):
        RESERVED_DEVICE_IPS.add(mt["ap_host"])

    for item in cfg["isps"]:
        k = item["id"]
        ISP_INFO[k] = dict(item)
        MARK_TO_MODE_ISP[item["vpn_mark"]] = ("vpn", k)
        MARK_TO_MODE_ISP[item["gw_mark"]] = ("direct", k)
        MODE_ISP_TO_MARK[("vpn", k)] = item["vpn_mark"]
        MODE_ISP_TO_MARK[("direct", k)] = item["gw_mark"]
        RESERVED_DEVICE_IPS.add(item["bind_ip"])
        if item.get("mt_host"):
            RESERVED_DEVICE_IPS.add(item["mt_host"])
        if item.get("tun_local_ip"):
            RESERVED_DEVICE_IPS.add(item["tun_local_ip"])
        if item.get("tun_remote_ip"):
            RESERVED_DEVICE_IPS.add(item["tun_remote_ip"])


def load_network_config():
    global _net_cfg_mtime_ns, _net_cfg_cached
    with _net_cfg_lock:
        try:
            st_mtime = os.stat(NETWORK_CONFIG_FILE).st_mtime_ns
        except FileNotFoundError:
            st_mtime = -1
        if _net_cfg_cached is not None and st_mtime == _net_cfg_mtime_ns:
            return _net_cfg_cached
        cfg = copy.deepcopy(DEFAULT_NETWORK_CONFIG)
        if st_mtime != -1:
            try:
                with open(NETWORK_CONFIG_FILE, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                cfg = validate_network_config(raw)
            except Exception:
                cfg = copy.deepcopy(DEFAULT_NETWORK_CONFIG)
        _net_cfg_cached = cfg
        _net_cfg_mtime_ns = st_mtime
        _sync_runtime_network_globals(cfg)
        return cfg


def get_network_config():
    return load_network_config()


def save_network_config(raw_cfg, apply_system=False):
    global _net_cfg_mtime_ns, _net_cfg_cached
    cfg = validate_network_config(raw_cfg)
    d_dir = os.path.dirname(NETWORK_CONFIG_FILE)
    os.makedirs(d_dir, exist_ok=True)
    with _net_cfg_lock:
        fd, tmp_p = tempfile.mkstemp(prefix=".network_config_", suffix=".json", dir=d_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2, ensure_ascii=False)
            os.chmod(tmp_p, 0o640)
            os.replace(tmp_p, NETWORK_CONFIG_FILE)
        finally:
            if os.path.exists(tmp_p):
                os.remove(tmp_p)
        _net_cfg_cached = cfg
        try:
            _net_cfg_mtime_ns = os.stat(NETWORK_CONFIG_FILE).st_mtime_ns
        except Exception:
            _net_cfg_mtime_ns = None
        _sync_runtime_network_globals(cfg)

    # Keep enabled-isps aligned with configured ISP IDs
    valid_ids = {item["id"] for item in cfg["isps"]}
    cur_enabled = [k for k in load_enabled_isps() if k in valid_ids]
    if os.path.isfile(ENABLED_ISPS_FILE):
        with _enabled_isps_lock:
            fd, tmp_e = tempfile.mkstemp(prefix=".enabled_isps_", suffix=".json", dir=os.path.dirname(ENABLED_ISPS_FILE))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump({"enabled_isps": cur_enabled}, f, indent=2, ensure_ascii=False)
                os.chmod(tmp_e, 0o600)
                os.replace(tmp_e, ENABLED_ISPS_FILE)
            finally:
                if os.path.exists(tmp_e):
                    os.remove(tmp_e)

    applied = False
    apply_error = ""
    if apply_system:
        try:
            reapply_active_xray()
            subprocess.run(["sudo", "-n", "/bin/systemctl", "restart", "v2ray-tproxy.service"], check=True)
            applied = True
        except Exception as exc:
            apply_error = str(exc)

    return {
        "config": cfg,
        "routeros_script": generate_routeros_script(cfg),
        "applied": applied,
        "apply_error": apply_error,
        "ssh_key_exists": os.path.isfile(MT_KEY),
        "known_hosts_exists": os.path.isfile(MT_KNOWN_HOSTS),
    }


def generate_routeros_script(cfg=None):
    """Generate copy-pasteable RouterOS commands matching the user's configured network layout."""
    c = cfg or get_network_config()
    gw = c["gateway"]
    mt = c["mikrotik"]
    isps = c["isps"]
    lines = [
        "# Generated by PivoTunnel — adjust interface/table names for RouterOS v6 vs v7 as needed",
        "# 1) IPIP Tunnels & Point-to-Point Addresses (Main Router)",
        "/interface ipip",
    ]
    for it in isps:
        local_mt = it.get("mt_host") or mt["main_host"]
        lines.append(f'add name=ipip-{it["id"]} local-address={local_mt} remote-address={it["bind_ip"]} mtu=1480')
    lines.append("")
    lines.append("/ip address")
    for it in isps:
        lines.append(f'add address={it["tun_remote_ip"]}/30 interface=ipip-{it["id"]}')
    lines.append("")
    lines.append("# 2) Policy Routing Marks & Tables (v6 style; on v7 create /routing table entries first)")
    lines.append("/ip route")
    lines.append(f'add dst-address=0.0.0.0/0 gateway={gw["lan_ip"]} routing-mark={gw["default_mark"]}')
    for it in isps:
        lines.append(f'add dst-address=0.0.0.0/0 gateway={it["tun_local_ip"]} routing-mark={it["vpn_mark"]}')
        lines.append(f'add dst-address=0.0.0.0/0 gateway={it["gw_ip"]} routing-mark={it["gw_mark"]}')
    lines.append("")
    lines.append("# 3) Preserve Client Source IPs Toward Ubuntu Gateway (No-NAT before masquerade)")
    lines.append("/ip firewall nat")
    lines.append(f'add chain=srcnat dst-address={gw["lan_ip"]} action=accept place-before=0 comment="PivoTunnel No-NAT"')
    for it in isps:
        lines.append(f'add chain=srcnat out-interface=ipip-{it["id"]} action=accept place-before=0 comment="PivoTunnel IPIP {it["id"]}"')
    return "\n".join(lines)


def _ros_mark_regex(cfg=None):
    c = cfg or get_network_config()
    marks = [c["gateway"]["default_mark"]]
    for it in c["isps"]:
        marks.append(it["vpn_mark"])
        marks.append(it["gw_mark"])
    return "(" + "|".join(marks) + ")"


def _lan_exclude_cidr(cfg=None):
    c = cfg or get_network_config()
    try:
        sub = ipaddress.IPv4Network(c["gateway"]["subnet_cidr"], strict=False)
        for supernet in (
            ipaddress.IPv4Network("192.168.0.0/16"),
            ipaddress.IPv4Network("10.0.0.0/8"),
            ipaddress.IPv4Network("172.16.0.0/12"),
        ):
            if sub.subnet_of(supernet):
                return str(supernet)
        return str(sub)
    except Exception:
        return "192.168.0.0/16"


def _is_tunnel_p2p_ip(ip_str, cfg=None):
    c = cfg or get_network_config()
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except Exception:
        return False
    for it in c["isps"]:
        try:
            if ip_obj in ipaddress.IPv4Network(it["tun_subnet"], strict=False):
                return True
        except Exception:
            pass
    return ip_str.startswith("10.250.")


load_network_config()

_xray_apply = importlib.machinery.SourceFileLoader("xray_apply", "/usr/local/bin/xray-apply").load_module()

_lock = threading.Lock()
_login_failures = {}
_login_locked_until = {}
_auto_lock = threading.Lock()
_dev_routes_lock = threading.Lock()
_enabled_isps_lock = threading.Lock()
_auto_switch_last_ts = {}
AUTO_SWITCH_COOLDOWN_SEC = 300
_watchdog_lock = threading.Lock()
_watchdog_fail_counts = {}
WATCHDOG_INTERVAL_SEC = 120.0
WATCHDOG_FAIL_THRESHOLD = 2
AP_CLOCK_SYNC_INTERVAL_SEC = 3600.0
_abuseipdb_lock = threading.Lock()
_abuseipdb_runtime = {
    "last_status": "not_configured",
    "last_error": "",
    "rate_remaining": None,
    "rate_limit": None,
}
_auto_wake = threading.Event()
_auto_scan_lock = threading.Lock()
_auto_runtime = {
    "running": False,
    "current_profile": "",
    "current_isp": "",
    "done_cells": 0,
    "total_cells": 0,
    "stop_requested": False,
    "trigger_now": False,
}


def is_lan_client(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
        if getattr(ip_obj, "ipv4_mapped", None):
            ip_obj = ip_obj.ipv4_mapped
        return any(ip_obj in net for net in ALLOWED_LAN_NETS)
    except Exception:
        return False


def _hash_pw(password, salt_hex=None):
    if salt_hex is None:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100000)
    return salt_hex, dk.hex()


def ensure_auth():
    if not os.path.exists(AUTH_FILE):
        salt, h = _hash_pw("admin1234")
        with open(AUTH_FILE, "w", encoding="utf-8") as f:
            json.dump({"salt": salt, "hash": h}, f)
        os.chmod(AUTH_FILE, 0o600)


def verify_pw(password):
    ensure_auth()
    with open(AUTH_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    _, h = _hash_pw(password, data["salt"])
    return hmac.compare_digest(h, data["hash"])


def set_pw(new_password):
    salt, h = _hash_pw(new_password)
    with open(AUTH_FILE, "w", encoding="utf-8") as f:
        json.dump({"salt": salt, "hash": h}, f)
    os.chmod(AUTH_FILE, 0o600)


def _normalize_sessions(raw):
    now = time.time()
    out = {}
    for k, v in raw.items():
        if isinstance(v, (int, float)):
            if v > now:
                out[k] = {"exp": float(v), "csrf": secrets.token_urlsafe(24)}
        elif isinstance(v, dict) and v.get("exp", 0) > now:
            out[k] = {"exp": float(v["exp"]), "csrf": v.get("csrf") or secrets.token_urlsafe(24)}
    return out


def load_sessions():
    if not os.path.exists(SESSIONS_FILE):
        return {}
    try:
        with open(SESSIONS_FILE, "r", encoding="utf-8") as f:
            return _normalize_sessions(json.load(f))
    except Exception:
        return {}


def save_sessions(sessions):
    d_dir = os.path.dirname(SESSIONS_FILE)
    fd, tmp_p = tempfile.mkstemp(prefix=".sess_", suffix=".json", dir=d_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(sessions, f)
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, SESSIONS_FILE)
    finally:
        if os.path.exists(tmp_p):
            os.remove(tmp_p)


def create_session(old_tok=None):
    tok = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    with _lock:
        sessions = load_sessions()
        if old_tok and old_tok in sessions:
            del sessions[old_tok]
        sessions[tok] = {"exp": time.time() + SESSION_TTL, "csrf": csrf}
        save_sessions(sessions)
    return tok, csrf


def get_session(tok):
    if not tok:
        return None
    with _lock:
        sessions = load_sessions()
        sess = sessions.get(tok)
        if sess and sess["exp"] > time.time():
            return sess
        return None


def delete_session(tok):
    if not tok:
        return
    with _lock:
        sessions = load_sessions()
        if tok in sessions:
            del sessions[tok]
            save_sessions(sessions)


def clear_all_sessions():
    with _lock:
        save_sessions({})


def check_rate_limit(ip):
    now = time.time()
    with _lock:
        locked_until = _login_locked_until.get(ip, 0)
        if locked_until > now:
            return False, int(locked_until - now)
        if ip in _login_locked_until:
            del _login_locked_until[ip]
        return True, 0


def record_login_failure(ip):
    now = time.time()
    with _lock:
        fails = [t for t in _login_failures.get(ip, []) if now - t < LOGIN_WINDOW_SEC]
        fails.append(now)
        _login_failures[ip] = fails
        if len(fails) >= MAX_LOGIN_FAILS:
            _login_locked_until[ip] = now + LOGIN_LOCK_SEC
            _login_failures[ip] = []


def clear_login_failures(ip):
    with _lock:
        _login_failures.pop(ip, None)
        _login_locked_until.pop(ip, None)


def safe_profile_name(name):
    name = (name or "").strip()
    if name.endswith(".json"):
        name = name[:-5]
    if ".." in name or "/" in name or "\\" in name:
        raise ValueError("نام پروفایل نامعتبر است")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._-")
    if not name or len(name) > 64 or ".." in name:
        raise ValueError("نام پروفایل نامعتبر است")
    return f"{name}.json"


def safe_profile_path(filename):
    base_dir = os.path.realpath(PROFILES_DIR)
    target = os.path.realpath(os.path.join(base_dir, filename))
    if not target.startswith(base_dir + os.sep):
        raise ValueError("مسیر نامعتبر")
    if os.path.islink(os.path.join(base_dir, filename)):
        raise ValueError("فایل symlink مجاز نیست")
    return target


def get_active_profile():
    if os.path.exists(ACTIVE_MARKER):
        with open(ACTIVE_MARKER, "r", encoding="utf-8") as f:
            return f.read().strip()
    return ""


def b64_decode_padded(s):
    s = "".join((s or "").split())
    if "%" in s:
        s = unquote(s)
    s = "".join(s.split()).replace("-", "+").replace("_", "/").rstrip("=")
    if not s:
        raise ValueError("داده Base64 در لینک خالی است")
    pad = (-len(s)) % 4
    if pad == 3:
        raise ValueError("کدگذاری Base64 در لینک نامعتبر است")
    if pad:
        s += "=" * pad
    try:
        return base64.b64decode(s, validate=False).decode("utf-8")
    except Exception as e:
        raise ValueError("کدگذاری Base64 در لینک کانفیگ نامعتبر است") from e


def _parse_user_pass_host_port(scheme_prefix, raw_uri):
    """Parse scheme://[user:pass@|b64(user:pass)@]host:port[?query][#frag] or b64(user:pass@host:port)."""
    u = urlparse(raw_uri)
    remark = unquote(u.fragment or "")
    q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    host = (u.hostname or "").strip().strip("[]")
    port_i = int(u.port or 0)
    user = unquote(u.username or "")
    pwd = unquote(u.password or "") if u.password is not None else ""
    if not host or not port_i:
        body = raw_uri[len(scheme_prefix):].split("#", 1)[0].split("?", 1)[0].strip().rstrip("/")
        if "@" not in body and body:
            dec = b64_decode_padded(unquote(body))
            if "@" in dec:
                creds, hp = dec.rsplit("@", 1)
                if ":" in creds:
                    user, pwd = creds.split(":", 1)
                else:
                    user, pwd = creds, ""
                host, port_s = hp.rsplit(":", 1)
                host = host.strip().strip("[]")
                port_i = int(port_s.strip())
    elif u.username and u.password is None and "@" in raw_uri:
        # Handle v2rayN-style socks://base64(user:pass)@host:port
        raw_ui = unquote(u.username or "")
        if ":" not in raw_ui:
            try:
                dec_ui = b64_decode_padded(raw_ui)
                if ":" in dec_ui:
                    user, pwd = dec_ui.split(":", 1)
            except Exception:
                pass
    if not host or not (1 <= port_i <= 65535):
        raise ValueError(f"آدرس یا پورت لینک {scheme_prefix[:-3]} نامعتبر است")
    return host, port_i, user, pwd, q, remark


def _parse_wireguard_conf(raw_text):
    """Parse standard WireGuard [Interface]/[Peer] .conf text into an Xray wireguard outbound config."""
    section = ""
    iface_kv = {}
    peer_kv = {}
    for raw_ln in (raw_text or "").splitlines():
        ln = raw_ln.split("#", 1)[0].split(";", 1)[0].strip()
        if not ln:
            continue
        if ln.startswith("[") and ln.endswith("]"):
            section = ln[1:-1].strip().lower()
            continue
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if section == "interface":
            iface_kv[k] = v
        elif section == "peer" and "publickey" not in peer_kv:
            peer_kv[k] = v
        elif section == "peer":
            peer_kv.setdefault(k, v)
    priv = iface_kv.get("privatekey", "").strip()
    pub = peer_kv.get("publickey", "").strip()
    ep = peer_kv.get("endpoint", "").strip()
    if not priv or not pub or ":" not in ep:
        raise ValueError("فایل WireGuard باید شامل PrivateKey، PublicKey و Endpoint معتبر باشد")
    ep_host, ep_port_s = ep.rsplit(":", 1)
    ep_host = ep_host.strip().strip("[]")
    try:
        ep_port = int(ep_port_s.strip())
    except Exception:
        raise ValueError("پورت Endpoint در فایل WireGuard نامعتبر است")
    if not ep_host or not (1 <= ep_port <= 65535):
        raise ValueError("Endpoint در فایل WireGuard نامعتبر است")
    addresses = []
    for part in (iface_kv.get("address") or "10.0.0.2/32").split(","):
        p = part.strip()
        if not p:
            continue
        if "/" not in p:
            p += "/128" if ":" in p else "/32"
        addresses.append(p)
    if not addresses:
        addresses = ["10.0.0.2/32"]
    try:
        mtu = int((iface_kv.get("mtu") or "1420").strip())
        if not (576 <= mtu <= 9000):
            mtu = 1420
    except Exception:
        mtu = 1420
    try:
        ka = int((peer_kv.get("persistentkeepalive") or "25").strip())
    except Exception:
        ka = 25
    peer = {"publicKey": pub, "endpoint": f"[{ep_host}]:{ep_port}" if ":" in ep_host else f"{ep_host}:{ep_port}"}
    psk = peer_kv.get("presharedkey", "").strip()
    if psk:
        peer["preSharedKey"] = psk
    if ka > 0:
        peer["keepAlive"] = ka
    wg_settings = {"secretKey": priv, "address": addresses, "peers": [peer], "mtu": mtu, "noKernelTun": True}
    res_raw = (iface_kv.get("reserved") or peer_kv.get("reserved") or "").strip()
    if res_raw:
        try:
            wg_settings["reserved"] = [int(x.strip()) for x in res_raw.split(",") if x.strip()]
        except Exception:
            pass
    return {
        "log": {"loglevel": "warning"},
        "remarks": f"wg_{ep_host}",
        "outbounds": [{"tag": "proxy", "protocol": "wireguard", "settings": wg_settings}],
    }


def parse_share_uri(uri):
    uri = re.sub(r"[\r\n\t]+", "", (uri or "").strip())
    uri_l = uri.lower()
    if uri_l.startswith("vmess://"):
        try:
            raw = b64_decode_padded(uri[8:])
            v = json.loads(raw)
            if not isinstance(v, dict):
                raise ValueError("ساختار JSON لینک vmess نامعتبر است")
        except ValueError:
            raise
        except Exception as e:
            raise ValueError("لینک vmess نامعتبر یا خراب است") from e
        if not v.get("add") or not v.get("port") or not v.get("id"):
            raise ValueError("اطلاعات آدرس، پورت یا UUID در لینک vmess ناقص است")
        try:
            vport = int(v["port"])
        except Exception:
            raise ValueError("پورت vmess نامعتبر است")
        net = v.get("net", "tcp") or "tcp"
        tls = v.get("tls", "") or "none"
        stream = {"network": net, "security": "tls" if tls == "tls" else "none"}
        if stream["security"] == "tls":
            sni = v.get("sni") or v.get("host") or v.get("add", "")
            tls_s = {"serverName": sni, "fingerprint": v.get("fp", "")}
            if v.get("alpn"):
                tls_s["alpn"] = [x.strip() for x in str(v["alpn"]).split(",") if x.strip()]
            if v.get("pcs"):
                tls_s["pinnedPeerCertSha256"] = str(v["pcs"]).strip()
            stream["tlsSettings"] = tls_s
        if net == "ws":
            ws = {"path": v.get("path", "/") or "/"}
            if v.get("host"):
                ws["host"] = v["host"]
            stream["wsSettings"] = ws
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": v.get("path", "")}
        elif net in ("xhttp", "splithttp"):
            xh = {"path": v.get("path", "/") or "/"}
            if v.get("host"):
                xh["host"] = v["host"]
            stream["xhttpSettings"] = xh
        elif net == "httpupgrade":
            hu = {"path": v.get("path", "/") or "/"}
            if v.get("host"):
                hu["host"] = v["host"]
            stream["httpupgradeSettings"] = hu
        elif net == "tcp":
            htype = v.get("type", "none") or "none"
            stream["tcpSettings"] = {"header": {"type": htype}}
        ob = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": v["add"],
                    "port": vport,
                    "users": [{
                        "id": v["id"],
                        "alterId": int(v.get("aid", 0) or 0),
                        "security": v.get("scy") or "auto",
                        "level": 8,
                    }],
                }]
            },
            "streamSettings": stream,
        }
        return {"log": {"loglevel": "warning"}, "remarks": v.get("ps", ""), "outbounds": [ob]}

    if uri_l.startswith("vless://") or uri_l.startswith("trojan://"):
        u = urlparse(uri)
        if not u.hostname or not u.port:
            raise ValueError("آدرس یا پورت لینک نامعتبر است")
        proto = u.scheme
        remark = unquote(u.fragment or "")
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        net = q.get("type", "tcp")
        sec = q.get("security", "none")
        stream = {"network": net, "security": sec}
        if sec == "tls":
            tls_s = {"serverName": q.get("sni") or q.get("host") or u.hostname}
            if q.get("fp"):
                tls_s["fingerprint"] = q["fp"]
            if q.get("alpn"):
                tls_s["alpn"] = [x.strip() for x in q["alpn"].split(",") if x.strip()]
            if q.get("pcs"):
                tls_s["pinnedPeerCertSha256"] = q["pcs"].strip()
            stream["tlsSettings"] = tls_s
        elif sec == "reality":
            stream["realitySettings"] = {
                "serverName": q.get("sni", ""),
                "fingerprint": q.get("fp", "chrome"),
                "publicKey": q.get("pbk", ""),
                "shortId": q.get("sid", ""),
                "spiderX": q.get("spx", "/"),
            }
        if net == "ws":
            ws = {"path": q.get("path", "/") or "/"}
            if q.get("host"):
                ws["host"] = q["host"]
            stream["wsSettings"] = ws
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
        elif net in ("xhttp", "splithttp"):
            xh = {"path": q.get("path", "/") or "/"}
            if q.get("host"):
                xh["host"] = q["host"]
            if q.get("mode"):
                xh["mode"] = q["mode"]
            stream["xhttpSettings"] = xh
        elif net == "httpupgrade":
            hu = {"path": q.get("path", "/") or "/"}
            if q.get("host"):
                hu["host"] = q["host"]
            stream["httpupgradeSettings"] = hu
        elif net == "tcp" and q.get("headerType") == "http":
            tcp_req = {"headers": {"Host": [x.strip() for x in q["host"].split(",") if x.strip()]}} if q.get("host") else {}
            stream["tcpSettings"] = {"header": {"type": "http", **({"request": tcp_req} if tcp_req else {})}}

        if proto == "vless":
            user_obj = {"id": unquote(u.username or ""), "encryption": q.get("encryption", "none"), "level": 8}
            if q.get("flow"):
                user_obj["flow"] = q["flow"]
            ob = {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": u.hostname, "port": int(u.port), "users": [user_obj]}]},
                "streamSettings": stream,
            }
        else:
            ob = {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {"servers": [{"address": u.hostname, "port": int(u.port), "password": unquote(u.username or ""), "level": 8}]},
                "streamSettings": stream,
            }
        return {"log": {"loglevel": "warning"}, "remarks": remark, "outbounds": [ob]}

    if uri_l.startswith("ss://"):
        body = uri[5:]
        remark = ""
        if "#" in body:
            body, frag = body.split("#", 1)
            remark = unquote(frag)
        body_no_q = body.split("?", 1)[0].strip().rstrip("/")
        if not body_no_q:
            raise ValueError("لینک Shadowsocks خالی است")
        try:
            if "@" in body_no_q:
                userinfo, hostport = body_no_q.rsplit("@", 1)
                ui_unq = unquote(userinfo.strip())
                decoded = ui_unq if ":" in ui_unq else b64_decode_padded(ui_unq)
                if ":" not in decoded:
                    raise ValueError("اطلاعات روش رمزنگاری یا رمز عبور Shadowsocks ناقص است")
                method, pwd = decoded.split(":", 1)
                host, port = hostport.rsplit(":", 1)
            else:
                decoded = b64_decode_padded(unquote(body_no_q))
                if "@" not in decoded:
                    raise ValueError("فرمت لینک Shadowsocks نامعتبر است")
                creds, hostport = decoded.rsplit("@", 1)
                method, pwd = creds.split(":", 1)
                host, port = hostport.rsplit(":", 1)
            host = unquote(host).strip().strip("[]")
            port_i = int(port.strip())
            if not host or not (1 <= port_i <= 65535) or not method.strip():
                raise ValueError("آدرس، پورت یا متد Shadowsocks نامعتبر است")
        except ValueError:
            raise
        except Exception as e:
            raise ValueError("فرمت لینک Shadowsocks نامعتبر است") from e
        ob = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": host, "port": port_i, "method": method.strip(), "password": pwd, "level": 1}]},
            "streamSettings": {"network": "tcp"},
        }
        return {"log": {"loglevel": "warning"}, "remarks": remark, "outbounds": [ob]}

    if uri_l.startswith("wireguard://"):
        try:
            u = urlparse(uri)
            host = (u.hostname or "").strip().strip("[]")
            port_i = int(u.port or 0)
            if not host or not (1 <= port_i <= 65535):
                raise ValueError("آدرس یا پورت سرور WireGuard نامعتبر است")
            secret_key = unquote(u.username or "").strip()
            if not secret_key:
                raise ValueError("کلید خصوصی (Private/Secret Key) در لینک WireGuard وجود ندارد")
            remark = unquote(u.fragment or "")
            q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
            public_key = unquote(q.get("publickey") or q.get("pub") or "").strip()
            if not public_key:
                raise ValueError("کلید عمومی (PublicKey) در لینک WireGuard وجود ندارد")
            psk = unquote(q.get("presharedkey") or q.get("psk") or "").strip()
            addr_raw = unquote(q.get("address") or q.get("ip") or "10.0.0.2/32")
            addresses = []
            for part in addr_raw.split(","):
                p = part.strip()
                if not p:
                    continue
                if "/" not in p:
                    p += "/128" if ":" in p else "/32"
                addresses.append(p)
            if not addresses:
                addresses = ["10.0.0.2/32"]
            try:
                mtu = int((q.get("mtu") or "1420").strip())
                if not (576 <= mtu <= 9000):
                    mtu = 1420
            except Exception:
                mtu = 1420
            try:
                keepalive = int((q.get("keepalive") or "25").strip())
            except Exception:
                keepalive = 25
            reserved = []
            res_raw = unquote(q.get("reserved") or "").strip()
            if res_raw:
                try:
                    reserved = [int(x.strip()) for x in res_raw.split(",") if x.strip()]
                except Exception:
                    reserved = []
        except ValueError:
            raise
        except Exception as e:
            raise ValueError("فرمت لینک WireGuard نامعتبر است") from e

        peer = {
            "publicKey": public_key,
            "endpoint": f"[{host}]:{port_i}" if ":" in host else f"{host}:{port_i}",
        }
        if psk:
            peer["preSharedKey"] = psk
        if keepalive > 0:
            peer["keepAlive"] = keepalive
        wg_settings = {
            "secretKey": secret_key,
            "address": addresses,
            "peers": [peer],
            "mtu": mtu,
            "noKernelTun": True,
        }
        if reserved:
            wg_settings["reserved"] = reserved
        ob = {
            "tag": "proxy",
            "protocol": "wireguard",
            "settings": wg_settings,
        }
        return {"log": {"loglevel": "warning"}, "remarks": remark, "outbounds": [ob]}

    if uri_l.startswith(("socks://", "socks5://", "socks4://", "socks4a://")):
        sch = uri_l.split("://", 1)[0]
        host, port_i, user, pwd, q, remark = _parse_user_pass_host_port(sch + "://", uri)
        srv_obj = {"address": host, "port": port_i}
        if user or pwd:
            srv_obj["users"] = [{"user": user, "pass": pwd, "level": 8}]
        ver = (q.get("version") or ("4a" if sch == "socks4a" else ("4" if sch == "socks4" else ""))).strip().lower()
        settings = {"servers": [srv_obj]}
        if ver in ("4", "4a", "5"):
            settings["version"] = ver
        stream = {"network": "tcp"}
        if (q.get("security") or "").lower() == "tls":
            tls_s = {"serverName": q.get("sni") or host}
            if q.get("fp"):
                tls_s["fingerprint"] = q["fp"]
            if q.get("pcs") or q.get("pinSHA256"):
                tls_s["pinnedPeerCertSha256"] = (q.get("pcs") or q.get("pinSHA256") or "").strip()
            stream["security"] = "tls"
            stream["tlsSettings"] = tls_s
        ob = {"tag": "proxy", "protocol": "socks", "settings": settings, "streamSettings": stream}
        return {"log": {"loglevel": "warning"}, "remarks": remark, "outbounds": [ob]}

    if uri_l.startswith(("http://", "https://")):
        sch = uri_l.split("://", 1)[0]
        host, port_i, user, pwd, q, remark = _parse_user_pass_host_port(sch + "://", uri)
        srv_obj = {"address": host, "port": port_i}
        if user or pwd:
            srv_obj["users"] = [{"user": user, "pass": pwd}]
        stream = {"network": "tcp"}
        if sch == "https" or (q.get("security") or "").lower() == "tls":
            tls_s = {"serverName": q.get("sni") or host}
            if q.get("fp"):
                tls_s["fingerprint"] = q["fp"]
            if q.get("pcs") or q.get("pinSHA256"):
                tls_s["pinnedPeerCertSha256"] = (q.get("pcs") or q.get("pinSHA256") or "").strip()
            stream["security"] = "tls"
            stream["tlsSettings"] = tls_s
        ob = {"tag": "proxy", "protocol": "http", "settings": {"servers": [srv_obj]}, "streamSettings": stream}
        return {"log": {"loglevel": "warning"}, "remarks": remark, "outbounds": [ob]}

    if uri_l.startswith(("hy2://", "hysteria2://")):
        sch = uri_l.split("://", 1)[0]
        u = urlparse(uri)
        host = (u.hostname or "").strip().strip("[]")
        port_i = int(u.port or 443)
        if not host or not (1 <= port_i <= 65535):
            raise ValueError("آدرس یا پورت لینک Hysteria2 نامعتبر است")
        auth_pw = unquote(u.username or "")
        if u.password is not None:
            auth_pw = f"{auth_pw}:{unquote(u.password)}"
        remark = unquote(u.fragment or "")
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        hy_s = {"version": 2}
        if auth_pw:
            hy_s["auth"] = auth_pw
        up_raw = (q.get("upmbps") or q.get("up") or "").strip()
        dn_raw = (q.get("downmbps") or q.get("down") or "").strip()
        if up_raw:
            hy_s["up"] = f"{up_raw} mbps" if up_raw.isdigit() else up_raw
        if dn_raw:
            hy_s["down"] = f"{dn_raw} mbps" if dn_raw.isdigit() else dn_raw
        mport = (q.get("mport") or q.get("udphop") or "").strip()
        if mport:
            try:
                hop_iv = max(5, int((q.get("hop_interval") or "30").strip()))
            except Exception:
                hop_iv = 30
            hy_s["udphop"] = {"port": mport, "interval": hop_iv}
        tls_s = {"serverName": q.get("sni") or host}
        if q.get("alpn"):
            tls_s["alpn"] = [x.strip() for x in q["alpn"].split(",") if x.strip()]
        pcs = (q.get("pinSHA256") or q.get("pcs") or "").strip()
        if pcs:
            tls_s["pinnedPeerCertSha256"] = pcs
        stream = {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls_s,
            "hysteriaSettings": hy_s,
        }
        obfs = (q.get("obfs") or "").strip().lower()
        obfs_pw = (q.get("obfs-password") or q.get("obfs_password") or "").strip()
        if obfs == "salamander" and obfs_pw:
            stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": obfs_pw}}]}
        ob = {
            "tag": "proxy",
            "protocol": "hysteria",
            "settings": {"version": 2, "address": host, "port": port_i},
            "streamSettings": stream,
        }
        return {"log": {"loglevel": "warning"}, "remarks": remark, "outbounds": [ob]}

    raise ValueError("فرمت ورودی باید JSON معتبر، فایل WireGuard .conf یا لینک vless:// / vmess:// / ss:// / trojan:// / wireguard:// / hy2:// / socks:// / http:// باشد")


def build_chain_config(hops, remarks=""):
    """Build a multi-hop Xray config using dialerProxy from [entry_hop, ..., exit_hop] names/URIs/JSON."""
    if not isinstance(hops, list) or len(hops) < 2:
        raise ValueError("برای ساخت زنجیره (Chain) حداقل ۲ هاپ لازم است")
    if len(hops) > 6:
        raise ValueError("حداکثر ۶ هاپ در یک زنجیره پشتیبانی می‌شود")
    parsed_hops = []
    for raw_hop in hops:
        item = str(raw_hop or "").strip()
        if not item:
            raise ValueError("تمام هاپ‌های زنجیره باید مشخص شوند")
        if item.startswith("{"):
            h_cfg = json.loads(item)
        elif "://" in item:
            h_cfg = parse_share_uri(item)
        elif "[interface]" in item.lower() and "[peer]" in item.lower():
            h_cfg = _parse_wireguard_conf(item)
        else:
            p = safe_profile_path(safe_profile_name(item))
            if not os.path.isfile(p):
                raise FileNotFoundError(f"تونل زنجیره پیدا نشد: {item}")
            with open(p, "r", encoding="utf-8") as f:
                h_cfg = json.load(f)
        chain_parts = _xray_apply.expand_proxy_chain(h_cfg.get("outbounds", []), primary_tag="proxy")
        parsed_hops.append(copy.deepcopy(chain_parts[0]))

    # Order from exit (proxy, index N-1) down to entry (hop_0, connects to internet).
    rev = list(reversed(parsed_hops))
    outbounds = []
    for idx, ob in enumerate(rev):
        ob_tag = "proxy" if idx == 0 else f"chain_hop_{idx}"
        ob["tag"] = ob_tag
        ob.pop("sendThrough", None)
        ss = ob.setdefault("streamSettings", {})
        so = ss.setdefault("sockopt", {})
        if idx < len(rev) - 1:
            so["dialerProxy"] = f"chain_hop_{idx + 1}"
        else:
            so.pop("dialerProxy", None)
        outbounds.append(ob)
    return {"log": {"loglevel": "warning"}, "remarks": (remarks or "chain").strip(), "outbounds": outbounds}


def parse_input_config(raw_text):
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("متن کانفیگ خالی است")
    if text.startswith("{"):
        try:
            cfg = json.loads(text)
            if not isinstance(cfg, dict):
                raise ValueError("JSON ورودی باید یک آبجکت معتبر باشد")
        except ValueError:
            raise
        except Exception as e:
            raise ValueError("ساختار JSON نامعتبر است (خطای نحوی)") from e
    elif "[interface]" in text.lower() and "[peer]" in text.lower():
        cfg = _parse_wireguard_conf(text)
    else:
        cfg = parse_share_uri(text)
    gw = _xray_apply.build_gateway_config(cfg)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(gw, tf, indent=2, ensure_ascii=False)
        tmp_path = tf.name
    try:
        res = subprocess.run(["/usr/local/bin/xray", "run", "-test", "-c", tmp_path], capture_output=True, text=True)
        if res.returncode != 0:
            raise ValueError("ساختار کانفیگ توسط هسته Xray تایید نشد")
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    return cfg


def _cfg_identity_key(cfg):
    obs = cfg.get("outbounds", [])
    ob = _xray_apply.pick_proxy_outbound(obs)
    proto = str(ob.get("protocol") or "?").lower()
    addr, port, cred = "", "", ""
    if proto == "wireguard":
        peers = ob.get("settings", {}).get("peers") or []
        ep = str((peers[0] if peers else {}).get("endpoint") or "")
        if ":" in ep:
            addr, port = ep.rsplit(":", 1)
            addr = addr.strip("[]").lower()
        cred = str((peers[0] if peers else {}).get("publicKey") or ob.get("settings", {}).get("secretKey") or "")
        return (proto, addr, port, cred, "udp", "")
    if "vnext" in ob.get("settings", {}):
        v = ob["settings"]["vnext"][0]
        addr, port = str(v.get("address", "")).lower(), str(v.get("port", ""))
        users = v.get("users") or []
        if users and isinstance(users[0], dict):
            cred = str(users[0].get("id") or "")
    elif "servers" in ob.get("settings", {}):
        s = ob["settings"]["servers"][0]
        addr, port = str(s.get("address", "")).lower(), str(s.get("port", ""))
        users = s.get("users") or []
        u0 = str(users[0].get("user") or "") if users and isinstance(users[0], dict) else ""
        cred = str(s.get("password") or u0 or "")
    elif ob.get("settings", {}).get("address"):
        st = ob["settings"]
        addr, port = str(st.get("address", "")).lower(), str(st.get("port", ""))
        hs = (ob.get("streamSettings") or {}).get("hysteriaSettings") or {}
        cred = str(hs.get("auth") or "")
    ss = ob.get("streamSettings") or {}
    net = str(ss.get("network") or "tcp").lower()
    path = ""
    if net == "ws":
        path = str((ss.get("wsSettings") or {}).get("path") or "")
    elif net == "grpc":
        path = str((ss.get("grpcSettings") or {}).get("serviceName") or "")
    elif net in ("xhttp", "splithttp"):
        path = str((ss.get("xhttpSettings") or {}).get("path") or "")
    elif net == "httpupgrade":
        path = str((ss.get("httpupgradeSettings") or {}).get("path") or "")
    return (proto, addr, port, cred, net, path)


def extract_cfg_meta(cfg):
    obs = cfg.get("outbounds", [])
    ob = _xray_apply.pick_proxy_outbound(obs)
    proto = ob.get("protocol", "?")
    addr, port = "", ""
    if str(proto).lower() == "wireguard":
        peers = ob.get("settings", {}).get("peers") or []
        ep = str((peers[0] if peers else {}).get("endpoint") or "")
        if ":" in ep:
            addr, port = ep.rsplit(":", 1)
            addr = addr.strip("[]")
        return {"remarks": cfg.get("remarks", ""), "protocol": proto, "network": "udp", "security": "wireguard", "address": addr, "port": port, "valid": True}
    if "vnext" in ob.get("settings", {}):
        v = ob["settings"]["vnext"][0]
        addr, port = v.get("address", ""), v.get("port", "")
    elif "servers" in ob.get("settings", {}):
        s = ob["settings"]["servers"][0]
        addr, port = s.get("address", ""), s.get("port", "")
    elif ob.get("settings", {}).get("address"):
        st = ob["settings"]
        addr, port = st.get("address", ""), st.get("port", "")
    net = ob.get("streamSettings", {}).get("network", "tcp")
    sec = ob.get("streamSettings", {}).get("security", "none")
    dp = ((ob.get("streamSettings") or {}).get("sockopt") or {}).get("dialerProxy")
    if dp:
        net = f"{net}+chain"
    return {"remarks": cfg.get("remarks", ""), "protocol": proto, "network": net, "security": sec, "address": addr, "port": port, "valid": True}


def extract_profile_meta(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        return extract_cfg_meta(cfg)
    except Exception:
        return {"remarks": "", "protocol": "error", "network": "", "security": "", "address": "invalid", "port": "", "valid": False}


def assert_safe_remote_host(host):
    if not host:
        raise ValueError("آدرس سرور خالی است")
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return
    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise ValueError("آدرس سرور پروکسی نمی‌تواند loopback یا link-local باشد")


_ip_intel_lock = threading.Lock()
_ip_intel_cache = {}  # ip -> (monotonic_ts, intel_dict)
_UBUNTU_BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
_UBUNTU_ENV_CACHE = None
_DNSBL_ZONES = (
    ("Barracuda", "b.barracudacentral.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("DroneBL", "dnsbl.dronebl.org"),
    ("UCEPROTECT", "dnsbl-1.uceprotect.net"),
)
_ANON_PTR_RE = re.compile(r"(tor[-.]?exit|\btor\b|vpn|mullvad|nordvpn|proton|expressvpn|surfshark|proxy|socks|anonym)", re.I)


def _get_ubuntu_server_env():
    """Return Ubuntu server locale/timezone/browser profile used for server-side probes."""
    global _UBUNTU_ENV_CACHE
    if _UBUNTU_ENV_CACHE is not None:
        return _UBUNTU_ENV_CACHE
    tz_val = ""
    try:
        tz_val = open("/etc/timezone", "r", encoding="utf-8", errors="ignore").read().strip()
    except Exception:
        tz_val = ""
    if not tz_val:
        tz_val = os.environ.get("TZ", "").strip() or "UTC"
    loc_val = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "en_US.UTF-8").strip()
    _UBUNTU_ENV_CACHE = {
        "eval_source": "ubuntu-server",
        "server_tz": tz_val[:48],
        "server_locale": loc_val[:32],
        "server_ua": "Chrome/131 (Ubuntu Linux x86_64)",
    }
    return _UBUNTU_ENV_CACHE


def _check_single_dnsbl(rev_ip, label, zone):
    try:
        r = subprocess.run(
            ["dig", "+time=2", "+tries=1", "+short", f"{rev_ip}.{zone}", "A"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if r.returncode == 0:
            for ln in r.stdout.splitlines():
                ans = ln.strip()
                if ans.startswith("127.0.0."):
                    return label
    except Exception:
        pass
    return None


def _check_dnsbls_parallel(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.version != 4:
            return [], 0
    except Exception:
        return [], 0
    rev_ip = ".".join(reversed(ip.split(".")))
    hits = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(_DNSBL_ZONES)) as ex:
        futs = [ex.submit(_check_single_dnsbl, rev_ip, lbl, zone) for lbl, zone in _DNSBL_ZONES]
        for f in concurrent.futures.as_completed(futs, timeout=4):
            try:
                lbl = f.result()
                if lbl:
                    hits.append(lbl)
            except Exception:
                pass
    return sorted(hits), len(_DNSBL_ZONES)


def _fetch_proxycheck(ip, port):
    url = f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1"
    attempts = [
        ["curl", "-sS", "--connect-timeout", "2", "--max-time", "4", "-A", _UBUNTU_BROWSER_UA, "--socks5-hostname", f"127.0.0.1:{port}", url],
        ["curl", "-sS", "--connect-timeout", "2", "--max-time", "3", "-A", _UBUNTU_BROWSER_UA, url],
    ]
    for cmd in attempts:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and r.stdout.strip().startswith("{"):
                j = json.loads(r.stdout)
                entry = j.get(ip) if isinstance(j.get(ip), dict) else None
                if j.get("status") in ("ok", "warning") and entry:
                    op = entry.get("operator") if isinstance(entry.get("operator"), dict) else {}
                    devs = entry.get("devices") if isinstance(entry.get("devices"), dict) else {}
                    risk_raw = entry.get("risk")
                    risk_val = int(risk_raw) if isinstance(risk_raw, (int, float)) or (isinstance(risk_raw, str) and risk_raw.isdigit()) else None
                    sub_raw = devs.get("subnet")
                    sub_val = int(sub_raw) if isinstance(sub_raw, (int, float)) else 0
                    return {
                        "ok": True,
                        "pc_proxy": str(entry.get("proxy", "")).lower() == "yes",
                        "pc_type": str(entry.get("type") or "")[:32].strip(),
                        "pc_risk": risk_val,
                        "pc_operator": str(op.get("name") or "")[:40].strip(),
                        "pc_subnet_devices": sub_val,
                    }
        except Exception:
            pass
    return {"ok": False, "pc_proxy": False, "pc_type": "", "pc_risk": None, "pc_operator": "", "pc_subnet_devices": 0}


def _fetch_scamalytics(ip, port):
    """Fetch Scamalytics fraud score using Ubuntu server HTTP client first, then SOCKS5 fallback."""
    url = f"https://scamalytics.com/ip/{ip}"
    base_headers = [
        "-A", _UBUNTU_BROWSER_UA,
        "-H", "Accept-Language: en-US,en;q=0.9",
    ]
    attempts = [
        ["curl", "-sS", "-L", "--connect-timeout", "2", "--max-time", "4"] + base_headers + [url],
        ["curl", "-sS", "-L", "--connect-timeout", "2", "--max-time", "4", "--socks5-hostname", f"127.0.0.1:{port}"] + base_headers + [url],
    ]
    for cmd in attempts:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            body = r.stdout or ""
            if r.returncode == 0 and body and "Just a moment" not in body and "cf-turnstile" not in body:
                m_sc = re.search(r'"score"\s*:\s*"?(\d{1,3})"?', body) or re.search(r'Fraud Score:\s*(\d{1,3})', body)
                if m_sc:
                    sc_val = max(0, min(100, int(m_sc.group(1))))
                    m_rk = re.search(r'"risk"\s*:\s*"([^"]+)"', body)
                    rk_val = str(m_rk.group(1) or "").strip()[:24] if m_rk else ""
                    return {"ok": True, "scam_score": sc_val, "scam_risk": rk_val}
        except Exception:
            pass
    return {"ok": False, "scam_score": None, "scam_risk": ""}


def _mask_api_key(key_str):
    k = str(key_str or "").strip()
    if not k:
        return ""
    if len(k) <= 10:
        return "••••" + k[-2:] if len(k) > 2 else "••••"
    return f"{k[:4]}••••{k[-4:]}"


def load_abuseipdb_settings():
    with _abuseipdb_lock:
        data = {}
        try:
            if os.path.isfile(ABUSEIPDB_FILE):
                with open(ABUSEIPDB_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
        except Exception:
            data = {}
        key = str(data.get("api_key") or "").strip()
        try:
            max_age = int(data.get("max_age_days") or 90)
        except Exception:
            max_age = 90
        max_age = max(1, min(365, max_age))
        enabled = bool(data.get("enabled", bool(key))) and bool(key)
        return {"enabled": enabled, "api_key": key, "max_age_days": max_age}


def _write_abuseipdb_settings(cfg):
    d_dir = os.path.dirname(ABUSEIPDB_FILE)
    os.makedirs(d_dir, exist_ok=True)
    fd, tmp_p = tempfile.mkstemp(prefix=".abip_", suffix=".json", dir=d_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, ABUSEIPDB_FILE)
    finally:
        if os.path.exists(tmp_p):
            os.remove(tmp_p)


def get_abuseipdb_public_state():
    cfg = load_abuseipdb_settings()
    with _abuseipdb_lock:
        rt = dict(_abuseipdb_runtime)
    has_key = bool(cfg["api_key"])
    st = rt["last_status"]
    if not has_key:
        st = "no_key"
    elif not cfg["enabled"]:
        st = "disabled"
    elif st == "not_configured":
        st = "ready"
    return {
        "enabled": cfg["enabled"],
        "has_key": has_key,
        "key_masked": _mask_api_key(cfg["api_key"]),
        "max_age_days": cfg["max_age_days"],
        "last_status": st,
        "last_error": rt["last_error"] if has_key else "",
        "rate_remaining": rt["rate_remaining"],
        "rate_limit": rt["rate_limit"],
    }


def _empty_abuseipdb(status=""):
    return {
        "ok": False,
        "abuse_status": status,
        "abuse_score": None,
        "abuse_reports": None,
        "abuse_users": None,
        "abuse_usage": "",
        "abuse_tor": False,
        "abuse_whitelisted": False,
        "abuse_domain": "",
        "abuse_last_reported": "",
    }


def _parse_http_headers_and_body(raw_txt):
    """Split curl -i output into HTTP status code, lower-cased headers dict, and body."""
    raw = raw_txt or ""
    while True:
        sep = "\r\n\r\n" if "\r\n\r\n" in raw else ("\n\n" if "\n\n" in raw else None)
        if not sep:
            return 0, {}, raw
        head, rest = raw.split(sep, 1)
        lines = [ln.strip() for ln in head.splitlines() if ln.strip()]
        if not lines or not lines[0].upper().startswith("HTTP/"):
            return 0, {}, raw
        parts = lines[0].split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if code in (100, 101) or (code == 200 and "connection established" in lines[0].lower()):
            raw = rest
            continue
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return code, hdrs, rest


def _fetch_abuseipdb(ip, port=None, api_key_override=None, max_age_override=None):
    """Query AbuseIPDB API v2 for IP reputation, abuse confidence score, usageType and Tor flag."""
    if api_key_override is not None:
        api_key = str(api_key_override or "").strip()
        max_age = max(1, min(365, int(max_age_override or 90)))
        enabled = bool(api_key)
    else:
        cfg = load_abuseipdb_settings()
        api_key = cfg["api_key"]
        max_age = cfg["max_age_days"]
        enabled = cfg["enabled"]

    if not api_key:
        return _empty_abuseipdb("no_key")
    if not enabled:
        return _empty_abuseipdb("disabled")

    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays={max_age}"
    base_args = [
        "curl", "-sS", "-i", "--connect-timeout", "3", "--max-time", "6",
        "-A", _UBUNTU_BROWSER_UA,
        "-H", f"Key: {api_key}",
        "-H", "Accept: application/json",
    ]
    attempts = [base_args + [url]]
    if port:
        attempts.append(base_args + ["--socks5-hostname", f"127.0.0.1:{port}", url])

    last_status = "error"
    last_err = ""
    for cmd in attempts:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=7)
            if r.returncode != 0 or not r.stdout:
                continue
            code, hdrs, body_txt = _parse_http_headers_and_body(r.stdout)
            rem = hdrs.get("x-ratelimit-remaining")
            lim = hdrs.get("x-ratelimit-limit")
            with _abuseipdb_lock:
                if rem is not None and str(rem).isdigit():
                    _abuseipdb_runtime["rate_remaining"] = int(rem)
                if lim is not None and str(lim).isdigit():
                    _abuseipdb_runtime["rate_limit"] = int(lim)

            if code == 200 and body_txt.strip().startswith("{"):
                j = json.loads(body_txt)
                d = j.get("data") if isinstance(j.get("data"), dict) else {}
                if d:
                    sc_raw = d.get("abuseConfidenceScore")
                    sc_val = max(0, min(100, int(sc_raw))) if sc_raw is not None else None
                    with _abuseipdb_lock:
                        _abuseipdb_runtime["last_status"] = "ok"
                        _abuseipdb_runtime["last_error"] = ""
                    return {
                        "ok": True,
                        "abuse_status": "ok",
                        "abuse_score": sc_val,
                        "abuse_reports": int(d.get("totalReports") or 0),
                        "abuse_users": int(d.get("numDistinctUsers") or 0),
                        "abuse_usage": str(d.get("usageType") or "")[:48].strip(),
                        "abuse_tor": bool(d.get("isTor")),
                        "abuse_whitelisted": bool(d.get("isWhitelisted")),
                        "abuse_domain": str(d.get("domain") or "")[:64].strip(),
                        "abuse_last_reported": str(d.get("lastReportedAt") or "")[:32].strip(),
                    }
            elif code in (401, 403):
                last_status = "invalid_key"
                last_err = "کلید API نامعتبر است"
                break
            elif code == 429:
                last_status = "rate_limited"
                last_err = "سهمیه روزانه AbuseIPDB به پایان رسیده است"
                break
            elif code >= 400:
                last_status = "error"
                last_err = f"HTTP {code}"
        except Exception as exc:
            last_err = str(exc)[:80]

    with _abuseipdb_lock:
        _abuseipdb_runtime["last_status"] = last_status
        _abuseipdb_runtime["last_error"] = last_err
    return _empty_abuseipdb(last_status)


def save_abuseipdb_settings(api_key=None, enabled=True, max_age_days=90, clear=False):
    with _abuseipdb_lock:
        cur = {}
        try:
            if os.path.isfile(ABUSEIPDB_FILE):
                with open(ABUSEIPDB_FILE, "r", encoding="utf-8") as f:
                    cur = json.load(f)
        except Exception:
            cur = {}

    if clear:
        _write_abuseipdb_settings({"enabled": False, "api_key": "", "max_age_days": 90})
        with _abuseipdb_lock:
            _abuseipdb_runtime.update({"last_status": "no_key", "last_error": "", "rate_remaining": None, "rate_limit": None})
        with _ip_intel_lock:
            _ip_intel_cache.clear()
        return get_abuseipdb_public_state()

    try:
        age = max(1, min(365, int(max_age_days or cur.get("max_age_days") or 90)))
    except Exception:
        age = 90

    new_key_in = str(api_key or "").strip()
    eff_key = new_key_in if new_key_in else str(cur.get("api_key") or "").strip()
    eff_enabled = bool(enabled) and bool(eff_key)

    if new_key_in and eff_enabled:
        probe = _fetch_abuseipdb("1.1.1.1", port=None, api_key_override=new_key_in, max_age_override=age)
        if not probe.get("ok"):
            st = probe.get("abuse_status")
            if st == "invalid_key":
                raise ValueError("کلید AbuseIPDB نامعتبر است یا دسترسی ندارد (خطای احراز هویت)")
            if st == "rate_limited":
                raise ValueError("سهمیه روزانه این کلید AbuseIPDB تکمیل شده است (HTTP 429)")
            raise ValueError("برقراری ارتباط با API AbuseIPDB انجام نشد؛ چند لحظه بعد دوباره امتحان کنید")

    _write_abuseipdb_settings({"enabled": eff_enabled, "api_key": eff_key, "max_age_days": age})
    if not eff_enabled:
        with _abuseipdb_lock:
            _abuseipdb_runtime["last_status"] = "disabled" if eff_key else "no_key"
            _abuseipdb_runtime["last_error"] = ""
    with _ip_intel_lock:
        _ip_intel_cache.clear()
    return get_abuseipdb_public_state()


def _resolve_ptr_fallback(ip):
    try:
        return socket.gethostbyaddr(ip)[0][:80]
    except Exception:
        return ""


def _compute_ip_intel(info, pc=None, scam=None, dnsbl_hits=None, dnsbl_total=0, ptr="", abuse=None):
    pc = pc or {}
    scam = scam or {}
    abuse = abuse or {}
    dnsbl_hits = list(dnsbl_hits or [])
    country = str(info.get("countryCode") or "")[:8].strip()
    city = str(info.get("city") or "")[:40].strip()
    region = str(info.get("regionName") or "")[:40].strip()
    timezone_str = str(info.get("timezone") or "")[:48].strip()
    asn_str = str(info.get("as") or "")[:64].strip()
    isp = str(info.get("isp") or "")[:60].strip()
    org = str(info.get("org") or "")[:60].strip()
    ptr_val = (str(info.get("reverse") or "").strip() or ptr or "")[:80]
    is_mobile = bool(info.get("mobile"))
    is_proxy = bool(info.get("proxy"))
    is_hosting = bool(info.get("hosting"))
    pc_proxy = bool(pc.get("pc_proxy"))
    pc_type = str(pc.get("pc_type") or "")
    pc_risk = pc.get("pc_risk")
    pc_op = str(pc.get("pc_operator") or "")
    pc_sub = int(pc.get("pc_subnet_devices") or 0)
    scam_score = scam.get("scam_score")
    scam_risk = str(scam.get("scam_risk") or "")
    abuse_status = str(abuse.get("abuse_status") or "")
    abuse_score = abuse.get("abuse_score")
    abuse_reports = abuse.get("abuse_reports")
    abuse_users = abuse.get("abuse_users")
    abuse_usage = str(abuse.get("abuse_usage") or "")
    abuse_tor = bool(abuse.get("abuse_tor"))
    abuse_whitelisted = bool(abuse.get("abuse_whitelisted"))
    abuse_domain = str(abuse.get("abuse_domain") or "")
    abuse_last_reported = str(abuse.get("abuse_last_reported") or "")

    score = 100
    reasons = []
    hosting_penalized = False

    if is_mobile:
        reasons.append("شبکه موبایل/سلولار (اعتبار بالا): +0")
    elif is_hosting or pc_type.lower() in ("hosting", "datacenter", "vps"):
        score -= 18
        hosting_penalized = True
        reasons.append("IP دیتاسنتر / هاستینگ (Hosting): -18%")
    elif any(k in abuse_usage.lower() for k in ("data center", "web hosting", "transit")):
        score -= 18
        hosting_penalized = True
        reasons.append(f"نوع شبکه AbuseIPDB ({abuse_usage}): -18%")

    ptr_anon = bool(ptr_val and _ANON_PTR_RE.search(ptr_val))
    anon_detected = is_proxy or pc_proxy or ptr_anon

    if pc_type.upper() == "TOR" or (ptr_val and "tor" in ptr_val.lower()) or abuse_tor:
        score -= 45
        src_tor = " (تایید شده در AbuseIPDB)" if abuse_tor and pc_type.upper() != "TOR" else ""
        reasons.append(f"خروجی شبکه Tor شناسایی شد{src_tor}: -45%")
    elif anon_detected:
        if pc_risk is not None:
            anon_pen = max(25, min(42, round(pc_risk * 0.40)))
        else:
            anon_pen = 35
        score -= anon_pen
        if pc_op:
            reasons.append(f"VPN شناخته‌شده ({pc_op} · ریسک {pc_risk if pc_risk is not None else '-'}): -{anon_pen}%")
        elif pc_type:
            reasons.append(f"پروکسی/VPN شناسایی‌شده ({pc_type}): -{anon_pen}%")
        else:
            reasons.append(f"پرچم Proxy/VPN فعال است: -{anon_pen}%")
    elif pc_risk is not None and pc_risk >= 20:
        risk_pen = min(25, round(pc_risk * 0.30))
        score -= risk_pen
        reasons.append(f"ریسک ساب‌نت proxycheck ({pc_risk}/100): -{risk_pen}%")

    if pc_sub >= 100:
        score -= 25
        reasons.append(f"تراکم بسیار بالای پروکسی در ساب‌نت ({pc_sub} دستگاه): -25%")
    elif pc_sub >= 30:
        score -= 15
        reasons.append(f"تراکم بالای پروکسی در ساب‌نت ({pc_sub} دستگاه): -15%")
    elif pc_sub >= 10:
        score -= 5
        reasons.append(f"تراکم پروکسی در ساب‌نت ({pc_sub} دستگاه): -5%")

    if dnsbl_hits:
        bl_pen = min(35, len(dnsbl_hits) * 15)
        score -= bl_pen
        reasons.append(f"فهرست سیاه DNSBL ({', '.join(dnsbl_hits)}): -{bl_pen}%")

    if not ptr_val:
        score -= 5
        reasons.append("عدم وجود رکورد rDNS/PTR: -5%")

    if scam_score is not None:
        scam_clean = max(0, min(100, 100 - int(scam_score)))
        rk_txt = f" · {scam_risk}" if scam_risk else ""
        if scam_score >= 25:
            reasons.append(f"امتیاز تقلب Scamalytics ({scam_score}/100{rk_txt}) ← سقف تمیزی {scam_clean}%")
        else:
            reasons.append(f"Scamalytics سالم (Fraud Score: {scam_score}/100{rk_txt}): +0")
        score = min(score, scam_clean)

    if abuse_score is not None:
        ab_clean = max(0, min(100, 100 - int(abuse_score)))
        rep_txt = f" · {abuse_reports or 0} گزارش" + (f" از {abuse_users} کاربر" if abuse_users else "")
        if abuse_score >= 25:
            reasons.append(f"اعتبار AbuseIPDB ({abuse_score}/100{rep_txt}) ← سقف تمیزی {ab_clean}%")
            score = min(score, ab_clean)
        elif abuse_score >= 5:
            ab_pen = max(4, round(abuse_score * 0.6))
            score -= ab_pen
            score = min(score, ab_clean)
            reasons.append(f"گزارش سوءاستفاده AbuseIPDB ({abuse_score}/100{rep_txt}): -{ab_pen}%")
        else:
            wl_txt = " · Whitelisted" if abuse_whitelisted else ""
            reasons.append(f"AbuseIPDB سالم ({abuse_score}/100{rep_txt}{wl_txt}): +0")

    score = max(0, min(100, int(score)))

    if score >= 90:
        ip_type = "mobile" if is_mobile else "residential"
        ip_label = "IP موبایل/تمیز" if is_mobile else "IP خانگی/تمیز"
    elif score >= 70:
        ip_type = "hosting"
        ip_label = "دیتاسنتر تمیز"
    elif score >= 50:
        ip_type = "medium"
        ip_label = "نیمه‌حساس"
    elif score >= 30:
        ip_type = "vpn_proxy"
        ip_label = "پرریسک / پروکسی" if ((scam_score is not None and scam_score >= 50) or (abuse_score is not None and abuse_score >= 50)) else (f"VPN ({pc_op})" if pc_op else "VPN/پروکسی")
    else:
        ip_type = "blacklisted"
        ip_label = "پرریسک / بلک‌لیست"

    srv_env = _get_ubuntu_server_env()
    return {
        "ip_score": score,
        "ip_type": ip_type,
        "ip_label": ip_label,
        "country": country,
        "city": city,
        "region": region,
        "timezone": timezone_str,
        "asn": asn_str,
        "isp": isp,
        "org": org,
        "isp_org": org or isp,
        "ptr": ptr_val,
        "is_mobile": is_mobile,
        "is_proxy": is_proxy or pc_proxy,
        "is_hosting": is_hosting or hosting_penalized,
        "pc_proxy": pc_proxy,
        "pc_type": pc_type,
        "pc_risk": pc_risk,
        "pc_operator": pc_op,
        "pc_subnet_devices": pc_sub,
        "scam_score": scam_score,
        "scam_risk": scam_risk,
        "abuse_status": abuse_status,
        "abuse_score": abuse_score,
        "abuse_reports": abuse_reports,
        "abuse_users": abuse_users,
        "abuse_usage": abuse_usage,
        "abuse_tor": abuse_tor,
        "abuse_whitelisted": abuse_whitelisted,
        "abuse_domain": abuse_domain,
        "abuse_last_reported": abuse_last_reported,
        "dnsbl_hits": dnsbl_hits,
        "dnsbl_total": dnsbl_total,
        "score_reasons": reasons,
        **srv_env,
    }


def _empty_ip_intel():
    srv_env = _get_ubuntu_server_env()
    return {
        "ip_score": None,
        "ip_type": "",
        "ip_label": "",
        "country": "",
        "city": "",
        "region": "",
        "timezone": "",
        "asn": "",
        "isp": "",
        "org": "",
        "isp_org": "",
        "ptr": "",
        "is_mobile": None,
        "is_proxy": None,
        "is_hosting": None,
        "pc_proxy": None,
        "pc_type": "",
        "pc_risk": None,
        "pc_operator": "",
        "pc_subnet_devices": 0,
        "scam_score": None,
        "scam_risk": "",
        "abuse_status": "",
        "abuse_score": None,
        "abuse_reports": None,
        "abuse_users": None,
        "abuse_usage": "",
        "abuse_tor": False,
        "abuse_whitelisted": False,
        "abuse_domain": "",
        "abuse_last_reported": "",
        "dnsbl_hits": [],
        "dnsbl_total": 0,
        "score_reasons": [],
        **srv_env,
    }


def _enrich_and_cache_ip(ip_val, info, port):
    with _ip_intel_lock:
        ent = _ip_intel_cache.get(ip_val)
        if ent and (time.monotonic() - ent[0]) < 1800:
            return dict(ent[1])

    pc_res = {}
    scam_res = {}
    abuse_res = {}
    dnsbl_hits, dnsbl_total = [], 0
    ptr_fb = ""
    need_ptr = not bool(str(info.get("reverse") or "").strip())

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        fut_pc = ex.submit(_fetch_proxycheck, ip_val, port)
        fut_sc = ex.submit(_fetch_scamalytics, ip_val, port)
        fut_ab = ex.submit(_fetch_abuseipdb, ip_val, port)
        fut_bl = ex.submit(_check_dnsbls_parallel, ip_val)
        fut_ptr = ex.submit(_resolve_ptr_fallback, ip_val) if need_ptr else None
        try:
            pc_res = fut_pc.result(timeout=8)
        except Exception:
            pc_res = {}
        try:
            scam_res = fut_sc.result(timeout=8)
        except Exception:
            scam_res = {}
        try:
            abuse_res = fut_ab.result(timeout=8)
        except Exception:
            abuse_res = {}
        try:
            dnsbl_hits, dnsbl_total = fut_bl.result(timeout=5)
        except Exception:
            dnsbl_hits, dnsbl_total = [], 0
        if fut_ptr:
            try:
                ptr_fb = fut_ptr.result(timeout=3)
            except Exception:
                ptr_fb = ""

    intel = _compute_ip_intel(info, pc=pc_res, scam=scam_res, dnsbl_hits=dnsbl_hits, dnsbl_total=dnsbl_total, ptr=ptr_fb, abuse=abuse_res)
    with _ip_intel_lock:
        if len(_ip_intel_cache) > 512:
            _ip_intel_cache.clear()
        _ip_intel_cache[ip_val] = (time.monotonic(), intel)
    return intel


def check_socks_ip(port=30808, max_time=5):
    t0 = time.monotonic()
    ipapi_url = "http://ip-api.com/json/?fields=status,query,countryCode,regionName,city,timezone,isp,org,as,reverse,mobile,proxy,hosting"
    res = subprocess.run(
        ["curl", "-s", "--connect-timeout", "3", "--max-time", str(max_time), "--socks5-hostname", f"127.0.0.1:{port}", ipapi_url],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and res.stdout.strip().startswith("{"):
        try:
            j = json.loads(res.stdout)
            ip_val = str(j.get("query") or "").strip()
            if j.get("status") == "success" and ip_val and len(ip_val) <= 64:
                intel = _enrich_and_cache_ip(ip_val, j, port)
                return {
                    "ok": True,
                    "ip": ip_val,
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                    **intel,
                }
        except Exception:
            pass

    for url in ("https://api.ipify.org", "http://ip-api.com/line/?fields=query"):
        res = subprocess.run(
            ["curl", "-s", "--connect-timeout", "3", "--max-time", str(max_time), "--socks5-hostname", f"127.0.0.1:{port}", url],
            capture_output=True,
            text=True,
        )
        out = res.stdout.strip()
        if res.returncode == 0 and out and "<" not in out and len(out) <= 64:
            intel = _enrich_and_cache_ip(out, {}, port)
            return {
                "ok": True,
                "ip": out,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                **intel,
            }
    return {"ok": False, "ip": "", "latency_ms": None, **_empty_ip_intel()}


def _clean_resolve(host):
    dns_ip = get_network_config()["gateway"]["lan_ip"]
    for ns in (f"@{dns_ip}", "@127.0.0.1"):
        res = subprocess.run(["dig", "+time=3", "+tries=1", "+short", ns, host, "A"], capture_output=True, text=True)
        for ln in res.stdout.splitlines():
            cand = ln.strip()
            try:
                ipaddress.IPv4Address(cand)
                return cand
            except Exception:
                continue
    return None


SPEED_TEST_BYTES_PER_STREAM = 3_500_000
SPEED_TEST_STREAMS = 2
SPEED_TEST_POST_TTFB_SEC = 4.0
SPEED_TEST_TTFB_TIMEOUT_SEC = 4.0


def _curl_speed_probe(url, interface=None, resolve_ip=None, socks_port=None, max_bytes=SPEED_TEST_BYTES_PER_STREAM, post_ttfb_sec=SPEED_TEST_POST_TTFB_SEC, use_range=False):
    host = urlparse(url).hostname or ""
    cmd = [
        "curl", "-sN", "--fail", "--connect-timeout", "3", "--max-time", "9",
        "-o", "-",
    ]
    if use_range:
        cmd.extend(["-r", f"0-{int(max_bytes) - 1}"])
    if interface:
        cmd.extend(["--interface", interface])
        if resolve_ip and host:
            cmd.extend(["--resolve", f"{host}:443:{resolve_ip}"])
    if socks_port:
        cmd.extend(["--socks5-hostname", f"127.0.0.1:{socks_port}"])
    cmd.append(url)
    proc = None
    t_start = time.monotonic()
    first_ts = None
    end_ts = None
    total_bytes = 0
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        fd = proc.stdout.fileno()
        while total_bytes < max_bytes:
            now = time.monotonic()
            if first_ts is None:
                rem = SPEED_TEST_TTFB_TIMEOUT_SEC - (now - t_start)
            else:
                rem = post_ttfb_sec - (now - first_ts)
            if rem <= 0:
                break
            if os.name == "posix":
                rlist, _, _ = select.select([fd], [], [], rem)
                if not rlist:
                    break
            chunk = os.read(fd, min(65536, max_bytes - total_bytes))
            if not chunk:
                end_ts = time.monotonic()
                break
            now_rx = time.monotonic()
            if first_ts is None:
                first_ts = now_rx
            total_bytes += len(chunk)
            end_ts = now_rx
    except Exception:
        pass
    finally:
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            if proc.stdout:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
    if total_bytes > 0 and first_ts is not None:
        fin = end_ts or time.monotonic()
        return float(total_bytes), (first_ts - t_start), (fin - t_start), first_ts, fin
    return 0.0, 0.0, 0.0, None, None


def _measure_download_details(interface=None, socks_port=None):
    """Measure post-TTFB download throughput (Mbps) using 2 parallel streams (~6-8 MB total, max 4s post-TTFB)."""
    targets = (
        ("speed.cloudflare.com", f"https://speed.cloudflare.com/__down?bytes={SPEED_TEST_BYTES_PER_STREAM}", SPEED_TEST_STREAMS, False),
        ("proof.ovh.net", "https://proof.ovh.net/files/100Mb.dat", SPEED_TEST_STREAMS, True),
        ("fsn1-speed.hetzner.com", "https://fsn1-speed.hetzner.com/100MB.bin", SPEED_TEST_STREAMS, True),
        ("cachefly.cachefly.net", "https://cachefly.cachefly.net/100mb.test", SPEED_TEST_STREAMS, True),
    )
    total_rx_all = 0
    for host, url, streams, use_range in targets:
        rip = _clean_resolve(host) if interface else None
        if streams > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=streams) as ex:
                futs = [
                    ex.submit(_curl_speed_probe, url, interface, rip, socks_port, SPEED_TEST_BYTES_PER_STREAM, SPEED_TEST_POST_TTFB_SEC, use_range)
                    for _ in range(streams)
                ]
                results = [f.result() for f in futs]
            valid = [(sz, ttfb, tot, f_ts, e_ts) for sz, ttfb, tot, f_ts, e_ts in results if sz > 0 and f_ts is not None and e_ts is not None]
            tot_sz = sum(sz for sz, _, _, _, _ in valid)
            total_rx_all += int(tot_sz)
            if tot_sz >= 65536 and valid:
                min_first = min(f_ts for _, _, _, f_ts, _ in valid)
                max_end = max(e_ts for _, _, _, _, e_ts in valid)
                active_dt = max(0.35, max_end - min_first)
                mbps = round((tot_sz * 8) / active_dt / 1_000_000, 2)
                return mbps, total_rx_all, max(2048, int(total_rx_all * 0.02))
        else:
            sz, ttfb, tot, f_ts, e_ts = _curl_speed_probe(url, interface, rip, socks_port, SPEED_TEST_BYTES_PER_STREAM, SPEED_TEST_POST_TTFB_SEC, use_range)
            total_rx_all += int(sz)
            if sz >= 65536 and f_ts is not None and e_ts is not None:
                dt = max(0.35, e_ts - f_ts)
                mbps = round((sz * 8) / dt / 1_000_000, 2)
                return mbps, total_rx_all, max(2048, int(total_rx_all * 0.02))
    return None, total_rx_all, (max(1024, int(total_rx_all * 0.02)) if total_rx_all > 0 else 0)


def measure_download_mbps(interface=None, socks_port=None):
    """Measure steady-state post-TTFB download throughput (Mbps) over sustained transfer window."""
    mbps, _, _ = _measure_download_details(interface=interface, socks_port=socks_port)
    return mbps


def _run_isolated_xray_test(client_cfg, meta, bind_ip=None, with_speed=False, isp_name=None, tunnel_name=None, test_kind="general"):
    assert_safe_remote_host(meta.get("address", ""))

    ob_chain = _xray_apply.expand_proxy_chain(client_cfg.get("outbounds", []), primary_tag="proxy", bind_ip=bind_ip, mark=255)
    outer_ob = ob_chain[-1]
    outer_proto = str(outer_ob.get("protocol") or meta.get("protocol") or "").lower()
    outer_addr, outer_port = meta.get("address", ""), meta.get("port", "")
    outer_st = outer_ob.get("settings") or {}
    if "vnext" in outer_st and outer_st["vnext"]:
        outer_addr = outer_st["vnext"][0].get("address", "") or outer_addr
        outer_port = outer_st["vnext"][0].get("port", "") or outer_port
    elif "servers" in outer_st and outer_st["servers"]:
        outer_addr = outer_st["servers"][0].get("address", "") or outer_addr
        outer_port = outer_st["servers"][0].get("port", "") or outer_port
    elif outer_st.get("address"):
        outer_addr = outer_st.get("address", "") or outer_addr
        outer_port = outer_st.get("port", "") or outer_port
    if outer_addr:
        assert_safe_remote_host(outer_addr)

    tcp_ms, tcp_ok, tcp_err = None, False, ""
    if outer_proto not in ("wireguard", "hysteria") and outer_addr and outer_port:
        t0 = time.monotonic()
        try:
            if bind_ip:
                ip4 = outer_addr
                try:
                    ipaddress.IPv4Address(ip4)
                except Exception:
                    ip4 = _clean_resolve(ip4) or socket.getaddrinfo(ip4, int(outer_port), socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
                with socket.create_connection((ip4, int(outer_port)), timeout=2.5, source_address=(bind_ip, 0)):
                    tcp_ms = int((time.monotonic() - t0) * 1000)
                    tcp_ok = True
            else:
                with socket.create_connection((outer_addr, int(outer_port)), timeout=2.5):
                    tcp_ms = int((time.monotonic() - t0) * 1000)
                    tcp_ok = True
        except Exception:
            tcp_err = "TCP timeout/refused"

    outer_net = str((outer_ob.get("streamSettings") or {}).get("network") or meta.get("network") or "tcp").lower()
    if outer_proto not in ("wireguard", "hysteria") and outer_addr and outer_port and not tcp_ok and outer_net in ("tcp", "ws", "grpc", "http", "h2", "httpupgrade", "splithttp", "xhttp"):
        return {
            **_empty_ip_intel(),
            "tcp_ok": False,
            "tcp_ms": None,
            "tcp_err": tcp_err,
            "tunnel_ok": False,
            "tunnel_ms": None,
            "ip": "",
            "speed_mbps": None,
            "error": "عدم پاسخگویی پورت سرور (TCP Timeout/Refused)",
        }

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]

    tmp_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"port": free_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": ob_chain,
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(tmp_cfg, tf)
        tmp_path = tf.name

    proc = None
    try:
        proc = subprocess.Popen(["/usr/local/bin/xray", "run", "-c", tmp_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(1.2)
        if proc.poll() is not None:
            return {"tcp_ok": tcp_ok, "tcp_ms": tcp_ms, "tcp_err": tcp_err, "tunnel_ok": False, "tunnel_ms": None, "ip": "", "error": "اجرای Xray ناموفق بود", **_empty_ip_intel()}
        res = check_socks_ip(free_port, max_time=7)
        spd = None
        eff_isp = isp_name or _resolve_isp_by_bind_ip(bind_ip) or "auto"
        t_label = (str(tunnel_name or meta.get("ps") or meta.get("address") or "unknown").strip() or "unknown")[:80]
        probe_rx = 12288 if res["ok"] else 0
        probe_tx = 3072 if res["ok"] else 1536
        if with_speed and res["ok"]:
            spd, dl_rx, dl_tx = _measure_download_details(socks_port=free_port)
            probe_rx += dl_rx
            probe_tx += dl_tx
        _record_isp_probe_traffic(eff_isp, probe_rx, probe_tx, tunnel_name=t_label, test_kind=test_kind)
        base = {k: res.get(k, v) for k, v in _empty_ip_intel().items()}
        return {
            **base,
            "tcp_ok": tcp_ok,
            "tcp_ms": tcp_ms,
            "tcp_err": tcp_err,
            "tunnel_ok": res["ok"],
            "tunnel_ms": res["latency_ms"],
            "ip": res["ip"],
            "speed_mbps": spd,
            "error": "" if res["ok"] else "اتصال تانل برقرار نشد یا تایم‌اوت شد",
        }
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def test_profile_isolated(filename, bind_ip=None, with_speed=False, isp_name=None, tunnel_name=None, test_kind="general"):
    path = safe_profile_path(filename)
    if not os.path.isfile(path):
        raise FileNotFoundError("پروفایل پیدا نشد")
    meta = extract_profile_meta(path)
    with open(path, "r", encoding="utf-8") as f:
        client_cfg = json.load(f)
    t_name = tunnel_name or (filename[:-5] if filename.endswith(".json") else filename)
    return _run_isolated_xray_test(client_cfg, meta, bind_ip=bind_ip, with_speed=with_speed, isp_name=isp_name, tunnel_name=t_name, test_kind=test_kind)


# ---------------- MikroTik Integration ----------------

def _mt_ssh_ctl_path():
    return os.path.join(tempfile.gettempdir(), f".xp_ssh_{os.geteuid()}_%C")


def _mt_ssh_base_cmd(host, port=None, user=None, ctl_path=None):
    cfg = get_network_config()["mikrotik"]
    use_port = str(port or cfg["ssh_port"])
    use_user = str(user or cfg["ssh_user"])
    cmd = [
        "ssh", "-n",
        "-i", MT_KEY,
        "-o", f"UserKnownHostsFile={MT_KNOWN_HOSTS}",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6",
        "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=2",
        "-o", "MACs=+hmac-sha1",
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
    ]
    if ctl_path:
        cmd.extend([
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={ctl_path}",
            "-o", "ControlPersist=60",
        ])
    cmd.extend(["-p", use_port, f"{use_user}@{host}"])
    return cmd


def _mt_ssh_close_ctl(host, ctl_path, port=None, user=None):
    cfg = get_network_config()["mikrotik"]
    use_port = str(port or cfg["ssh_port"])
    use_user = str(user or cfg["ssh_user"])
    try:
        subprocess.run(
            ["ssh", "-o", f"ControlPath={ctl_path}", "-O", "exit", "-p", use_port, f"{use_user}@{host}"],
            capture_output=True, text=True, timeout=3,
        )
    except Exception:
        pass


def mt_ssh(ros_cmd, timeout=15, host=None, port=None, user=None):
    if not os.path.isfile(MT_KEY):
        raise RuntimeError("کلید SSH میکروتیک یافت نشد")
    cfg = get_network_config()["mikrotik"]
    use_host = str(host or cfg["main_host"])
    use_port = str(port or cfg["ssh_port"])
    use_user = str(user or cfg["ssh_user"])
    ctl_path = _mt_ssh_ctl_path()
    last_err = ""
    for attempt in range(2):
        use_ctl = ctl_path if attempt == 0 else None
        cmd = _mt_ssh_base_cmd(use_host, port=use_port, user=use_user, ctl_path=use_ctl) + [ros_cmd]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            _mt_ssh_close_ctl(use_host, ctl_path, port=use_port, user=use_user)
            raise RuntimeError(f"اتصال SSH به میکروتیک ({use_host}) پس از {timeout} ثانیه با وقفه (Timeout) مواجه شد")
        if res.returncode == 0:
            return res.stdout
        last_err = (res.stderr or res.stdout).strip()
        if res.returncode == 255 and attempt == 0:
            _mt_ssh_close_ctl(use_host, ctl_path, port=use_port, user=use_user)
            continue
        break
    raise RuntimeError(f"خطا در اتصال SSH به میکروتیک ({use_host}): {last_err}")


def _get_ap_ssh_target():
    mt = get_network_config()["mikrotik"]
    if not mt.get("ap_enabled") or not mt.get("ap_host"):
        raise ValueError("روتر اکسس‌پوینت وای‌فای در تنظیمات شبکه تعریف یا فعال نشده است")
    return (
        mt["ap_host"],
        mt.get("ap_ssh_port") or mt["ssh_port"],
        mt.get("ap_ssh_user") or mt["ssh_user"],
        mt.get("ap_iface") or "wlan1",
    )


def _ap_ssh(ros_cmd, timeout=15):
    host, port, user, _ = _get_ap_ssh_target()
    return mt_ssh(ros_cmd, timeout=timeout, host=host, port=port, user=user)


def test_mikrotik_ssh(target="main", host=None, port=None, user=None):
    mt = get_network_config()["mikrotik"]
    if target == "ap":
        use_host = (host or mt.get("ap_host") or "").strip()
        use_port = int(port or mt.get("ap_ssh_port") or mt["ssh_port"])
        use_user = (user or mt.get("ap_ssh_user") or mt["ssh_user"]).strip()
        if not use_host:
            raise ValueError("آدرس روتر اکسس‌پوینت وارد نشده است")
    else:
        use_host = (host or mt["main_host"]).strip()
        use_port = int(port or mt["ssh_port"])
        use_user = (user or mt["ssh_user"]).strip()
    t0 = time.monotonic()
    out = mt_ssh(':put ([/system identity get name] . "|" . [/system resource get version])', timeout=10, host=use_host, port=use_port, user=use_user)
    ms = int((time.monotonic() - t0) * 1000)
    line = (out or "").strip().splitlines()[-1] if (out or "").strip() else ""
    parts = line.split("|", 1)
    return {
        "ok": True,
        "host": use_host,
        "port": use_port,
        "user": use_user,
        "identity": parts[0].strip() if parts else "",
        "version": parts[1].strip() if len(parts) > 1 else "",
        "latency_ms": ms,
    }


def _parse_kv_line(line):
    """Parse RouterOS terse key=value pairs safely."""
    out = {}
    i = 0
    n = len(line)
    # Extract comment= if present at start or anywhere (terse formats key=value separated by spaces except multi-word comment)
    # In RouterOS print terse, fields are known keys: chain=, action=, src-address=, dst-address=, new-routing-mark=, comment=, disabled=, bytes=, packets=, routing-mark=, gateway-status=
    keys = [
        "comment", "chain", "action", "src-address", "dst-address",
        "new-routing-mark", "passthrough", "bytes", "packets",
        "routing-mark", "gateway", "gateway-status", "distance",
        "address", "mac-address", "host-name", "server", "status", "interface",
    ]
    positions = []
    for k in keys:
        for m in re.finditer(r"(?:^|\s)" + re.escape(k) + r"=", line):
            positions.append((m.end() - len(k) - 1, k, m.end()))
    positions.sort()
    for idx, (start, k, val_start) in enumerate(positions):
        end = positions[idx + 1][0] if idx + 1 < len(positions) else n
        out[k] = line[val_start:end].strip()
    return out


def load_device_routes():
    if not os.path.isfile(DEVICE_ROUTES_FILE):
        return {}
    try:
        with open(DEVICE_ROUTES_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_device_routes(data):
    with open(DEVICE_ROUTES_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.chmod(DEVICE_ROUTES_FILE, 0o640)


def _default_auto_test_data():
    return {
        "interval_min": 0,
        "last_run_at": None,
        "last_finish_at": None,
        "last_error": "",
        "matrix": {},
    }


def load_auto_test_data():
    if not os.path.isfile(AUTO_TEST_FILE):
        return _default_auto_test_data()
    try:
        with open(AUTO_TEST_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return _default_auto_test_data()
        out = _default_auto_test_data()
        out.update(d)
        if not isinstance(out.get("matrix"), dict):
            out["matrix"] = {}
        iv = int(out.get("interval_min") or 0)
        out["interval_min"] = iv if iv in ALLOWED_AUTO_INTERVALS else 0
        return out
    except Exception:
        return _default_auto_test_data()


def save_auto_test_data(data):
    d_dir = os.path.dirname(AUTO_TEST_FILE)
    fd, tmp_p = tempfile.mkstemp(prefix=".auto_test_", suffix=".json", dir=d_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.chmod(tmp_p, 0o640)
        os.replace(tmp_p, AUTO_TEST_FILE)
    finally:
        if os.path.exists(tmp_p):
            os.remove(tmp_p)


def record_matrix_cell(fn, isp, result):
    if isp not in ISP_INFO:
        return
    with _auto_lock:
        d = load_auto_test_data()
        mat = d["matrix"]
        row = mat.get(fn)
        if not isinstance(row, dict):
            row = {}
            mat[fn] = row
        cell = dict(result)
        cell["isp"] = isp
        cell["tested_at"] = int(time.time())
        row[isp] = cell
        save_auto_test_data(d)


def _score_matrix_cell(c):
    if not isinstance(c, dict) or not c.get("tunnel_ok"):
        return -1.0
    try:
        spd = float(c["speed_mbps"]) if c.get("speed_mbps") is not None else 0.0
    except Exception:
        spd = 0.0
    try:
        ping = float(c["tunnel_ms"]) if c.get("tunnel_ms") is not None else 99999.0
    except Exception:
        ping = 99999.0
    if spd > 0:
        return 1000000.0 + spd * 1000.0 - ping / 1000.0
    return 10000.0 - ping


def load_enabled_isps():
    with _enabled_isps_lock:
        if not os.path.isfile(ENABLED_ISPS_FILE):
            return []
        try:
            with open(ENABLED_ISPS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw = data.get("enabled_isps", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
            s = {str(x).strip() for x in raw if str(x).strip() in ISP_INFO}
            return [k for k in ISP_INFO.keys() if k in s]
        except Exception:
            return []


def get_enabled_isps_state():
    enabled = load_enabled_isps()
    enabled_set = set(enabled)
    items = []
    for k, info in ISP_INFO.items():
        items.append({
            "id": k,
            "label": info["label"],
            "gw_ip": info["gw_ip"],
            "bind_ip": info["bind_ip"],
            "enabled": k in enabled_set,
        })
    return {"enabled_isps": enabled, "items": items}


def set_enabled_isps(isp_list):
    if not isinstance(isp_list, (list, tuple, set)):
        raise ValueError("فرمت لیست ISPهای فعال نامعتبر است")
    seen = set()
    for raw in isp_list:
        k = str(raw or "").strip()
        if not k:
            continue
        if k not in ISP_INFO:
            raise ValueError(f"سرویس‌دهنده نامعتبر است: {k}")
        seen.add(k)
    ordered = [k for k in ISP_INFO.keys() if k in seen]
    with _enabled_isps_lock:
        d_dir = os.path.dirname(ENABLED_ISPS_FILE)
        fd, tmp_p = tempfile.mkstemp(prefix=".enabled_isps_", suffix=".json", dir=d_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"enabled_isps": ordered}, f, indent=2, ensure_ascii=False)
            os.chmod(tmp_p, 0o600)
            os.replace(tmp_p, ENABLED_ISPS_FILE)
        finally:
            if os.path.exists(tmp_p):
                os.remove(tmp_p)
    try:
        reconcile_auto_isp_devices(force=True)
    except Exception:
        pass
    return get_enabled_isps_state()


def _get_online_isps_set(allowed_isps=None):
    online = set()
    target_items = [(k, info) for k, info in ISP_INFO.items() if (allowed_isps is None or k in allowed_isps)]
    if not target_items:
        return set()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(target_items)) as ex:
            futs = {k: ex.submit(_probe_isp_online, info["bind_ip"]) for k, info in target_items}
            for k, fut in futs.items():
                try:
                    ok, _ = fut.result(timeout=5.0)
                    if ok:
                        online.add(k)
                except Exception:
                    pass
    except Exception:
        pass
    return online or None


def get_best_isp_for_profile(profile_name, online_isps=None, allowed_isps=None):
    prof = (profile_name or "default").strip()
    if prof == "default":
        prof = get_active_profile()
    if not prof or prof in ("none", "custom/unknown"):
        return None, None
    allowed_set = set(load_enabled_isps()) if allowed_isps is None else {k for k in allowed_isps if k in ISP_INFO}
    if not allowed_set:
        return None, None
    with _auto_lock:
        d = load_auto_test_data()
    row = (d.get("matrix") or {}).get(prof) or {}
    best_isp = None
    best_cell = None
    best_score = -1.0
    candidates = [k for k in ISP_INFO.keys() if k in allowed_set and (online_isps is None or k in online_isps)]
    if not candidates:
        candidates = [k for k in ISP_INFO.keys() if k in allowed_set]
    for isp_id in candidates:
        cell = row.get(isp_id)
        sc = _score_matrix_cell(cell)
        if sc > best_score:
            best_score = sc
            best_isp = isp_id
            best_cell = cell
    if not best_isp and online_isps is not None:
        for isp_id in ISP_INFO.keys():
            if isp_id not in allowed_set:
                continue
            cell = row.get(isp_id)
            sc = _score_matrix_cell(cell)
            if sc > best_score:
                best_score = sc
                best_isp = isp_id
                best_cell = cell
    return best_isp, best_cell


def _normalize_auto_profiles(cands):
    if isinstance(cands, str):
        raw_list = [x.strip() for x in cands.split(",") if x.strip()]
    elif isinstance(cands, (list, tuple)):
        raw_list = [str(x).strip() for x in cands if str(x).strip()]
    else:
        return []
    out = []
    seen = set()
    for item in raw_list:
        if item == "default":
            continue
        try:
            fn = safe_profile_name(item)
            if fn not in seen and os.path.isfile(safe_profile_path(fn)):
                seen.add(fn)
                out.append(fn)
        except Exception:
            continue
    return out


def get_best_config_and_isp(candidate_profiles, online_isps=None, allowed_isps=None):
    cands = _normalize_auto_profiles(candidate_profiles)
    if not cands:
        return None, None, None
    allowed_set = set(load_enabled_isps()) if allowed_isps is None else {k for k in allowed_isps if k in ISP_INFO}
    if not allowed_set:
        return None, None, None
    best_prof = None
    best_isp = None
    best_cell = None
    best_score = -1.0
    for prof in cands:
        isp_id, cell = get_best_isp_for_profile(prof, online_isps=online_isps, allowed_isps=allowed_set)
        if isp_id and cell:
            sc = _score_matrix_cell(cell)
            if sc > best_score:
                best_score = sc
                best_prof = prof
                best_isp = isp_id
                best_cell = cell
    return best_prof, best_isp, best_cell


def get_best_isps_map():
    enabled_set = set(load_enabled_isps())
    if not enabled_set:
        return {}
    with _auto_lock:
        d = load_auto_test_data()
    matrix = d.get("matrix") or {}
    out = {}
    def _pick(row):
        best_isp, best_cell, best_score = None, None, -1.0
        if isinstance(row, dict):
            for isp_id in ISP_INFO.keys():
                if isp_id not in enabled_set:
                    continue
                cell = row.get(isp_id)
                sc = _score_matrix_cell(cell)
                if sc > best_score:
                    best_score, best_isp, best_cell = sc, isp_id, cell
        if best_isp and best_cell:
            return {
                "isp": best_isp,
                "speed_mbps": best_cell.get("speed_mbps"),
                "tunnel_ms": best_cell.get("tunnel_ms"),
                "ip_score": best_cell.get("ip_score"),
                "score": round(best_score, 2),
            }
        return None

    for fn, row in matrix.items():
        picked = _pick(row)
        if picked:
            out[fn] = picked
    act = get_active_profile()
    if act and act in out:
        out["default"] = out[act]
    return out


def _cell_speed(cell):
    try:
        return float(cell["speed_mbps"]) if (isinstance(cell, dict) and cell.get("speed_mbps") is not None) else 0.0
    except Exception:
        return 0.0


def _pick_fallback_route(active_prof, online_isps, enabled_set):
    """Pick a healthy fallback (profile, isp, cell) when a device's configured profile fails everywhere."""
    if active_prof and active_prof not in ("none", "custom/unknown"):
        act_isp, act_cell = get_best_isp_for_profile(active_prof, online_isps=online_isps, allowed_isps=enabled_set)
        if act_isp and act_cell:
            return "default", act_isp, act_cell
    valid_profs = []
    if os.path.isdir(PROFILES_DIR):
        for fn in sorted(os.listdir(PROFILES_DIR)):
            if fn.endswith(".json") and not os.path.islink(os.path.join(PROFILES_DIR, fn)):
                meta = extract_profile_meta(os.path.join(PROFILES_DIR, fn))
                if meta.get("valid"):
                    valid_profs.append(fn)
    if valid_profs:
        fb_prof, fb_isp, fb_cell = get_best_config_and_isp(valid_profs, online_isps=online_isps, allowed_isps=enabled_set)
        if fb_prof and fb_isp and fb_cell:
            return fb_prof, fb_isp, fb_cell
    return None, None, None


def reconcile_auto_isp_devices(target_profile=None, force=False):
    """Switch any enabled VPN device with auto_config or auto_isp to the best tested online & enabled (config, ISP); bypass cooldown/hysteresis when force=True (post-speed-test)."""
    enabled_set = set(load_enabled_isps())
    if not enabled_set:
        return []
    with _dev_routes_lock:
        dev_routes = load_device_routes()
        if not dev_routes:
            return []
        has_auto = any(
            isinstance(e, dict)
            and (e.get("auto_isp") or e.get("auto_config"))
            and e.get("mode", "vpn") == "vpn"
            and e.get("enabled", True)
            for e in dev_routes.values()
        )
        if not has_auto:
            return []
        online_isps = _get_online_isps_set(allowed_isps=enabled_set)
        active_prof = get_active_profile()
        with _auto_lock:
            matrix = (load_auto_test_data().get("matrix") or {})
        now_ts = time.monotonic()
        ros_cmds = []
        switched = []
        need_reapply = False

        for ip, entry in list(dev_routes.items()):
            if not isinstance(entry, dict):
                continue
            if entry.get("mode", "vpn") != "vpn" or not entry.get("enabled", True):
                continue
            is_auto_cfg = bool(entry.get("auto_config"))
            is_auto_isp = bool(entry.get("auto_isp"))
            if not (is_auto_cfg or is_auto_isp):
                continue

            prof_val = (entry.get("profile") or "default").strip()
            eff_prof = active_prof if prof_val == "default" else prof_val
            cands = _normalize_auto_profiles(entry.get("auto_profiles") or [])
            old_isp = entry.get("isp", "auto")
            old_prof = prof_val

            cur_isp_online = (old_isp in enabled_set) and (online_isps is None or old_isp in online_isps)
            cur_cell = ((matrix.get(eff_prof) or {}).get(old_isp)) if (eff_prof and old_isp in ISP_INFO) else None
            cur_working = bool(cur_isp_online and isinstance(cur_cell, dict) and cur_cell.get("tunnel_ok"))
            cur_confirmed_dead = (not cur_isp_online) or (isinstance(cur_cell, dict) and cur_cell.get("tunnel_ok") is False)

            if is_auto_cfg and cands:
                if target_profile and eff_prof != target_profile and target_profile not in cands:
                    continue
                new_prof, best_isp, best_cell = get_best_config_and_isp(cands, online_isps=online_isps, allowed_isps=enabled_set)
                if (not new_prof or not best_isp) and cur_confirmed_dead:
                    new_prof, best_isp, best_cell = _pick_fallback_route(active_prof, online_isps, enabled_set)
                if not new_prof or not best_isp:
                    continue
            else:
                if target_profile and eff_prof != target_profile:
                    continue
                new_prof = prof_val
                best_isp, best_cell = get_best_isp_for_profile(eff_prof, online_isps=online_isps, allowed_isps=enabled_set)
                if not best_isp and cur_confirmed_dead:
                    new_prof, best_isp, best_cell = _pick_fallback_route(active_prof, online_isps, enabled_set)
                if not best_isp or not new_prof:
                    continue

            prof_changed = (new_prof != old_prof)
            isp_changed = (best_isp != old_isp)
            if not prof_changed and not isp_changed:
                continue

            cur_spd = _cell_speed(cur_cell)
            best_spd = _cell_speed(best_cell)
            faster_15pct = (best_spd > 0 and cur_spd <= 0) or (best_spd >= cur_spd * 1.15)

            # Anti-flap hysteresis when current (profile, isp) is enabled, online, and working:
            # - Switching to a different config requires >=15% speed advantage (even right after a speed test).
            # - Background non-forced checks (force=False) also enforce cooldown and >=15% speed advantage.
            if cur_working:
                if prof_changed and not faster_15pct:
                    continue
                if not force:
                    last_sw = _auto_switch_last_ts.get(ip, 0.0)
                    if last_sw and (now_ts - last_sw) < AUTO_SWITCH_COOLDOWN_SEC:
                        continue
                    if not faster_15pct:
                        continue

            if isp_changed:
                mark = MODE_ISP_TO_MARK[("vpn", best_isp)]
                mark_re = _ros_mark_regex()
                ros_cmds.append(
                    f'/ip firewall mangle set [find chain=prerouting src-address="{ip}" new-routing-mark~"{mark_re}"] '
                    f'new-routing-mark="{mark}"; '
                )
                entry["isp"] = best_isp
            if prof_changed:
                entry["profile"] = new_prof
            if (new_prof != "default") or prof_changed or not entry.get("bypass_iran", True):
                need_reapply = True
            _auto_switch_last_ts[ip] = now_ts
            switched.append({
                "ip": ip,
                "comment": entry.get("comment", ""),
                "old_profile": eff_prof,
                "profile": active_prof if new_prof == "default" else new_prof,
                "old_isp": old_isp,
                "new_isp": best_isp,
                "speed_mbps": best_cell.get("speed_mbps") if best_cell else None,
            })

        if not switched:
            return []
        if ros_cmds:
            mt_ssh("".join(ros_cmds))
        save_device_routes(dev_routes)
        if need_reapply:
            reapply_active_xray()
        return switched


def get_auto_test_status():
    valid_fns = set()
    if os.path.isdir(PROFILES_DIR):
        for fn in os.listdir(PROFILES_DIR):
            if fn.endswith(".json") and not os.path.islink(os.path.join(PROFILES_DIR, fn)):
                valid_fns.add(fn)
    with _auto_lock:
        d = load_auto_test_data()
        rt = dict(_auto_runtime)
    raw_matrix = d.get("matrix", {})
    clean_matrix = {fn: row for fn, row in raw_matrix.items() if fn in valid_fns}
    now = int(time.time())
    iv = d["interval_min"]
    last_base = max(int(d.get("last_finish_at") or 0), int(d.get("last_run_at") or 0))
    next_run_at = None
    if iv > 0:
        if last_base > 0:
            next_run_at = max(now + 15, int(last_base + iv * 60))
        else:
            next_run_at = now + iv * 60
    return {
        "interval_min": iv,
        "running": rt["running"],
        "current_profile": rt["current_profile"],
        "current_isp": rt["current_isp"],
        "done_cells": rt["done_cells"],
        "total_cells": rt["total_cells"],
        "last_run_at": d.get("last_run_at"),
        "last_finish_at": d.get("last_finish_at"),
        "next_run_at": next_run_at,
        "server_now": now,
        "last_error": d.get("last_error", ""),
        "matrix": clean_matrix,
    }


def set_auto_test_interval(interval_min):
    try:
        iv = int(interval_min)
    except Exception:
        raise ValueError("بازه زمانی نامعتبر است")
    if iv not in ALLOWED_AUTO_INTERVALS:
        raise ValueError("بازه زمانی باید یکی از مقادیر مجاز باشد")
    with _auto_lock:
        d = load_auto_test_data()
        d["interval_min"] = iv
        save_auto_test_data(d)
    _auto_wake.set()
    return get_auto_test_status()


def _get_auto_test_candidate_profiles(all_profiles):
    """Return profiles requested for scheduled background speed tests (active profile + enabled VPN device profiles/candidates)."""
    all_set = set(all_profiles)
    wanted = set()
    active_prof = get_active_profile()
    if active_prof and active_prof in all_set:
        wanted.add(active_prof)
    with _dev_routes_lock:
        dev_routes = load_device_routes()
    for ent in dev_routes.values():
        if not isinstance(ent, dict) or not ent.get("enabled", True):
            continue
        if ent.get("mode", "vpn") != "vpn":
            continue
        prof_val = (ent.get("profile") or "").strip()
        if prof_val and prof_val != "default" and prof_val in all_set:
            wanted.add(prof_val)
        if ent.get("auto_config"):
            cands = [x for x in (ent.get("auto_profiles") or []) if x in all_set]
            if cands:
                wanted.update(cands)
            else:
                wanted.update(all_set)
    ordered = [p for p in all_profiles if p in wanted]
    return ordered if ordered else list(all_profiles)


def run_full_matrix_scan(manual=False):
    if not _auto_scan_lock.acquire(blocking=False):
        return False
    try:
        all_profiles = []
        if os.path.isdir(PROFILES_DIR):
            for fn in sorted(os.listdir(PROFILES_DIR)):
                if fn.endswith(".json") and not os.path.islink(os.path.join(PROFILES_DIR, fn)):
                    meta = extract_profile_meta(os.path.join(PROFILES_DIR, fn))
                    if meta.get("valid"):
                        all_profiles.append(fn)
        profiles = list(all_profiles) if manual else _get_auto_test_candidate_profiles(all_profiles)
        isps = list(ISP_INFO.keys())
        enabled_set = set(load_enabled_isps())
        total = len(profiles) * len(isps)
        with _auto_lock:
            d = load_auto_test_data()
            d["last_run_at"] = int(time.time())
            d["last_error"] = ""
            # Remove stale profile keys no longer present
            for old_fn in list(d["matrix"].keys()):
                if old_fn not in all_profiles:
                    del d["matrix"][old_fn]
            save_auto_test_data(d)
            _auto_runtime.update({
                "running": True,
                "current_profile": "",
                "current_isp": "",
                "done_cells": 0,
                "total_cells": total,
                "stop_requested": False,
            })

        done = 0
        for fn in profiles:
            for isp in isps:
                with _auto_lock:
                    if _auto_runtime["stop_requested"]:
                        break
                    _auto_runtime["current_profile"] = fn
                    _auto_runtime["current_isp"] = isp
                use_speed = True if manual else (not enabled_set or isp in enabled_set)
                t_kind = "auto_manual" if manual else "auto_sched"
                try:
                    res = test_profile_isolated(fn, bind_ip=ISP_INFO[isp]["bind_ip"], with_speed=use_speed, isp_name=isp, test_kind=t_kind)
                except Exception as exc:
                    res = {"tcp_ok": False, "tcp_ms": None, "tunnel_ok": False, "tunnel_ms": None, "ip": "", "speed_mbps": None, "error": str(exc)}
                record_matrix_cell(fn, isp, res)
                done += 1
                with _auto_lock:
                    _auto_runtime["done_cells"] = done
            with _auto_lock:
                if _auto_runtime["stop_requested"]:
                    break

        stopped = False
        with _auto_lock:
            stopped = bool(_auto_runtime["stop_requested"])
        if not stopped:
            try:
                reconcile_auto_isp_devices(force=True)
            except Exception:
                pass

        with _auto_lock:
            d = load_auto_test_data()
            d["last_finish_at"] = int(time.time())
            save_auto_test_data(d)
        return True
    except Exception as e:
        with _auto_lock:
            d = load_auto_test_data()
            d["last_error"] = str(e)
            d["last_finish_at"] = int(time.time())
            save_auto_test_data(d)
        return False
    finally:
        with _auto_lock:
            _auto_runtime.update({
                "running": False,
                "current_profile": "",
                "current_isp": "",
                "stop_requested": False,
            })
        _auto_scan_lock.release()


def trigger_auto_test_now():
    with _auto_lock:
        if _auto_runtime["running"]:
            return get_auto_test_status()
        _auto_runtime["trigger_now"] = True
    _auto_wake.set()
    return get_auto_test_status()


def stop_auto_test():
    with _auto_lock:
        if _auto_runtime["running"]:
            _auto_runtime["stop_requested"] = True
    return get_auto_test_status()


def _sync_mikrotik_ap_clock():
    """Keep an isolated MikroTik AP clock aligned with the configured timezone without opening it to WAN."""
    mt = get_network_config()["mikrotik"]
    if not mt.get("ap_enabled") or not mt.get("ap_host"):
        return
    tz_name = (mt.get("ap_clock_tz") or "UTC").strip()
    if ZoneInfo is not None:
        try:
            tz_obj = ZoneInfo(tz_name)
        except Exception:
            tz_obj = timezone(timedelta(hours=3, minutes=30)) if tz_name == "Asia/Tehran" else timezone.utc
    else:
        tz_obj = timezone(timedelta(hours=3, minutes=30)) if tz_name == "Asia/Tehran" else timezone.utc
    now_dt = datetime.now(tz_obj)
    if now_dt.year < 2025:
        return
    try:
        out = _ap_ssh("/system clock print", timeout=8)
        m_date = re.search(r"date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", out)
        m_time = re.search(r"time:\s*([0-9]{2}:[0-9]{2}:[0-9]{2})", out)
        m_tz = re.search(r"time-zone-name:\s*(\S+)", out)
        need_sync = (not m_date or not m_time or not m_tz or m_tz.group(1) != tz_name)
        if not need_sync:
            ap_dt = datetime.strptime(f"{m_date.group(1)} {m_time.group(1)}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=tz_obj)
            if abs((now_dt - ap_dt).total_seconds()) > 20.0:
                need_sync = True
        if need_sync:
            fresh_dt = datetime.now(tz_obj)
            _ap_ssh(
                f'/system clock set time-zone-autodetect=no time-zone-name={_ros_escape(tz_name)} '
                f'date="{fresh_dt.strftime("%Y-%m-%d")}" time="{fresh_dt.strftime("%H:%M:%S")}"',
                timeout=8,
            )
    except Exception:
        pass


def _check_active_auto_tunnels():
    """Lightweight watchdog: verify in-use auto_isp/auto_config tunnels and trigger fallback if confirmed dead."""
    if not _auto_scan_lock.acquire(blocking=False):
        return
    try:
        enabled_set = set(load_enabled_isps())
        if not enabled_set:
            return
        with _dev_routes_lock:
            dev_routes = load_device_routes()
        active_prof = get_active_profile()
        pairs = set()
        needs_reconcile_disabled = False
        for e in dev_routes.values():
            if not isinstance(e, dict) or e.get("mode", "vpn") != "vpn" or not e.get("enabled", True):
                continue
            if not (e.get("auto_isp") or e.get("auto_config")):
                continue
            isp = e.get("isp", "auto")
            if isp not in ISP_INFO or isp not in enabled_set:
                needs_reconcile_disabled = True
                continue
            prof_val = (e.get("profile") or "default").strip()
            eff_prof = active_prof if prof_val == "default" else prof_val
            if eff_prof and os.path.isfile(os.path.join(PROFILES_DIR, eff_prof)):
                pairs.add((eff_prof, isp))
        if needs_reconcile_disabled:
            reconcile_auto_isp_devices()
        failed_profs = set()
        for prof, isp in sorted(pairs):
            try:
                res = test_profile_isolated(prof, bind_ip=ISP_INFO[isp]["bind_ip"], with_speed=False, isp_name=isp, test_kind="watchdog")
                ok = bool(res.get("tunnel_ok"))
                err = res.get("error") or ""
            except Exception as exc:
                ok = False
                err = str(exc)
            with _watchdog_lock:
                if ok:
                    _watchdog_fail_counts.pop((prof, isp), None)
                    continue
                cnt = _watchdog_fail_counts.get((prof, isp), 0) + 1
                _watchdog_fail_counts[(prof, isp)] = cnt
            if cnt >= WATCHDOG_FAIL_THRESHOLD:
                with _auto_lock:
                    d = load_auto_test_data()
                    row = d["matrix"].setdefault(prof, {})
                    cell = dict(row.get(isp) or {})
                    cell["tunnel_ok"] = False
                    cell["speed_mbps"] = None
                    cell["error"] = err or "اتصال تانل برقرار نشد"
                    cell["isp"] = isp
                    cell["tested_at"] = int(time.time())
                    row[isp] = cell
                    save_auto_test_data(d)
                with _watchdog_lock:
                    _watchdog_fail_counts.pop((prof, isp), None)
                failed_profs.add(prof)
        for prof in failed_profs:
            try:
                reconcile_auto_isp_devices(target_profile=prof)
            except Exception:
                pass
    finally:
        _auto_scan_lock.release()


def _auto_test_scheduler_loop():
    last_watchdog_ts = time.monotonic()
    last_ap_clock_ts = 0.0
    while True:
        try:
            now_mono = time.monotonic()
            if (now_mono - last_ap_clock_ts) >= AP_CLOCK_SYNC_INTERVAL_SEC:
                _sync_mikrotik_ap_clock()
                last_ap_clock_ts = time.monotonic()

            with _auto_lock:
                trig = _auto_runtime["trigger_now"]
                _auto_runtime["trigger_now"] = False
                d = load_auto_test_data()
            iv = d["interval_min"]
            now = time.time()
            last_base = d.get("last_finish_at") or d.get("last_run_at")
            due = False
            wait_sec = 60.0
            if trig:
                due = True
            elif iv > 0:
                interval_sec = iv * 60.0
                if last_base is None:
                    wait_sec = min(interval_sec, 60.0)
                    # Wait full interval from startup unless triggered; or check elapsed
                    if (now - _BOOT_TIME) >= interval_sec:
                        due = True
                else:
                    elapsed = now - float(last_base)
                    if elapsed >= interval_sec:
                        due = True
                    else:
                        wait_sec = max(1.0, min(60.0, interval_sec - elapsed))

            if due:
                run_full_matrix_scan(manual=bool(trig))
                last_watchdog_ts = time.monotonic()
                continue

            if (time.monotonic() - last_watchdog_ts) >= WATCHDOG_INTERVAL_SEC:
                _check_active_auto_tunnels()
                last_watchdog_ts = time.monotonic()

            _auto_wake.wait(timeout=wait_sec)
            _auto_wake.clear()
        except Exception:
            time.sleep(5)


_BOOT_TIME = time.time()
_sites_lock = threading.Lock()
_blocked_sites_lock = threading.Lock()
_SITE_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

DEFAULT_DIRECT_SITES = [
    # Requested & International Allowed (LinkedIn Web + App, PG Color, Snapp, Filmora/Filimo)
    ("linkedin.com", "بین‌المللی مجاز", "LinkedIn وب و اپلیکیشن"),
    ("licdn.com", "بین‌المللی مجاز", "CDN تصاویر و فایل‌های LinkedIn"),
    ("lnkd.in", "بین‌المللی مجاز", "لینک کوتاه LinkedIn"),
    ("linkedin.cn", "بین‌المللی مجاز", "سرویس LinkedIn"),
    ("licdn.cn", "بین‌المللی مجاز", "CDN LinkedIn"),
    ("slideshare.net", "بین‌المللی مجاز", "اسلایدشیر (زیرمجموعه LinkedIn)"),
    ("www.cloudflare.com", "بین‌المللی مجاز", "تست موقعیت اپ‌های ایرانی (cdn-cgi/trace)"),
    ("pgcolor.ir", "سفارشی", "PG Color"),
    ("pgcolor.com", "سفارشی", "PG Color"),
    ("wondershare.com", "بین‌المللی مجاز", "Filmora / Wondershare"),
    ("wondershare.net", "بین‌المللی مجاز", "Filmora / Wondershare"),
    ("filmora.io", "بین‌المللی مجاز", "Filmora"),
    ("filimo.com", "رسانه و آموزش", "فیلیمو"),
    ("filimoschool.com", "رسانه و آموزش", "فیلیمو مدرسه"),
    # Superapps, Transport, Maps & Travel
    ("snapp.ir", "حمل‌ونقل و سفر", "اسنپ"),
    ("snapp.cab", "حمل‌ونقل و سفر", "اپ اسنپ"),
    ("snapp.site", "حمل‌ونقل و سفر", "سرویس اسنپ"),
    ("snapp.cloud", "حمل‌ونقل و سفر", "زیرساخت اسنپ"),
    ("snappcloud.io", "حمل‌ونقل و سفر", "ابر اسنپ"),
    ("snapp.taxi", "حمل‌ونقل و سفر", "تاکسی اسنپ"),
    ("snappfood.ir", "خرید و فروشگاه", "اسنپ‌فود"),
    ("snapp.market", "خرید و فروشگاه", "اسنپ‌مارکت"),
    ("snappmarket.ir", "خرید و فروشگاه", "اسنپ‌مارکت"),
    ("snappbox.ir", "حمل‌ونقل و سفر", "اسنپ‌باکس"),
    ("snapp-box.com", "حمل‌ونقل و سفر", "اسنپ‌باکس"),
    ("snapppay.ir", "بانک و پرداخت", "اسنپ‌پی"),
    ("snapppay.com", "بانک و پرداخت", "اسنپ‌پی"),
    ("snappshop.ir", "خرید و فروشگاه", "اسنپ‌شاپ"),
    ("snapp.shop", "خرید و فروشگاه", "اسنپ‌شاپ"),
    ("snapp.store", "خرید و فروشگاه", "اسنپ"),
    ("snapp.club", "حمل‌ونقل و سفر", "باشگاه اسنپ"),
    ("snappdoctor.ir", "حمل‌ونقل و سفر", "اسنپ‌دکتر"),
    ("snapp.express", "خرید و فروشگاه", "اسنپ اکسپرس"),
    ("snapptrip.com", "حمل‌ونقل و سفر", "اسنپ‌تریپ"),
    ("tapsi.ir", "حمل‌ونقل و سفر", "تپسی"),
    ("tapsi.cab", "حمل‌ونقل و سفر", "API اپلیکیشن تپسی"),
    ("tap30.services", "حمل‌ونقل و سفر", "سرویس تپسی"),
    ("tapsi.org", "حمل‌ونقل و سفر", "سرویس و CDN تپسی"),
    ("tapsi.tech", "حمل‌ونقل و سفر", "فناوری تپسی"),
    ("tapsi.shop", "خرید و فروشگاه", "تپسی‌شاپ"),
    ("tapsi.co", "حمل‌ونقل و سفر", "تپسی"),
    ("cedarmaps.com", "حمل‌ونقل و سفر", "نقشه سدار مپس"),
    ("parsimap.com", "حمل‌ونقل و سفر", "نقشه پارسی‌مپ"),
    ("map.ir", "حمل‌ونقل و سفر", "نقشه ایران"),
    ("alibaba.ir", "حمل‌ونقل و سفر", "علی‌بابا"),
    ("mrbilit.com", "حمل‌ونقل و سفر", "مستر بلیط"),
    ("flytoday.ir", "حمل‌ونقل و سفر", "فلای‌تودی"),
    ("jabama.com", "حمل‌ونقل و سفر", "جاباما"),
    ("otaghak.com", "حمل‌ونقل و سفر", "اتاقک"),
    ("neshan.org", "حمل‌ونقل و سفر", "مسیریاب نشان"),
    ("balad.ir", "حمل‌ونقل و سفر", "مسیریاب بلد"),
    ("raja.ir", "حمل‌ونقل و سفر", "قطار رجا"),
    ("safar724.com", "حمل‌ونقل و سفر", "سفر ۷۲۴"),
    ("payaneha.ir", "حمل‌ونقل و سفر", "پایانه‌ها"),
    ("iranair.com", "حمل‌ونقل و سفر", "ایران‌ایر"),
    ("mahan.aero", "حمل‌ونقل و سفر", "هواپیمایی ماهان"),
    # E-Commerce & Classifieds
    ("digikala.com", "خرید و فروشگاه", "دیجی‌کالا"),
    ("digistyle.com", "خرید و فروشگاه", "دیجی‌استایل"),
    ("digipay.ir", "بانک و پرداخت", "دیجی‌پی"),
    ("fidibo.com", "رسانه و آموزش", "فیدیبو"),
    ("divar.ir", "خرید و فروشگاه", "دیوار"),
    ("sheypoor.com", "خرید و فروشگاه", "شیپور"),
    ("torob.com", "خرید و فروشگاه", "ترب"),
    ("emalls.ir", "خرید و فروشگاه", "ایمالز"),
    ("basalam.com", "خرید و فروشگاه", "باسلام"),
    ("technolife.ir", "خرید و فروشگاه", "تکنولایف"),
    ("khanoumi.com", "خرید و فروشگاه", "خانومی"),
    ("banimode.com", "خرید و فروشگاه", "بانی‌مد"),
    ("okala.com", "خرید و فروشگاه", "اکالا"),
    ("mobit.ir", "خرید و فروشگاه", "مبیت"),
    ("kalatik.com", "خرید و فروشگاه", "کالاتیک"),
    ("timcheh.com", "خرید و فروشگاه", "تیمچه"),
    ("esam.ir", "خرید و فروشگاه", "ایسام"),
    ("modiseh.com", "خرید و فروشگاه", "مدیسه"),
    ("shixon.com", "خرید و فروشگاه", "شیکسون"),
    ("meghdadit.com", "خرید و فروشگاه", "مقداد آی‌تی"),
    ("lioncomputer.com", "خرید و فروشگاه", "لیون کامپیوتر"),
    # Banking & Payment
    ("shaparak.ir", "بانک و پرداخت", "شاپرک"),
    ("bmi.ir", "بانک و پرداخت", "بانک ملی"),
    ("bankmelli.ir", "بانک و پرداخت", "بانک ملی"),
    ("bankmellat.ir", "بانک و پرداخت", "بانک ملت"),
    ("tejaratbank.ir", "بانک و پرداخت", "بانک تجارت"),
    ("bsi.ir", "بانک و پرداخت", "بانک صادرات"),
    ("banksepah.ir", "بانک و پرداخت", "بانک سپه"),
    ("bki.ir", "بانک و پرداخت", "بانک کشاورزی"),
    ("bank-maskan.ir", "بانک و پرداخت", "بانک مسکن"),
    ("sb24.ir", "بانک و پرداخت", "بانک سامان"),
    ("samanbank.ir", "بانک و پرداخت", "بانک سامان"),
    ("parsian-bank.ir", "بانک و پرداخت", "بانک پارسیان"),
    ("pasargadbank.ir", "بانک و پرداخت", "بانک پاسارگاد"),
    ("bpi.ir", "بانک و پرداخت", "بانک پاسارگاد"),
    ("karafarinbank.ir", "بانک و پرداخت", "بانک کارآفرین"),
    ("sinabank.ir", "بانک و پرداخت", "بانک سینا"),
    ("city-bank.ir", "بانک و پرداخت", "بانک شهر"),
    ("bpj.ir", "بانک و پرداخت", "بانک سپه / قوامین"),
    ("enbank.ir", "بانک و پرداخت", "بانک اقتصاد نوین"),
    ("izbank.ir", "بانک و پرداخت", "بانک ایران زمین"),
    ("rqbank.ir", "بانک و پرداخت", "بانک رسالت"),
    ("postbank.ir", "بانک و پرداخت", "پست بانک"),
    ("day24.ir", "بانک و پرداخت", "بانک دی"),
    ("blubank.com", "بانک و پرداخت", "بلوبانک"),
    ("blu.bank", "بانک و پرداخت", "بلوبانک"),
    ("wepod.ir", "بانک و پرداخت", "ویپاد پاسارگاد"),
    ("zarinpal.com", "بانک و پرداخت", "زرین‌پال"),
    ("idpay.ir", "بانک و پرداخت", "آیدی‌پی"),
    ("pay.ir", "بانک و پرداخت", "پی دات آی‌آر"),
    ("asanpardakht.ir", "بانک و پرداخت", "آسان پرداخت"),
    ("asanpardakht.net", "بانک و پرداخت", "API آسان پرداخت (آپ)"),
    ("asanpardakht.com", "بانک و پرداخت", "آسان پرداخت"),
    ("asanpardakht.co", "بانک و پرداخت", "آسان پرداخت"),
    ("behpardakht.com", "بانک و پرداخت", "به‌پرداخت ملت"),
    ("sep.ir", "بانک و پرداخت", "پرداخت الکترونیک سامان"),
    ("samanepay.com", "بانک و پرداخت", "درگاه پرداخت سامان"),
    ("sadadpsp.ir", "بانک و پرداخت", "سداد"),
    ("sadadpsp.com", "بانک و پرداخت", "سداد"),
    ("sepehrpay.com", "بانک و پرداخت", "سپهر صادرات"),
    ("pec.ir", "بانک و پرداخت", "پارسیان تجارت"),
    ("ap.ir", "بانک و پرداخت", "آپ"),
    ("eways.co", "بانک و پرداخت", "سرویس شارژ و پرداخت ای‌ویز"),
    ("724.ir", "بانک و پرداخت", "هفت بیست‌وچهار"),
    ("zibal.ir", "بانک و پرداخت", "زیبال"),
    ("payping.ir", "بانک و پرداخت", "پی‌پینگ"),
    ("nextpay.org", "بانک و پرداخت", "نکست‌پی"),
    ("vandar.io", "بانک و پرداخت", "وندار"),
    ("arvancloud.ir", "مخابرات و اینترنت", "ابر آروان"),
    ("arvancloud.com", "مخابرات و اینترنت", "ابر آروان"),
    ("parspack.com", "مخابرات و اینترنت", "پارس‌پک"),
    ("iranserver.com", "مخابرات و اینترنت", "ایران‌سرور"),
    ("najva.com", "رسانه و آموزش", "سرویس اعلان نجوا"),
    ("pushe.co", "رسانه و آموزش", "سرویس اعلان پوشه"),
    ("chabok.io", "رسانه و آموزش", "سرویس چابک"),
    ("yektanet.com", "رسانه و آموزش", "یکتانت"),
    ("yekta.io", "رسانه و آموزش", "یکتا"),
    ("metrix.ir", "رسانه و آموزش", "متریکس"),
    ("tapsell.ir", "رسانه و آموزش", "تپسل"),
    ("adivery.ir", "رسانه و آموزش", "ادیوری"),
    ("nobitex.ir", "بانک و پرداخت", "نوبیتکس"),
    ("wallex.ir", "بانک و پرداخت", "والکس"),
    ("tgju.org", "بانک و پرداخت", "شبکه اطلاع‌رسانی طلا و ارز"),
    # Government & Public Services
    ("my.gov.ir", "دولتی و اداری", "پنجره ملی خدمات دولت"),
    ("iran.gov.ir", "دولتی و اداری", "دولت الکترونیک"),
    ("adliran.ir", "دولتی و اداری", "سامانه عدل ایران"),
    ("sana.adliran.ir", "دولتی و اداری", "ثنا قوه قضاییه"),
    ("moi.ir", "دولتی و اداری", "وزارت کشور"),
    ("tax.gov.ir", "دولتی و اداری", "سازمان امور مالیاتی"),
    ("intamedia.ir", "دولتی و اداری", "پورتال مالیاتی"),
    ("sso.ir", "دولتی و اداری", "سازمان تامین اجتماعی"),
    ("tamin.ir", "دولتی و اداری", "تامین اجتماعی"),
    ("eservices.tamin.ir", "دولتی و اداری", "خدمات غیرحضوری تامین اجتماعی"),
    ("post.ir", "دولتی و اداری", "پست جمهوری اسلامی"),
    ("tracking.post.ir", "دولتی و اداری", "رهگیری مرسولات پستی"),
    ("epolice.ir", "دولتی و اداری", "پلیس +۱۰"),
    ("sakha.epolice.ir", "دولتی و اداری", "سخا فراجا"),
    ("cbi.ir", "دولتی و اداری", "بانک مرکزی"),
    ("sanjesh.org", "دولتی و اداری", "سازمان سنجش"),
    ("medu.ir", "دولتی و اداری", "آموزش و پرورش"),
    ("shad.ir", "دولتی و اداری", "شبکه شاد"),
    ("behdasht.gov.ir", "دولتی و اداری", "وزارت بهداشت"),
    ("ssaa.ir", "دولتی و اداری", "سازمان ثبت اسناد"),
    ("sabteahval.ir", "دولتی و اداری", "ثبت احوال"),
    # Telecom & ISPs
    ("mci.ir", "مخابرات و اینترنت", "همراه اول"),
    ("my.mci.ir", "مخابرات و اینترنت", "همراه من"),
    ("irancell.ir", "مخابرات و اینترنت", "ایرانسل"),
    ("my.irancell.ir", "مخابرات و اینترنت", "ایرانسل من"),
    ("rightel.ir", "مخابرات و اینترنت", "رایتل"),
    ("shatel.ir", "مخابرات و اینترنت", "شاتل"),
    ("asiatech.ir", "مخابرات و اینترنت", "آسیاتک"),
    ("mobinnet.ir", "مخابرات و اینترنت", "مبین‌نت"),
    ("tci.ir", "مخابرات و اینترنت", "مخابرات ایران"),
    ("mokhaberat.ir", "مخابرات و اینترنت", "مخابرات"),
    ("pishgaman.ir", "مخابرات و اینترنت", "پیشگامان"),
    ("parsonline.com", "مخابرات و اینترنت", "پارس‌آنلاین"),
    ("hiweb.ir", "مخابرات و اینترنت", "های‌وب"),
    # Media, Apps, News, Tech & Education
    ("aparat.com", "رسانه و آموزش", "آپارات"),
    ("namava.ir", "رسانه و آموزش", "نماوا"),
    ("tamasha.com", "رسانه و آموزش", "تماشا"),
    ("telewebion.com", "رسانه و آموزش", "تلوبیون"),
    ("rubika.ir", "رسانه و آموزش", "روبیکا"),
    ("eitaa.com", "رسانه و آموزش", "ایتا"),
    ("bale.ai", "رسانه و آموزش", "پیام‌رسان بله"),
    ("soroush-app.ir", "رسانه و آموزش", "سروش پلاس"),
    ("igap.net", "رسانه و آموزش", "آی‌گپ"),
    ("cafebazaar.ir", "رسانه و آموزش", "کافه‌بازار"),
    ("myket.ir", "رسانه و آموزش", "مایکت"),
    ("sibapp.com", "رسانه و آموزش", "سیب‌اپ"),
    ("taaghche.com", "رسانه و آموزش", "طاقچه"),
    ("varzesh3.com", "خبری و فناوری", "ورزش سه"),
    ("tarafdari.com", "خبری و فناوری", "طرفداری"),
    ("zoomit.ir", "خبری و فناوری", "زومیت"),
    ("digiato.com", "خبری و فناوری", "دیجیاتو"),
    ("virgool.io", "خبری و فناوری", "ویرگول"),
    ("jobinja.ir", "خبری و فناوری", "جابینجا"),
    ("jobvision.ir", "خبری و فناوری", "جاب‌ویژن"),
    ("faradars.org", "رسانه و آموزش", "فرادرس"),
    ("maktabkhooneh.org", "رسانه و آموزش", "مکتب‌خونه"),
    ("soft98.ir", "رسانه و آموزش", "سافت۹۸"),
    ("p30download.ir", "رسانه و آموزش", "پی‌سی‌دانلود"),
    ("sarzamindownload.com", "رسانه و آموزش", "سرزمین دانلود"),
    ("downloadha.com", "رسانه و آموزش", "دانلودها"),
    ("isna.ir", "خبری و فناوری", "ایسنا"),
    ("irna.ir", "خبری و فناوری", "ایرنا"),
    ("mehrnews.com", "خبری و فناوری", "خبرگزاری مهر"),
    ("tasnimnews.com", "خبری و فناوری", "تسنیم"),
    ("farsnews.ir", "خبری و فناوری", "خبرگزاری فارس"),
    ("asriran.com", "خبری و فناوری", "عصر ایران"),
    ("khabaronline.ir", "خبری و فناوری", "خبرآنلاین"),
    ("entekhab.ir", "خبری و فناوری", "انتخاب"),
    ("eghtesadnews.com", "خبری و فناوری", "اقتصادنیوز"),
    ("donya-e-eqtesad.com", "خبری و فناوری", "دنیای اقتصاد"),
]


def normalize_site_domain(raw):
    s = (raw or "").strip().lower()
    if not s:
        return None
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.split(":", 1)[0].strip(".")
    if s.startswith("*."):
        s = s[2:]
    if s.startswith("domain:"):
        s = s[7:]
    if not _SITE_HOST_RE.match(s) or len(s) > 128:
        return None
    if s in ("localhost", "127.0.0.1") or s.endswith(".local"):
        return None
    return s


_WILDCARD_SITE_RE = re.compile(r"^[a-z0-9._*-]{2,128}$")


def _wildcard_to_xray_regexp(pat):
    p = (pat or "").strip().lower()
    prefix = r"(?:^|\.)" if p.startswith("*.") else "^"
    if p.startswith("*."):
        p = p[2:]
    ends_dot_star = p.endswith(".*")
    if ends_dot_star:
        p = p[:-2]
    parts = [prefix]
    for ch in p:
        if ch == "*":
            parts.append(".*")
        elif ch == ".":
            parts.append(r"\.")
        else:
            parts.append(re.escape(ch))
    if ends_dot_star:
        parts.append(r"\..+$")
    else:
        parts.append("$")
    return "".join(parts)


def _split_site_rule_tokens(raw_text):
    tokens = []
    for raw_ln in (raw_text or "").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        low = ln.lower()
        if low.startswith("regexp:") or low.startswith("regex:") or (len(ln) >= 3 and ln.startswith("/") and ln.endswith("/")):
            tokens.append(ln)
        else:
            for t in re.split(r"[\s,;،]+", ln):
                if t:
                    tokens.append(t)
    return tokens


def _compile_site_matchers(targets):
    exact = set()
    regexes = []
    for raw_t in targets or []:
        t = str(raw_t or "").strip()
        if not t:
            continue
        low = t.lower()
        if low.startswith("regexp:") or low.startswith("regex:"):
            rx_body = t.split(":", 1)[1].strip()
            try:
                regexes.append(re.compile(rx_body, re.IGNORECASE))
            except re.error:
                pass
        elif "*" in low and _WILDCARD_SITE_RE.match(low):
            try:
                regexes.append(re.compile(_wildcard_to_xray_regexp(low), re.IGNORECASE))
            except re.error:
                pass
        else:
            exact.add(low)
    return exact, regexes


def _site_matches_rules(host_low, compiled_rules):
    exact, regexes = compiled_rules
    if host_low in exact:
        return True
    for dom in exact:
        if "." in dom and host_low.endswith("." + dom):
            return True
    for rx in regexes:
        if rx.search(host_low):
            return True
    return False


def normalize_site_rule_target(raw):
    """Normalize a domain, wildcard (*.foo.*), regex (regexp:...), or public IPv4/CIDR target."""
    s = (raw or "").strip()
    if not s:
        return None, None
    low = s.lower()
    if low.startswith("regexp:") or low.startswith("regex:"):
        rx = s.split(":", 1)[1].strip()
        if not rx or len(rx) > 160 or any(c.isspace() for c in rx):
            return None, None
        try:
            re.compile(rx)
        except re.error:
            return None, None
        return f"regexp:{rx}", "domain"
    if len(s) >= 3 and s.startswith("/") and s.endswith("/"):
        rx = s[1:-1].strip()
        if not rx or len(rx) > 160 or any(c.isspace() for c in rx):
            return None, None
        try:
            re.compile(rx)
        except re.error:
            return None, None
        return f"regexp:{rx}", "domain"

    if "://" in s:
        s = s.split("://", 1)[1]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.split("?", 1)[0].split("#", 1)[0].strip()
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", s):
        s = s.split("/", 1)[0]
    if ":" in s and not s.startswith("["):
        s = s.split(":", 1)[0]
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(?:/\d{1,2})?$", s):
        try:
            net = ipaddress.IPv4Network(s, strict=False)
        except Exception:
            return None, None
        if net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified or not net.is_global:
            return None, None
        val = str(net.network_address) if net.prefixlen == 32 else str(net)
        return val, "ip"
    w = s.lower().strip(".")
    if "*" in w:
        if s.lower().startswith("*.") and not w.startswith("*."):
            w = "*." + w
        if s.lower().endswith(".*") and not w.endswith(".*"):
            w = w + ".*"
        if not _WILDCARD_SITE_RE.match(w) or ".." in w:
            return None, None
        alnum_cnt = sum(1 for ch in w if ch.isalnum())
        if alnum_cnt < 2 or w in ("localhost", "*.local") or w.endswith(".local"):
            return None, None
        try:
            re.compile(_wildcard_to_xray_regexp(w))
        except re.error:
            return None, None
        return w, "domain"
    dom = normalize_site_domain(raw)
    if dom:
        return dom, "domain"
    return None, None


def _build_default_direct_sites():
    items = []
    seen = set()
    for dom, cat, note in DEFAULT_DIRECT_SITES:
        d = normalize_site_domain(dom)
        if d and d not in seen:
            seen.add(d)
            items.append({"domain": d, "category": cat, "note": note, "enabled": True})
    return {
        "enabled": True,
        "bypass_ir_tld": True,
        "domains": items,
    }


def save_direct_sites(data):
    d_dir = os.path.dirname(DIRECT_SITES_FILE)
    fd, tmp_p = tempfile.mkstemp(prefix=".direct_sites_", suffix=".json", dir=d_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.chmod(tmp_p, 0o640)
        os.replace(tmp_p, DIRECT_SITES_FILE)
    finally:
        if os.path.exists(tmp_p):
            os.remove(tmp_p)


def ensure_direct_sites():
    with _sites_lock:
        if not os.path.isfile(DIRECT_SITES_FILE):
            data = _build_default_direct_sites()
            save_direct_sites(data)
            return data
        try:
            with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or not isinstance(data.get("domains"), list):
                raise ValueError("bad direct sites file")
            defs = _build_default_direct_sites()
            existing = {x.get("domain") for x in data["domains"] if isinstance(x, dict)}
            changed = False
            for d_item in defs["domains"]:
                if d_item["domain"] not in existing:
                    data["domains"].append(d_item)
                    existing.add(d_item["domain"])
                    changed = True
            if changed:
                save_direct_sites(data)
            return data
        except Exception:
            data = _build_default_direct_sites()
            save_direct_sites(data)
            return data


def format_direct_sites_state(data):
    doms = data.get("domains", [])
    active_cnt = sum(1 for x in doms if isinstance(x, dict) and x.get("enabled", True))
    return {
        "enabled": bool(data.get("enabled", True)),
        "bypass_ir_tld": bool(data.get("bypass_ir_tld", True)),
        "domains": doms,
        "active_count": active_cnt,
        "total_count": len(doms),
    }


def set_direct_sites_settings(enabled, bypass_ir_tld):
    with _sites_lock:
        if not os.path.isfile(DIRECT_SITES_FILE):
            data = _build_default_direct_sites()
        else:
            with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        data["enabled"] = bool(enabled)
        data["bypass_ir_tld"] = bool(bypass_ir_tld)
        save_direct_sites(data)
    reapply_active_xray()
    return format_direct_sites_state(data)


def add_direct_sites(raw_text, category="سفارشی", note=""):
    tokens = _split_site_rule_tokens(raw_text)
    if not tokens:
        raise ValueError("حداقل یک دامنه، الگو یا Regex وارد کنید")
    cat = (category or "سفارشی").strip()[:40] or "سفارشی"
    nt = (note or "").strip()[:80]
    added = []
    skipped = []
    with _sites_lock:
        if not os.path.isfile(DIRECT_SITES_FILE):
            data = _build_default_direct_sites()
        else:
            with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        existing = {x.get("domain"): x for x in data.get("domains", []) if isinstance(x, dict)}
        for tok in tokens:
            dom, _kind = normalize_site_rule_target(tok)
            if not dom:
                skipped.append(tok)
                continue
            if dom in existing:
                existing[dom]["enabled"] = True
                if nt:
                    existing[dom]["note"] = nt
                if cat != "سفارشی":
                    existing[dom]["category"] = cat
                added.append(dom)
            else:
                entry = {"domain": dom, "category": cat, "note": nt, "enabled": True}
                data["domains"].insert(0, entry)
                existing[dom] = entry
                added.append(dom)
        if not added:
            raise ValueError("هیچ دامنه یا IP معتبری در ورودی پیدا نشد (مثال: snapp.ir یا 160.79.104.10)")
        save_direct_sites(data)
    _remove_from_blocked_silent(added)
    reapply_active_xray()
    return {"added": added, "skipped": skipped, "state": format_direct_sites_state(data)}


def toggle_direct_site(domain, enabled):
    dom, _ = normalize_site_rule_target(domain)
    if not dom:
        raise ValueError("دامنه یا IP نامعتبر است")
    with _sites_lock:
        with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        found = False
        for item in data.get("domains", []):
            if item.get("domain") == dom:
                item["enabled"] = bool(enabled)
                found = True
                break
        if not found:
            raise FileNotFoundError("دامنه در لیست پیدا نشد")
        save_direct_sites(data)
    reapply_active_xray()
    return format_direct_sites_state(data)


def delete_direct_site(domain):
    dom, _ = normalize_site_rule_target(domain)
    if not dom:
        raise ValueError("دامنه یا IP نامعتبر است")
    with _sites_lock:
        with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        before = len(data.get("domains", []))
        data["domains"] = [x for x in data.get("domains", []) if x.get("domain") != dom]
        if len(data["domains"]) == before:
            raise FileNotFoundError("دامنه در لیست پیدا نشد")
        save_direct_sites(data)
    reapply_active_xray()
    return format_direct_sites_state(data)


def load_blocked_sites():
    if not os.path.isfile(BLOCKED_SITES_FILE):
        return {"items": []}
    try:
        with open(BLOCKED_SITES_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("items"), list):
            return d
    except Exception:
        pass
    return {"items": []}


def save_blocked_sites(data):
    d_dir = os.path.dirname(BLOCKED_SITES_FILE)
    os.makedirs(d_dir, exist_ok=True)
    fd, tmp_p = tempfile.mkstemp(prefix=".blocked_sites_", suffix=".json", dir=d_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.chmod(tmp_p, 0o640)
        os.replace(tmp_p, BLOCKED_SITES_FILE)
    finally:
        if os.path.exists(tmp_p):
            os.remove(tmp_p)


def get_blocked_sites_state():
    with _blocked_sites_lock:
        data = load_blocked_sites()
    items = [x for x in data.get("items", []) if isinstance(x, dict)]
    active = [x for x in items if x.get("enabled", True)]
    return {
        "items": items,
        "active_count": len(active),
        "domains": [x.get("target") for x in active if x.get("kind") == "domain"],
        "ips": [x.get("target") for x in active if x.get("kind") == "ip"],
    }


def _mt_sync_blocked_ips(items):
    """Sync explicitly blocked IPs into MikroTik PivoBlock address-list & top forward drop rule (O(1) hash lookup)."""
    if os.environ.get("PIVOTUNNEL_SKIP_MT_SYNC"):
        return
    ip_targets = []
    for it in items or []:
        if isinstance(it, dict) and it.get("enabled", True) and it.get("kind") == "ip" and it.get("target"):
            ip_targets.append(str(it["target"]).strip())
    if not ip_targets:
        ros = (
            '/ip firewall filter remove [find comment~"^PivoBlock:"]; '
            '/ip firewall address-list remove [find list="PivoBlock"]; '
        )
        mt_ssh(ros, timeout=10)
        return
    cmds = [
        '/ip firewall address-list remove [find list="PivoBlock"]; ',
        ':local pf [/ip firewall filter find comment~"^PivoBlock:"]; ',
    ]
    for tgt in ip_targets:
        cmds.append(f'/ip firewall address-list add list="PivoBlock" address="{tgt}" comment="PivoBlock:{tgt}"; ')
    cmds.append(
        ':if ([:len $pf] = 0) do={ '
        ':local f0 [/ip firewall filter find]; '
        ':if ([:len $f0] > 0) do={ '
        '/ip firewall filter add chain=forward dst-address-list="PivoBlock" action=drop place-before=($f0->0) comment="PivoBlock:Drop Dst"; '
        '/ip firewall filter add chain=forward src-address-list="PivoBlock" action=drop place-before=($f0->0) comment="PivoBlock:Drop Src"; '
        '} else={ '
        '/ip firewall filter add chain=forward dst-address-list="PivoBlock" action=drop comment="PivoBlock:Drop Dst"; '
        '/ip firewall filter add chain=forward src-address-list="PivoBlock" action=drop comment="PivoBlock:Drop Src"; '
        '}; }; '
    )
    mt_ssh("".join(cmds), timeout=10)


def _remove_from_blocked_silent(targets):
    tset = {str(x).strip().lower() for x in (targets or []) if x}
    if not tset or not os.path.isfile(BLOCKED_SITES_FILE):
        return
    removed = False
    with _blocked_sites_lock:
        data = load_blocked_sites()
        before = len(data.get("items", []))
        data["items"] = [x for x in data.get("items", []) if (x.get("target") or "").lower() not in tset]
        if len(data["items"]) != before:
            save_blocked_sites(data)
            removed = True
        items_copy = list(data["items"])
    if removed:
        try:
            _mt_sync_blocked_ips(items_copy)
        except Exception:
            pass


def _remove_from_direct_silent(targets):
    tset = {str(x).strip().lower() for x in (targets or []) if x}
    if not tset or not os.path.isfile(DIRECT_SITES_FILE):
        return
    with _sites_lock:
        try:
            with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            before = len(data.get("domains", []))
            data["domains"] = [x for x in data.get("domains", []) if (x.get("domain") or "").lower() not in tset]
            if len(data["domains"]) != before:
                save_direct_sites(data)
        except Exception:
            pass


def add_blocked_sites(raw_text, note=""):
    tokens = _split_site_rule_tokens(raw_text)
    if not tokens:
        raise ValueError("حداقل یک دامنه یا IP برای بلاک کردن وارد کنید")
    nt = (note or "").strip()[:80]
    added = []
    skipped = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    with _blocked_sites_lock:
        data = load_blocked_sites()
        existing = {x.get("target"): x for x in data.get("items", []) if isinstance(x, dict)}
        for tok in tokens:
            tgt, kind = normalize_site_rule_target(tok)
            if not tgt:
                skipped.append(tok)
                continue
            if tgt in existing:
                existing[tgt]["enabled"] = True
                if nt:
                    existing[tgt]["note"] = nt
            else:
                entry = {"target": tgt, "kind": kind, "note": nt, "enabled": True, "added_at": now_str}
                data["items"].insert(0, entry)
                existing[tgt] = entry
            added.append(tgt)
        if not added:
            raise ValueError("هیچ دامنه یا IP معتبری در ورودی پیدا نشد")
        save_blocked_sites(data)
        items_copy = list(data["items"])
    _remove_from_direct_silent(added)
    _mt_sync_blocked_ips(items_copy)
    reapply_active_xray()
    return {"added": added, "skipped": skipped, "state": get_blocked_sites_state()}


def delete_blocked_site(target):
    tgt, _ = normalize_site_rule_target(target)
    if not tgt:
        raise ValueError("دامنه یا IP نامعتبر است")
    with _blocked_sites_lock:
        data = load_blocked_sites()
        before = len(data.get("items", []))
        data["items"] = [x for x in data.get("items", []) if x.get("target") != tgt]
        if len(data["items"]) == before:
            raise FileNotFoundError("آیتم در لیست بلاک پیدا نشد")
        save_blocked_sites(data)
        items_copy = list(data["items"])
    _mt_sync_blocked_ips(items_copy)
    reapply_active_xray()
    return get_blocked_sites_state()


def reset_default_direct_sites(mode="merge"):
    defs = _build_default_direct_sites()
    with _sites_lock:
        if mode == "replace" or not os.path.isfile(DIRECT_SITES_FILE):
            data = defs
        else:
            with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            existing = {x.get("domain"): x for x in data.get("domains", []) if isinstance(x, dict)}
            for d_item in defs["domains"]:
                if d_item["domain"] not in existing:
                    data["domains"].append(d_item)
        save_direct_sites(data)
    reapply_active_xray()
    return format_direct_sites_state(data)


def reapply_active_xray():
    active = get_active_profile()
    if not active:
        return
    dest = safe_profile_path(active)
    if os.path.isfile(dest):
        subprocess.run(["sudo", "-n", "/usr/local/bin/xray-apply", dest], check=True)


def _probe_isp_online(bind_ip):
    """Verify actual internet connectivity through a given ISP bind IP (fast ICMP + TCP fallback)."""
    t0 = time.monotonic()
    for target in ("1.1.1.1", "8.8.8.8"):
        res = subprocess.run(
            ["ping", "-c", "1", "-W", "1", "-I", bind_ip, target],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            m = re.search(r"time=([\d.]+)\s*ms", res.stdout)
            ms = int(round(float(m.group(1)))) if m else int((time.monotonic() - t0) * 1000)
            return True, ms
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        t_tcp = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=1.3, source_address=(bind_ip, 0)):
                return True, int((time.monotonic() - t_tcp) * 1000)
        except Exception:
            continue
    return False, None


def mt_get_overview():
    cfg = get_network_config()
    mark_re = _ros_mark_regex(cfg)
    script = (
        f':put "===ROUTES==="; /ip route print terse without-paging where routing-mark~"{mark_re}"; '
        ':put "===MANGLE==="; /ip firewall mangle print terse without-paging where chain=prerouting; '
        ':put "===MANGLE_STATS==="; /ip firewall mangle print stats without-paging where chain=prerouting; '
        ':put "===LEASES==="; /ip dhcp-server lease print terse without-paging; '
        ':put "===ARP==="; /ip arp print terse without-paging'
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(2, len(ISP_INFO) + 1)) as ex:
        mt_fut = ex.submit(mt_ssh, script)
        probe_futs = {k: ex.submit(_probe_isp_online, info["bind_ip"]) for k, info in ISP_INFO.items()}
        raw = mt_fut.result()
        probes = {k: fut.result() for k, fut in probe_futs.items()}

    sections = {"ROUTES": [], "MANGLE": [], "MANGLE_STATS": [], "LEASES": [], "ARP": []}
    cur = None
    for ln in raw.splitlines():
        s = ln.strip()
        if s == "===ROUTES===":
            cur = "ROUTES"
        elif s == "===MANGLE===":
            cur = "MANGLE"
        elif s == "===MANGLE_STATS===":
            cur = "MANGLE_STATS"
        elif s == "===LEASES===":
            cur = "LEASES"
        elif s == "===ARP===":
            cur = "ARP"
        elif cur and s:
            sections[cur].append(s)

    mangle_stats = {}
    cur_idx = None
    for ln in sections["MANGLE_STATS"]:
        m_id = re.match(r"^\s*(\d+)\b", ln)
        if m_id:
            cur_idx = m_id.group(1)
        if cur_idx is not None:
            m_act = re.search(r"\b(?:mark-routing|accept|drop|return|passthrough|jump)\b\s+(.*)$", ln)
            if m_act:
                cols = [c.replace(" ", "") for c in re.split(r"\s{2,}", m_act.group(1).strip()) if c.strip()]
                if len(cols) >= 2 and cols[-2].isdigit() and cols[-1].isdigit():
                    mangle_stats[cur_idx] = (cols[-2], cols[-1])
                    cur_idx = None

    routes = {}
    for ln in sections["ROUTES"]:
        kv = _parse_kv_line(ln)
        mk = kv.get("routing-mark")
        if mk:
            active = bool(re.match(r"^\s*\d+\s+A", ln))
            routes[mk] = {"active": active, "gateway": kv.get("gateway", ""), "status": kv.get("gateway-status", "")}

    enabled_isps_list = load_enabled_isps()
    enabled_isps_set = set(enabled_isps_list)
    isps = []
    for k, info in ISP_INFO.items():
        gw_r = routes.get(info["gw_mark"], {})
        vpn_r = routes.get(info["vpn_mark"], {})
        gw_route_ok = bool(gw_r.get("active"))
        vpn_route_ok = bool(vpn_r.get("active"))
        net_ok, probe_ms = probes.get(k, (False, None))
        if not (gw_route_ok or vpn_route_ok):
            health = "off"
            health_label = "غیرفعال"
        elif not net_ok:
            health = "down"
            health_label = "قطع / خاموش"
        elif gw_route_ok and vpn_route_ok:
            health = "ok"
            health_label = "سالم"
        else:
            health = "warn"
            health_label = "نیمه‌فعال"
        ap_isp_id = cfg["mikrotik"].get("ap_isp_id", "") if cfg["mikrotik"].get("ap_enabled") else ""
        isps.append({
            "id": k,
            "label": info["label"],
            "gw_ip": info["gw_ip"],
            "mt_host": info.get("mt_host", ""),
            "bind_ip": info["bind_ip"],
            "tproxy_port": info["tproxy_port"],
            "is_ap": bool(ap_isp_id and ap_isp_id == k),
            "setting_enabled": k in enabled_isps_set,
            "direct_active": gw_route_ok and net_ok,
            "direct_status": gw_r.get("status", "نامشخص"),
            "vpn_active": vpn_route_ok and net_ok,
            "vpn_status": vpn_r.get("status", "نامشخص"),
            "online": net_ok,
            "probe_ms": probe_ms,
            "health": health,
            "health_label": health_label,
        })

    dev_routes = load_device_routes()
    dev_groups = {}
    for ln in sections["MANGLE"]:
        kv = _parse_kv_line(ln)
        mark = kv.get("new-routing-mark", "")
        src = kv.get("src-address", "")
        if mark not in MARK_TO_MODE_ISP or not src or src in RESERVED_DEVICE_IPS:
            continue
        m_idx = re.match(r"^\s*(\d+)\b", ln)
        st_b, st_p = mangle_stats.get(m_idx.group(1), ("0", "0")) if m_idx else ("0", "0")
        # Detect RouterOS terse disabled flag (" 4 X  ...")
        head = ln.split("comment=")[0][:12]
        disabled = " X " in head or bool(re.match(r"^\s*\d+\s+X", ln))
        mode, isp = MARK_TO_MODE_ISP[mark]
        cmt = kv.get("comment", "")
        dr = dev_routes.get(src, {})
        prof = dr.get("profile", "default") if isinstance(dr, dict) else "default"
        auto_isp = bool(dr.get("auto_isp", False)) if isinstance(dr, dict) else False
        auto_config = bool(dr.get("auto_config", False)) if isinstance(dr, dict) else False
        auto_profiles = _normalize_auto_profiles(dr.get("auto_profiles", [])) if isinstance(dr, dict) else []
        bypass_iran = bool(dr.get("bypass_iran", True)) if isinstance(dr, dict) else True
        bw_limit = normalize_bw_limit(dr.get("bw_limit", "0"), strict=False) if isinstance(dr, dict) else "0"
        dev_name = (cmt or src).strip()
        grp_key = dev_name.lower()
        if grp_key not in dev_groups:
            dev_groups[grp_key] = {
                "ip": src,
                "ips": [src],
                "name": dev_name,
                "mark": mark,
                "mode": mode,
                "isp": isp,
                "profile": prof or "default",
                "auto_isp": auto_isp,
                "auto_config": auto_config,
                "auto_profiles": auto_profiles,
                "bypass_iran": bypass_iran,
                "bw_limit": bw_limit,
                "enabled": not disabled,
                "bytes": st_b,
                "packets": st_p,
            }
        else:
            g = dev_groups[grp_key]
            if src not in g["ips"]:
                g["ips"].append(src)
            if not disabled:
                g["enabled"] = True
                g["mark"] = mark
                g["mode"] = mode
                g["isp"] = isp
                g["bypass_iran"] = bypass_iran
                if bw_limit != "0":
                    g["bw_limit"] = bw_limit
                if prof and prof != "default":
                    g["profile"] = prof
                if auto_isp:
                    g["auto_isp"] = True
                if auto_config:
                    g["auto_config"] = True
                if auto_profiles:
                    g["auto_profiles"] = auto_profiles
            else:
                if auto_isp and not g.get("auto_isp"):
                    g["auto_isp"] = True
                if auto_config and not g.get("auto_config"):
                    g["auto_config"] = True
                if auto_profiles and not g.get("auto_profiles"):
                    g["auto_profiles"] = auto_profiles
                if not bypass_iran:
                    g["bypass_iran"] = False
                if bw_limit != "0" and g.get("bw_limit", "0") == "0":
                    g["bw_limit"] = bw_limit
            try:
                g["bytes"] = str(int(g["bytes"]) + int(st_b))
                g["packets"] = str(int(g["packets"]) + int(st_p))
            except Exception:
                pass
    devices = list(dev_groups.values())

    profiles = []
    if os.path.isdir(PROFILES_DIR):
        for fn in sorted(os.listdir(PROFILES_DIR)):
            if fn.endswith(".json") and not os.path.islink(os.path.join(PROFILES_DIR, fn)):
                profiles.append({"filename": fn, "name": fn[:-5]})

    known = {}
    for ln in sections["LEASES"]:
        kv = _parse_kv_line(ln)
        ip = kv.get("address", "")
        if ip and ip not in RESERVED_DEVICE_IPS:
            known[ip] = {"ip": ip, "host": kv.get("host-name", "") or kv.get("comment", ""), "mac": kv.get("mac-address", "")}
    for ln in sections["ARP"]:
        kv = _parse_kv_line(ln)
        ip = kv.get("address", "")
        if ip and ip not in RESERVED_DEVICE_IPS and not _is_tunnel_p2p_ip(ip, cfg):
            if ip not in known:
                known[ip] = {"ip": ip, "host": "", "mac": kv.get("mac-address", "")}

    def_mark = cfg["gateway"]["default_mark"]
    return {
        "isps": isps,
        "enabled_isps": enabled_isps_list,
        "devices": devices,
        "profiles": profiles,
        "active_profile": get_active_profile(),
        "best_isps": get_best_isps_map(),
        "discovered": sorted(known.values(), key=lambda x: x["ip"]),
        "ubuntu_vpn_active": bool(routes.get(def_mark, {}).get("active")),
        "network": cfg,
    }


def validate_device_ip(ip_str):
    s = (ip_str or "").strip()
    try:
        net = ipaddress.IPv4Network(s, strict=False)
    except Exception:
        raise ValueError("آدرس IP دستگاه نامعتبر است")
    if not any(net.subnet_of(lan) for lan in (ipaddress.IPv4Network("192.168.0.0/16"), ipaddress.IPv4Network("10.0.0.0/8"), ipaddress.IPv4Network("172.16.0.0/12"))):
        raise ValueError("فقط آدرس‌های شبکه داخلی مجاز هستند")
    if str(net.network_address) in RESERVED_DEVICE_IPS and net.prefixlen == 32:
        raise ValueError("این IP رزرو گیت‌وی است و قابل تغییر نیست")
    return s if "/" in s else str(net.network_address)


def sanitize_comment(text, fallback):
    clean = re.sub(r"[^A-Za-z0-9._ >/()-]", "", (text or "").strip())
    return clean[:40] if clean else fallback


def _is_serverzone_net(ip_str):
    acl_cidr = get_network_config()["gateway"].get("serverzone_acl_cidr", "").strip()
    if not acl_cidr:
        return False
    try:
        net = ipaddress.IPv4Network(ip_str, strict=False)
        return net.overlaps(ipaddress.IPv4Network(acl_cidr, strict=False))
    except Exception:
        return False


def _serverzone_acl_cmd(ip_str, allow, comment=""):
    if not _is_serverzone_net(ip_str):
        return ""
    acl_list = get_network_config()["gateway"].get("serverzone_acl_list", "ServerZone_Internet_Allow")
    safe_cmt = sanitize_comment(comment, ip_str)
    if allow:
        return (
            f'/ip firewall address-list remove [find list="{acl_list}" address="{ip_str}"]; '
            f'/ip firewall address-list add list="{acl_list}" address="{ip_str}" comment="Panel:{safe_cmt}"; '
        )
    return f'/ip firewall address-list remove [find list="{acl_list}" address="{ip_str}"]; '


def _parse_device_ips(ip_input):
    """Parse one or more LAN IPv4/CIDR addresses (comma/whitespace-separated or list) cleanly."""
    if isinstance(ip_input, (list, tuple)):
        parts = [str(x).strip() for x in ip_input if str(x).strip()]
    else:
        parts = [x.strip() for x in re.split(r"[,;\s]+", str(ip_input or "").strip()) if x.strip()]
    if not parts:
        raise ValueError("حداقل یک آدرس IP دستگاه وارد کنید")
    ips = []
    for p in parts:
        v = validate_device_ip(p)
        if v not in ips:
            ips.append(v)
    return ips


def normalize_bw_limit(val, strict=True):
    """Normalize a per-device bandwidth limit ('0' for unlimited, or '32k'..'100M')."""
    if val is None or val is False:
        return "0"
    raw = str(val).strip()
    if "/" in raw:
        raw = raw.split("/", 1)[0].strip()
    low = re.sub(r"\s+", "", raw.lower())
    if low in ("", "0", "unlimited", "none", "off", "نامحدود"):
        return "0"
    for suffix in ("bit/s", "bits/s", "bps", "bit", "b/s"):
        if low.endswith(suffix):
            low = low[: -len(suffix)]
            break
    if low in _BW_CANONICAL_MAP:
        return _BW_CANONICAL_MAP[low]
    if strict:
        raise ValueError("محدودیت پهنای باند نامعتبر است")
    return "0"


def _bw_queue_name(label, used_names=None):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", (label or "").strip()).strip("_") or "device"
    base = f"PivoBW:{slug[:38]}"
    if used_names is None or base not in used_names:
        return base
    suffix = hashlib.md5(label.lower().encode("utf-8")).hexdigest()[:4]
    return f"PivoBW:{slug[:33]}_{suffix}"


def _ros_bw_queues_cmd(dev_routes, cfg=None):
    """Generate idempotent RouterOS /queue simple commands for active bandwidth-limited devices."""
    grouped = {}
    used_names = set()
    for ip, entry in sorted((dev_routes or {}).items()):
        if not isinstance(entry, dict) or not entry.get("enabled", True):
            continue
        bw = normalize_bw_limit(entry.get("bw_limit", "0"), strict=False)
        if bw == "0":
            continue
        label = sanitize_comment(entry.get("comment") or ip, ip)
        grp_key = label.lower()
        if grp_key not in grouped:
            qname = _bw_queue_name(label, used_names)
            used_names.add(qname)
            grouped[grp_key] = {"name": qname, "label": label, "ips": [ip], "bw": bw}
        else:
            if ip not in grouped[grp_key]["ips"]:
                grouped[grp_key]["ips"].append(ip)

    if not grouped:
        return '/queue simple remove [find name~"^PivoBW:"]; '

    lan_excl = _lan_exclude_cidr(cfg)

    def _prefix_score(item):
        lens = []
        for x in item["ips"]:
            try:
                lens.append(ipaddress.IPv4Network(x, strict=False).prefixlen)
            except Exception:
                lens.append(32)
        return (-max(lens), item["name"])

    def _emit_add(attrs):
        return (
            f':if ([:len $qhead] > 0) do={{ /queue simple add {attrs} place-before=($qhead->0); }} '
            f'else={{ /queue simple add {attrs}; }}; '
        )

    parts = [
        '/queue simple remove [find name~"^PivoBW:"]; ',
        ':local qhead [/queue simple find]; ',
        _emit_add(
            f'name="PivoBW:LAN-Exempt" target="{lan_excl}" dst="{lan_excl}" '
            f'max-limit=0/0 queue=default/default disabled=no comment="PivoTunnel LAN Exempt"'
        ),
    ]
    for item in sorted(grouped.values(), key=_prefix_score):
        targets = ",".join(x if "/" in x else f"{x}/32" for x in item["ips"])
        bw = item["bw"]
        parts.append(
            _emit_add(
                f'name="{item["name"]}" target={targets} max-limit={bw}/{bw} '
                f'disabled=no comment="PivoBW:{item["label"]}"'
            )
        )
    return "".join(parts)


def mt_set_device(ip_str, mode, isp, enabled, comment, profile="default", orig_ip=None, orig_ips=None, auto_isp=False, auto_config=False, auto_profiles=None, bypass_iran=True, bw_limit="0"):
    ips = _parse_device_ips(ip_str)
    old_ips = []
    if orig_ips:
        old_ips = _parse_device_ips(orig_ips)
    elif (orig_ip or "").strip():
        old_ips = _parse_device_ips(orig_ip)
    if mode not in ("vpn", "direct"):
        raise ValueError("حالت اتصال نامعتبر است")
    if isp != "auto" and isp not in ISP_INFO:
        raise ValueError("سرویس‌دهنده نامعتبر است")
    bw_val = normalize_bw_limit(bw_limit, strict=True)

    prof_val = (profile or "default").strip()
    if prof_val != "default":
        prof_val = safe_profile_name(prof_val)
        p_path = safe_profile_path(prof_val)
        if not os.path.isfile(p_path):
            raise FileNotFoundError("پروفایل انتخاب‌شده پیدا نشد")

    cands = _normalize_auto_profiles(auto_profiles)
    auto_cfg_flag = bool(auto_config) and (mode == "vpn")
    auto_isp_flag = (bool(auto_isp) or auto_cfg_flag) and (mode == "vpn")
    bypass_iran_flag = bool(bypass_iran) if (mode == "vpn") else True

    enabled_isps_list = load_enabled_isps()
    enabled_isps_set = set(enabled_isps_list)
    if enabled:
        if mode == "vpn" and (auto_cfg_flag or auto_isp_flag):
            if not enabled_isps_set:
                raise ValueError("هیچ ISP فعالی در تنظیمات انتخاب نشده است؛ ابتدا از تب تنظیمات حداقل یک ISP را تیک بزنید")
        elif isp != "auto" and isp not in enabled_isps_set:
            raise ValueError(f"سرویس‌دهنده {ISP_INFO[isp]['label']} در بخش تنظیمات غیرفعال است؛ ابتدا آن را در تنظیمات تیک بزنید")

    if mode == "vpn" and enabled:
        online_isps = _get_online_isps_set(allowed_isps=enabled_isps_set) if (auto_cfg_flag or auto_isp_flag) else None
        if auto_cfg_flag and cands:
            best_prof, best_isp, _ = get_best_config_and_isp(cands, online_isps=online_isps, allowed_isps=enabled_isps_set)
            if best_prof and best_isp:
                prof_val = best_prof
                isp = best_isp
            else:
                if prof_val not in cands:
                    prof_val = cands[0]
                fb_isp, _ = get_best_isp_for_profile(prof_val, online_isps=online_isps, allowed_isps=enabled_isps_set)
                if fb_isp:
                    isp = fb_isp
                elif enabled_isps_list and isp not in enabled_isps_set:
                    isp = next((k for k in enabled_isps_list if not online_isps or k in online_isps), enabled_isps_list[0])
        elif auto_isp_flag:
            eff_prof = get_active_profile() if prof_val == "default" else prof_val
            best_isp, _ = get_best_isp_for_profile(eff_prof, online_isps=online_isps, allowed_isps=enabled_isps_set)
            if best_isp:
                isp = best_isp
            elif enabled_isps_list and isp not in enabled_isps_set:
                isp = next((k for k in enabled_isps_list if not online_isps or k in online_isps), enabled_isps_list[0])

    cfg = get_network_config()
    def_mark = cfg["gateway"]["default_mark"]
    mark_re = _ros_mark_regex(cfg)
    lan_excl = _lan_exclude_cidr(cfg)
    if mode == "direct" and isp == "auto":
        mark = def_mark
        disabled_str = "yes"
    else:
        mark = MODE_ISP_TO_MARK[(mode, isp)]
        disabled_str = "no" if enabled else "yes"

    def _rx_counter_cmd(ip_val, keep, cmt_val=""):
        if "/" in ip_val or ip_val in RESERVED_DEVICE_IPS:
            return ""
        if keep:
            return (
                f':set rxids [/ip firewall mangle find chain=postrouting dst-address="{ip_val}" comment~"^RX:"]; '
                f':if ([:len $rxids] > 0) do={{ '
                f'/ip firewall mangle set $rxids comment="RX:{cmt_val}"; '
                f'}} else={{ '
                f'/ip firewall mangle add chain=postrouting dst-address="{ip_val}" src-address=!{lan_excl} '
                f'action=passthrough comment="RX:{cmt_val}"; '
                f'}}; '
            )
        return f'/ip firewall mangle remove [find chain=postrouting dst-address="{ip_val}" comment~"^RX:"]; '

    safe_cmt = sanitize_comment(comment, ips[0])
    has_custom_cfg = (
        (mode == "vpn" and (prof_val != "default" or auto_isp_flag or auto_cfg_flag or cands or not bypass_iran_flag))
        or bw_val != "0"
    )
    desired_entry = None
    if has_custom_cfg:
        desired_entry = {
            "mode": mode,
            "profile": prof_val if mode == "vpn" else "default",
            "isp": isp,
            "enabled": (disabled_str == "no"),
            "auto_isp": auto_isp_flag,
            "auto_config": auto_cfg_flag,
            "auto_profiles": cands,
            "bypass_iran": bypass_iran_flag,
            "bw_limit": bw_val,
            "comment": safe_cmt,
        }

    with _dev_routes_lock:
        snapshot_routes = copy.deepcopy(load_device_routes())
    for old_ip in old_ips:
        if old_ip not in ips:
            snapshot_routes.pop(old_ip, None)
    for ip in ips:
        if desired_entry is not None:
            snapshot_routes[ip] = dict(desired_entry)
        else:
            snapshot_routes.pop(ip, None)

    ros_parts = [":local ids; :local rxids; "]
    for old_ip in old_ips:
        if old_ip not in ips:
            ros_parts.append(
                f'/ip firewall mangle remove [find chain=prerouting src-address="{old_ip}" new-routing-mark~"{mark_re}"]; '
                + _rx_counter_cmd(old_ip, False)
                + _serverzone_acl_cmd(old_ip, False)
            )
    for ip in ips:
        acl_cmd = _serverzone_acl_cmd(ip, disabled_str == "no", safe_cmt)
        ros_parts.append(
            f':set ids [/ip firewall mangle find chain=prerouting src-address="{ip}" new-routing-mark~"{mark_re}"]; '
            f':if ([:len $ids] > 0) do={{ '
            f'/ip firewall mangle set $ids new-routing-mark="{mark}" disabled={disabled_str} comment="{safe_cmt}"; '
            f'}} else={{ '
            f'/ip firewall mangle add chain=prerouting src-address="{ip}" dst-address=!{lan_excl} '
            f'action=mark-routing new-routing-mark="{mark}" passthrough=no disabled={disabled_str} comment="{safe_cmt}"; '
            f'}}; '
            + _rx_counter_cmd(ip, True, safe_cmt)
            + acl_cmd
        )
    ros_parts.append(_ros_bw_queues_cmd(snapshot_routes, cfg))
    mt_ssh("".join(ros_parts))

    def _affects_xray(entry):
        return (
            isinstance(entry, dict)
            and entry.get("enabled", True)
            and entry.get("mode", "vpn") == "vpn"
            and ((entry.get("profile") or "default") != "default" or not entry.get("bypass_iran", True))
        )

    def _xray_sig(entry):
        if not _affects_xray(entry):
            return None
        return (
            entry.get("profile") or "default",
            entry.get("isp") or "auto",
            bool(entry.get("bypass_iran", True)),
        )

    with _dev_routes_lock:
        dev_routes = load_device_routes()
        routes_changed = False
        xray_routes_changed = False
        for old_ip in old_ips:
            if old_ip not in ips and old_ip in dev_routes:
                if _affects_xray(dev_routes[old_ip]):
                    xray_routes_changed = True
                del dev_routes[old_ip]
                routes_changed = True
        for ip in ips:
            old_entry = dev_routes.get(ip)
            if desired_entry is not None:
                new_entry = dict(desired_entry)
                if old_entry != new_entry:
                    if _xray_sig(old_entry) != _xray_sig(new_entry):
                        xray_routes_changed = True
                    dev_routes[ip] = new_entry
                    routes_changed = True
            elif ip in dev_routes:
                if _affects_xray(old_entry):
                    xray_routes_changed = True
                del dev_routes[ip]
                routes_changed = True

        if routes_changed:
            save_device_routes(dev_routes)
        if xray_routes_changed:
            reapply_active_xray()

    return {
        "ip": ips[0],
        "ips": ips,
        "mark": mark,
        "isp": isp,
        "profile": prof_val,
        "auto_isp": auto_isp_flag,
        "auto_config": auto_cfg_flag,
        "auto_profiles": cands,
        "bypass_iran": bypass_iran_flag,
        "bw_limit": bw_val,
        "enabled": disabled_str == "no",
    }


def mt_delete_device(ip_str):
    ips = _parse_device_ips(ip_str)
    cfg = get_network_config()
    mark_re = _ros_mark_regex(cfg)
    with _dev_routes_lock:
        snapshot_routes = copy.deepcopy(load_device_routes())
    for ip in ips:
        snapshot_routes.pop(ip, None)
    ros_parts = []
    for ip in ips:
        ros_parts.append(
            f'/ip firewall mangle remove [find chain=prerouting src-address="{ip}" new-routing-mark~"{mark_re}"]; '
            f'/ip firewall mangle remove [find chain=postrouting dst-address="{ip}" comment~"^RX:"]; '
            + _serverzone_acl_cmd(ip, False)
        )
    ros_parts.append(_ros_bw_queues_cmd(snapshot_routes, cfg))
    mt_ssh("".join(ros_parts))
    with _dev_routes_lock:
        dev_routes = load_device_routes()
        routes_changed = False
        xray_routes_changed = False
        for ip in ips:
            if ip in dev_routes:
                e = dev_routes[ip]
                if isinstance(e, dict) and e.get("enabled", True) and e.get("mode", "vpn") == "vpn" and (e.get("profile") or "default") != "default":
                    xray_routes_changed = True
                del dev_routes[ip]
                routes_changed = True
        if routes_changed:
            save_device_routes(dev_routes)
        if xray_routes_changed:
            reapply_active_xray()


def mt_test_isp(isp, mode):
    if isp not in ISP_INFO:
        raise ValueError("سرویس‌دهنده نامعتبر است")
    if mode not in ("direct", "vpn"):
        raise ValueError("حالت تست نامعتبر است")
    info = ISP_INFO[isp]

    # 1. Ping modem gateway from configured MikroTik (main or ISP-specific router)
    gw_out = mt_ssh(
        f'/ping {info["gw_ip"]} count=3',
        host=info.get("mt_host") or None,
        port=info.get("mt_ssh_port") or None,
        user=info.get("mt_ssh_user") or None,
    )
    gw_loss = 100
    gw_avg = None
    m_loss = re.search(r"packet-loss=(\d+)%", gw_out)
    if m_loss:
        gw_loss = int(m_loss.group(1))
    m_avg = re.search(r"avg-rtt=(\d+)ms", gw_out)
    if m_avg:
        gw_avg = int(m_avg.group(1))

    # 2. Test actual HTTP latency, exit IP, and 512KB download speed through this ISP's bind IP
    bind_ip = info["bind_ip"]
    if mode == "direct":
        t0 = time.monotonic()
        exit_ip = ""
        http_ms = None
        for host in ("icanhazip.com", "myip.dnsomatic.com", "checkip.amazonaws.com", "ifconfig.co"):
            resolved = _clean_resolve(host)
            cmd = ["curl", "-s", "--max-time", "5", "--interface", bind_ip]
            if resolved:
                cmd.extend(["--resolve", f"{host}:443:{resolved}"])
            cmd.append(f"https://{host}")
            ip_res = subprocess.run(cmd, capture_output=True, text=True)
            cand = ip_res.stdout.strip()
            try:
                ipaddress.ip_address(cand)
                exit_ip = cand
                http_ms = int((time.monotonic() - t0) * 1000)
                break
            except Exception:
                continue

        mbps, dl_rx, dl_tx = _measure_download_details(interface=bind_ip) if exit_ip else (None, 0, 0)
        if exit_ip or dl_rx > 0:
            _record_isp_probe_traffic(isp, dl_rx + (1024 if exit_ip else 0), dl_tx + 512, tunnel_name="(direct)", test_kind="isp_direct")
        return {
            "isp": isp,
            "mode": mode,
            "gw_ip": info["gw_ip"],
            "gw_loss": gw_loss,
            "gw_avg_ms": gw_avg,
            "ok": bool(exit_ip),
            "exit_ip": exit_ip,
            "http_ms": http_ms,
            "speed_mbps": mbps,
        }
    else:
        active_prof = get_active_profile()
        if not active_prof:
            raise ValueError("پروفایل فعالی برای تست VPN وجود ندارد")
        res = test_profile_isolated(active_prof, bind_ip=bind_ip, with_speed=True, isp_name=isp, test_kind="isp_vpn")
        return {
            **{k: res.get(k, v) for k, v in _empty_ip_intel().items()},
            "isp": isp,
            "mode": mode,
            "gw_ip": info["gw_ip"],
            "gw_loss": gw_loss,
            "gw_avg_ms": gw_avg,
            "ok": bool(res.get("tunnel_ok")),
            "exit_ip": res.get("ip", ""),
            "http_ms": res.get("tunnel_ms"),
            "speed_mbps": res.get("speed_mbps"),
            "error": res.get("error", ""),
        }


# ---------------- V2Ray Subscription Groups (v2rayNG / v2rayN Style) ----------------

_subs_lock = threading.Lock()
_SUB_SCHEMES = (
    "vmess://", "vless://", "ss://", "trojan://", "wireguard://",
    "hy2://", "hysteria2://", "socks://", "socks5://", "socks4://", "socks4a://",
    "http://", "https://",
)


def _load_subs_data():
    if not os.path.isfile(SUBS_FILE):
        return {"groups": []}
    try:
        with open(SUBS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("groups"), list):
            return {"groups": []}
        return data
    except Exception:
        return {"groups": []}


def _save_subs_data(data):
    os.makedirs(os.path.dirname(SUBS_FILE), exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=os.path.dirname(SUBS_FILE), suffix=".tmp", delete=False, encoding="utf-8") as tf:
        json.dump(data, tf, indent=2, ensure_ascii=False)
        tmp_p = tf.name
    os.chmod(tmp_p, 0o640)
    os.replace(tmp_p, SUBS_FILE)


def _validate_sub_url(url_str):
    u_raw = (url_str or "").strip()
    if not u_raw or any(ch in u_raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("لینک اشتراک (Subscription URL) نامعتبر است")
    u = urlparse(u_raw)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("فقط لینک‌های http:// یا https:// مجاز هستند")
    if u.username or u.password or "@" in (u.netloc or ""):
        raise ValueError("لینک نباید شامل نام کاربری یا رمز در آدرس باشد")
    host = u.hostname.strip().lower()
    if host in ("localhost", "localhost.localdomain"):
        raise ValueError("آدرس لوکال مجاز نیست")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_private:
            raise ValueError("آدرس‌های شبکه داخلی یا رزرو مجاز نیستند")
    except ValueError as ve:
        if "مجاز" in str(ve):
            raise
    assert_safe_remote_host(host)
    return u_raw


def _parse_sub_userinfo(headers_dict):
    raw = headers_dict.get("subscription-userinfo", "")
    if not raw:
        return None
    out = {}
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if k in ("upload", "download", "total", "expire"):
                try:
                    out[k] = int(v)
                except Exception:
                    pass
    return out or None


def _decode_sub_title(headers_dict):
    raw = (headers_dict.get("profile-title", "") or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("base64:"):
        try:
            return b64_decode_padded(raw[7:].strip()).strip()
        except Exception:
            return ""
    return raw


def _split_http_headers_body(raw_bytes):
    # Follow last HTTP response header block cleanly across redirects
    buf = raw_bytes
    headers = {}
    while buf.startswith(b"HTTP/"):
        sep = b"\r\n\r\n"
        idx = buf.find(sep)
        if idx < 0:
            sep = b"\n\n"
            idx = buf.find(sep)
        if idx < 0:
            break
        hdr_block = buf[:idx].decode("latin-1", errors="replace")
        cur_hdrs = {}
        for ln in hdr_block.splitlines()[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                cur_hdrs[k.strip().lower()] = v.strip()
        headers = cur_hdrs
        buf = buf[idx + len(sep):]
    return headers, buf.decode("utf-8", errors="replace")


def _fetch_subscription(url, user_agent="v2rayNG/1.8.23", via="auto"):
    clean_url = _validate_sub_url(url)
    ua = (user_agent or "v2rayNG/1.8.23").strip()[:80]
    if any(ch in ua for ch in ("\r", "\n", "\x00")):
        ua = "v2rayNG/1.8.23"
    if via not in ("auto", "proxy", "direct"):
        via = "auto"

    socks_hp = f"127.0.0.1:{SOCKS_PORT}"
    attempts = (["--socks5-hostname", socks_hp], []) if via == "auto" else (
        (["--socks5-hostname", socks_hp],) if via == "proxy" else ([],)
    )
    last_err = ""
    for extra in attempts:
        cmd = [
            "curl", "-sS", "-iL",
            "--max-redirs", "5",
            "--proto", "=http,https",
            "--proto-redir", "=http,https",
            "--max-filesize", "2097152",
            "--connect-timeout", "5",
            "--max-time", "12",
            "-A", ua,
            *extra,
            clean_url,
        ]
        res = subprocess.run(cmd, capture_output=True)
        if res.returncode == 0 and res.stdout:
            hdrs, body = _split_http_headers_body(res.stdout)
            if body.strip():
                return hdrs, body, ("proxy" if extra else "direct")
        last_err = (res.stderr or b"").decode("utf-8", errors="replace").strip() or f"curl exit {res.returncode}"
    raise RuntimeError(f"دریافت لینک اشتراک ناموفق بود: {last_err}")


def _decode_sub_payload(raw_text):
    txt = (raw_text or "").strip().lstrip("\ufeff")
    if not txt:
        raise ValueError("پاسخ لینک اشتراک خالی است")

    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    if not any(ln.lower().startswith(_SUB_SCHEMES) for ln in lines):
        compact = re.sub(r"\s+", "", txt)
        try:
            decoded = b64_decode_padded(compact)
            lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
        except Exception:
            pass

    items = []
    skipped = 0
    seen_uris = set()
    for ln in lines:
        if not ln.lower().startswith(_SUB_SCHEMES):
            continue
        if ln in seen_uris:
            continue
        seen_uris.add(ln)
        try:
            cfg = parse_share_uri(ln)
            meta = extract_cfg_meta(cfg)
            remark = (meta.get("remarks") or "").strip() or f"{meta.get('address')}:{meta.get('port')}"
            items.append({
                "uid": hashlib.sha1(ln.encode("utf-8")).hexdigest()[:12],
                "remark": remark,
                "protocol": meta.get("protocol", "?"),
                "address": meta.get("address", ""),
                "port": meta.get("port", ""),
                "network": meta.get("network", "tcp"),
                "security": meta.get("security", "none"),
                "ident": list(_cfg_identity_key(cfg)),
                "uri": ln,
            })
        except Exception:
            skipped += 1

    if not items:
        raise ValueError("هیچ کانفیگ معتبری در این اشتراک پیدا نشد")
    return items, skipped


def _existing_profile_keys():
    keys = set()
    names = set()
    if os.path.isdir(PROFILES_DIR):
        for fn in os.listdir(PROFILES_DIR):
            if fn.endswith(".json") and not os.path.islink(os.path.join(PROFILES_DIR, fn)):
                names.add(fn[:-5].lower())
                try:
                    with open(os.path.join(PROFILES_DIR, fn), "r", encoding="utf-8") as pf:
                        cfg = json.load(pf)
                    k = _cfg_identity_key(cfg)
                    if k[1]:
                        keys.add(k)
                except Exception:
                    pass
    return keys, names


def subs_list():
    with _subs_lock:
        data = _load_subs_data()
    keys, names = _existing_profile_keys()
    out_groups = []
    for g in data.get("groups", []):
        gc = dict(g)
        grp_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", unicodedata.normalize("NFKD", g.get("name", "") or "")).strip("._-")[:20].lower()
        enriched = []
        for it in g.get("items", []):
            ic = dict(it)
            ident = ic.get("ident")
            if isinstance(ident, list) and len(ident) == 6:
                k = tuple(ident)
            else:
                try:
                    k = _cfg_identity_key(parse_share_uri(ic.get("uri", "")))
                except Exception:
                    k = (str(ic.get("protocol")), str(ic.get("address", "")).lower(), str(ic.get("port", "")), "", "", "")
            rem_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", unicodedata.normalize("NFKD", ic.get("remark", "") or "")).strip("._-").lower()
            ic["already_added"] = (
                k in keys
                or (rem_slug and rem_slug in names)
                or (grp_slug and rem_slug and f"{grp_slug}_{rem_slug}"[:54] in names)
            )
            enriched.append(ic)
        gc["items"] = enriched
        out_groups.append(gc)
    return out_groups


def subs_save_group(group_id, name, url, user_agent="v2rayNG/1.8.23", via="auto"):
    clean_url = _validate_sub_url(url)
    clean_name = (name or "").strip()[:48]
    ua = (user_agent or "v2rayNG/1.8.23").strip()[:80]
    if via not in ("auto", "proxy", "direct"):
        via = "auto"

    hdrs, body, fetched_via = _fetch_subscription(clean_url, user_agent=ua, via=via)
    items, skipped = _decode_sub_payload(body)
    userinfo = _parse_sub_userinfo(hdrs)
    if not clean_name:
        clean_name = _decode_sub_title(hdrs) or (urlparse(clean_url).hostname or "Group")

    gid = (group_id or "").strip() or f"sub_{secrets.token_hex(5)}"
    new_group = {
        "id": gid,
        "name": clean_name,
        "url": clean_url,
        "user_agent": ua,
        "via": via,
        "fetched_via": fetched_via,
        "updated_at": int(time.time()),
        "userinfo": userinfo,
        "skipped": skipped,
        "items": items,
        "last_error": "",
    }
    with _subs_lock:
        data = _load_subs_data()
        groups = data["groups"]
        replaced = False
        for i, g in enumerate(groups):
            if g.get("id") == gid:
                groups[i] = new_group
                replaced = True
                break
        if not replaced:
            groups.insert(0, new_group)
        _save_subs_data(data)
    return subs_list()


def subs_refresh_group(group_id):
    gid = (group_id or "").strip()
    with _subs_lock:
        data = _load_subs_data()
        target = next((g for g in data["groups"] if g.get("id") == gid), None)
    if not target:
        raise FileNotFoundError("گروه اشتراک پیدا نشد")
    try:
        return subs_save_group(gid, target.get("name", ""), target.get("url", ""), target.get("user_agent", "v2rayNG/1.8.23"), target.get("via", "auto"))
    except Exception as e:
        with _subs_lock:
            data = _load_subs_data()
            for g in data["groups"]:
                if g.get("id") == gid:
                    g["last_error"] = str(e)
            _save_subs_data(data)
        raise


def subs_delete_group(group_id):
    gid = (group_id or "").strip()
    with _subs_lock:
        data = _load_subs_data()
        before = len(data["groups"])
        data["groups"] = [g for g in data["groups"] if g.get("id") != gid]
        if len(data["groups"]) == before:
            raise FileNotFoundError("گروه اشتراک پیدا نشد")
        _save_subs_data(data)
    return subs_list()


def subs_import_items(items_in):
    if not isinstance(items_in, list) or not items_in:
        raise ValueError("حداقل یک کانفیگ برای افزودن انتخاب کنید")
    if len(items_in) > 50:
        raise ValueError("حداکثر ۵۰ کانفیگ هم‌زمان قابل افزودن است")
    os.makedirs(PROFILES_DIR, exist_ok=True)
    with _subs_lock:
        sdata = _load_subs_data()
        grp_names = {g.get("id", ""): (g.get("name") or "").strip() for g in sdata.get("groups", [])}
    added = []
    errors = []
    for entry in items_in:
        if not isinstance(entry, dict):
            continue
        uri = (entry.get("uri") or "").strip()
        custom_name = (entry.get("name") or "").strip()
        gid = (entry.get("group_id") or "").strip()
        raw_grp = grp_names.get(gid) or (entry.get("group_name") or "").strip()
        try:
            cfg = parse_input_config(uri)
            if custom_name:
                fn = safe_profile_name(custom_name)
                dest = safe_profile_path(fn)
            else:
                grp_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", unicodedata.normalize("NFKD", raw_grp)).strip("._-")[:20]
                rem = unicodedata.normalize("NFKD", cfg.get("remarks", "") or "")
                rem = re.sub(r"[^A-Za-z0-9._-]+", "_", rem).strip("._-")
                if not rem:
                    meta = extract_cfg_meta(cfg)
                    rem = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{meta.get('protocol', 'cfg')}_{meta.get('address', '')}").strip("._-")
                if grp_slug and rem and not rem.lower().startswith(grp_slug.lower() + "_"):
                    combined = f"{grp_slug}_{rem}"
                else:
                    combined = rem or grp_slug
                base = (combined[:54] if combined else f"sub_{int(time.time())}")
                cand = safe_profile_name(base)
                dest = safe_profile_path(cand)
                n = 2
                while os.path.exists(dest) and n <= 99:
                    cand = safe_profile_name(f"{base[:50]}_{n}")
                    dest = safe_profile_path(cand)
                    n += 1
                fn = cand
            orig_rem = (cfg.get("remarks") or "").strip()
            if raw_grp and orig_rem:
                if not (orig_rem.startswith(f"[{raw_grp}]") or orig_rem.lower().startswith(raw_grp.lower())):
                    cfg["remarks"] = f"[{raw_grp}] {orig_rem}"
            elif raw_grp:
                cfg["remarks"] = raw_grp
            elif not orig_rem:
                cfg["remarks"] = fn[:-5]
            with open(dest, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2, ensure_ascii=False)
            os.chmod(dest, 0o640)
            added.append(fn)
        except Exception as e:
            errors.append(f"{custom_name or uri[:32]}: {e}")
    if not added and errors:
        raise ValueError(errors[0])
    return {"added": added, "errors": errors, "groups": subs_list()}


def subs_test_uri(uri, isp="auto", with_speed=None):
    raw = (uri or "").strip()
    if not raw.lower().startswith(_SUB_SCHEMES):
        raise ValueError("فرمت لینک نامعتبر است")
    isp_key = (isp or "auto").strip()
    if isp_key not in ("auto", "all") and isp_key not in ISP_INFO:
        raise ValueError("ISP نامعتبر است")
    use_speed = (isp_key == "all") if with_speed is None else bool(with_speed)
    cfg = parse_share_uri(raw)
    meta = extract_cfg_meta(cfg)
    sub_label = "sub:" + ((meta.get("ps") or meta.get("address") or "subscription").strip()[:60])

    if isp_key == "all":
        isp_keys = list(ISP_INFO.keys())

        def _run_one(k):
            c_copy = copy.deepcopy(cfg)
            r = _run_isolated_xray_test(c_copy, meta, bind_ip=ISP_INFO[k]["bind_ip"], with_speed=use_speed, isp_name=k, tunnel_name=sub_label, test_kind="sub_test")
            r["isp"] = k
            return r

        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(isp_keys)) as ex:
            futs = {k: ex.submit(_run_one, k) for k in isp_keys}
            for k in isp_keys:
                try:
                    results[k] = futs[k].result(timeout=45)
                except Exception as exc:
                    results[k] = {
                        **_empty_ip_intel(),
                        "isp": k,
                        "tcp_ok": False,
                        "tcp_ms": None,
                        "tcp_err": "",
                        "tunnel_ok": False,
                        "tunnel_ms": None,
                        "ip": "",
                        "speed_mbps": None,
                        "error": str(exc)[:80],
                    }
        ok_keys = [k for k in isp_keys if results[k].get("tunnel_ok")]
        best_isp = None
        if ok_keys:
            best_isp = max(
                ok_keys,
                key=lambda k: (
                    float(results[k].get("speed_mbps") or 0),
                    float(results[k].get("ip_score") or 0),
                    -int(results[k].get("tunnel_ms") or 999999),
                ),
            )
        pick = results[best_isp] if best_isp else next((results[k] for k in isp_keys if results[k].get("tcp_ok")), results[isp_keys[0]])
        summary = dict(pick)
        summary["isp"] = "all"
        summary["mode"] = "all"
        summary["best_isp"] = best_isp
        summary["results"] = results
        return summary

    bind_ip = ISP_INFO[isp_key]["bind_ip"] if isp_key in ISP_INFO else None
    res = _run_isolated_xray_test(cfg, meta, bind_ip=bind_ip, with_speed=use_speed, isp_name=isp_key, tunnel_name=sub_label, test_kind="sub_test")
    res["isp"] = isp_key
    return res


def mt_night_links_status():
    nl_list = get_network_config()["mikrotik"].get("night_links") or []
    if not nl_list:
        return {
            "configured": False,
            "all_enabled": False,
            "any_enabled": False,
            "all_disabled": False,
            "interfaces": [],
        }
    ros_items = ";".join(f'"{_ros_escape(it["name"])}"' for it in nl_list)
    ros = (
        f':foreach i in={{{ros_items}}} do={{ '
        ':local id [/interface find name=$i]; '
        ':if ([:len $id] > 0) do={ '
        ':put ($i . "|" . [/interface get $id disabled] . "|" . [/interface get $id running]); '
        '} }'
    )
    raw = mt_ssh(ros, timeout=10)
    labels = {it["name"]: it["label"] for it in nl_list}
    by_name = {}
    for ln in raw.splitlines():
        parts = ln.strip().split("|")
        if len(parts) == 3:
            nm, dis, run = parts[0].strip(), parts[1].strip().lower(), parts[2].strip().lower()
            by_name[nm] = {
                "name": nm,
                "label": labels.get(nm, nm),
                "enabled": dis != "true",
                "running": run == "true",
            }
    items = [by_name[it["name"]] for it in nl_list if it["name"] in by_name]
    return {
        "configured": True,
        "all_enabled": bool(items) and all(x["enabled"] for x in items),
        "any_enabled": any(x["enabled"] for x in items),
        "all_disabled": bool(items) and all(not x["enabled"] for x in items),
        "interfaces": items,
    }


def mt_night_links_set(enabled, target="all"):
    nl_list = get_network_config()["mikrotik"].get("night_links") or []
    if not nl_list:
        raise ValueError("هیچ اینترفیسی برای زمان‌بندی شبانه در تنظیمات شبکه تعریف نشده است")
    allowed_names = {it["name"] for it in nl_list}
    if target != "all" and target not in allowed_names:
        raise ValueError("نام اینترفیس نامعتبر است")
    targets = [it["name"] for it in nl_list] if target == "all" else [target]
    action = "enable" if enabled else "disable"
    cmds = [f'/interface {action} [find name="{_ros_escape(nm)}"]; ' for nm in targets]
    mt_ssh("".join(cmds), timeout=12)
    time.sleep(0.9 if enabled else 0.3)
    return mt_night_links_status()


# ---------------- Zero-Overhead Traffic Statistics & Live Rate Engine ----------------

_stats_lock = threading.Lock()
_stats_db_lock = threading.Lock()
_stats_wake = threading.Event()
_last_stats_ui_seen = 0.0
_prev_mem_counters = {}  # key -> (last_val, ts)
_pending_dev_deltas = {}  # (hour_ts, dev_name) -> [tx, rx]
_pending_prof_deltas = {}  # (hour_ts, prof_name) -> [tx, rx]
_pending_isp_deltas = {}  # (hour_ts, isp_name) -> [tx, rx]
_pending_dev_isp_deltas = {}  # (hour_ts, (dev_name, isp_name)) -> [tx, rx]
_pending_dev_prof_deltas = {}  # (hour_ts, (dev_name, prof_name)) -> [tx, rx]
_pending_test_deltas = {}  # (hour_ts, isp_name, tunnel_name, test_kind) -> [tx, rx, count]
_pending_site_hourly = {}  # (hour_ts, dev_name, site_host, remote_ip) -> [tx, rx, flows]
_pending_site_minute = {}  # (min_ts, dev_name, site_host, remote_ip) -> [tx, rx, flows]
_pending_counter_vals = {}  # key -> last_val
_last_db_flush = 0.0
_last_site_prune = 0.0
_dev_ip_name_map = {}  # client_ip -> dev_name
_flow_domain_map = {}  # (client_ip, remote_ip) -> (host, ts)
_conn_domain_map = {}  # (client_ip, client_port, remote_ip, proto) -> (host, ts)
_ip_domain_map = {}    # remote_ip -> (host, ts)
_rdns_cache = {}       # remote_ip -> (label_or_empty, ts)
_rdns_inflight = set()
_rdns_rate_state = {"win_start": 0.0, "count": 0}
_rdns_executor = concurrent.futures.ThreadPoolExecutor(max_workers=2)
_site_live_buckets = {}  # (dev_name, site_host) -> {sec: [tx, rx]}
_live_dev_isp_flat = {}   # (dev_name, isp_name) -> rates
_live_dev_prof_flat = {}  # (dev_name, prof_name) -> rates
_netflow_runtime = {"active": False, "packets": 0, "records": 0, "last_rx_at": 0.0, "sniffer_active": False, "tzsp_active": False, "tzsp_packets": 0}
_live_stats = {
    "devices": {},   # dev_name -> {"tx_bps": f, "rx_bps": f, "total_bps": f}
    "profiles": {},  # prof_name -> {"tx_bps": f, "rx_bps": f, "total_bps": f}
    "isps": {},      # isp_name -> {"tx_bps": f, "rx_bps": f, "total_bps": f}
    "device_isps": {},      # dev_name -> {isp_name: rates}
    "device_profiles": {},  # dev_name -> {prof_name: rates}
    "total_bps": 0.0,
    "sampled_at": 0.0,
}


def _stats_db_connect():
    os.makedirs(os.path.dirname(STATS_DB_FILE), exist_ok=True)
    conn = sqlite3.connect(STATS_DB_FILE, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _ensure_stats_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS device_hourly (
            hour_ts INTEGER NOT NULL,
            dev_name TEXT NOT NULL,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, dev_name)
        );
        CREATE TABLE IF NOT EXISTS profile_hourly (
            hour_ts INTEGER NOT NULL,
            profile_name TEXT NOT NULL,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, profile_name)
        );
        CREATE TABLE IF NOT EXISTS isp_hourly (
            hour_ts INTEGER NOT NULL,
            isp_name TEXT NOT NULL,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, isp_name)
        );
        CREATE TABLE IF NOT EXISTS test_usage_hourly (
            hour_ts INTEGER NOT NULL,
            isp_name TEXT NOT NULL,
            tunnel_name TEXT NOT NULL,
            test_kind TEXT NOT NULL DEFAULT 'general',
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            test_count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, isp_name, tunnel_name, test_kind)
        );
        CREATE TABLE IF NOT EXISTS counter_state (
            key TEXT PRIMARY KEY,
            last_val INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS site_usage_hourly (
            hour_ts INTEGER NOT NULL,
            dev_name TEXT NOT NULL,
            site_host TEXT NOT NULL,
            remote_ip TEXT NOT NULL DEFAULT '',
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            flows INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, dev_name, site_host, remote_ip)
        );
        CREATE INDEX IF NOT EXISTS idx_site_usage_hr_dev
            ON site_usage_hourly(dev_name, hour_ts);
        CREATE TABLE IF NOT EXISTS site_usage_minute (
            min_ts INTEGER NOT NULL,
            dev_name TEXT NOT NULL,
            site_host TEXT NOT NULL,
            remote_ip TEXT NOT NULL DEFAULT '',
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            flows INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (min_ts, dev_name, site_host, remote_ip)
        );
        CREATE INDEX IF NOT EXISTS idx_site_usage_min_dev
            ON site_usage_minute(dev_name, min_ts);
        CREATE TABLE IF NOT EXISTS dev_isp_hourly (
            hour_ts INTEGER NOT NULL,
            dev_name TEXT NOT NULL,
            isp_name TEXT NOT NULL,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, dev_name, isp_name)
        );
        CREATE TABLE IF NOT EXISTS dev_profile_hourly (
            hour_ts INTEGER NOT NULL,
            dev_name TEXT NOT NULL,
            profile_name TEXT NOT NULL,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, dev_name, profile_name)
        );
        CREATE TABLE IF NOT EXISTS ip_intel_cache (
            ip TEXT PRIMARY KEY,
            company TEXT NOT NULL DEFAULT '',
            asn TEXT NOT NULL DEFAULT '',
            country TEXT NOT NULL DEFAULT '',
            rdns TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL
        );
        """
    )


def _stats_db_init():
    with _stats_db_lock:
        conn = _stats_db_connect()
        try:
            _ensure_stats_schema(conn)
            for k, val in conn.execute("SELECT key, last_val FROM counter_state"):
                _prev_mem_counters[k] = (int(val), 0.0)
            conn.commit()
        finally:
            conn.close()


def _resolve_isp_by_bind_ip(bind_ip):
    if not bind_ip:
        return None
    for k, info in ISP_INFO.items():
        if info.get("bind_ip") == bind_ip:
            return k
    return None


def _query_test_usage_bucket(conn, cutoff_ts=0):
    where = "WHERE hour_ts >= ?" if cutoff_ts else ""
    params = (int(cutoff_ts),) if cutoff_ts else ()
    by_isp = {}
    for isp, rx, tx, cnt in conn.execute(
        f"SELECT isp_name, COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0), COALESCE(SUM(test_count),0) "
        f"FROM test_usage_hourly {where} GROUP BY isp_name ORDER BY (SUM(rx_bytes)+SUM(tx_bytes)) DESC",
        params,
    ):
        tot = int(rx) + int(tx)
        by_isp[isp] = {"rx_bytes": int(rx), "tx_bytes": int(tx), "total_bytes": tot, "total_mb": round(tot / 1048576.0, 2), "tests": int(cnt)}
    by_tunnel = {}
    for tun, rx, tx, cnt in conn.execute(
        f"SELECT tunnel_name, COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0), COALESCE(SUM(test_count),0) "
        f"FROM test_usage_hourly {where} GROUP BY tunnel_name ORDER BY (SUM(rx_bytes)+SUM(tx_bytes)) DESC",
        params,
    ):
        tot = int(rx) + int(tx)
        by_tunnel[tun] = {"rx_bytes": int(rx), "tx_bytes": int(tx), "total_bytes": tot, "total_mb": round(tot / 1048576.0, 2), "tests": int(cnt)}
    by_isp_tunnel = []
    for isp, tun, rx, tx, cnt in conn.execute(
        f"SELECT isp_name, tunnel_name, COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0), COALESCE(SUM(test_count),0) "
        f"FROM test_usage_hourly {where} GROUP BY isp_name, tunnel_name ORDER BY (SUM(rx_bytes)+SUM(tx_bytes)) DESC",
        params,
    ):
        tot = int(rx) + int(tx)
        by_isp_tunnel.append({"isp": isp, "tunnel": tun, "rx_bytes": int(rx), "tx_bytes": int(tx), "total_bytes": tot, "total_mb": round(tot / 1048576.0, 2), "tests": int(cnt)})
    total_rx = sum(v["rx_bytes"] for v in by_isp.values())
    total_tx = sum(v["tx_bytes"] for v in by_isp.values())
    total_b = total_rx + total_tx
    return {
        "total_rx_bytes": total_rx,
        "total_tx_bytes": total_tx,
        "total_bytes": total_b,
        "total_mb": round(total_b / 1048576.0, 2),
        "tests": sum(v["tests"] for v in by_isp.values()),
        "by_isp": by_isp,
        "by_tunnel": by_tunnel,
        "by_isp_and_tunnel": by_isp_tunnel,
    }


def _write_test_usage_snapshot_locked(conn):
    now_dt = datetime.now()
    c24 = int((now_dt - timedelta(hours=24)).replace(minute=0, second=0, microsecond=0).timestamp())
    c7d = int((now_dt - timedelta(days=7)).replace(minute=0, second=0, microsecond=0).timestamp())
    snap = {
        "updated_at": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "last_24h": _query_test_usage_bucket(conn, c24),
        "last_7d": _query_test_usage_bucket(conn, c7d),
        "all_time": _query_test_usage_bucket(conn, 0),
    }
    snap_dir = os.path.dirname(STATS_DB_FILE) or "."
    snap_path = os.path.join(snap_dir, "test-usage.json")
    fd, tmp_p = tempfile.mkstemp(prefix=".test_usage_", suffix=".json", dir=snap_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(snap, f, indent=2, ensure_ascii=False)
        os.chmod(tmp_p, 0o640)
        os.replace(tmp_p, snap_path)
    finally:
        if os.path.exists(tmp_p):
            try:
                os.remove(tmp_p)
            except Exception:
                pass


def get_test_usage_report(hours=24):
    """Query test-only consumption grouped by ISP and tunnel from stats.db (no UI exposure)."""
    cutoff = int((datetime.now() - timedelta(hours=int(hours))).replace(minute=0, second=0, microsecond=0).timestamp()) if hours else 0
    with _stats_db_lock:
        conn = _stats_db_connect()
        try:
            _ensure_stats_schema(conn)
            return _query_test_usage_bucket(conn, cutoff)
        finally:
            conn.close()


def _record_isp_probe_traffic(isp_name, rx_bytes, tx_bytes=0, tunnel_name="", test_kind="general", count=1):
    """Record speed/connectivity probe traffic into stats.db (isp_hourly + test_usage_hourly) & test-usage.json."""
    eff_isp = (str(isp_name or "auto").strip() or "auto")
    rx_val = max(0, int(rx_bytes or 0))
    tx_val = max(0, int(tx_bytes or 0))
    cnt_val = max(0, int(count or 0))
    t_label = (str(tunnel_name or "").strip() or "(unknown)")[:80]
    k_label = (str(test_kind or "general").strip() or "general")[:32]
    if rx_val <= 0 and tx_val <= 0 and cnt_val <= 0:
        return
    now_dt = datetime.now()
    hour_ts = int(now_dt.replace(minute=0, second=0, microsecond=0).timestamp())
    try:
        with _stats_lock:
            if eff_isp in ISP_INFO and (rx_val > 0 or tx_val > 0):
                cur = _pending_isp_deltas.setdefault((hour_ts, eff_isp), [0, 0])
                cur[0] += tx_val
                cur[1] += rx_val
            tcur = _pending_test_deltas.setdefault((hour_ts, eff_isp, t_label, k_label), [0, 0, 0])
            tcur[0] += tx_val
            tcur[1] += rx_val
            tcur[2] += cnt_val
            _stats_flush_pending_locked()
    except Exception:
        pass


def _stats_flush_pending_locked():
    global _last_db_flush, _last_site_prune
    if not _pending_dev_deltas and not _pending_prof_deltas and not _pending_isp_deltas and not _pending_dev_isp_deltas and not _pending_dev_prof_deltas and not _pending_test_deltas and not _pending_site_hourly and not _pending_site_minute and not _pending_counter_vals:
        return
    test_dirty = bool(_pending_test_deltas)
    now_s = time.time()
    with _stats_db_lock:
        conn = _stats_db_connect()
        try:
            _ensure_stats_schema(conn)
            if _pending_dev_deltas:
                conn.executemany(
                    "INSERT INTO device_hourly(hour_ts, dev_name, tx_bytes, rx_bytes) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, dev_name) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
                    [(hts, nm, tx, rx) for (hts, nm), (tx, rx) in _pending_dev_deltas.items()],
                )
                _pending_dev_deltas.clear()
            if _pending_prof_deltas:
                conn.executemany(
                    "INSERT INTO profile_hourly(hour_ts, profile_name, tx_bytes, rx_bytes) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, profile_name) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
                    [(hts, nm, tx, rx) for (hts, nm), (tx, rx) in _pending_prof_deltas.items()],
                )
                _pending_prof_deltas.clear()
            if _pending_isp_deltas:
                conn.executemany(
                    "INSERT INTO isp_hourly(hour_ts, isp_name, tx_bytes, rx_bytes) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, isp_name) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
                    [(hts, nm, tx, rx) for (hts, nm), (tx, rx) in _pending_isp_deltas.items()],
                )
                _pending_isp_deltas.clear()
            if _pending_dev_isp_deltas:
                conn.executemany(
                    "INSERT INTO dev_isp_hourly(hour_ts, dev_name, isp_name, tx_bytes, rx_bytes) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, dev_name, isp_name) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
                    [(hts, pair[0], pair[1], tx, rx) for (hts, pair), (tx, rx) in _pending_dev_isp_deltas.items()],
                )
                _pending_dev_isp_deltas.clear()
            if _pending_dev_prof_deltas:
                conn.executemany(
                    "INSERT INTO dev_profile_hourly(hour_ts, dev_name, profile_name, tx_bytes, rx_bytes) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, dev_name, profile_name) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
                    [(hts, pair[0], pair[1], tx, rx) for (hts, pair), (tx, rx) in _pending_dev_prof_deltas.items()],
                )
                _pending_dev_prof_deltas.clear()
            if _pending_test_deltas:
                conn.executemany(
                    "INSERT INTO test_usage_hourly(hour_ts, isp_name, tunnel_name, test_kind, tx_bytes, rx_bytes, test_count) VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, isp_name, tunnel_name, test_kind) DO UPDATE SET "
                    "tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes, test_count = test_count + excluded.test_count",
                    [(hts, isp, tun, kind, tx, rx, cnt) for (hts, isp, tun, kind), (tx, rx, cnt) in _pending_test_deltas.items()],
                )
                _pending_test_deltas.clear()
            if _pending_site_hourly:
                conn.executemany(
                    "INSERT INTO site_usage_hourly(hour_ts, dev_name, site_host, remote_ip, tx_bytes, rx_bytes, flows) VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour_ts, dev_name, site_host, remote_ip) DO UPDATE SET "
                    "tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes, flows = flows + excluded.flows",
                    [(hts, dn, sh, rip, v[0], v[1], v[2]) for (hts, dn, sh, rip), v in _pending_site_hourly.items()],
                )
                _pending_site_hourly.clear()
            if _pending_site_minute:
                conn.executemany(
                    "INSERT INTO site_usage_minute(min_ts, dev_name, site_host, remote_ip, tx_bytes, rx_bytes, flows) VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(min_ts, dev_name, site_host, remote_ip) DO UPDATE SET "
                    "tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes, flows = flows + excluded.flows",
                    [(mts, dn, sh, rip, v[0], v[1], v[2]) for (mts, dn, sh, rip), v in _pending_site_minute.items()],
                )
                _pending_site_minute.clear()
            if _pending_counter_vals:
                conn.executemany(
                    "INSERT INTO counter_state(key, last_val) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET last_val = excluded.last_val",
                    list(_pending_counter_vals.items()),
                )
                _pending_counter_vals.clear()
            if (now_s - _last_site_prune) >= 600.0:
                conn.execute("DELETE FROM site_usage_minute WHERE min_ts < ?", (int(now_s) - 48 * 3600,))
                conn.execute("DELETE FROM site_usage_hourly WHERE hour_ts < ?", (int(now_s) - 90 * 86400,))
                _last_site_prune = now_s
            conn.commit()
            if test_dirty:
                _write_test_usage_snapshot_locked(conn)
            _last_db_flush = time.time()
        finally:
            conn.close()


def _gw_server_range_expr(cfg=None):
    c = cfg or get_network_config()
    gw_ip = (c.get("gateway") or {}).get("lan_ip", "").strip()
    ips = [gw_ip] if gw_ip else []
    for it in c.get("isps") or []:
        bip = (it.get("bind_ip") or "").strip()
        if bip:
            ips.append(bip)
    try:
        objs = sorted({ipaddress.IPv4Address(x) for x in ips})
    except Exception:
        return gw_ip or "192.168.3.150"
    if not objs:
        return "192.168.3.150"
    if len(objs) > 1 and (int(objs[-1]) - int(objs[0])) == len(objs) - 1:
        return f"{objs[0]}-{objs[-1]}"
    return str(objs[0])


def _mt_ensure_traffic_flow(cfg=None):
    """Ensure MikroTik exports NetFlow v5 + lightweight rate-limited TZSP headers (Direct/DNS/QUIC) to Ubuntu."""
    if os.environ.get("PIVOTUNNEL_SKIP_NETFLOW_SETUP"):
        return
    c = cfg or get_network_config()
    gw_ip = (c.get("gateway") or {}).get("lan_ip", "").strip()
    if not gw_ip:
        return
    lan_excl = _lan_exclude_cidr(c)
    srv_excl = _gw_server_range_expr(c)
    raw = mt_ssh(
        ':put "===TF==="; /ip traffic-flow print without-paging; '
        ':put "===TFT==="; /ip traffic-flow target print terse without-paging; '
        ':put "===TZSP==="; /ip firewall mangle print terse without-paging where chain=forward and comment~"^PivoTZSP:"',
        timeout=10,
    )
    sec = None
    tf_enabled = False
    matching_targets = 0
    matching_active_v5 = 0
    existing_tzsp = set()
    for ln in raw.splitlines():
        s = ln.strip()
        if s == "===TF===":
            sec = "TF"
            continue
        if s == "===TFT===":
            sec = "TFT"
            continue
        if s == "===TZSP===":
            sec = "TZSP"
            continue
        if sec == "TF" and "enabled:" in s and "yes" in s:
            tf_enabled = True
        elif sec == "TFT" and s:
            m_dst = re.search(r'(?:^|\s)dst-address=([^\s]+)', s)
            if m_dst:
                dst_raw = m_dst.group(1)
                dst_ip = dst_raw.rsplit(":", 1)[0] if ":" in dst_raw else dst_raw
                m_port = re.search(r'(?:^|\s)port=(\d+)', s)
                tgt_port = int(m_port.group(1)) if m_port else (int(dst_raw.rsplit(":", 1)[1]) if ":" in dst_raw and dst_raw.rsplit(":", 1)[1].isdigit() else 0)
                if dst_ip == gw_ip and tgt_port == NETFLOW_PORT:
                    matching_targets += 1
                    m_flags = re.match(r'^\s*\d+\s+([A-Z]+)\s+\S+=', s)
                    is_disabled = bool((m_flags and "X" in m_flags.group(1)) or "disabled=yes" in s)
                    m_ver = re.search(r'(?:^|\s)version=(\d+)', s)
                    tgt_ver = int(m_ver.group(1)) if m_ver else 5
                    if not is_disabled and tgt_ver == 5:
                        matching_active_v5 += 1
        elif sec == "TZSP":
            kv = _parse_kv_line(s)
            cmt = kv.get("comment", "").strip('"')
            if cmt.startswith("PivoTZSP:") and gw_ip in s:
                existing_tzsp.add(cmt)

    cmds = []
    if not tf_enabled:
        cmds.append("/ip traffic-flow set enabled=yes interfaces=all active-flow-timeout=1m inactive-flow-timeout=15s; ")
    if not (matching_targets == 1 and matching_active_v5 == 1):
        if matching_targets > 0:
            cmds.append(f'/ip traffic-flow target remove [find dst-address="{gw_ip}" port={NETFLOW_PORT}]; ')
        cmds.append(f'/ip traffic-flow target add dst-address={gw_ip} port={NETFLOW_PORT} version=5; ')

    desired_tzsp = [
        ("PivoTZSP:DNS", f'chain=forward protocol=udp src-port=53 dst-address={lan_excl} limit=80,120 action=sniff-tzsp sniff-target={gw_ip} sniff-target-port={TZSP_PORT} passthrough=yes comment="PivoTZSP:DNS"'),
        ("PivoTZSP:TCP", f'chain=forward protocol=tcp dst-port=80,443 connection-bytes=0-2500 tcp-flags=psh src-address=!{srv_excl} dst-address=!{lan_excl} limit=80,120 action=sniff-tzsp sniff-target={gw_ip} sniff-target-port={TZSP_PORT} passthrough=yes comment="PivoTZSP:TCP"'),
        ("PivoTZSP:QUIC", f'chain=forward protocol=udp dst-port=443 connection-bytes=0-1800 src-address=!{srv_excl} dst-address=!{lan_excl} limit=80,120 action=sniff-tzsp sniff-target={gw_ip} sniff-target-port={TZSP_PORT} passthrough=yes comment="PivoTZSP:QUIC"'),
    ]
    for cmt, rule_body in desired_tzsp:
        if cmt not in existing_tzsp:
            cmds.append(f'/ip firewall mangle remove [find chain=forward comment="{cmt}"]; ')
            cmds.append(f'/ip firewall mangle add {rule_body}; ')
    if cmds:
        mt_ssh("".join(cmds), timeout=10)


def mt_ensure_rx_counters():
    """Ensure every individual device IP on MikroTik has a lightweight postrouting passthrough RX counter and NetFlow export."""
    raw = mt_ssh(
        ':put "===TX==="; /ip firewall mangle print terse without-paging where chain=prerouting; '
        ':put "===RX==="; /ip firewall mangle print terse without-paging where chain=postrouting',
        timeout=12,
    )
    sec = None
    hosts = {}
    existing_rx = {}
    for ln in raw.splitlines():
        s = ln.strip()
        if s == "===TX===":
            sec = "TX"
            continue
        if s == "===RX===":
            sec = "RX"
            continue
        if not s:
            continue
        kv = _parse_kv_line(s)
        if sec == "TX":
            mark = kv.get("new-routing-mark", "")
            src = kv.get("src-address", "")
            if mark in MARK_TO_MODE_ISP and src and "/" not in src and src not in RESERVED_DEVICE_IPS:
                hosts[src] = sanitize_comment(kv.get("comment", ""), src)
        elif sec == "RX":
            dst = kv.get("dst-address", "")
            cmt = kv.get("comment", "")
            if dst and cmt.startswith("RX:"):
                existing_rx[dst] = cmt[3:]

    ros = [":local rxids; "]
    lan_excl = _lan_exclude_cidr()
    changed = False
    for ip, name in hosts.items():
        if ip not in existing_rx:
            ros.append(
                f'/ip firewall mangle add chain=postrouting dst-address="{ip}" src-address=!{lan_excl} '
                f'action=passthrough comment="RX:{name}"; '
            )
            changed = True
        elif existing_rx[ip] != name:
            ros.append(
                f':set rxids [/ip firewall mangle find chain=postrouting dst-address="{ip}" comment~"^RX:"]; '
                f':if ([:len $rxids] > 0) do={{ /ip firewall mangle set $rxids comment="RX:{name}"; }}; '
            )
            changed = True
    for ip in list(existing_rx.keys()):
        if ip not in hosts:
            ros.append(f'/ip firewall mangle remove [find chain=postrouting dst-address="{ip}" comment~"^RX:"]; ')
            changed = True
    if changed:
        mt_ssh("".join(ros), timeout=12)
    if hosts:
        with _stats_lock:
            _dev_ip_name_map.update(hosts)
    try:
        _mt_ensure_traffic_flow()
    except Exception:
        pass


_last_dev_isp_map = {}
_last_dev_prof_map = {}


def _pack_nested_rates(flat_rates):
    out = {}
    for pair, rt in (flat_rates or {}).items():
        if isinstance(pair, tuple) and len(pair) == 2:
            out.setdefault(pair[0], {})[pair[1]] = rt
    return out


def _sample_mikrotik_counters():
    mark_re = _ros_mark_regex()
    ros = (
        f':foreach id in=[/ip firewall mangle find where new-routing-mark~"{mark_re}" or comment~"^RX:"] do={{ '
        ':local c [/ip firewall mangle get $id chain]; '
        ':if ($c = "prerouting") do={ '
        ':put ("TX|" . [/ip firewall mangle get $id src-address] . "|" . [/ip firewall mangle get $id bytes] . "|" . [/ip firewall mangle get $id new-routing-mark] . "|" . [/ip firewall mangle get $id disabled] . "|" . [/ip firewall mangle get $id comment]); '
        '} else={ :if ($c = "postrouting") do={ '
        ':put ("RX|" . [/ip firewall mangle get $id dst-address] . "|" . [/ip firewall mangle get $id bytes] . "|" . [/ip firewall mangle get $id comment]); '
        '} } }'
    )
    raw = mt_ssh(ros, timeout=8)
    with _dev_routes_lock:
        dev_routes = load_device_routes()
    act_prof = get_active_profile()
    act_base = act_prof[:-5] if act_prof.endswith(".json") else (act_prof or "default")
    dev_samples = []
    isp_samples = []
    dev_isp_samples = []
    dev_prof_samples = []
    active_dev_isps = {}
    active_dev_profs = {}
    rx_rows = []
    for ln in raw.splitlines():
        s = ln.strip()
        if s.startswith("TX|"):
            parts = s.split("|", 5)
            if len(parts) != 6:
                continue
            addr, b_str, mark, dis_flag, cmt = parts[1].strip(), parts[2].strip(), parts[3].strip(), parts[4].strip().lower(), parts[5].strip()
            if not addr or "/" in addr or addr in RESERVED_DEVICE_IPS:
                continue
            try:
                bval = int(b_str)
            except Exception:
                continue
            name = cmt or addr
            _dev_ip_name_map[addr] = name
            dev_samples.append((f"mt:tx:{addr}", "tx", name, bval))
            mode_isp = MARK_TO_MODE_ISP.get(mark)
            if mode_isp and dis_flag != "true":
                mode_val, raw_isp = mode_isp
                default_isp_k = next(iter(ISP_INFO.keys()), "auto")
                isp_k = default_isp_k if raw_isp == "auto" else raw_isp
                if isp_k in ISP_INFO:
                    if _last_dev_isp_map.get(addr) != isp_k:
                        _prev_mem_counters.pop(f"isp:devtx:{addr}:{isp_k}", None)
                        _prev_mem_counters.pop(f"isp:devrx:{addr}:{isp_k}", None)
                        _prev_mem_counters.pop(f"disptx:{addr}:{isp_k}", None)
                        _prev_mem_counters.pop(f"disprx:{addr}:{isp_k}", None)
                        _last_dev_isp_map[addr] = isp_k
                    active_dev_isps[addr] = isp_k
                    isp_samples.append((f"isp:devtx:{addr}:{isp_k}", "tx", isp_k, bval))
                    dev_isp_samples.append((f"disptx:{addr}:{isp_k}", "tx", (name, isp_k), bval))
                if mode_val == "vpn":
                    dr = dev_routes.get(addr, {})
                    raw_prof = (dr.get("profile") or "default").strip() if isinstance(dr, dict) else "default"
                    prof_k = act_base if raw_prof == "default" else (raw_prof[:-5] if raw_prof.endswith(".json") else raw_prof)
                    if _last_dev_prof_map.get(addr) != prof_k:
                        _prev_mem_counters.pop(f"dproftx:{addr}:{prof_k}", None)
                        _prev_mem_counters.pop(f"dprofrx:{addr}:{prof_k}", None)
                        _last_dev_prof_map[addr] = prof_k
                    active_dev_profs[addr] = prof_k
                    dev_prof_samples.append((f"dproftx:{addr}:{prof_k}", "tx", (name, prof_k), bval))
        elif s.startswith("RX|"):
            parts = s.split("|", 3)
            if len(parts) != 4:
                continue
            addr, b_str, cmt = parts[1].strip(), parts[2].strip(), parts[3].strip()
            if not addr or "/" in addr or addr in RESERVED_DEVICE_IPS:
                continue
            try:
                bval = int(b_str)
            except Exception:
                continue
            name = cmt[3:].strip() if cmt.startswith("RX:") else (cmt or addr)
            _dev_ip_name_map[addr] = name
            dev_samples.append((f"mt:rx:{addr}", "rx", name, bval))
            rx_rows.append((addr, name, bval))
    for addr, name, bval in rx_rows:
        isp_k = active_dev_isps.get(addr)
        if isp_k:
            isp_samples.append((f"isp:devrx:{addr}:{isp_k}", "rx", isp_k, bval))
            dev_isp_samples.append((f"disprx:{addr}:{isp_k}", "rx", (name, isp_k), bval))
        prof_k = active_dev_profs.get(addr)
        if prof_k:
            dev_prof_samples.append((f"dprofrx:{addr}:{prof_k}", "rx", (name, prof_k), bval))
    return dev_samples, isp_samples, dev_isp_samples, dev_prof_samples


def _sample_xray_counters():
    res = subprocess.run(
        ["/usr/local/bin/xray", "api", "statsquery", f"--server=127.0.0.1:{XRAY_API_PORT}", "-pattern", "outbound>>>"],
        capture_output=True,
        text=True,
        timeout=4,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []
    data = json.loads(res.stdout)
    stat_list = data.get("stat") or []
    safe_map = {}
    if os.path.isdir(PROFILES_DIR):
        for fn in os.listdir(PROFILES_DIR):
            if fn.endswith(".json"):
                base = fn[:-5]
                safe_map[re.sub(r"[^A-Za-z0-9_-]", "_", base)] = base
    act = get_active_profile()
    act_base = act[:-5] if act.endswith(".json") else (act or "default")

    samples = []
    for item in stat_list:
        nm = item.get("name", "")
        val = int(item.get("value", 0) or 0)
        parts = nm.split(">>>")
        if len(parts) != 4 or parts[0] != "outbound" or parts[2] != "traffic":
            continue
        tag = parts[1]
        kind = parts[3]  # uplink / downlink
        if kind not in ("uplink", "downlink"):
            continue
        direction = "tx" if kind == "uplink" else "rx"
        if tag == "proxy" or tag.startswith("proxy-"):
            prof = act_base
        elif tag.startswith("dev_") and "__" in tag:
            safe_p = tag[4:].rsplit("__", 1)[0]
            prof = safe_map.get(safe_p, safe_p)
        else:
            continue
        samples.append((f"xr:{tag}:{direction}", direction, prof, val))
    return samples


def _update_counter_deltas(samples, target_pending, prev_rates, now, hour_ts):
    agg_tx = {}
    agg_rx = {}
    inst_tx = {}
    inst_rx = {}
    for key, direction, label, val in samples:
        prev = _prev_mem_counters.get(key)
        if prev is None:
            delta = 0
            bps = 0.0
        else:
            prev_val, prev_t = prev
            delta = (val - prev_val) if val >= prev_val else val
            dt = now - prev_t
            if prev_t > 0 and 0.4 <= dt <= 20.0:
                bps = delta / dt
            else:
                bps = 0.0
        _prev_mem_counters[key] = (val, now)
        _pending_counter_vals[key] = val
        if delta > 0:
            if direction == "tx":
                agg_tx[label] = agg_tx.get(label, 0) + delta
            else:
                agg_rx[label] = agg_rx.get(label, 0) + delta
        if direction == "tx":
            inst_tx[label] = inst_tx.get(label, 0.0) + bps
        else:
            inst_rx[label] = inst_rx.get(label, 0.0) + bps

    for label in set(agg_tx.keys()) | set(agg_rx.keys()):
        tx_d = agg_tx.get(label, 0)
        rx_d = agg_rx.get(label, 0)
        if tx_d or rx_d:
            cur = target_pending.setdefault((hour_ts, label), [0, 0])
            cur[0] += tx_d
            cur[1] += rx_d

    new_rates = {}
    all_labels = set(inst_tx.keys()) | set(inst_rx.keys()) | set(prev_rates.keys())
    for label in all_labels:
        itx = inst_tx.get(label, 0.0)
        irx = inst_rx.get(label, 0.0)
        pr = prev_rates.get(label, {})
        if itx > 0 or irx > 0:
            stx = 0.65 * itx + 0.35 * pr.get("tx_bps", 0.0) if pr.get("tx_bps", 0.0) > 0 else itx
            srx = 0.65 * irx + 0.35 * pr.get("rx_bps", 0.0) if pr.get("rx_bps", 0.0) > 0 else irx
        else:
            stx = 0.3 * pr.get("tx_bps", 0.0)
            srx = 0.3 * pr.get("rx_bps", 0.0)
            if stx < 64:
                stx = 0.0
            if srx < 64:
                srx = 0.0
        if label in inst_tx or label in inst_rx or stx > 0 or srx > 0:
            new_rates[label] = {
                "tx_bps": round(stx, 1),
                "rx_bps": round(srx, 1),
                "total_bps": round(stx + srx, 1),
            }
    return new_rates


def _stats_sample_once(ui_active=False):
    global _live_dev_isp_flat, _live_dev_prof_flat
    now = time.time()
    now_dt = datetime.fromtimestamp(now)
    hour_ts = int(now_dt.replace(minute=0, second=0, microsecond=0).timestamp())

    mt_samples = []
    isp_samples = []
    dev_isp_samples = []
    dev_prof_samples = []
    xr_samples = []
    try:
        mt_samples, isp_samples, dev_isp_samples, dev_prof_samples = _sample_mikrotik_counters()
    except Exception:
        pass
    try:
        xr_samples = _sample_xray_counters()
    except Exception:
        pass

    with _stats_lock:
        dev_rates = _update_counter_deltas(mt_samples, _pending_dev_deltas, _live_stats["devices"], now, hour_ts) if mt_samples else dict(_live_stats["devices"])
        prof_rates = _update_counter_deltas(xr_samples, _pending_prof_deltas, _live_stats["profiles"], now, hour_ts) if xr_samples else dict(_live_stats["profiles"])
        isp_rates = _update_counter_deltas(isp_samples, _pending_isp_deltas, _live_stats["isps"], now, hour_ts) if isp_samples else dict(_live_stats["isps"])
        if dev_isp_samples:
            _live_dev_isp_flat = _update_counter_deltas(dev_isp_samples, _pending_dev_isp_deltas, _live_dev_isp_flat, now, hour_ts)
            _live_stats["device_isps"] = _pack_nested_rates(_live_dev_isp_flat)
        if dev_prof_samples:
            _live_dev_prof_flat = _update_counter_deltas(dev_prof_samples, _pending_dev_prof_deltas, _live_dev_prof_flat, now, hour_ts)
            _live_stats["device_profiles"] = _pack_nested_rates(_live_dev_prof_flat)
        _live_stats["devices"] = dev_rates
        _live_stats["profiles"] = prof_rates
        _live_stats["isps"] = isp_rates
        _live_stats["total_bps"] = round(sum(v["total_bps"] for v in dev_rates.values()), 1)
        _live_stats["sampled_at"] = now
        if not ui_active or (now - _last_db_flush) >= 15.0:
            try:
                _stats_flush_pending_locked()
            except Exception:
                pass


def _stats_collector_loop():
    _stats_db_init()
    try:
        with _stats_lock:
            for dr_ip, dr_obj in (load_device_routes() or {}).items():
                if isinstance(dr_obj, dict) and dr_obj.get("comment"):
                    nm = str(dr_obj["comment"]).strip()
                    for cand_ip in ([dr_ip] + list(dr_obj.get("ips") or [])):
                        c_s = str(cand_ip or "").strip()
                        if c_s and "/" not in c_s:
                            _dev_ip_name_map.setdefault(c_s, nm)
    except Exception:
        pass
    try:
        mt_ensure_rx_counters()
    except Exception:
        pass
    rx_sync_ts = time.time()
    while True:
        ui_active = (time.time() - _last_stats_ui_seen) < 20.0
        _stats_sample_once(ui_active=ui_active)
        if (time.time() - rx_sync_ts) > 300.0:
            try:
                mt_ensure_rx_counters()
            except Exception:
                pass
            rx_sync_ts = time.time()
        wait_sec = 2.5 if ((time.time() - _last_stats_ui_seen) < 20.0) else 30.0
        _stats_wake.wait(timeout=wait_sec)
        _stats_wake.clear()


def get_stats_live():
    global _last_stats_ui_seen
    now = time.time()
    was_idle = (now - _last_stats_ui_seen) >= 20.0
    _last_stats_ui_seen = now
    if was_idle or (now - _live_stats.get("sampled_at", 0.0)) > 6.0:
        _stats_wake.set()
    with _stats_lock:
        return {
            "devices": dict(_live_stats["devices"]),
            "profiles": dict(_live_stats["profiles"]),
            "isps": dict(_live_stats["isps"]),
            "device_isps": {k: dict(v) for k, v in _live_stats["device_isps"].items()},
            "device_profiles": {k: dict(v) for k, v in _live_stats["device_profiles"].items()},
            "total_bps": _live_stats["total_bps"],
            "sampled_at": _live_stats["sampled_at"],
        }


def get_stats_summary(period="day"):
    global _last_stats_ui_seen
    if period not in ("hour", "day", "week", "month"):
        period = "day"
    _last_stats_ui_seen = time.time()
    with _stats_lock:
        try:
            _stats_flush_pending_locked()
        except Exception:
            pass
        live_snap = {
            "devices": dict(_live_stats["devices"]),
            "profiles": dict(_live_stats["profiles"]),
            "isps": dict(_live_stats["isps"]),
            "device_isps": {k: dict(v) for k, v in _live_stats["device_isps"].items()},
            "device_profiles": {k: dict(v) for k, v in _live_stats["device_profiles"].items()},
            "total_bps": _live_stats["total_bps"],
        }

    now_dt = datetime.now()
    cur_hour_dt = now_dt.replace(minute=0, second=0, microsecond=0)
    today_dt = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    ts_hour = int(cur_hour_dt.timestamp())
    ts_day = int(today_dt.timestamp())
    ts_week = int((today_dt - timedelta(days=6)).timestamp())
    ts_month = int((today_dt - timedelta(days=29)).timestamp())
    since_map = {"hour": ts_hour, "day": ts_day, "week": ts_week, "month": ts_month}
    since_ts = since_map[period]

    with _stats_db_lock:
        conn = _stats_db_connect()
        try:
            dev_rows = conn.execute(
                "SELECT dev_name, SUM(tx_bytes), SUM(rx_bytes) FROM device_hourly WHERE hour_ts >= ? GROUP BY dev_name",
                (since_ts,),
            ).fetchall()
            prof_rows = conn.execute(
                "SELECT profile_name, SUM(tx_bytes), SUM(rx_bytes) FROM profile_hourly WHERE hour_ts >= ? GROUP BY profile_name",
                (since_ts,),
            ).fetchall()
            isp_rows = conn.execute(
                "SELECT isp_name, SUM(tx_bytes), SUM(rx_bytes) FROM isp_hourly WHERE hour_ts >= ? GROUP BY isp_name",
                (since_ts,),
            ).fetchall()
            dev_isp_rows = conn.execute(
                "SELECT dev_name, isp_name, SUM(tx_bytes), SUM(rx_bytes) FROM dev_isp_hourly WHERE hour_ts >= ? GROUP BY dev_name, isp_name",
                (since_ts,),
            ).fetchall()
            dev_prof_rows = conn.execute(
                "SELECT dev_name, profile_name, SUM(tx_bytes), SUM(rx_bytes) FROM dev_profile_hourly WHERE hour_ts >= ? GROUP BY dev_name, profile_name",
                (since_ts,),
            ).fetchall()
            period_totals = {}
            for pk, pts in since_map.items():
                r_dev = conn.execute(
                    "SELECT COALESCE(SUM(tx_bytes),0), COALESCE(SUM(rx_bytes),0) FROM device_hourly WHERE hour_ts >= ?",
                    (pts,),
                ).fetchone()
                r_vpn = conn.execute(
                    "SELECT COALESCE(SUM(tx_bytes),0), COALESCE(SUM(rx_bytes),0) FROM profile_hourly WHERE hour_ts >= ?",
                    (pts,),
                ).fetchone()
                period_totals[pk] = {
                    "dev_total": int(r_dev[0] + r_dev[1]),
                    "vpn_total": int(r_vpn[0] + r_vpn[1]),
                }

            # Timeline series
            if period == "hour":
                t_since = int((cur_hour_dt - timedelta(hours=23)).timestamp())
                tl_dev = dict((h, tx + rx) for h, tx, rx in conn.execute(
                    "SELECT hour_ts, SUM(tx_bytes), SUM(rx_bytes) FROM device_hourly WHERE hour_ts >= ? GROUP BY hour_ts", (t_since,)
                ).fetchall())
                tl_vpn = dict((h, tx + rx) for h, tx, rx in conn.execute(
                    "SELECT hour_ts, SUM(tx_bytes), SUM(rx_bytes) FROM profile_hourly WHERE hour_ts >= ? GROUP BY hour_ts", (t_since,)
                ).fetchall())
                timeline = []
                for h_off in range(23, -1, -1):
                    dt_b = cur_hour_dt - timedelta(hours=h_off)
                    hts = int(dt_b.timestamp())
                    timeline.append({
                        "label": dt_b.strftime("%H:00"),
                        "dev_bytes": int(tl_dev.get(hts, 0)),
                        "vpn_bytes": int(tl_vpn.get(hts, 0)),
                    })
            else:
                num_days = 14 if period == "day" else (7 if period == "week" else 30)
                t_since = int((today_dt - timedelta(days=num_days - 1)).timestamp())
                day_dev = {}
                for hts, tx, rx in conn.execute("SELECT hour_ts, tx_bytes, rx_bytes FROM device_hourly WHERE hour_ts >= ?", (t_since,)):
                    dk = datetime.fromtimestamp(hts).strftime("%Y-%m-%d")
                    day_dev[dk] = day_dev.get(dk, 0) + int(tx) + int(rx)
                day_vpn = {}
                for hts, tx, rx in conn.execute("SELECT hour_ts, tx_bytes, rx_bytes FROM profile_hourly WHERE hour_ts >= ?", (t_since,)):
                    dk = datetime.fromtimestamp(hts).strftime("%Y-%m-%d")
                    day_vpn[dk] = day_vpn.get(dk, 0) + int(tx) + int(rx)
                timeline = []
                for d_off in range(num_days - 1, -1, -1):
                    dt_b = today_dt - timedelta(days=d_off)
                    dk = dt_b.strftime("%Y-%m-%d")
                    timeline.append({
                        "label": dt_b.strftime("%m/%d"),
                        "dev_bytes": int(day_dev.get(dk, 0)),
                        "vpn_bytes": int(day_vpn.get(dk, 0)),
                    })
        finally:
            conn.close()

    # Merge known devices & profiles so 0-byte items are still displayed cleanly
    known_devs = set(live_snap["devices"].keys())
    for nm, tx, rx in dev_rows:
        known_devs.add(nm)
    dev_map = {nm: (int(tx), int(rx)) for nm, tx, rx in dev_rows}
    devices_out = []
    for nm in known_devs:
        tx, rx = dev_map.get(nm, (0, 0))
        rt = live_snap["devices"].get(nm, {"tx_bps": 0.0, "rx_bps": 0.0, "total_bps": 0.0})
        devices_out.append({
            "name": nm,
            "tx_bytes": tx,
            "rx_bytes": rx,
            "total_bytes": tx + rx,
            **rt,
        })
    devices_out.sort(key=lambda x: (-x["total_bytes"], -x["total_bps"], x["name"].lower()))

    known_profs = set(live_snap["profiles"].keys())
    if os.path.isdir(PROFILES_DIR):
        for fn in os.listdir(PROFILES_DIR):
            if fn.endswith(".json"):
                known_profs.add(fn[:-5])
    prof_map = {nm: (int(tx), int(rx)) for nm, tx, rx in prof_rows}
    profiles_out = []
    for nm in known_profs:
        tx, rx = prof_map.get(nm, (0, 0))
        rt = live_snap["profiles"].get(nm, {"tx_bps": 0.0, "rx_bps": 0.0, "total_bps": 0.0})
        profiles_out.append({
            "name": nm,
            "tx_bytes": tx,
            "rx_bytes": rx,
            "total_bytes": tx + rx,
            **rt,
        })
    profiles_out.sort(key=lambda x: (-x["total_bytes"], -x["total_bps"], x["name"].lower()))

    isp_map = {nm: (int(tx), int(rx)) for nm, tx, rx in isp_rows}
    isps_out = []
    for k, info in ISP_INFO.items():
        tx, rx = isp_map.get(k, (0, 0))
        rt = live_snap["isps"].get(k, {"tx_bps": 0.0, "rx_bps": 0.0, "total_bps": 0.0})
        isps_out.append({
            "name": k,
            "label": info.get("label", k),
            "tx_bytes": tx,
            "rx_bytes": rx,
            "total_bytes": tx + rx,
            **rt,
        })
    isps_out.sort(key=lambda x: (-x["total_bytes"], -x["total_bps"], x["name"]))

    # Per-device breakdown by ISP and by VPN tunnel
    dev_isp_map = {}
    for dn, ik, tx, rx in dev_isp_rows:
        dev_isp_map.setdefault(dn, {})[ik] = (int(tx), int(rx))
    dev_prof_map = {}
    for dn, pn, tx, rx in dev_prof_rows:
        dev_prof_map.setdefault(dn, {})[pn] = (int(tx), int(rx))
    all_bd_devs = set(known_devs) | set(dev_isp_map.keys()) | set(dev_prof_map.keys()) | set(live_snap["device_isps"].keys()) | set(live_snap["device_profiles"].keys())
    device_breakdown = {}
    for dn in all_bd_devs:
        d_isps = []
        im = dev_isp_map.get(dn, {})
        ilive = live_snap["device_isps"].get(dn, {})
        for ik in (set(im.keys()) | set(ilive.keys())):
            tx, rx = im.get(ik, (0, 0))
            rt = ilive.get(ik, {"tx_bps": 0.0, "rx_bps": 0.0, "total_bps": 0.0})
            info = ISP_INFO.get(ik, {})
            d_isps.append({
                "name": ik,
                "label": info.get("label", ik),
                "tx_bytes": tx,
                "rx_bytes": rx,
                "total_bytes": tx + rx,
                **rt,
            })
        d_isps.sort(key=lambda x: (-x["total_bytes"], -x["total_bps"], x["name"]))

        d_profs = []
        pm = dev_prof_map.get(dn, {})
        plive = live_snap["device_profiles"].get(dn, {})
        for pn in (set(pm.keys()) | set(plive.keys())):
            tx, rx = pm.get(pn, (0, 0))
            rt = plive.get(pn, {"tx_bps": 0.0, "rx_bps": 0.0, "total_bps": 0.0})
            d_profs.append({
                "name": pn,
                "tx_bytes": tx,
                "rx_bytes": rx,
                "total_bytes": tx + rx,
                **rt,
            })
        d_profs.sort(key=lambda x: (-x["total_bytes"], -x["total_bps"], x["name"].lower()))
        device_breakdown[dn] = {"isps": d_isps, "profiles": d_profs}

    return {
        "period": period,
        "total_dev_bytes": sum(x["total_bytes"] for x in devices_out),
        "total_vpn_bytes": sum(x["total_bytes"] for x in profiles_out),
        "total_isp_bytes": sum(x["total_bytes"] for x in isps_out),
        "total_bps": live_snap["total_bps"],
        "period_totals": period_totals,
        "devices": devices_out,
        "profiles": profiles_out,
        "isps": isps_out,
        "device_breakdown": device_breakdown,
        "timeline": timeline,
    }


_SITE_HOST_VALID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def normalize_site_host(raw):
    """Normalize a captured domain/SNI/Host header into a clean lowercase hostname."""
    s = (raw or "").strip().lower().rstrip(".")
    if ":" in s and not s.startswith("["):
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit():
            s = host_part
    if s.startswith("www.") and len(s) > 4:
        s = s[4:]
    if len(s) > 120 or not _SITE_HOST_VALID_RE.match(s):
        return ""
    return s


def parse_dns_answers(payload):
    """Extract (domain, ipv4) tuples from a DNS response UDP payload."""
    if not payload or len(payload) < 12:
        return []
    flags, qd, an = struct.unpack("!HHH", payload[2:8])
    if (flags & 0x8000) == 0 or qd < 1 or an < 1:
        return []

    def _read_name(buf, off, depth=0):
        labels = []
        jumped = False
        orig_next = off
        while off < len(buf) and depth < 12:
            ln = buf[off]
            if ln == 0:
                if not jumped:
                    orig_next = off + 1
                break
            if (ln & 0xC0) == 0xC0:
                if off + 1 >= len(buf):
                    return "", len(buf)
                ptr = ((ln & 0x3F) << 8) | buf[off + 1]
                if not jumped:
                    orig_next = off + 2
                off = ptr
                jumped = True
                depth += 1
                continue
            off += 1
            if off + ln > len(buf):
                return "", len(buf)
            labels.append(buf[off : off + ln].decode("ascii", "ignore"))
            off += ln
            if not jumped:
                orig_next = off
        return ".".join(labels).lower().strip("."), orig_next

    off = 12
    qname = ""
    for idx in range(qd):
        nm, off = _read_name(payload, off)
        if idx == 0:
            qname = normalize_site_host(nm)
        off += 4
        if off > len(payload):
            return []
    out = []
    cname_root = {}
    for _ in range(an):
        aname, off = _read_name(payload, off)
        if off + 10 > len(payload):
            break
        rtype, rcls, _ttl, rdlen = struct.unpack("!HHIH", payload[off : off + 10])
        off += 10
        if off + rdlen > len(payload):
            break
        a_norm = normalize_site_host(aname)
        root_dom = qname or cname_root.get(a_norm, a_norm)
        if rtype == 5 and rcls == 1:
            cname, _ = _read_name(payload, off)
            c_norm = normalize_site_host(cname)
            if c_norm and root_dom:
                cname_root[c_norm] = root_dom
        elif rtype == 1 and rdlen == 4 and rcls == 1:
            ip = socket.inet_ntoa(payload[off : off + 4])
            if root_dom:
                out.append((root_dom, ip))
        elif rtype in (64, 65) and rcls == 1 and rdlen > 3:
            _prio = struct.unpack("!H", payload[off : off + 2])[0]
            tgt_name, p = _read_name(payload, off + 2)
            t_norm = root_dom or normalize_site_host(tgt_name)
            rec_end = off + rdlen
            while p + 4 <= rec_end:
                sp_key, sp_len = struct.unpack("!HH", payload[p : p + 4])
                p += 4
                if p + sp_len > rec_end:
                    break
                if sp_key == 4 and sp_len >= 4 and (sp_len % 4) == 0 and t_norm:
                    for k in range(0, sp_len, 4):
                        out.append((t_norm, socket.inet_ntoa(payload[p + k : p + k + 4])))
                p += sp_len
        off += rdlen
    return out


_CRYPTO_AEAD_BACKEND = None


def _get_crypto_backend():
    """Return (aes_ecb_encrypt_fn, aes_gcm_decrypt_fn) using cryptography or OpenSSL libcrypto via ctypes."""
    global _CRYPTO_AEAD_BACKEND
    if _CRYPTO_AEAD_BACKEND is not None:
        return _CRYPTO_AEAD_BACKEND
    try:
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        _crypto_be = default_backend()

        def _ecb(key, block):
            enc = Cipher(algorithms.AES(key), modes.ECB(), backend=_crypto_be).encryptor()
            return enc.update(block) + enc.finalize()

        def _gcm_dec(key, iv, ct, aad):
            return AESGCM(key).decrypt(iv, ct, aad)

        _CRYPTO_AEAD_BACKEND = (_ecb, _gcm_dec)
        return _CRYPTO_AEAD_BACKEND
    except Exception:
        pass

    import ctypes.util
    lib_path = ctypes.util.find_library("crypto")
    if not lib_path:
        for cand in ("libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so"):
            if os.path.exists(f"/lib/x86_64-linux-gnu/{cand}") or os.path.exists(f"/usr/lib/x86_64-linux-gnu/{cand}"):
                lib_path = cand
                break
    if not lib_path:
        _CRYPTO_AEAD_BACKEND = (None, None)
        return _CRYPTO_AEAD_BACKEND

    lib = ctypes.CDLL(lib_path)
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_128_ecb.restype = ctypes.c_void_p
    lib.EVP_aes_128_gcm.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]

    def _ecb(key, block):
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_128_ecb(), None, key, None) != 1:
                raise ValueError("ECB init failed")
            lib.EVP_CIPHER_CTX_set_padding(ctx, 0)
            out = ctypes.create_string_buffer(len(block) + 16)
            olen = ctypes.c_int(0)
            if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(olen), block, len(block)) != 1:
                raise ValueError("ECB update failed")
            return out.raw[: olen.value]
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    def _gcm_dec(key, iv, ct_tag, aad):
        if len(ct_tag) < 16:
            raise ValueError("Short GCM tag")
        ct, tag = ct_tag[:-16], ct_tag[-16:]
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_128_gcm(), None, None, None) != 1:
                raise ValueError("GCM init failed")
            lib.EVP_CIPHER_CTX_ctrl(ctx, 0x09, len(iv), None)
            if lib.EVP_DecryptInit_ex(ctx, None, None, key, iv) != 1:
                raise ValueError("GCM key/iv failed")
            dummy = ctypes.c_int(0)
            if aad:
                lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(dummy), aad, len(aad))
            out = ctypes.create_string_buffer(len(ct) + 16)
            olen = ctypes.c_int(0)
            if ct and lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(olen), ct, len(ct)) != 1:
                raise ValueError("GCM update failed")
            lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag)
            flen = ctypes.c_int(0)
            if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, olen.value), ctypes.byref(flen)) != 1:
                raise ValueError("GCM tag mismatch")
            return out.raw[: olen.value + flen.value]
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    _CRYPTO_AEAD_BACKEND = (_ecb, _gcm_dec)
    return _CRYPTO_AEAD_BACKEND


def _hkdf_expand_label(secret, label, length):
    full_lbl = b"tls13 " + label
    hkdf_lbl = struct.pack("!HB", length, len(full_lbl)) + full_lbl + b"\x00"
    out = b""
    t = b""
    ctr = 1
    while len(out) < length:
        t = hmac.new(secret, t + hkdf_lbl + bytes([ctr]), hashlib.sha256).digest()
        out += t
        ctr += 1
    return out[:length]


def _quic_read_varint(buf, off):
    if off >= len(buf):
        return 0, len(buf) + 1
    b0 = buf[off]
    ln = 1 << (b0 >> 6)
    if off + ln > len(buf):
        return 0, len(buf) + 1
    val = b0 & 0x3F
    for idx in range(1, ln):
        val = (val << 8) | buf[off + idx]
    return val, off + ln


def parse_quic_sni(payload):
    """Decrypt RFC 9001/9369 QUIC Initial packet (v1/v2) and extract TLS ClientHello SNI."""
    if not payload or len(payload) < 30:
        return ""
    b0 = payload[0]
    if (b0 & 0xC0) != 0xC0:
        return ""
    ver = struct.unpack("!I", payload[1:5])[0]
    if ver == 0x00000001 and ((b0 & 0x30) >> 4) == 0:
        salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
        lbl_pfx = b"quic "
    elif ver == 0x6B3343CF and ((b0 & 0x30) >> 4) == 1:
        salt = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")
        lbl_pfx = b"quicv2 "
    else:
        return ""

    dcid_len = payload[5]
    off = 6 + dcid_len
    if dcid_len > 20 or off >= len(payload):
        return ""
    dcid = payload[6:off]
    scid_len = payload[off]
    off += 1 + scid_len
    if scid_len > 20 or off >= len(payload):
        return ""
    tok_len, off = _quic_read_varint(payload, off)
    off += tok_len
    if off >= len(payload):
        return ""
    pkt_len, pn_off = _quic_read_varint(payload, off)
    if pn_off + 20 > len(payload) or pkt_len < 20:
        return ""

    ecb_fn, gcm_dec_fn = _get_crypto_backend()
    if not ecb_fn or not gcm_dec_fn:
        return ""

    try:
        init_sec = hmac.new(salt, dcid, hashlib.sha256).digest()
        c_sec = _hkdf_expand_label(init_sec, b"client in", 32)
        key = _hkdf_expand_label(c_sec, lbl_pfx + b"key", 16)
        iv = _hkdf_expand_label(c_sec, lbl_pfx + b"iv", 12)
        hp = _hkdf_expand_label(c_sec, lbl_pfx + b"hp", 16)

        sample = payload[pn_off + 4 : pn_off + 20]
        mask = ecb_fn(hp, sample)
        unmasked_b0 = b0 ^ (mask[0] & 0x0F)
        pn_len = (unmasked_b0 & 0x03) + 1
        if pn_off + pn_len + 16 > len(payload):
            return ""
        pn_end = min(len(payload), pn_off + pkt_len)
        if pn_end < pn_off + pn_len + 16:
            return ""
        raw_pn = bytearray(payload[pn_off : pn_off + pn_len])
        pn_val = 0
        for i in range(pn_len):
            raw_pn[i] ^= mask[1 + i]
            pn_val = (pn_val << 8) | raw_pn[i]
        nonce = bytearray(iv)
        pn_bytes12 = pn_val.to_bytes(12, "big")
        for i in range(12):
            nonce[i] ^= pn_bytes12[i]
        aad = bytes([unmasked_b0]) + payload[1:pn_off] + bytes(raw_pn)
        plain = gcm_dec_fn(key, bytes(nonce), payload[pn_off + pn_len : pn_end], aad)
    except Exception:
        return ""

    crypto_chunks = {}
    p = 0
    while p < len(plain):
        ftype = plain[p]
        p += 1
        if ftype in (0x00, 0x01):
            continue
        if ftype in (0x02, 0x03):
            for _ in range(3):
                _, p = _quic_read_varint(plain, p)
            rc, p = _quic_read_varint(plain, p)
            _, p = _quic_read_varint(plain, p)
            for _ in range(rc):
                _, p = _quic_read_varint(plain, p)
                _, p = _quic_read_varint(plain, p)
            if ftype == 0x03:
                for _ in range(3):
                    _, p = _quic_read_varint(plain, p)
            continue
        if ftype == 0x06:
            c_off, p = _quic_read_varint(plain, p)
            c_len, p = _quic_read_varint(plain, p)
            if p + c_len > len(plain):
                break
            crypto_chunks[c_off] = plain[p : p + c_len]
            p += c_len
            continue
        break

    if 0 not in crypto_chunks:
        return ""
    assembled = bytearray()
    cur = 0
    while cur in crypto_chunks:
        chunk = crypto_chunks[cur]
        assembled.extend(chunk)
        cur += len(chunk)
    if len(assembled) < 40 or assembled[0] != 0x01:
        return ""
    wrapped = b"\x16\x03\x01" + struct.pack("!H", len(assembled)) + bytes(assembled)
    return parse_tls_sni(wrapped)


def decode_tzsp_packet(data):
    """Extract inner IPv4 packet bytes from a MikroTik TZSP UDP payload."""
    if not data or len(data) < 5 or data[0] != 1:
        return b""
    encap = struct.unpack("!H", data[2:4])[0]
    off = 4
    while off < len(data):
        tag = data[off]
        off += 1
        if tag == 0x01:  # END
            break
        if tag == 0x00:  # PAD
            continue
        if off >= len(data):
            return b""
        opt_len = data[off]
        off += 1 + opt_len
    if off >= len(data):
        return b""
    inner = data[off:]
    if encap == 1:  # Ethernet
        if len(inner) < 14:
            return b""
        etype = struct.unpack("!H", inner[12:14])[0]
        eth_hdr = 14
        if etype == 0x8100 and len(inner) >= 18:
            etype = struct.unpack("!H", inner[16:18])[0]
            eth_hdr = 18
        if etype != 0x0800:
            return b""
        return inner[eth_hdr:]
    if encap in (18, 0x0800):
        return inner
    return b""


def parse_tls_sni(payload):
    """Extract SNI hostname from a TLS ClientHello TCP payload."""
    if not payload or len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return ""
    off = 43
    if off >= len(payload):
        return ""
    off += 1 + payload[off]
    if off + 2 > len(payload):
        return ""
    off += 2 + struct.unpack("!H", payload[off : off + 2])[0]
    if off >= len(payload):
        return ""
    off += 1 + payload[off]
    if off + 2 > len(payload):
        return ""
    ext_total = struct.unpack("!H", payload[off : off + 2])[0]
    off += 2
    end = min(len(payload), off + ext_total)
    while off + 4 <= end:
        etype, elen = struct.unpack("!HH", payload[off : off + 4])
        off += 4
        if off + elen > end:
            break
        if etype == 0 and elen >= 5:
            p = off + 2
            while p + 3 <= off + elen:
                nt = payload[p]
                nl = struct.unpack("!H", payload[p + 1 : p + 3])[0]
                p += 3
                if nt == 0 and p + nl <= off + elen:
                    return normalize_site_host(payload[p : p + nl].decode("ascii", "ignore"))
                p += nl
        off += elen
    return ""


def parse_http_host(payload):
    """Extract HTTP Host header from a plain HTTP request TCP payload."""
    if not payload or len(payload) < 12:
        return ""
    if not payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")):
        return ""
    for ln in payload[:1024].split(b"\r\n")[1:20]:
        if ln.lower().startswith(b"host:"):
            return normalize_site_host(ln[5:].decode("ascii", "ignore"))
    return ""


def decode_netflow_v5_packet(data):
    """Decode a NetFlow v5 UDP payload into a list of (src_ip, src_port, dst_ip, dst_port, proto, bytes)."""
    if not data or len(data) < 24:
        return []
    ver, count = struct.unpack("!HH", data[:4])
    if ver != 5 or count <= 0:
        return []
    out = []
    max_cnt = min(count, (len(data) - 24) // 48)
    for idx in range(max_cnt):
        off = 24 + idx * 48
        src_b, dst_b, _nh, _in, _out, _pkts, octets, _f, _l, sp, dp, _p1, _fl, prot, _tos, _sa, _da, _sm, _dm, _p2 = struct.unpack(
            "!4s4s4sHHIIIIHHBBBBHHBBH", data[off : off + 48]
        )
        if octets <= 0:
            continue
        out.append((socket.inet_ntoa(src_b), sp, socket.inet_ntoa(dst_b), dp, prot, octets))
    return out


def _attach_ipv4_sniffer_bpf(sock, eth_offset=0):
    """Attach a kernel classic-BPF filter so Python only wakes on DNS answers, HTTP requests, and TLS ClientHello."""
    BPF_LD, BPF_LDX, BPF_ST, BPF_ALU, BPF_JMP, BPF_RET, BPF_MISC = 0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x07
    BPF_B, BPF_H, BPF_ABS, BPF_IND, BPF_MSH, BPF_MEM = 0x10, 0x08, 0x20, 0x40, 0xA0, 0x60
    BPF_ADD, BPF_RSH, BPF_LSH, BPF_JEQ, BPF_JSET, BPF_K, BPF_X, BPF_TAX, BPF_TXA = 0x00, 0x70, 0x60, 0x10, 0x40, 0x00, 0x08, 0x00, 0x80
    if eth_offset == 14:
        # Ethernet socket (ens160): capture IPv4 UDP src port 53 DNS responses only.
        prog = [
            (BPF_LD | BPF_H | BPF_ABS, 0, 0, 12),        # 0: ethertype
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 8, 0x0800),   # 1: IPv4 -> 2, drop=10
            (BPF_LD | BPF_B | BPF_ABS, 0, 0, 14),        # 2: ip[0]
            (BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4),        # 3: version
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 5, 4),        # 4: ==4 -> 5, drop=10
            (BPF_LD | BPF_B | BPF_ABS, 0, 0, 23),        # 5: ip proto
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 17),       # 6: ==UDP -> 7, drop=10
            (BPF_LD | BPF_H | BPF_ABS, 0, 0, 34),        # 7: UDP sport (ihl=20)
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 53),       # 8: ==53 -> 9(acc), drop=10
            (BPF_RET | BPF_K, 0, 0, 1600),               # 9: accept
            (BPF_RET | BPF_K, 0, 0, 0),                  # 10: drop
        ]
    else:
        # Raw L3 IPv4 (tun-* IPIP virtual interfaces, offset 0):
        # Match UDP sport==53 (DNS responses), UDP dport==443 QUIC Long Header (payload[0]&0xC0==0xC0),
        # TCP dport==80 PSH, or TCP dport==443 TLS ClientHello (0x16 + 0x01).
        prog = [
            (BPF_LD | BPF_B | BPF_ABS, 0, 0, 0),         # 0: ip[0]
            (BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4),        # 1: version
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 31, 4),       # 2 -> drop=34
            (BPF_LD | BPF_H | BPF_ABS, 0, 0, 6),         # 3: flags+frag
            (BPF_JMP | BPF_JSET | BPF_K, 29, 0, 0x1FFF), # 4 -> drop=34
            (BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0),        # 5: X = ihl
            (BPF_LD | BPF_B | BPF_ABS, 0, 0, 9),         # 6: proto
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 7, 17),       # 7 -> UDP=8, TCP=15
            (BPF_LD | BPF_H | BPF_IND, 0, 0, 0),         # 8: UDP sport
            (BPF_JMP | BPF_JEQ | BPF_K, 23, 0, 53),      # 9: sport==53 -> acc=33
            (BPF_LD | BPF_H | BPF_IND, 0, 0, 2),         # 10: UDP dport
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 22, 443),     # 11: dport==443 -> 12 else drop=34
            (BPF_LD | BPF_B | BPF_IND, 0, 0, 8),         # 12: udp payload[0]
            (BPF_ALU | 0x50 | BPF_K, 0, 0, 0xC0),        # 13: & 0xC0 (BPF_AND=0x50)
            (BPF_JMP | BPF_JEQ | BPF_K, 18, 19, 0xC0),   # 14: QUIC Long Header -> acc=33 else drop=34
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 18, 6),       # 15: TCP -> 16 else drop=34
            (BPF_LD | BPF_H | BPF_IND, 0, 0, 2),         # 16: TCP dport
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 80),       # 17 -> 18, 20
            (BPF_LD | BPF_B | BPF_IND, 0, 0, 13),        # 18: TCP flags
            (BPF_JMP | BPF_JSET | BPF_K, 13, 14, 0x08),  # 19 -> acc=33, drop=34
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 13, 443),     # 20 -> 21, drop=34
            (BPF_MISC | BPF_TXA, 0, 0, 0),               # 21: A = ihl
            (BPF_ST, 0, 0, 0),                           # 22: M[0] = ihl
            (BPF_LD | BPF_B | BPF_IND, 0, 0, 12),        # 23: tcp[12]
            (BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4),        # 24
            (BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2),        # 25: doff
            (BPF_LDX | BPF_MEM, 0, 0, 0),                # 26: X = ihl
            (BPF_ALU | BPF_ADD | BPF_X, 0, 0, 0),        # 27: A = ihl + doff
            (BPF_MISC | BPF_TAX, 0, 0, 0),               # 28: X = ihl + doff
            (BPF_LD | BPF_B | BPF_IND, 0, 0, 0),         # 29: payload[0]
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 0x16),     # 30 -> 31, drop=34
            (BPF_LD | BPF_B | BPF_IND, 0, 0, 5),         # 31: payload[5]
            (BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0x01),     # 32 -> acc=33, drop=34
            (BPF_RET | BPF_K, 0, 0, 4096),               # 33: accept up to 4096 bytes
            (BPF_RET | BPF_K, 0, 0, 0),                  # 34: drop
        ]
    raw = b"".join(struct.pack("HBBI", c, jt, jf, k) for c, jt, jf, k in prog)
    buf = ctypes.create_string_buffer(raw)
    fprog = struct.pack("HP", len(prog), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, 26, fprog)


def _record_domain_hint(client_ip, remote_ip, host, now_ts=None, client_port=0, proto=0):
    norm = normalize_site_host(host)
    if not norm or not remote_ip:
        return
    ts = now_ts or time.time()
    with _stats_lock:
        if len(_conn_domain_map) > 24000:
            cutoff = ts - 7200.0
            for k in [kk for kk, vv in _conn_domain_map.items() if vv[1] < cutoff]:
                _conn_domain_map.pop(k, None)
            if len(_conn_domain_map) > 24000:
                _conn_domain_map.clear()
        if len(_flow_domain_map) > 12000:
            cutoff = ts - 7200.0
            for k in [kk for kk, vv in _flow_domain_map.items() if vv[1] < cutoff]:
                _flow_domain_map.pop(k, None)
            if len(_flow_domain_map) > 12000:
                _flow_domain_map.clear()
        if len(_ip_domain_map) > 8000:
            cutoff = ts - 7200.0
            for k in [kk for kk, vv in _ip_domain_map.items() if vv[1] < cutoff]:
                _ip_domain_map.pop(k, None)
            if len(_ip_domain_map) > 8000:
                _ip_domain_map.clear()
        if client_ip and client_port and proto:
            _conn_domain_map[(client_ip, int(client_port), remote_ip, int(proto))] = (norm, ts)
        if client_ip:
            _flow_domain_map[(client_ip, remote_ip)] = (norm, ts)
        _ip_domain_map[remote_ip] = (norm, ts)


_ip_company_executor = concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="ipinfo")
_ip_company_inflight = set()
_ip_company_mem = {}  # ip -> (company, asn, country, rdns, ts)

_EXACT_SERVICE_RULES = {
    "robinfrontend-pa.googleapis.com": ("Google Gemini", "Gemini AI Assistant Backend"),
    "gemini.google.com": ("Google Gemini", "Gemini AI Web App"),
    "bard.google.com": ("Google Gemini", "Gemini AI Service"),
    "aistudio.google.com": ("Google AI Studio", "Gemini Developer Studio"),
    "generativelanguage.googleapis.com": ("Google Gemini API", "Generative AI API"),
    "daily-cloudcode-pa.googleapis.com": ("Google Cloud Code", "Gemini Code Assist / IDE AI"),
    "cloudcode-pa.googleapis.com": ("Google Cloud Code", "Gemini Code Assist / IDE AI"),
    "optimizationguide-pa.googleapis.com": ("Google Chrome", "Browser Optimization & AI Models"),
    "safebrowsing.googleapis.com": ("Google Chrome", "Safe Browsing Security Check"),
    "update.googleapis.com": ("Google Chrome / Apps", "Google Software Update"),
    "clients2.google.com": ("Google Chrome", "Chrome Extensions & Sync"),
    "clients4.google.com": ("Google Chrome", "Chrome Sync & Telemetry"),
    "connectivitycheck.gstatic.com": ("Connectivity Check", "Android / Chrome Captive Portal Check"),
    "captive.apple.com": ("Connectivity Check", "Apple Captive Portal Check"),
    "www.msftconnecttest.com": ("Connectivity Check", "Windows Network Connectivity Check"),
    "detectportal.firefox.com": ("Connectivity Check", "Firefox Captive Portal Check"),
    "mtalk.google.com": ("Google Push (FCM)", "Android / Chrome Push Notifications"),
    "fcm.googleapis.com": ("Google Firebase (FCM)", "App Push Notifications"),
    "firebaseinstallations.googleapis.com": ("Google Firebase", "Mobile App Telemetry & Auth"),
    "firebaselogging-pa.googleapis.com": ("Google Firebase", "App Analytics & Logging"),
    "play.googleapis.com": ("Google Play Store", "Android App Store API"),
    "play-fe.googleapis.com": ("Google Play Store", "Android App Store Frontend"),
    "android.clients.google.com": ("Google Play / Android", "Android Account & App Store"),
    "youtubei.googleapis.com": ("YouTube", "YouTube App API"),
    "people-pa.googleapis.com": ("Google Contacts", "Google Account & Contacts API"),
    "drivefrontend-pa.googleapis.com": ("Google Drive", "Google Drive Web / App Backend"),
    "ogs.google.com": ("Google Account", "Google Top-Bar / Account Switcher"),
    "accounts.google.com": ("Google Account", "Google Sign-In / Auth"),
    "oauth2.googleapis.com": ("Google Auth", "OAuth2 Token Exchange"),
    "translate.googleapis.com": ("Google Translate", "Translation API"),
    "ipinfo.io": ("IP Check", "Public IP & ASN Lookup"),
    "api.ipify.org": ("IP Check", "Public IP Echo Probe"),
    "api4.ipify.org": ("IP Check", "Public IPv4 Echo Probe"),
    "ipv4.icanhazip.com": ("IP Check", "Public IPv4 Echo Probe"),
    "icanhazip.com": ("IP Check", "Public IP Echo Probe"),
    "checkip.amazonaws.com": ("IP Check", "AWS Public IP Echo Probe"),
    "ifconfig.me": ("IP Check", "Public IP Echo Probe"),
    "ip-api.com": ("IP Check", "Public IP Geolocation API"),
    "scamalytics.com": ("Scamalytics", "IP Fraud Score Lookup"),
    "api.abuseipdb.com": ("AbuseIPDB", "IP Reputation API"),
    "api.anthropic.com": ("Claude AI", "Anthropic Claude API"),
    "claude.ai": ("Claude AI", "Anthropic Claude Web / App"),
    "api.openai.com": ("ChatGPT / OpenAI", "OpenAI API"),
    "chatgpt.com": ("ChatGPT", "OpenAI ChatGPT Web / App"),
    "github.com": ("GitHub", "Code Hosting & Git"),
    "api.github.com": ("GitHub", "GitHub REST / GraphQL API"),
    "files.pythonhosted.org": ("Python (PyPI)", "Python Package Downloads"),
    "pypi.org": ("Python (PyPI)", "Python Package Index"),
    "registry.npmjs.org": ("Node.js (npm)", "JavaScript Package Registry"),
    "gs-loc.apple.com": ("Apple Location", "macOS / iOS Wi-Fi Location Service"),
    "mesu.apple.com": ("Apple Updates", "iOS / macOS Update Catalog"),
    "swcdn.apple.com": ("Apple Updates", "macOS Software Update CDN"),
    "push.apple.com": ("Apple Push (APNs)", "iOS / macOS Push Notifications"),
    "courier.push.apple.com": ("Apple Push (APNs)", "iOS / macOS Push Notifications"),
    "mask.icloud.com": ("Apple iCloud", "iCloud Private Relay"),
    "gsa.apple.com": ("Apple ID", "Apple Authentication Service"),
    "idmsa.apple.com": ("Apple ID", "Apple Sign-In Service"),
    "v10.events.data.microsoft.com": ("Windows Telemetry", "Windows Diagnostic Events"),
    "oneclient.sfx.ms": ("Microsoft OneDrive", "OneDrive Sync Client"),
    "login.microsoftonline.com": ("Microsoft Account", "Microsoft Entra / 365 Sign-In"),
    "login.live.com": ("Microsoft Account", "Microsoft Live Sign-In"),
    "edge.microsoft.com": ("Microsoft Edge", "Browser Sync & Extensions"),
    "statsig.anthropic.com": ("Claude AI", "Anthropic Feature Flags / Telemetry"),
}

_SUFFIX_SERVICE_RULES = (
    (".googlevideo.com", ("YouTube", "YouTube Video Streaming CDN")),
    (".ytimg.com", ("YouTube", "YouTube Thumbnails & Assets")),
    (".ggpht.com", ("YouTube / Google Media", "Channel Avatars & Thumbnails")),
    (".gvt1.com", ("Google / Android CDN", "App Updates & Media Downloads")),
    (".gvt2.com", ("Google / Android CDN", "App Updates & Media Downloads")),
    (".googleusercontent.com", ("Google User Content", "Photos, Drive & Cached Media")),
    (".googleapis.com", ("Google Services", "Google Cloud / App API")),
    (".gstatic.com", ("Google Static CDN", "Google Web & App Static Assets")),
    (".1e100.net", ("Google Network", "Google Server Infrastructure")),
    (".google.com", ("Google", "Google Web & Search")),
    (".anthropic.com", ("Claude AI", "Anthropic AI Services")),
    (".claude.ai", ("Claude AI", "Anthropic Claude")),
    (".openai.com", ("ChatGPT / OpenAI", "OpenAI AI Platform")),
    (".oaiusercontent.com", ("ChatGPT", "ChatGPT User Files & Media")),
    (".oaistatic.com", ("ChatGPT", "ChatGPT Web Assets")),
    (".hf.co", ("Hugging Face", "AI Models & Datasets CDN")),
    (".huggingface.co", ("Hugging Face", "AI Models & Datasets")),
    (".cursor.sh", ("Cursor AI", "Cursor IDE AI Backend")),
    (".githubusercontent.com", ("GitHub", "Raw Files, Releases & Avatars")),
    (".github.com", ("GitHub", "Code Hosting & Git")),
    (".githubassets.com", ("GitHub", "GitHub Web Assets")),
    (".ingest.sentry.io", ("Sentry", "App Crash & Error Telemetry")),
    (".sentry.io", ("Sentry", "Error Monitoring")),
    (".datadoghq.com", ("Datadog", "App Monitoring & Telemetry")),
    (".telegram.org", ("Telegram", "Telegram Messenger")),
    (".t.me", ("Telegram", "Telegram Links & Web")),
    (".whatsapp.net", ("WhatsApp", "WhatsApp Messaging & Media")),
    (".whatsapp.com", ("WhatsApp", "WhatsApp Web / App")),
    (".cdninstagram.com", ("Instagram", "Instagram Photos & Reels CDN")),
    (".instagram.com", ("Instagram", "Instagram Social App")),
    (".fbcdn.net", ("Meta / Facebook", "Facebook / Instagram Media CDN")),
    (".facebook.com", ("Meta / Facebook", "Facebook Social App")),
    (".tiktokv.com", ("TikTok", "TikTok Video & API")),
    (".tiktokcdn.com", ("TikTok", "TikTok Video CDN")),
    (".byteoversea.com", ("TikTok / ByteDance", "ByteDance App Backend")),
    (".twimg.com", ("X (Twitter)", "X Media & Images CDN")),
    (".x.com", ("X (Twitter)", "X Social Platform")),
    (".twitter.com", ("X (Twitter)", "X Social Platform")),
    (".discordapp.com", ("Discord", "Discord Chat & Voice")),
    (".discord.com", ("Discord", "Discord Chat & Voice")),
    (".discord.media", ("Discord", "Discord Voice & Media")),
    (".spotify.com", ("Spotify", "Spotify Music Streaming")),
    (".scdn.co", ("Spotify", "Spotify Audio & Cover CDN")),
    (".netflix.com", ("Netflix", "Netflix Streaming")),
    (".nflxvideo.net", ("Netflix", "Netflix Video CDN")),
    (".icloud.com", ("Apple iCloud", "Apple Cloud Sync & Drive")),
    (".icloud-content.com", ("Apple iCloud", "Apple iCloud Media")),
    (".cdn-apple.com", ("Apple CDN", "Apple App & OS Assets")),
    (".mzstatic.com", ("Apple Media", "App Store & Apple Music Assets")),
    (".apple.com", ("Apple Services", "Apple System & App Backend")),
    (".windowsupdate.com", ("Windows Update", "Windows OS & Driver Updates")),
    (".delivery.mp.microsoft.com", ("Windows Update", "Windows Update Delivery CDN")),
    (".events.data.microsoft.com", ("Windows Telemetry", "Microsoft Diagnostics")),
    (".telemetry.microsoft.com", ("Windows Telemetry", "Microsoft Crash & Usage Reports")),
    (".office.com", ("Microsoft 365", "Office Apps & Cloud")),
    (".office365.com", ("Microsoft 365", "Office Apps & Cloud")),
    (".teams.microsoft.com", ("Microsoft Teams", "Video Meetings & Chat")),
    (".microsoft.com", ("Microsoft", "Microsoft Services")),
    (".amazonaws.com", ("Amazon AWS", "Cloud Hosting / App Backend")),
    (".cloudfront.net", ("Amazon CloudFront", "AWS Edge CDN")),
    (".cloudflare.com", ("Cloudflare", "CDN / Edge Network")),
    (".cloudflare-dns.com", ("Cloudflare DNS", "Encrypted DNS (DoH/DoT)")),
    (".fastly.net", ("Fastly CDN", "Web & App Edge CDN")),
    (".akamaized.net", ("Akamai CDN", "Global Content Delivery CDN")),
    (".akamaihd.net", ("Akamai CDN", "Global Content Delivery CDN")),
    (".snapp.ir", ("Snapp", "Iran Ride-Hailing & SuperApp")),
    (".snapp.taxi", ("Snapp", "Iran Ride-Hailing App")),
    (".snappfood.ir", ("SnappFood", "Food Delivery App")),
    (".tapsi.ir", ("Tapsi", "Iran Ride-Hailing App")),
    (".digikala.com", ("Digikala", "Iran E-Commerce")),
    (".irancell.ir", ("Irancell", "Mobile Operator & MyIrancell")),
    (".mci.ir", ("Hamrah-e Aval", "Mobile Operator & MyMCI")),
    (".shaparak.ir", ("Shaparak / Banking", "Iran Payment Gateway")),
    (".asanpardakht.ir", ("Asan Pardakht (AP)", "Iran Payment App")),
    (".aparat.com", ("Aparat", "Iran Video Streaming")),
    (".divar.ir", ("Divar", "Iran Classifieds App")),
    (".divarcdn.com", ("Divar", "Divar Media CDN")),
    (".eitaa.com", ("Eitaa", "Iran Messaging App")),
    (".rubika.ir", ("Rubika", "Iran SuperApp")),
    (".bale.ai", ("Bale", "Iran Messaging & Banking")),
)


def _is_ip_literal(val):
    s = str(val or "").strip()
    if not s:
        return False
    try:
        ipaddress.IPv4Address(s)
        return True
    except Exception:
        return False


def _classify_site_service(site, company="", rdns="", asn=""):
    """Identify application name and human-readable purpose for domains, cryptic URLs, and raw IPs."""
    s = str(site or "").strip().lower()
    comp = str(company or "").strip()
    comp_low = comp.lower()
    asn_low = str(asn or "").strip().lower()
    rdns_low = str(rdns or "").strip().lower()

    if s in _EXACT_SERVICE_RULES:
        return _EXACT_SERVICE_RULES[s]
    if s.startswith("encrypted-tbn") and s.endswith(".gstatic.com"):
        return ("Google Images", "Image Search Thumbnails")
    if s.startswith("robin") and s.endswith(".googleapis.com"):
        return ("Google Gemini", "Gemini AI Assistant Backend")
    if s.startswith("lh") and s.endswith(".googleusercontent.com"):
        return ("Google Photos / Media", "User Avatars & Photos CDN")

    for cand in (s, rdns_low):
        if not cand:
            continue
        if cand in _EXACT_SERVICE_RULES:
            return _EXACT_SERVICE_RULES[cand]
        for suf, meta in _SUFFIX_SERVICE_RULES:
            if cand == suf.lstrip(".") or cand.endswith(suf):
                return meta

    if s in ("1.1.1.1", "1.0.0.1"):
        return ("Cloudflare DNS", "Public DNS Resolver")
    if s in ("8.8.8.8", "8.8.4.4"):
        return ("Google Public DNS", "Public DNS Resolver")
    if s.startswith("149.154.") or s.startswith("91.108."):
        return ("Telegram", "Telegram Messenger Datacenter")

    # Fallback by company / ASN from ipinfo.io / ipwho.is
    if "telegram" in comp_low or "as62041" in asn_low:
        return ("Telegram", "Telegram Messenger Network")
    if "openai" in comp_low:
        return ("ChatGPT / OpenAI", "OpenAI AI Network")
    if "anthropic" in comp_low:
        return ("Claude AI", "Anthropic AI Network")
    if "google" in comp_low:
        return ("Google", "Google Cloud / App Network")
    if "cloudflare" in comp_low:
        return ("Cloudflare", "CDN / Edge Proxy Network")
    if "amazon" in comp_low or "aws" in comp_low:
        return ("Amazon AWS", "Cloud Hosting / App Backend")
    if "microsoft" in comp_low or "azure" in comp_low:
        return ("Microsoft", "Microsoft / Azure Cloud")
    if "apple" in comp_low:
        return ("Apple", "Apple Cloud Network")
    if "meta" in comp_low or "facebook" in comp_low:
        return ("Meta", "Facebook / Instagram / WhatsApp")
    if "bytedance" in comp_low or "tiktok" in comp_low:
        return ("TikTok / ByteDance", "TikTok App Network")
    if "valve" in comp_low or "steam" in comp_low:
        return ("Steam", "Valve Gaming Network")
    if any(k in comp_low for k in ("hetzner", "digitalocean", "ovh", "oracle", "contabo", "vultr", "linode", "aeza", "choopa")):
        return (comp, "VPS / Cloud Server Hosting")
    return ("", "")


def _parse_ipinfo_org(org_raw):
    txt = str(org_raw or "").strip()
    if not txt:
        return "", ""
    parts = txt.split(None, 1)
    if len(parts) == 2 and parts[0].upper().startswith("AS") and parts[0][2:].isdigit():
        return parts[1].strip()[:64], parts[0].upper()
    return txt[:64], ""


def _fetch_ip_company_info(ip_str):
    """Resolve company/ASN/country/PTR for a public IP using ipinfo.io (via SOCKS), ipwho.is, and ip-api.com."""
    company = ""
    asn = ""
    country = ""
    rdns = ""

    # Local PTR check (fast)
    try:
        old_t = socket.getdefaulttimeout()
        socket.setdefaulttimeout(1.2)
        try:
            host, _aliases, _addrs = socket.gethostbyaddr(ip_str)
            rdns = normalize_site_host(host)
        finally:
            socket.setdefaulttimeout(old_t)
    except Exception:
        pass

    # 1) ipinfo.io via local Xray SOCKS proxy (avoids direct Geo/403 blocks)
    if SOCKS_PORT:
        try:
            res = subprocess.run(
                ["curl", "-sS", "--connect-timeout", "2", "--max-time", "3",
                 "--socks5-hostname", f"127.0.0.1:{SOCKS_PORT}",
                 f"https://ipinfo.io/{ip_str}/json"],
                capture_output=True, text=True,
            )
            if res.returncode == 0 and res.stdout.strip().startswith("{"):
                j = json.loads(res.stdout)
                comp, asn_val = _parse_ipinfo_org(j.get("org"))
                if comp:
                    company = comp
                if asn_val:
                    asn = asn_val
                cc = str(j.get("country") or "").strip().upper()
                if len(cc) == 2:
                    country = cc
                hn = normalize_site_host(j.get("hostname") or "")
                if hn and not rdns:
                    rdns = hn
        except Exception:
            pass

    # 2) ipwho.is direct fallback (works directly without proxy too)
    if not company:
        try:
            res = subprocess.run(
                ["curl", "-sS", "--connect-timeout", "2", "--max-time", "3",
                 f"https://ipwho.is/{ip_str}"],
                capture_output=True, text=True,
            )
            if res.returncode == 0 and res.stdout.strip().startswith("{"):
                j = json.loads(res.stdout)
                if j.get("success") is True:
                    cobj = j.get("connection") or {}
                    comp = str(cobj.get("org") or cobj.get("isp") or "").strip()[:64]
                    if comp:
                        company = comp
                    if cobj.get("asn"):
                        asn = f"AS{cobj['asn']}"
                    cc = str(j.get("country_code") or "").strip().upper()
                    if len(cc) == 2 and not country:
                        country = cc
        except Exception:
            pass

    # 3) ip-api.com via SOCKS fallback
    if not company and SOCKS_PORT:
        try:
            res = subprocess.run(
                ["curl", "-sS", "--connect-timeout", "2", "--max-time", "3",
                 "--socks5-hostname", f"127.0.0.1:{SOCKS_PORT}",
                 f"http://ip-api.com/json/{ip_str}?fields=status,org,isp,as,asname,reverse,countryCode"],
                capture_output=True, text=True,
            )
            if res.returncode == 0 and res.stdout.strip().startswith("{"):
                j = json.loads(res.stdout)
                if j.get("status") == "success":
                    comp = str(j.get("org") or j.get("isp") or j.get("asname") or "").strip()[:64]
                    if comp:
                        company = comp
                    _, asn_val = _parse_ipinfo_org(j.get("as"))
                    if asn_val and not asn:
                        asn = asn_val
                    cc = str(j.get("countryCode") or "").strip().upper()
                    if len(cc) == 2 and not country:
                        country = cc
                    rev = normalize_site_host(j.get("reverse") or "")
                    if rev and not rdns:
                        rdns = rev
        except Exception:
            pass

    return company, asn, country, rdns


def _save_ip_intel_entry(ip_str, company, asn, country, rdns):
    now_i = int(time.time())
    with _stats_lock:
        if len(_ip_company_mem) > 8000:
            _ip_company_mem.clear()
        _ip_company_mem[ip_str] = (company, asn, country, rdns, float(now_i))
        _rdns_cache[ip_str] = (rdns or company, float(now_i))
        _ip_company_inflight.discard(ip_str)
    if company or rdns:
        try:
            with _stats_db_lock:
                conn = _stats_db_connect()
                try:
                    _ensure_stats_schema(conn)
                    conn.execute(
                        "INSERT INTO ip_intel_cache(ip, company, asn, country, rdns, updated_at) VALUES(?,?,?,?,?,?) "
                        "ON CONFLICT(ip) DO UPDATE SET company=excluded.company, asn=excluded.asn, "
                        "country=excluded.country, rdns=excluded.rdns, updated_at=excluded.updated_at",
                        (ip_str, company, asn, country, rdns, now_i),
                    )
                    conn.commit()
                finally:
                    conn.close()
        except Exception:
            pass


def _resolve_and_cache_ip_intel(ip_str):
    try:
        comp, asn, cc, rdns = _fetch_ip_company_info(ip_str)
        _save_ip_intel_entry(ip_str, comp, asn, cc, rdns)
        return comp, asn, cc, rdns
    except Exception:
        with _stats_lock:
            _ip_company_inflight.discard(ip_str)
        return "", "", "", ""


def _rdns_lookup_worker(ip_str):
    comp, asn, cc, ptr_norm = _resolve_and_cache_ip_intel(ip_str)
    with _stats_lock:
        if len(_rdns_cache) > 8000:
            _rdns_cache.clear()
        _rdns_cache[ip_str] = (ptr_norm or comp, time.time())
        _rdns_inflight.discard(ip_str)


def _resolve_site_for_flow(client_ip, remote_ip, now_ts, client_port=0, proto=0):
    if client_ip and client_port and proto:
        chit = _conn_domain_map.get((client_ip, int(client_port), remote_ip, int(proto)))
        if chit and (now_ts - chit[1]) < 7200.0:
            return chit[0]
    hit = _flow_domain_map.get((client_ip, remote_ip))
    if hit and (now_ts - hit[1]) < 7200.0:
        return hit[0]
    ghit = _ip_domain_map.get(remote_ip)
    if ghit and (now_ts - ghit[1]) < 7200.0:
        return ghit[0]
    rhit = _rdns_cache.get(remote_ip)
    if rhit and (now_ts - rhit[1]) < 21600.0:
        return normalize_site_host(rhit[0]) or remote_ip
    if not os.environ.get("PIVOTUNNEL_SKIP_RDNS") and remote_ip not in _rdns_inflight and len(_rdns_inflight) < 24:
        _rdns_inflight.add(remote_ip)
        try:
            _rdns_executor.submit(_rdns_lookup_worker, remote_ip)
        except Exception:
            _rdns_inflight.discard(remote_ip)
    return remote_ip


def _build_excluded_flow_ips(cfg=None):
    c = cfg or get_network_config()
    excl = set(RESERVED_DEVICE_IPS)
    gw = c.get("gateway") or {}
    mt = c.get("mikrotik") or {}
    for val in (gw.get("lan_ip"), gw.get("dns_ip"), mt.get("main_host"), mt.get("ap_host")):
        if val:
            excl.add(val)
    for it in c.get("isps") or []:
        for k in ("gw_ip", "bind_ip", "tun_local_ip", "tun_remote_ip", "mt_host"):
            if it.get(k):
                excl.add(it[k])
    return excl


def _classify_flow_endpoint(ip_str, excluded_ips, cfg):
    """Return ('client'|'public'|'ignore')."""
    if ip_str in excluded_ips or _is_tunnel_p2p_ip(ip_str, cfg):
        return "ignore"
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except Exception:
        return "ignore"
    if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
        return "ignore"
    if ip_obj.is_private:
        return "client"
    if ip_obj.is_global:
        return "public"
    return "ignore"


def _ingest_netflow_records(records, now_ts=None):
    """Attribute decoded NetFlow v5 records to per-device site/IP buckets."""
    if not records:
        return 0
    ts = now_ts if now_ts is not None else time.time()
    sec_ts = int(ts)
    hour_ts = int(datetime.fromtimestamp(ts).replace(minute=0, second=0, microsecond=0).timestamp())
    min_ts = (sec_ts // 60) * 60

    cfg = get_network_config()
    excluded_ips = _build_excluded_flow_ips(cfg)
    ingested = 0

    with _stats_lock:
        dev_names = dict(_dev_ip_name_map)
        for src_ip, sp, dst_ip, dp, prot, octets in records:
            c_src = _classify_flow_endpoint(src_ip, excluded_ips, cfg)
            c_dst = _classify_flow_endpoint(dst_ip, excluded_ips, cfg)
            if c_src == "client" and c_dst == "public":
                direction, client_ip, client_port, remote_ip = "tx", src_ip, sp, dst_ip
            elif c_src == "public" and c_dst == "client":
                direction, client_ip, client_port, remote_ip = "rx", dst_ip, dp, src_ip
            else:
                continue

            dev_name = dev_names.get(client_ip) or client_ip
            site_host = _resolve_site_for_flow(client_ip, remote_ip, ts, client_port=client_port, proto=prot)
            h_cur = _pending_site_hourly.setdefault((hour_ts, dev_name, site_host, remote_ip), [0, 0, 0])
            m_cur = _pending_site_minute.setdefault((min_ts, dev_name, site_host, remote_ip), [0, 0, 0])
            if direction == "tx":
                h_cur[0] += octets
                m_cur[0] += octets
            else:
                h_cur[1] += octets
                m_cur[1] += octets
            h_cur[2] += 1
            m_cur[2] += 1

            lb_key = (dev_name, site_host)
            bmap = _site_live_buckets.setdefault(lb_key, {})
            sb = bmap.setdefault(sec_ts, [0, 0])
            sb[0 if direction == "tx" else 1] += octets
            ingested += 1

        # Keep live sliding window bounded
        if len(_site_live_buckets) > 4000 or (sec_ts % 30 == 0):
            cut = sec_ts - 90
            for k in list(_site_live_buckets.keys()):
                bm = _site_live_buckets[k]
                for sk in [s for s in bm if s < cut]:
                    bm.pop(sk, None)
                if not bm:
                    _site_live_buckets.pop(k, None)

        if (ts - _last_db_flush) >= 6.0:
            try:
                _stats_flush_pending_locked()
            except Exception:
                pass
    return ingested


def _inspect_ipv4_packet(ip_pkt, now_ts=None):
    """Extract DNS answers, QUIC Initial SNI, TLS ClientHello SNI, and HTTP Host from a raw IPv4 packet."""
    if not ip_pkt or len(ip_pkt) < 20 or (ip_pkt[0] >> 4) != 4:
        return
    ihl = (ip_pkt[0] & 0x0F) * 4
    if ihl < 20 or ihl >= len(ip_pkt):
        return
    proto = ip_pkt[9]
    src_ip = socket.inet_ntoa(ip_pkt[12:16])
    dst_ip = socket.inet_ntoa(ip_pkt[16:20])
    l4 = ip_pkt[ihl:]
    ts = now_ts or time.time()
    if proto == 17 and len(l4) >= 8:
        sp, dp = struct.unpack("!HH", l4[:4])
        if sp == 53:
            for dom, ans_ip in parse_dns_answers(l4[8:]):
                _record_domain_hint(dst_ip, ans_ip, dom, ts)
        elif dp == 443 and len(l4) >= 38:
            sni = parse_quic_sni(l4[8:])
            if sni:
                _record_domain_hint(src_ip, dst_ip, sni, ts, client_port=sp, proto=17)
    elif proto == 6 and len(l4) >= 20:
        sp, dp = struct.unpack("!HH", l4[:4])
        doff = (l4[12] >> 4) * 4
        if doff < 20 or doff >= len(l4):
            return
        pl = l4[doff:]
        if not pl:
            return
        if len(pl) >= 43 and pl[0] == 0x16 and pl[5] == 0x01:
            sni = parse_tls_sni(pl)
            if sni:
                _record_domain_hint(src_ip, dst_ip, sni, ts, client_port=sp, proto=6)
        elif dp in (80, 8080):
            host = parse_http_host(pl)
            if host:
                _record_domain_hint(src_ip, dst_ip, host, ts, client_port=sp, proto=6)


def _header_sniffer_loop():
    """Low-overhead kernel-BPF listener capturing DNS A/CNAME/HTTPS responses, QUIC SNI, TLS SNI, and HTTP Host headers."""
    while True:
        socks = []
        sel = selectors.DefaultSelector()
        try:
            proto_all = socket.htons(0x0003)
            cfg = get_network_config()
            tun_names = {it.get("tun_name", "") for it in cfg.get("isps") or [] if it.get("tun_name")}
            for iface in os.listdir("/sys/class/net"):
                if not (iface.startswith("tun-") or iface in tun_names or iface.startswith("ens") or iface.startswith("eth") or iface.startswith("enp")):
                    continue
                if iface == "tunl0":
                    continue
                is_tun = iface.startswith("tun-") or iface in tun_names
                try:
                    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, proto_all)
                    _attach_ipv4_sniffer_bpf(s, eth_offset=0 if is_tun else 14)
                    s.bind((iface, 0x0003))
                    s.setblocking(False)
                    sel.register(s, selectors.EVENT_READ, (iface, is_tun))
                    socks.append(s)
                except Exception:
                    try:
                        s.close()
                    except Exception:
                        pass
            _netflow_runtime["sniffer_active"] = bool(socks)
            last_rescan = time.monotonic()
            while (time.monotonic() - last_rescan) < 120.0:
                events = sel.select(timeout=2.0)
                if not events:
                    continue
                now_ts = time.time()
                for key, _ in events:
                    _iface, is_tun = key.data
                    try:
                        pkt, addr = key.fileobj.recvfrom(4096)
                    except OSError:
                        continue
                    eth_off = 14 if (not is_tun or addr[2] == 1) else 0
                    if eth_off == 14 and (len(pkt) < 14 or pkt[12:14] != b"\x08\x00"):
                        continue
                    _inspect_ipv4_packet(pkt[eth_off:], now_ts)
        except Exception:
            _netflow_runtime["sniffer_active"] = False
            time.sleep(5.0)
        finally:
            _netflow_runtime["sniffer_active"] = False
            sel.close()
            for s in socks:
                try:
                    s.close()
                except Exception:
                    pass


def _tzsp_sniffer_loop():
    """Receive lightweight rate-limited TZSP header mirrors from MikroTik for Direct/Bypass connections."""
    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
            except Exception:
                pass
            sock.bind(("0.0.0.0", TZSP_PORT))
            sock.settimeout(5.0)
            _netflow_runtime["tzsp_active"] = True
            while True:
                try:
                    data, _addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                ip_pkt = decode_tzsp_packet(data)
                if ip_pkt:
                    _inspect_ipv4_packet(ip_pkt, time.time())
                    _netflow_runtime["tzsp_packets"] += 1
        except Exception:
            _netflow_runtime["tzsp_active"] = False
            time.sleep(5.0)
        finally:
            _netflow_runtime["tzsp_active"] = False
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def _netflow_collector_loop():
    """Listen for MikroTik NetFlow v5 UDP datagrams on NETFLOW_PORT."""
    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            except Exception:
                pass
            sock.bind(("0.0.0.0", NETFLOW_PORT))
            sock.settimeout(5.0)
            _netflow_runtime["active"] = True
            while True:
                try:
                    data, _addr = sock.recvfrom(8192)
                except socket.timeout:
                    with _stats_lock:
                        if (_pending_site_hourly or _pending_site_minute) and (time.time() - _last_db_flush) >= 6.0:
                            try:
                                _stats_flush_pending_locked()
                            except Exception:
                                pass
                    continue
                recs = decode_netflow_v5_packet(data)
                if recs:
                    n = _ingest_netflow_records(recs)
                    _netflow_runtime["packets"] += 1
                    _netflow_runtime["records"] += n
                    _netflow_runtime["last_rx_at"] = time.time()
        except Exception:
            _netflow_runtime["active"] = False
            time.sleep(5.0)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def _parse_ts_param(val):
    if val is None or val == "":
        return None
    s = str(val).strip()
    if s.isdigit():
        return int(s)
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return int(datetime.strptime(s, fmt).timestamp())
        except ValueError:
            continue
    raise ValueError("فرمت تاریخ یا بازه زمانی نامعتبر است")


def _resolve_site_window(range_key="24h", hours=None, minutes=None, from_ts=None, to_ts=None, now_ts=None):
    now_i = int(now_ts if now_ts is not None else time.time())
    if from_ts is not None or to_ts is not None:
        s_ts = _parse_ts_param(from_ts)
        e_ts = _parse_ts_param(to_ts) if to_ts is not None else now_i
        if s_ts is None:
            s_ts = max(0, e_ts - 86400)
        if e_ts <= s_ts:
            raise ValueError("زمان پایان باید بزرگ‌تر از زمان شروع باشد")
        span = e_ts - s_ts
        use_min = (span <= 48 * 3600) and (s_ts >= now_i - 48 * 3600)
        return s_ts, e_ts, ("minute" if use_min else "hour"), "custom"

    if minutes is not None and str(minutes).strip():
        m_val = max(1, min(60 * 24 * 90, int(minutes)))
        s_ts = now_i - m_val * 60
        return s_ts, now_i, ("minute" if m_val <= 48 * 60 else "hour"), f"{m_val}m"

    if hours is not None and str(hours).strip():
        h_val = max(1, min(24 * 90, int(hours)))
        s_ts = now_i - h_val * 3600
        return s_ts, now_i, ("minute" if h_val <= 48 else "hour"), f"{h_val}h"

    rk = (range_key or "24h").strip().lower()
    alias = {
        "1h": (3600, "minute", "1h"),
        "hour": (3600, "minute", "1h"),
        "24h": (86400, "minute", "24h"),
        "1d": (86400, "minute", "24h"),
        "day": (86400, "minute", "24h"),
        "7d": (7 * 86400, "hour", "7d"),
        "1w": (7 * 86400, "hour", "7d"),
        "week": (7 * 86400, "hour", "7d"),
        "30d": (30 * 86400, "hour", "30d"),
        "1m": (30 * 86400, "hour", "30d"),
        "month": (30 * 86400, "hour", "30d"),
    }
    span_s, gran, norm_rk = alias.get(rk, (86400, "minute", "24h"))
    return now_i - span_s, now_i, gran, norm_rk


def get_device_sites_stats(device="", range_key="24h", hours=None, minutes=None, from_ts=None, to_ts=None, query="", limit=100, sort_by="total_bytes", sort_dir="desc", apps=None):
    """Return per-site/IP volume and bandwidth breakdown for one or all devices over any timeframe, flexibly sorted."""
    now_ts = time.time()
    start_ts, end_ts, gran, norm_range = _resolve_site_window(
        range_key=range_key, hours=hours, minutes=minutes, from_ts=from_ts, to_ts=to_ts, now_ts=now_ts
    )
    dev_filter = (device or "").strip()
    if dev_filter.lower() in ("all", "__all__"):
        dev_filter = ""
    q_low = (query or "").strip().lower()
    app_sel_list = []
    if isinstance(apps, (list, tuple, set)):
        app_sel_list = [str(a).strip() for a in apps if str(a).strip()]
    elif isinstance(apps, str) and apps.strip():
        s_app = apps.strip()
        if s_app.startswith("["):
            try:
                parsed_apps = json.loads(s_app)
                if isinstance(parsed_apps, list):
                    app_sel_list = [str(a).strip() for a in parsed_apps if str(a).strip()]
            except Exception:
                app_sel_list = []
        else:
            app_sel_list = [a.strip() for a in s_app.split(",") if a.strip()]
    app_sel_low = {a.lower() for a in app_sel_list}
    try:
        lim = max(1, min(500, int(limit or 100)))
    except Exception:
        lim = 100

    bucket_step = 60 if gran == "minute" else 3600
    if gran == "minute":
        b_start = (start_ts // bucket_step) * bucket_step
        b_end = (end_ts // bucket_step) * bucket_step
    else:
        b_start = int(datetime.fromtimestamp(start_ts).replace(minute=0, second=0, microsecond=0).timestamp())
        b_end = int(datetime.fromtimestamp(end_ts).replace(minute=0, second=0, microsecond=0).timestamp())

    table = "site_usage_minute" if gran == "minute" else "site_usage_hourly"
    ts_col = "min_ts" if gran == "minute" else "hour_ts"

    # Snapshot pending in-memory buffers + live sliding rates + known devices
    with _stats_lock:
        pend_src = _pending_site_minute if gran == "minute" else _pending_site_hourly
        pend_items = list(pend_src.items())
        known_devs = set(_dev_ip_name_map.values()) | set(_live_stats["devices"].keys())
        rdns_snap = dict(_rdns_cache)
        cut_live = int(now_ts) - 65
        live_map = {}
        for (dn, sh), bm in _site_live_buckets.items():
            if dev_filter and dn != dev_filter:
                continue
            l_tx = sum(v[0] for sec, v in bm.items() if sec >= cut_live)
            l_rx = sum(v[1] for sec, v in bm.items() if sec >= cut_live)
            if l_tx or l_rx:
                cur = live_map.setdefault(sh, [0.0, 0.0])
                cur[0] += l_tx / 60.0
                cur[1] += l_rx / 60.0
        rt_snap = dict(_netflow_runtime)

    agg = {}  # site_host -> {"tx": int, "rx": int, "flows": int, "ips": set()}
    with _stats_db_lock:
        conn = _stats_db_connect()
        try:
            _ensure_stats_schema(conn)
            for (dn,) in conn.execute("SELECT DISTINCT dev_name FROM device_hourly"):
                known_devs.add(dn)
            for (dn,) in conn.execute("SELECT DISTINCT dev_name FROM site_usage_hourly"):
                known_devs.add(dn)
            for (dn,) in conn.execute("SELECT DISTINCT dev_name FROM site_usage_minute"):
                known_devs.add(dn)

            sql = (
                f"SELECT site_host, remote_ip, COALESCE(SUM(tx_bytes),0), COALESCE(SUM(rx_bytes),0), COALESCE(SUM(flows),0) "
                f"FROM {table} WHERE {ts_col} >= ? AND {ts_col} <= ? "
            )
            params = [b_start, b_end]
            if dev_filter:
                sql += "AND dev_name = ? "
                params.append(dev_filter)
            sql += "GROUP BY site_host, remote_ip"
            for sh, rip, tx, rx, fl in conn.execute(sql, params):
                entry = agg.setdefault(sh, {"tx": 0, "rx": 0, "flows": 0, "ips": set()})
                entry["tx"] += int(tx)
                entry["rx"] += int(rx)
                entry["flows"] += int(fl)
                if rip:
                    entry["ips"].add(rip)
        finally:
            conn.close()

    for (bts, dn, sh, rip), (tx, rx, fl) in pend_items:
        if bts < b_start or bts > b_end:
            continue
        if dev_filter and dn != dev_filter:
            continue
        entry = agg.setdefault(sh, {"tx": 0, "rx": 0, "flows": 0, "ips": set()})
        entry["tx"] += int(tx)
        entry["rx"] += int(rx)
        entry["flows"] += int(fl)
        if rip:
            entry["ips"].add(rip)

    span_sec = max(1, end_ts - start_ts)
    grand_tx = sum(v["tx"] for v in agg.values())
    grand_rx = sum(v["rx"] for v in agg.values())
    grand_total = grand_tx + grand_rx

    rows_out = []
    app_opts_agg = {}  # eff_label -> [total_bytes, count]
    ds_state = {}
    if os.path.isfile(DIRECT_SITES_FILE):
        try:
            with _sites_lock:
                with open(DIRECT_SITES_FILE, "r", encoding="utf-8") as f:
                    ds_state = json.load(f)
        except Exception:
            ds_state = {}
    direct_set = {
        str(x.get("domain") or "").strip()
        for x in (ds_state.get("domains") or [])
        if isinstance(x, dict) and x.get("enabled", True) and x.get("domain")
    }
    blk_state = get_blocked_sites_state()
    blocked_set = {str(x.get("target") or "").strip() for x in (blk_state.get("items") or []) if x.get("enabled", True)}
    direct_matchers = _compile_site_matchers(direct_set)
    blocked_matchers = _compile_site_matchers(blocked_set)

    intel_map = {}
    raw_ips_needed = set()
    for sh, v in agg.items():
        if _is_ip_literal(sh):
            raw_ips_needed.add(sh)
        elif v["ips"]:
            raw_ips_needed.add(sorted(v["ips"])[0])

    if raw_ips_needed:
        now_i = int(now_ts)
        with _stats_lock:
            for ip_k in list(raw_ips_needed):
                mhit = _ip_company_mem.get(ip_k)
                if mhit and ((now_i - int(mhit[4])) < 604800 if (mhit[0] or mhit[3]) else (now_i - int(mhit[4])) < 300):
                    intel_map[ip_k] = (mhit[0], mhit[1], mhit[2], mhit[3])
        missing_db = [ip_k for ip_k in raw_ips_needed if ip_k not in intel_map]
        if missing_db:
            with _stats_db_lock:
                conn = _stats_db_connect()
                try:
                    _ensure_stats_schema(conn)
                    for i_off in range(0, len(missing_db), 200):
                        chunk = missing_db[i_off:i_off + 200]
                        ph = ",".join("?" for _ in chunk)
                        for ip_k, comp, asn, cc, rdns_v, upd in conn.execute(
                            f"SELECT ip, company, asn, country, rdns, updated_at FROM ip_intel_cache WHERE ip IN ({ph})",
                            chunk,
                        ):
                            if (now_i - int(upd or 0)) < 604800 and (comp or rdns_v):
                                intel_map[ip_k] = (comp or "", asn or "", cc or "", rdns_v or "")
                                with _stats_lock:
                                    _ip_company_mem[ip_k] = (comp or "", asn or "", cc or "", rdns_v or "", float(upd or now_i))
                finally:
                    conn.close()

        # Proactively resolve top missing raw-IP rows (up to 10 in parallel within 1.8s budget)
        if not os.environ.get("PIVOTUNNEL_SKIP_RDNS"):
            priority_missing = [
                sh for sh, _v in sorted(agg.items(), key=lambda kv: kv[1]["tx"] + kv[1]["rx"], reverse=True)
                if _is_ip_literal(sh) and sh not in intel_map
            ][:12]
            futs = {}
            for ip_k in priority_missing[:8]:
                with _stats_lock:
                    if ip_k in _ip_company_inflight:
                        continue
                    _ip_company_inflight.add(ip_k)
                try:
                    futs[ip_k] = _ip_company_executor.submit(_resolve_and_cache_ip_intel, ip_k)
                except Exception:
                    with _stats_lock:
                        _ip_company_inflight.discard(ip_k)
            if futs:
                deadline = time.monotonic() + 1.8
                for ip_k, fut in futs.items():
                    rem_t = max(0.05, deadline - time.monotonic())
                    try:
                        res_t = fut.result(timeout=rem_t)
                        if res_t and (res_t[0] or res_t[3]):
                            intel_map[ip_k] = res_t
                    except Exception:
                        pass
            for ip_k in priority_missing[8:]:
                with _stats_lock:
                    if ip_k in _ip_company_inflight:
                        continue
                    _ip_company_inflight.add(ip_k)
                try:
                    _ip_company_executor.submit(_resolve_and_cache_ip_intel, ip_k)
                except Exception:
                    with _stats_lock:
                        _ip_company_inflight.discard(ip_k)

    for sh, v in agg.items():
        ips_sorted = sorted(v["ips"])
        is_raw_ip = _is_ip_literal(sh)
        lookup_ip = sh if is_raw_ip else (ips_sorted[0] if ips_sorted else "")
        i_tup = intel_map.get(lookup_ip) if lookup_ip else None
        comp_hint = (i_tup[0] if i_tup else "")
        asn_hint = (i_tup[1] if i_tup else "")
        cc_hint = (i_tup[2] if i_tup else "")
        rdns_hint = (i_tup[3] if (is_raw_ip and i_tup) else "")
        if is_raw_ip and not rdns_hint and sh in v["ips"]:
            rh = rdns_snap.get(sh)
            if rh and rh[0] and "." in rh[0] and " " not in rh[0]:
                rdns_hint = rh[0]
        app_name, app_desc = _classify_site_service(sh, company=comp_hint, rdns=rdns_hint, asn=asn_hint)
        if q_low:
            hay = " ".join([sh, rdns_hint, comp_hint, asn_hint, app_name, app_desc] + ips_sorted).lower()
            if q_low not in hay:
                continue
        tot = v["tx"] + v["rx"]
        eff_app_lbl = app_name or comp_hint or "__other__"
        ao = app_opts_agg.setdefault(eff_app_lbl, [0, 0])
        ao[0] += tot
        ao[1] += 1
        if app_sel_low:
            cands_low = {eff_app_lbl.lower()}
            if app_name:
                cands_low.add(app_name.lower())
            if comp_hint:
                cands_low.add(comp_hint.lower())
            if not (cands_low & app_sel_low):
                continue
        lr = live_map.get(sh, [0.0, 0.0])
        l_tx = round(lr[0], 1)
        l_rx = round(lr[1], 1)
        sh_low = sh.lower()
        rule_st = "blocked" if _site_matches_rules(sh_low, blocked_matchers) else ("direct" if _site_matches_rules(sh_low, direct_matchers) else "")
        rows_out.append({
            "site": sh,
            "is_ip": is_raw_ip,
            "rdns": rdns_hint,
            "company": comp_hint,
            "asn": asn_hint,
            "country": cc_hint,
            "app": app_name,
            "app_desc": app_desc,
            "ips": ips_sorted[:5],
            "ip_count": len(ips_sorted),
            "tx_bytes": v["tx"],
            "rx_bytes": v["rx"],
            "total_bytes": tot,
            "flows": v["flows"],
            "share_pct": round((tot / grand_total) * 100.0, 1) if grand_total > 0 else 0.0,
            "avg_bps": round(tot / span_sec, 1),
            "tx_bps": l_tx,
            "rx_bps": l_rx,
            "total_bps": round(l_tx + l_rx, 1),
            "rule_status": rule_st,
        })

    skey = (sort_by or "total_bytes").strip().lower()
    if skey not in ("total_bytes", "rx_bytes", "tx_bytes", "site", "app", "bw", "flows"):
        skey = "total_bytes"
    sdir = "asc" if (sort_dir or "desc").strip().lower() == "asc" else "desc"
    rev = (sdir == "desc")

    def _sort_key(r):
        if skey == "site":
            return (r["site"].lower(),)
        if skey == "app":
            lbl = (r.get("app") or r.get("company") or "").lower()
            return (lbl, r["total_bytes"])
        if skey == "bw":
            eff = r["total_bps"] if r["total_bps"] > 0 else r["avg_bps"]
            return (eff, r["total_bytes"])
        return (r[skey], r["total_bytes"])

    rows_out.sort(key=lambda r: (r["site"].lower()))
    rows_out.sort(key=_sort_key, reverse=rev)
    has_filter = bool(q_low or app_sel_low)
    matched_tx = sum(r["tx_bytes"] for r in rows_out) if has_filter else grand_tx
    matched_rx = sum(r["rx_bytes"] for r in rows_out) if has_filter else grand_rx
    matched_tot = matched_tx + matched_rx
    app_options = [
        {"value": k, "label": k, "bytes": v[0], "count": v[1]}
        for k, v in sorted(app_opts_agg.items(), key=lambda kv: (kv[0] == "__other__", -kv[1][0], kv[0].lower()))
    ]
    return {
        "device": dev_filter or "all",
        "devices": sorted(known_devs, key=lambda s: s.lower()),
        "range": norm_range,
        "granularity": gran,
        "from_ts": start_ts,
        "to_ts": end_ts,
        "sort_by": skey,
        "sort_dir": sdir,
        "apps": app_sel_list,
        "app_options": app_options,
        "total_tx_bytes": matched_tx,
        "total_rx_bytes": matched_rx,
        "total_bytes": matched_tot,
        "site_count": len(rows_out),
        "collector": rt_snap,
        "blocked_items": blk_state.get("items", []),
        "sites": rows_out[:lim],
    }


# ---------------- AP 4.100 Wi-Fi Management ----------------

_ap_wifi_lock = threading.Lock()
_ap_cache_lock = threading.Lock()
_ap_scan_cache = {}
_ap_fresh_bssids = set()
_ap_last_status = None
_AP_SCAN_CACHE_TTL = 600.0
_ap_deep_lock = threading.Lock()
_ap_deep_state = {
    "running": False,
    "stop_requested": False,
    "started_at": 0.0,
    "duration_sec": 90,
    "elapsed_sec": 0,
    "pass_num": 0,
    "total_passes": 6,
    "found_count": 0,
    "error": "",
    "last_finished_at": 0.0,
}


def _ros_escape(val):
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError("کاراکتر غیرمجاز در ورودی")
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")


def _signal_bars(dbm):
    if dbm is None:
        return 0
    if dbm >= -55:
        return 4
    if dbm >= -67:
        return 3
    if dbm >= -78:
        return 2
    return 1


def _ap_profile_name(ssid_clean):
    if ssid_clean in ("default", "external-wifi"):
        return f"wifi-{ssid_clean}"
    return ssid_clean


def _parse_ap_wifi_status_output(raw):
    sections = {"MON": [], "WL": [], "DHCP": [], "PROFS": []}
    cur = None
    for ln in raw.splitlines():
        s = ln.strip()
        if s == "===MON===":
            cur = "MON"
        elif s == "===WL===":
            cur = "WL"
        elif s == "===DHCP===":
            cur = "DHCP"
        elif s == "===PROFS===":
            cur = "PROFS"
        elif cur and s:
            sections[cur].append(ln)

    mon = {}
    for ln in sections["MON"]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip()
            if k and " " not in k:
                mon[k] = v.strip()

    wl_text = " ".join(x.strip() for x in sections["WL"])
    wl_ssid = ""
    wl_sec = ""
    m_ssid = re.search(r'\bssid=(?:"([^"]*)"|(\S+))', wl_text)
    if m_ssid:
        wl_ssid = m_ssid.group(1) if m_ssid.group(1) is not None else m_ssid.group(2)
    m_sec = re.search(r'\bsecurity-profile=(?:"([^"]*)"|(\S+))', wl_text)
    if m_sec:
        wl_sec = m_sec.group(1) if m_sec.group(1) is not None else m_sec.group(2)

    dhcp_text = " ".join(x.strip() for x in sections["DHCP"])
    dhcp_status = ""
    ip_addr = ""
    gw_addr = ""
    for pat, key in ((r'\bstatus=(\S+)', "st"), (r'\baddress=(\S+)', "ip"), (r'\bgateway=(\S+)', "gw")):
        m = re.search(pat, dhcp_text)
        if m:
            if key == "st":
                dhcp_status = m.group(1)
            elif key == "ip":
                ip_addr = m.group(1)
            else:
                gw_addr = m.group(1)

    saved_profiles = []
    for ln in sections["PROFS"]:
        m_n = re.search(r'\bname=(?:"([^"]+)"|(\S+))', ln)
        m_m = re.search(r'\bmode=(\S+)', ln)
        if m_n:
            pname = m_n.group(1) if m_n.group(1) is not None else m_n.group(2)
            pmode = m_m.group(1) if m_m else ""
            if pname and pmode != "none":
                saved_profiles.append(pname)

    sig_dbm = None
    if mon.get("signal-strength"):
        m_sig = re.search(r"(-?\d+)", mon["signal-strength"])
        if m_sig:
            sig_dbm = int(m_sig.group(1))

    ccq = None
    if mon.get("tx-ccq"):
        m_ccq = re.search(r"(\d+)", mon["tx-ccq"])
        if m_ccq:
            ccq = int(m_ccq.group(1))

    status_str = mon.get("status", "unknown")
    return {
        "connected": status_str == "connected-to-ess",
        "status": status_str,
        "ssid": mon.get("ssid") or wl_ssid,
        "bssid": mon.get("bssid", ""),
        "channel": mon.get("channel", ""),
        "signal_dbm": sig_dbm,
        "signal_bars": _signal_bars(sig_dbm),
        "tx_rate": mon.get("tx-rate", ""),
        "rx_rate": mon.get("rx-rate", ""),
        "tx_ccq": ccq,
        "ip": ip_addr,
        "gateway": gw_addr,
        "dhcp_status": dhcp_status,
        "security_profile": wl_sec,
        "saved_profiles": saved_profiles,
    }


def ap_wifi_status():
    _, _, _, iface = _get_ap_ssh_target()
    esc_if = _ros_escape(iface)
    script = (
        f':put "===MON==="; /interface wireless monitor "{esc_if}" once; '
        f':put "===WL==="; /interface wireless print terse without-paging where name="{esc_if}"; '
        f':put "===DHCP==="; /ip dhcp-client print detail without-paging where interface="{esc_if}"; '
        ':put "===PROFS==="; /interface wireless security-profiles print terse without-paging'
    )
    raw = _ap_ssh(script, timeout=10)
    return _parse_ap_wifi_status_output(raw)


def _parse_ap_scan_output(raw):
    # Parse dynamically without fixed column widths so UTF-8/long/spaced SSIDs and varied column sets never truncate
    ap_map = {}
    for raw_ln in (raw or "").replace("\r", "\n").splitlines():
        ln = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw_ln).strip()
        if not ln or ln.startswith(("Flags:", "Columns:", "ADDRESS")):
            continue
        m = re.match(r"^(?:([A-Z]{1,4})\s+)?([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b(.*)$", ln)
        if not m:
            continue
        flags = (m.group(1) or "").upper()
        bssid = m.group(2).upper()
        rest = m.group(3)
        m_tail = re.search(r"(?:^|\s)((?:2\d{3}|5\d{3})/\S+)\s+(-?\d+)\b", rest)
        if not m_tail:
            continue
        ssid = rest[:m_tail.start()].strip()
        channel = m_tail.group(1).strip()
        sig_dbm = int(m_tail.group(2))
        prev = ap_map.get(bssid)
        if prev:
            if ssid:
                prev["ssid"] = ssid
                prev["hidden"] = False
            prev["channel"] = channel
            if sig_dbm > prev["signal_dbm"]:
                prev["signal_dbm"] = sig_dbm
                prev["signal_bars"] = _signal_bars(sig_dbm)
            if "P" in flags:
                prev["secured"] = True
        else:
            ap_map[bssid] = {
                "bssid": bssid,
                "ssid": ssid,
                "hidden": not bool(ssid),
                "channel": channel,
                "signal_dbm": sig_dbm,
                "signal_bars": _signal_bars(sig_dbm),
                "active": False,
                "secured": "P" in flags,
            }
    return list(ap_map.values())


def _deep_scan_snapshot():
    with _ap_deep_lock:
        d = dict(_ap_deep_state)
        if d["running"] and d["started_at"] > 0:
            d["elapsed_sec"] = min(d["duration_sec"], max(0, int(time.time() - d["started_at"])))
        return d


def _merge_ap_cache(fresh_aps, now):
    global _ap_fresh_bssids
    with _ap_cache_lock:
        for ap in fresh_aps:
            prev_entry = _ap_scan_cache.get(ap["bssid"])
            merged_ap = dict(ap)
            if prev_entry:
                prev_data = prev_entry["data"]
                if not merged_ap.get("ssid") and prev_data.get("ssid"):
                    merged_ap["ssid"] = prev_data["ssid"]
                    merged_ap["hidden"] = False
                if prev_data.get("secured"):
                    merged_ap["secured"] = True
            _ap_scan_cache[ap["bssid"]] = {"data": merged_ap, "ts": now}
        expired = [k for k, v in _ap_scan_cache.items() if (now - v["ts"]) > _AP_SCAN_CACHE_TTL]
        for k in expired:
            del _ap_scan_cache[k]
        _ap_fresh_bssids = {ap["bssid"] for ap in fresh_aps}


def _build_ap_network_list(status):
    now = time.time()
    st = status or {}
    cur_ssid = st.get("ssid", "")
    cur_bssid = (st.get("bssid") or "").upper()
    saved_set = set(st.get("saved_profiles") or [])
    merged = []
    seen_bssids = set()
    with _ap_cache_lock:
        cache_items = list(_ap_scan_cache.items())
        fresh_set = set(_ap_fresh_bssids)
    for bssid, entry in cache_items:
        if (now - entry["ts"]) > _AP_SCAN_CACHE_TTL:
            continue
        item = dict(entry["data"])
        item["fresh"] = bssid in fresh_set
        merged.append(item)
        seen_bssids.add(bssid)
    if cur_bssid and cur_bssid not in seen_bssids and st.get("connected"):
        merged.append({
            "bssid": cur_bssid,
            "ssid": cur_ssid,
            "hidden": not bool(cur_ssid),
            "channel": st.get("channel", ""),
            "signal_dbm": st.get("signal_dbm") if st.get("signal_dbm") is not None else -60,
            "signal_bars": st.get("signal_bars") or 2,
            "active": True,
            "secured": st.get("security_profile") != "default",
            "fresh": True,
        })
    for ap in merged:
        ap["active"] = bool(
            st.get("connected") and (
                (cur_bssid and ap["bssid"] == cur_bssid) or (cur_ssid and ap["ssid"] == cur_ssid)
            )
        )
        ap_pname = _ap_profile_name(ap["ssid"]) if ap["ssid"] else ""
        ap["saved"] = bool(
            ap["ssid"] and (
                ap["ssid"] in saved_set
                or ap_pname in saved_set
                or (ap["active"] and st.get("security_profile") != "default")
            )
        )
    merged.sort(key=lambda x: (not x["active"], x["hidden"], -(x["signal_dbm"] if x["signal_dbm"] is not None else -100), x["ssid"].lower()))
    return merged


def _ap_deep_scan_worker():
    global _ap_last_status
    total_passes = 10
    try:
        for idx in range(1, total_passes + 1):
            with _ap_deep_lock:
                if _ap_deep_state["stop_requested"]:
                    break
                _ap_deep_state["pass_num"] = idx
            with _ap_wifi_lock:
                with _ap_deep_lock:
                    if _ap_deep_state["stop_requested"]:
                        break
                status = ap_wifi_status()
                _ap_last_status = status
                _, _, _, iface = _get_ap_ssh_target()
                bg_flag = "yes" if status.get("connected") else "no"
                dur = 8 if bg_flag == "yes" else 7
                raw_scan = _ap_ssh(
                    f'/interface wireless scan "{_ros_escape(iface)}" duration={dur} background={bg_flag}',
                    timeout=22,
                )
                fresh_aps = _parse_ap_scan_output(raw_scan)
                _merge_ap_cache(fresh_aps, time.time())
                if bg_flag == "no":
                    _ap_last_status = ap_wifi_status()
            with _ap_deep_lock:
                _ap_deep_state["found_count"] = len(_ap_scan_cache)
                _ap_deep_state["elapsed_sec"] = min(90, max(0, int(time.time() - _ap_deep_state["started_at"])))
                if _ap_deep_state["stop_requested"]:
                    break
            time.sleep(0.6)
    except Exception as e:
        with _ap_deep_lock:
            _ap_deep_state["error"] = str(e)
    finally:
        with _ap_deep_lock:
            _ap_deep_state["running"] = False
            _ap_deep_state["stop_requested"] = False
            _ap_deep_state["elapsed_sec"] = min(90, max(0, int(time.time() - _ap_deep_state["started_at"]))) if _ap_deep_state["started_at"] else 90
            _ap_deep_state["found_count"] = len(_ap_scan_cache)
            _ap_deep_state["last_finished_at"] = time.time()


def ap_wifi_start_deep_scan():
    global _ap_last_status
    with _ap_deep_lock:
        if not _ap_deep_state["running"]:
            _ap_deep_state.update({
                "running": True,
                "stop_requested": False,
                "started_at": time.time(),
                "duration_sec": 90,
                "elapsed_sec": 0,
                "pass_num": 0,
                "total_passes": 10,
                "found_count": len(_ap_scan_cache),
                "error": "",
            })
            t = threading.Thread(target=_ap_deep_scan_worker, daemon=True)
            t.start()
    status = _ap_last_status
    if not status and _ap_wifi_lock.acquire(blocking=False):
        try:
            status = ap_wifi_status()
            _ap_last_status = status
        finally:
            _ap_wifi_lock.release()
    return {
        "status": status or {},
        "networks": _build_ap_network_list(status),
        "deep_scan": _deep_scan_snapshot(),
        "scan_mode": "deep_bg",
    }


def ap_wifi_stop_deep_scan():
    with _ap_deep_lock:
        if _ap_deep_state["running"]:
            _ap_deep_state["stop_requested"] = True
    return ap_wifi_scan_state()


def ap_wifi_scan_state():
    global _ap_last_status
    status = _ap_last_status
    if _ap_wifi_lock.acquire(blocking=False):
        try:
            status = ap_wifi_status()
            _ap_last_status = status
        except Exception:
            pass
        finally:
            _ap_wifi_lock.release()
    return {
        "status": status or {},
        "networks": _build_ap_network_list(status),
        "deep_scan": _deep_scan_snapshot(),
    }


def ap_wifi_scan(deep=False):
    global _ap_last_status
    if deep:
        return ap_wifi_start_deep_scan()
    now = time.time()
    with _ap_wifi_lock:
        status = ap_wifi_status()
        _ap_last_status = status
        _, _, _, iface = _get_ap_ssh_target()
        was_connected = bool(status.get("connected"))
        bg_flag = "yes" if was_connected else "no"
        dur = 8 if was_connected else 7
        raw_scan = _ap_ssh(
            f'/interface wireless scan "{_ros_escape(iface)}" duration={dur} background={bg_flag}',
            timeout=25,
        )
        fresh_aps = _parse_ap_scan_output(raw_scan)
        _merge_ap_cache(fresh_aps, now)
        if not was_connected:
            status = ap_wifi_status()
            _ap_last_status = status
    return {
        "status": status,
        "networks": _build_ap_network_list(status),
        "deep_scan": _deep_scan_snapshot(),
        "scan_mode": "background" if was_connected else "foreground",
    }


def ap_wifi_connect(ssid, password="", security="auto"):
    ssid_clean = (ssid or "").strip()
    if not ssid_clean or len(ssid_clean.encode("utf-8")) > 32:
        raise ValueError("نام شبکه وای‌فای (SSID) نامعتبر است")
    pw = password if isinstance(password, str) else ""
    sec = (security or "auto").strip().lower()
    if sec not in ("auto", "open", "wpa"):
        raise ValueError("نوع امنیت نامعتبر است")

    with _ap_deep_lock:
        if _ap_deep_state["running"]:
            _ap_deep_state["stop_requested"] = True

    esc_ssid = _ros_escape(ssid_clean)
    prof_name = _ap_profile_name(ssid_clean)
    esc_prof = _ros_escape(prof_name)
    with _ap_wifi_lock:
        cur = ap_wifi_status()
        _, _, _, iface = _get_ap_ssh_target()
        esc_if = _ros_escape(iface)
        saved_set = set(cur.get("saved_profiles") or [])

        if sec == "open":
            ros = (
                f'/interface wireless set [find name="{esc_if}"] disabled=no ssid="{esc_ssid}" security-profile=default; '
                f':do {{ /ip dhcp-client release [find interface="{esc_if}" status=bound] }} on-error={{}}'
            )
        else:
            if not pw:
                if prof_name in saved_set:
                    target_prof = esc_prof
                elif ssid_clean in saved_set:
                    target_prof = esc_ssid
                elif cur.get("ssid") == ssid_clean and cur.get("security_profile") and cur.get("security_profile") != "default":
                    target_prof = _ros_escape(cur["security_profile"])
                else:
                    raise ValueError("برای اتصال به شبکه رمزدار، رمز عبور (حداقل ۸ کاراکتر) را وارد کنید")
                ros = (
                    f'/interface wireless set [find name="{esc_if}"] disabled=no ssid="{esc_ssid}" security-profile="{target_prof}"; '
                    f':do {{ /ip dhcp-client release [find interface="{esc_if}" status=bound] }} on-error={{}}'
                )
            else:
                if len(pw) < 8 or len(pw) > 63:
                    raise ValueError("رمز عبور Wi-Fi (WPA/WPA2) باید بین ۸ تا ۶۳ کاراکتر باشد")
                esc_pw = _ros_escape(pw)
                ros = (
                    f':local sp [/interface wireless security-profiles find name="{esc_prof}"]; '
                    f':if ([:len $sp] = 0) do={{ /interface wireless security-profiles add name="{esc_prof}"; }}; '
                    f'/interface wireless security-profiles set [find name="{esc_prof}"] '
                    'mode=dynamic-keys authentication-types=wpa2-psk,wpa-psk unicast-ciphers=aes-ccm,tkip group-ciphers=aes-ccm,tkip management-protection=allowed '
                    f'wpa-pre-shared-key="{esc_pw}" wpa2-pre-shared-key="{esc_pw}"; '
                    f'/interface wireless set [find name="{esc_if}"] disabled=no ssid="{esc_ssid}" security-profile="{esc_prof}"; '
                    f':do {{ /ip dhcp-client release [find interface="{esc_if}" status=bound] }} on-error={{}}'
                )

        try:
            _ap_ssh(ros, timeout=25)
        except Exception as exc:
            # Verify whether RouterOS already applied the target SSID before connection dropped/timed out
            time.sleep(1.0)
            probe_st = None
            try:
                probe_st = ap_wifi_status()
            except Exception:
                probe_st = None
            if not (probe_st and probe_st.get("ssid") == ssid_clean):
                raise exc

        latest = cur
        renewed = False
        for i in range(12):
            time.sleep(1.5)
            latest = ap_wifi_status()
            if latest.get("connected") and latest.get("ssid") == ssid_clean:
                if latest.get("ip") and latest.get("dhcp_status") == "bound":
                    break
                if not renewed and i >= 1:
                    try:
                        _ap_ssh(f'/ip dhcp-client renew [find interface="{esc_if}"]', timeout=10)
                    except Exception:
                        pass
                    renewed = True
        return latest


def ap_wifi_disconnect():
    with _ap_wifi_lock:
        _, _, _, iface = _get_ap_ssh_target()
        esc_if = _ros_escape(iface)
        ros = (
            f'/interface wireless set [find name="{esc_if}"] ssid="" security-profile=default; '
            f':do {{ /ip dhcp-client release [find interface="{esc_if}" status=bound] }} on-error={{}}'
        )
        _ap_ssh(ros, timeout=18)
        time.sleep(0.8)
        return ap_wifi_status()


def ap_wifi_forget(ssid):
    ssid_clean = (ssid or "").strip()
    if not ssid_clean:
        raise ValueError("نام شبکه مشخص نشده است")
    prof_name = _ap_profile_name(ssid_clean)
    esc_prof = _ros_escape(prof_name)
    esc_ssid = _ros_escape(ssid_clean)
    with _ap_wifi_lock:
        cur = ap_wifi_status()
        _, _, _, iface = _get_ap_ssh_target()
        esc_if = _ros_escape(iface)
        parts = []
        if cur.get("ssid") == ssid_clean:
            parts.append(f'/interface wireless set [find name="{esc_if}"] ssid="" security-profile=default; ')
            parts.append(f':do {{ /ip dhcp-client release [find interface="{esc_if}" status=bound] }} on-error={{}}; ')
        parts.append(f'/interface wireless security-profiles remove [find name="{esc_prof}"]; ')
        if prof_name != ssid_clean:
            parts.append(f'/interface wireless security-profiles remove [find name="{esc_ssid}"]; ')
        _ap_ssh("".join(parts), timeout=18)
        return ap_wifi_status()


_cpu_lock = threading.Lock()
_cpu_prev = None
_cpu_last_pct = 0.0


def _read_proc_stat_cpu():
    with open("/proc/stat", "r", encoding="utf-8") as f:
        line = f.readline()
    parts = [int(x) for x in line.split()[1:]]
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    total = sum(parts)
    return total, idle


def _get_cpu_usage_pct():
    global _cpu_prev, _cpu_last_pct
    with _cpu_lock:
        t2, i2 = _read_proc_stat_cpu()
        now = time.monotonic()
        if _cpu_prev is None:
            time.sleep(0.15)
            t1, i1 = t2, i2
            t2, i2 = _read_proc_stat_cpu()
            now = time.monotonic()
            dt = max(1, t2 - t1)
            pct = max(0.0, min(100.0, (1.0 - (i2 - i1) / dt) * 100.0))
            _cpu_last_pct = round(pct, 1)
            _cpu_prev = (t2, i2, now)
            return _cpu_last_pct
        t1, i1, prev_ts = _cpu_prev
        if (now - prev_ts) >= 0.4 and t2 > t1:
            dt = t2 - t1
            pct = max(0.0, min(100.0, (1.0 - (i2 - i1) / dt) * 100.0))
            _cpu_last_pct = round(pct, 1)
            _cpu_prev = (t2, i2, now)
        return _cpu_last_pct


def get_system_status():
    def svc_state(name):
        return subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True).stdout.strip()

    td_out = subprocess.run(["timedatectl", "status"], capture_output=True, text=True).stdout
    synced = "System clock synchronized: yes" in td_out
    utc_time, local_time = "", ""
    for line in td_out.splitlines():
        if "Universal time:" in line:
            utc_time = line.split("Universal time:", 1)[1].strip()
        elif "Local time:" in line:
            local_time = line.split("Local time:", 1)[1].strip()

    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        meminfo = f.read()
    mem_total = int(re.search(r"MemTotal:\s+(\d+)", meminfo).group(1))
    mem_avail = int(re.search(r"MemAvailable:\s+(\d+)", meminfo).group(1))

    with open("/proc/loadavg", "r", encoding="utf-8") as f:
        load1 = f.read().split()[0]
    with open("/proc/uptime", "r", encoding="utf-8") as f:
        up_sec = int(float(f.read().split()[0]))

    cpu_used = _get_cpu_usage_pct()
    cpu_free = round(max(0.0, 100.0 - cpu_used), 1)
    cpu_cores = os.cpu_count() or 1

    du = shutil.disk_usage("/")
    ipt = subprocess.run(["sudo", "-n", "/usr/sbin/iptables", "-w", "-t", "mangle", "-nvL", "V2RAY"], capture_output=True, text=True).stdout

    return {
        "xray": svc_state("xray.service"),
        "tproxy": svc_state("v2ray-tproxy.service"),
        "timesyncd": svc_state("systemd-timesyncd.service"),
        "clock_synced": synced,
        "utc_time": utc_time,
        "local_time": local_time,
        "active_profile": get_active_profile(),
        "load1": load1,
        "uptime_sec": up_sec,
        "cpu_used_pct": cpu_used,
        "cpu_free_pct": cpu_free,
        "cpu_cores": cpu_cores,
        "mem_used_mb": (mem_total - mem_avail) // 1024,
        "mem_total_mb": mem_total // 1024,
        "disk_used_gb": round((du.total - du.free) / (1024 ** 3), 1),
        "disk_total_gb": round(du.total / (1024 ** 3), 1),
        "tproxy_table": ipt,
    }


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "HTTP"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(45)

    def log_message(self, fmt, *args):
        pass

    def _add_security_headers(self, csp=None):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Cache-Control", "no-store")
        if csp:
            self.send_header("Content-Security-Policy", csp)

    def _enforce_lan(self):
        if not is_lan_client(self.client_address[0]):
            self._json({"ok": False, "error": "Forbidden"}, status=403)
            return False
        raw_host = (self.headers.get("Host", "") or "").strip().lower()
        if raw_host.startswith("["):
            host_only = raw_host[1:].split("]", 1)[0]
        else:
            host_only = raw_host.split(":", 1)[0]
        gw_ip = str(get_network_config()["gateway"]["lan_ip"]).strip().lower()
        if host_only not in ("localhost", "127.0.0.1", "::1", gw_ip) and not is_lan_client(host_only):
            self._json({"ok": False, "error": "Invalid Host header"}, status=403)
            return False
        return True

    def _get_session_token(self):
        raw = self.headers.get("Cookie", "")
        c = cookies.SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return ""
        return c["xp_sid"].value if "xp_sid" in c else ""

    def _require_auth(self, check_csrf=False):
        tok = self._get_session_token()
        sess = get_session(tok)
        if not sess:
            self._json({"ok": False, "error": "auth_required"}, status=401)
            return None
        if check_csrf:
            ct = (self.headers.get("Content-Type", "") or "").lower()
            if not ct.startswith("application/json"):
                self._json({"ok": False, "error": "Content-Type نامعتبر"}, status=415)
                return None
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if origin and urlparse(origin).netloc != host:
                self._json({"ok": False, "error": "درخواست بین‌دامنه‌ای مسدود شد (Origin mismatch)"}, status=403)
                return None
            hdr_csrf = self.headers.get("X-CSRF-Token", "")
            if not hdr_csrf or not hmac.compare_digest(hdr_csrf, sess["csrf"]):
                self._json({"ok": False, "error": "توکن CSRF نامعتبر است"}, status=403)
                return None
        return sess

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length < 0 or length > 512 * 1024:
            raise ValueError("حجم درخواست نامعتبر است")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _json(self, obj, status=200, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers("default-src 'none'; frame-ancestors 'none'")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._enforce_lan():
            return
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query)

        if path == "/":
            nonce = secrets.token_urlsafe(16)
            with open(HTML_FILE, "r", encoding="utf-8") as f:
                html = f.read().replace("__CSP_NONCE__", nonce)
            data = html.encode("utf-8")
            csp = (
                f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
                f"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self._add_security_headers(csp)
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/auth/check":
            sess = get_session(self._get_session_token())
            if sess:
                self._json({"ok": True, "authenticated": True, "csrf_token": sess["csrf"], "network": get_network_config()})
            else:
                self._json({"ok": True, "authenticated": False})
            return

        if not self._require_auth(check_csrf=False):
            return

        try:
            if path == "/api/status":
                st = get_system_status()
                st["network"] = get_network_config()
                self._json({"ok": True, "data": st})
            elif path == "/api/check-ip":
                self._json({"ok": True, "data": check_socks_ip(SOCKS_PORT)})
            elif path == "/api/check-dns":
                domain = (qs.get("domain", ["youtube.com"])[0] or "youtube.com").strip()
                if not re.match(r"^[A-Za-z0-9.-]{1,128}$", domain):
                    raise ValueError("دامنه نامعتبر است")
                t0 = time.monotonic()
                res = subprocess.run(["dig", "+time=4", "+tries=1", "+short", f"@{LAN_DNS_IP}", domain, "A"], capture_output=True, text=True)
                ms = int((time.monotonic() - t0) * 1000)
                ips = [x.strip() for x in res.stdout.splitlines() if x.strip()]
                self._json({"ok": True, "data": {"domain": domain, "ips": ips, "latency_ms": ms}})
            elif path == "/api/profiles":
                active = get_active_profile()
                items = []
                if os.path.isdir(PROFILES_DIR):
                    for fn in sorted(os.listdir(PROFILES_DIR)):
                        if fn.endswith(".json") and not os.path.islink(os.path.join(PROFILES_DIR, fn)):
                            meta = extract_profile_meta(os.path.join(PROFILES_DIR, fn))
                            items.append({"filename": fn, "name": fn[:-5], "active": fn == active, **meta})
                self._json({"ok": True, "data": items})
            elif path == "/api/profile":
                fn = safe_profile_name(qs.get("name", [""])[0])
                p = safe_profile_path(fn)
                if not os.path.isfile(p):
                    raise FileNotFoundError("پروفایل پیدا نشد")
                with open(p, "r", encoding="utf-8") as f:
                    content = f.read()
                self._json({"ok": True, "data": {"filename": fn, "name": fn[:-5], "content": content}})
            elif path == "/api/logs":
                lines = max(10, min(300, int(qs.get("lines", ["80"])[0])))
                flt = (qs.get("filter", [""])[0] or "").strip().lower()
                res = subprocess.run(["journalctl", "-u", "xray", "-n", str(lines), "--no-pager"], capture_output=True, text=True)
                log_lines = res.stdout.splitlines()
                if flt:
                    log_lines = [ln for ln in log_lines if flt in ln.lower()]
                ipt = subprocess.run(["sudo", "-n", "/usr/sbin/iptables", "-w", "-t", "mangle", "-nvL", "V2RAY"], capture_output=True, text=True).stdout
                self._json({"ok": True, "data": {"logs": "\n".join(log_lines), "iptables": ipt}})
            elif path == "/api/mt/overview":
                ov = mt_get_overview()
                ov["rates"] = get_stats_live()["devices"]
                self._json({"ok": True, "data": ov})
            elif path == "/api/stats/live":
                self._json({"ok": True, "data": get_stats_live()})
            elif path == "/api/stats/summary":
                per = (qs.get("period", ["day"])[0] or "day").strip().lower()
                self._json({"ok": True, "data": get_stats_summary(per)})
            elif path == "/api/stats/sites":
                dev = (qs.get("device", [""])[0] or "").strip()
                rng = (qs.get("range", ["24h"])[0] or "24h").strip().lower()
                hrs = qs.get("hours", [None])[0]
                mins = qs.get("minutes", [None])[0]
                f_ts = qs.get("from", [None])[0]
                t_ts = qs.get("to", [None])[0]
                q_str = (qs.get("q", [""])[0] or "").strip()
                app_list = [a.strip() for a in qs.get("app", []) if a.strip()]
                if not app_list and qs.get("apps"):
                    app_list = qs.get("apps", [""])[0]
                lim = qs.get("limit", ["100"])[0]
                s_by = (qs.get("sort_by", ["total_bytes"])[0] or "total_bytes").strip().lower()
                s_dir = (qs.get("sort_dir", ["desc"])[0] or "desc").strip().lower()
                self._json({"ok": True, "data": get_device_sites_stats(
                    device=dev, range_key=rng, hours=hrs, minutes=mins,
                    from_ts=f_ts, to_ts=t_ts, query=q_str, limit=lim,
                    sort_by=s_by, sort_dir=s_dir, apps=app_list,
                )})
            elif path == "/api/mt/night-links":
                self._json({"ok": True, "data": mt_night_links_status()})
            elif path == "/api/mt/ap/wifi/status":
                self._json({"ok": True, "data": ap_wifi_status()})
            elif path == "/api/mt/ap/wifi/scan-state":
                self._json({"ok": True, "data": ap_wifi_scan_state()})
            elif path == "/api/auto-test":
                self._json({"ok": True, "data": get_auto_test_status()})
            elif path == "/api/direct-sites":
                self._json({"ok": True, "data": format_direct_sites_state(ensure_direct_sites())})
            elif path == "/api/blocked-sites":
                self._json({"ok": True, "data": get_blocked_sites_state()})
            elif path == "/api/settings/isps":
                self._json({"ok": True, "data": get_enabled_isps_state()})
            elif path == "/api/settings/network":
                cfg = get_network_config()
                self._json({
                    "ok": True,
                    "data": {
                        "config": cfg,
                        "routeros_script": generate_routeros_script(cfg),
                        "ssh_key_exists": os.path.isfile(MT_KEY),
                        "known_hosts_exists": os.path.isfile(MT_KNOWN_HOSTS),
                    },
                })
            elif path == "/api/settings/abuseipdb":
                self._json({"ok": True, "data": get_abuseipdb_public_state()})
            elif path == "/api/subs":
                self._json({"ok": True, "data": subs_list()})
            else:
                self._json({"ok": False, "error": "Not found"}, status=404)
        except Exception as e:
            self._json({"ok": False, "error": str(e)}, status=400)

    def do_POST(self):
        if not self._enforce_lan():
            return
        u = urlparse(self.path)
        path = u.path
        client_ip = self.client_address[0]

        if path == "/api/login":
            allowed, wait_sec = check_rate_limit(client_ip)
            if not allowed:
                self._json({"ok": False, "error": f"تلاش ناموفق بیش از حد؛ {wait_sec} ثانیه دیگر امتحان کنید"}, status=429)
                return
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if origin and urlparse(origin).netloc != host:
                self._json({"ok": False, "error": "Origin نامعتبر"}, status=403)
                return
            try:
                body = self._read_json()
            except Exception:
                self._json({"ok": False, "error": "درخواست نامعتبر"}, status=400)
                return
            try:
                pw = body.get("password", "")
                if not isinstance(pw, str) or not verify_pw(pw):
                    record_login_failure(client_ip)
                    time.sleep(0.35)
                    self._json({"ok": False, "error": "رمز عبور اشتباه است"}, status=403)
                    return
                clear_login_failures(client_ip)
                tok, csrf = create_session(self._get_session_token())
                cookie_val = f"xp_sid={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"
                self._json({"ok": True, "csrf_token": csrf, "network": get_network_config()}, extra_headers={"Set-Cookie": cookie_val})
            except Exception as e:
                self._json({"ok": False, "error": f"خطا در ثبت نشست: {e}"}, status=500)
            return

        if path == "/api/logout":
            sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            delete_session(self._get_session_token())
            self._json({"ok": True}, extra_headers={"Set-Cookie": "xp_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            return

        if not self._require_auth(check_csrf=True):
            return

        try:
            body = self._read_json()
            if path == "/api/change-password":
                old_pw = body.get("old_password", "")
                new_pw = body.get("new_password", "")
                if not isinstance(old_pw, str) or not isinstance(new_pw, str):
                    raise ValueError("ورودی نامعتبر")
                if not verify_pw(old_pw):
                    raise ValueError("رمز عبور فعلی اشتباه است")
                if len(new_pw) < 6:
                    raise ValueError("رمز عبور جدید باید حداقل ۶ کاراکتر باشد")
                set_pw(new_pw)
                clear_all_sessions()
                tok, csrf = create_session()
                cookie_val = f"xp_sid={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"
                self._json({"ok": True, "csrf_token": csrf, "network": get_network_config()}, extra_headers={"Set-Cookie": cookie_val})
            elif path == "/api/service":
                act = body.get("action")
                if act == "restart_xray":
                    subprocess.run(["sudo", "-n", "/bin/systemctl", "restart", "xray.service"], check=True)
                elif act == "restart_tproxy":
                    subprocess.run(["sudo", "-n", "/bin/systemctl", "restart", "v2ray-tproxy.service"], check=True)
                elif act == "sync_time":
                    subprocess.run(["sudo", "-n", "/usr/bin/timedatectl", "set-ntp", "true"], check=True)
                    subprocess.run(["sudo", "-n", "/bin/systemctl", "restart", "systemd-timesyncd.service"], check=True)
                else:
                    raise ValueError("عملیات نامعتبر")
                self._json({"ok": True})
            elif path == "/api/profile/save":
                raw_name = (body.get("name", "") or "").strip()
                if isinstance(body.get("chain_hops"), list) and body["chain_hops"]:
                    cfg = build_chain_config(body["chain_hops"], remarks=raw_name)
                    gw = _xray_apply.build_gateway_config(cfg)
                    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                        json.dump(gw, tf, indent=2, ensure_ascii=False)
                        tmp_path = tf.name
                    try:
                        res = subprocess.run(["/usr/local/bin/xray", "run", "-test", "-c", tmp_path], capture_output=True, text=True)
                        if res.returncode != 0:
                            raise ValueError("ساختار زنجیره توسط هسته Xray تایید نشد")
                    finally:
                        if os.path.exists(tmp_path):
                            os.remove(tmp_path)
                else:
                    cfg = parse_input_config(body.get("content", ""))
                raw_name = (body.get("name", "") or "").strip()
                if not raw_name:
                    rem = unicodedata.normalize("NFKD", cfg.get("remarks", "") or "")
                    rem = re.sub(r"[^A-Za-z0-9._-]+", "_", rem).strip("._-")
                    raw_name = rem[:40] if rem else f"profile_{int(time.time())}"
                fn = safe_profile_name(raw_name)
                if not cfg.get("remarks"):
                    cfg["remarks"] = fn[:-5]
                os.makedirs(PROFILES_DIR, exist_ok=True)
                dest = safe_profile_path(fn)
                with open(dest, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, indent=2, ensure_ascii=False)
                os.chmod(dest, 0o640)
                with _auto_lock:
                    at = load_auto_test_data()
                    if fn in at["matrix"]:
                        del at["matrix"][fn]
                        save_auto_test_data(at)
                if body.get("apply") or fn == get_active_profile():
                    subprocess.run(["sudo", "-n", "/usr/local/bin/xray-apply", dest], check=True)
                else:
                    dev_used = any(isinstance(v, dict) and v.get("enabled", True) and v.get("profile") == fn for v in load_device_routes().values())
                    if dev_used:
                        reapply_active_xray()
                self._json({"ok": True, "filename": fn})
            elif path == "/api/profile/apply":
                fn = safe_profile_name(body.get("name", ""))
                dest = safe_profile_path(fn)
                if not os.path.isfile(dest):
                    raise FileNotFoundError("پروفایل پیدا نشد")
                subprocess.run(["sudo", "-n", "/usr/local/bin/xray-apply", dest], check=True)
                try:
                    reconcile_auto_isp_devices()
                except Exception:
                    pass
                time.sleep(1.2)
                self._json({"ok": True, "data": check_socks_ip(SOCKS_PORT)})
            elif path == "/api/profile/delete":
                fn = safe_profile_name(body.get("name", ""))
                if fn == get_active_profile():
                    raise ValueError("پروفایل فعال قابل حذف نیست؛ ابتدا پروفایل دیگری را فعال کنید")
                dest = safe_profile_path(fn)
                if not os.path.isfile(dest):
                    raise FileNotFoundError("پروفایل پیدا نشد")
                os.remove(dest)
                dev_routes = load_device_routes()
                changed = False
                for k in list(dev_routes.keys()):
                    ent = dev_routes[k]
                    if not isinstance(ent, dict):
                        continue
                    cands = [x for x in (ent.get("auto_profiles") or []) if x != fn]
                    if len(cands) != len(ent.get("auto_profiles") or []):
                        ent["auto_profiles"] = cands
                        changed = True
                    if ent.get("profile") == fn:
                        del dev_routes[k]
                        changed = True
                if changed:
                    save_device_routes(dev_routes)
                    reapply_active_xray()
                    try:
                        reconcile_auto_isp_devices()
                    except Exception:
                        pass
                with _auto_lock:
                    at = load_auto_test_data()
                    if fn in at["matrix"]:
                        del at["matrix"][fn]
                        save_auto_test_data(at)
                self._json({"ok": True})
            elif path == "/api/profile/rename":
                old_fn = safe_profile_name(body.get("old_name", ""))
                new_fn = safe_profile_name(body.get("new_name", ""))
                old_p = safe_profile_path(old_fn)
                new_p = safe_profile_path(new_fn)
                if not os.path.isfile(old_p):
                    raise FileNotFoundError("پروفایل مبدا پیدا نشد")
                if os.path.exists(new_p):
                    raise ValueError("پروفایلی با این نام جدید از قبل وجود دارد")
                was_active = (old_fn == get_active_profile())
                os.rename(old_p, new_p)
                dev_routes = load_device_routes()
                changed = False
                for k, v in dev_routes.items():
                    if not isinstance(v, dict):
                        continue
                    if v.get("profile") == old_fn:
                        v["profile"] = new_fn
                        changed = True
                    cands = [new_fn if x == old_fn else x for x in (v.get("auto_profiles") or [])]
                    if cands != (v.get("auto_profiles") or []):
                        v["auto_profiles"] = cands
                        changed = True
                if changed:
                    save_device_routes(dev_routes)
                with _auto_lock:
                    at = load_auto_test_data()
                    if old_fn in at["matrix"]:
                        at["matrix"][new_fn] = at["matrix"].pop(old_fn)
                        save_auto_test_data(at)
                if was_active:
                    subprocess.run(["sudo", "-n", "/usr/local/bin/xray-apply", new_p], check=True)
                elif changed:
                    reapply_active_xray()
                self._json({"ok": True, "filename": new_fn})
            elif path == "/api/profile/test":
                fn = safe_profile_name(body.get("name", ""))
                isp = (body.get("isp", "auto") or "auto").strip()
                skip_reconcile = bool(body.get("skip_reconcile", False))
                if isp != "auto" and isp not in ISP_INFO:
                    raise ValueError("ISP نامعتبر است")
                bind_ip = ISP_INFO[isp]["bind_ip"] if isp in ISP_INFO else None
                data = test_profile_isolated(fn, bind_ip=bind_ip, with_speed=True, isp_name=(isp if isp in ISP_INFO else "auto"), test_kind="manual_profile")
                data["isp"] = isp
                if isp in ISP_INFO:
                    record_matrix_cell(fn, isp, data)
                    if not skip_reconcile:
                        try:
                            data["auto_switched"] = reconcile_auto_isp_devices(target_profile=fn, force=True)
                        except Exception:
                            data["auto_switched"] = []
                    else:
                        data["auto_switched"] = []
                self._json({"ok": True, "data": data})
            elif path == "/api/auto-test/config":
                res = set_auto_test_interval(body.get("interval_min", 0))
                self._json({"ok": True, "data": res})
            elif path == "/api/auto-test/run":
                res = trigger_auto_test_now()
                self._json({"ok": True, "data": res})
            elif path == "/api/auto-test/stop":
                res = stop_auto_test()
                self._json({"ok": True, "data": res})
            elif path == "/api/direct-sites/settings":
                res = set_direct_sites_settings(bool(body.get("enabled", True)), bool(body.get("bypass_ir_tld", True)))
                self._json({"ok": True, "data": res})
            elif path == "/api/direct-sites/add":
                res = add_direct_sites(body.get("domains_text", ""), body.get("category", "سفارشی"), body.get("note", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/direct-sites/toggle":
                res = toggle_direct_site(body.get("domain", ""), bool(body.get("enabled", True)))
                self._json({"ok": True, "data": res})
            elif path == "/api/direct-sites/delete":
                res = delete_direct_site(body.get("domain", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/direct-sites/reset-defaults":
                res = reset_default_direct_sites(body.get("mode", "merge"))
                self._json({"ok": True, "data": res})
            elif path == "/api/blocked-sites/add":
                res = add_blocked_sites(body.get("target") or body.get("domains_text", ""), body.get("note", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/blocked-sites/delete":
                res = delete_blocked_site(body.get("target", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/settings/isps":
                res = set_enabled_isps(body.get("enabled_isps", []))
                self._json({"ok": True, "data": res})
            elif path == "/api/settings/network":
                raw_cfg = body.get("config") if isinstance(body.get("config"), dict) else body
                apply_sys = bool(body.get("apply_system", False))
                res = save_network_config(raw_cfg, apply_system=apply_sys)
                self._json({"ok": True, "data": res})
            elif path == "/api/settings/network/test-ssh":
                res = test_mikrotik_ssh(
                    target=(body.get("target") or "main").strip(),
                    host=body.get("host"),
                    port=body.get("port"),
                    user=body.get("user"),
                )
                self._json({"ok": True, "data": res})
            elif path == "/api/settings/abuseipdb":
                res = save_abuseipdb_settings(
                    api_key=body.get("api_key"),
                    enabled=body.get("enabled", True),
                    max_age_days=body.get("max_age_days", 90),
                    clear=bool(body.get("clear", False)),
                )
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/device/set":
                res = mt_set_device(
                    body.get("ips") or body.get("ip", ""),
                    body.get("mode", "vpn"),
                    body.get("isp", "auto"),
                    bool(body.get("enabled", True)),
                    body.get("comment", ""),
                    body.get("profile", "default"),
                    body.get("orig_ip"),
                    body.get("orig_ips"),
                    bool(body.get("auto_isp", False)),
                    bool(body.get("auto_config", False)),
                    body.get("auto_profiles"),
                    bool(body.get("bypass_iran", True)),
                    body.get("bw_limit", "0"),
                )
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/device/delete":
                mt_delete_device(body.get("ips") or body.get("ip", ""))
                self._json({"ok": True})
            elif path == "/api/mt/reconcile":
                tp = (body.get("target_profile") or "").strip()
                tp_safe = safe_profile_name(tp) if tp else None
                force = bool(body.get("force", True))
                sw = reconcile_auto_isp_devices(target_profile=tp_safe, force=force)
                self._json({"ok": True, "data": {"switched": sw}})
            elif path == "/api/mt/isp/test":
                res = mt_test_isp(body.get("isp", ""), body.get("mode", "direct"))
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/night-links/set":
                res = mt_night_links_set(bool(body.get("enabled", True)), body.get("target", "all"))
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/ap/wifi/scan":
                res = ap_wifi_scan(deep=bool(body.get("deep", False)))
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/ap/wifi/scan-stop":
                res = ap_wifi_stop_deep_scan()
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/ap/wifi/connect":
                res = ap_wifi_connect(
                    body.get("ssid", ""),
                    body.get("password", ""),
                    body.get("security", "auto"),
                )
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/ap/wifi/disconnect":
                res = ap_wifi_disconnect()
                self._json({"ok": True, "data": res})
            elif path == "/api/mt/ap/wifi/forget":
                res = ap_wifi_forget(body.get("ssid", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/subs/save":
                res = subs_save_group(
                    body.get("id", ""),
                    body.get("name", ""),
                    body.get("url", ""),
                    body.get("user_agent", "v2rayNG/1.8.23"),
                    body.get("via", "auto"),
                )
                self._json({"ok": True, "data": res})
            elif path == "/api/subs/refresh":
                res = subs_refresh_group(body.get("id", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/subs/delete":
                res = subs_delete_group(body.get("id", ""))
                self._json({"ok": True, "data": res})
            elif path == "/api/subs/import":
                res = subs_import_items(body.get("items", []))
                self._json({"ok": True, "data": res})
            elif path == "/api/subs/test-uri":
                with_spd = body.get("with_speed") if "with_speed" in body else None
                res = subs_test_uri(body.get("uri", ""), body.get("isp", "auto"), with_speed=with_spd)
                self._json({"ok": True, "data": res})
            else:
                self._json({"ok": False, "error": "Not found"}, status=404)
        except Exception as e:
            self._json({"ok": False, "error": str(e)}, status=400)


class PanelHTTPServer(ThreadingHTTPServer):
    request_queue_size = 64
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    ensure_auth()
    ensure_direct_sites()
    t = threading.Thread(target=_auto_test_scheduler_loop, daemon=True)
    t.start()
    ts = threading.Thread(target=_stats_collector_loop, daemon=True)
    ts.start()
    tn = threading.Thread(target=_netflow_collector_loop, daemon=True)
    tn.start()
    tp = threading.Thread(target=_header_sniffer_loop, daemon=True)
    tp.start()
    tz = threading.Thread(target=_tzsp_sniffer_loop, daemon=True)
    tz.start()
    srv = PanelHTTPServer((LISTEN_HOST, LISTEN_PORT), PanelHandler)
    srv.serve_forever()
