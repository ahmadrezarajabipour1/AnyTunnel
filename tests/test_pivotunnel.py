import importlib.machinery
import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XRAY_APPLY_PATH = os.path.join(REPO_ROOT, "scripts", "xray-apply")
SERVER_PATH = os.path.join(REPO_ROOT, "app", "server.py")


def load_xray_apply():
    loader = importlib.machinery.SourceFileLoader("xray_apply_test", XRAY_APPLY_PATH)
    spec = importlib.util.spec_from_loader("xray_apply_test", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def load_server():
    orig_loader = importlib.machinery.SourceFileLoader

    class PatchedLoader(orig_loader):
        def __init__(self, fullname, path):
            if path == "/usr/local/bin/xray-apply" and not os.path.exists(path):
                path = XRAY_APPLY_PATH
            super().__init__(fullname, path)

    importlib.machinery.SourceFileLoader = PatchedLoader
    try:
        app_dir = os.path.join(REPO_ROOT, "app")
        if app_dir not in sys.path:
            sys.path.insert(0, app_dir)
        if "server" in sys.modules:
            return sys.modules["server"]
        import server  # noqa: E402
        return server
    finally:
        importlib.machinery.SourceFileLoader = orig_loader


SAMPLE_CLIENT_CFG = {
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "198.51.100.10",
                        "port": 443,
                        "users": [{"id": "00000000-0000-0000-0000-000000000000", "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": {"network": "tcp"},
        }
    ]
}


class PivoTunnelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.xa = load_xray_apply()
        cls.srv = load_server()

    def test_bypass_iran_routing_order(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            prof_path = os.path.join(tmpdir, "TestProf.json")
            with open(prof_path, "w", encoding="utf-8") as f:
                json.dump(SAMPLE_CLIENT_CFG, f)

            orig_pdir = self.xa.PROFILES_DIR
            orig_ldr = self.xa._load_device_routes
            orig_ldc = self.xa._load_direct_config
            orig_lnc = self.xa._load_network_config
            try:
                self.xa.PROFILES_DIR = tmpdir
                self.xa._load_network_config = lambda: (
                    "192.168.10.10",
                    12345,
                    30808,
                    [("adsl", 12341, "192.168.10.11"), ("mobinnet", 12342, "192.168.10.12")],
                )
                self.xa._load_direct_config = lambda: (True, True, ["regexp:.*\\.ir$", "domain:snapp.ir"])
                self.xa._load_device_routes = lambda: {
                    "192.168.4.199": {"mode": "vpn", "profile": "default", "isp": "mobinnet", "enabled": True, "bypass_iran": False},
                    "192.168.4.198": {"mode": "vpn", "profile": "TestProf.json", "isp": "adsl", "enabled": True, "bypass_iran": False},
                    "192.168.4.197": {"mode": "vpn", "profile": "TestProf.json", "isp": "mobinnet", "enabled": True, "bypass_iran": True},
                }
                out = self.xa.build_gateway_config(SAMPLE_CLIENT_CFG, include_device_routes=True)
            finally:
                self.xa.PROFILES_DIR = orig_pdir
                self.xa._load_device_routes = orig_ldr
                self.xa._load_direct_config = orig_ldc
                self.xa._load_network_config = orig_lnc

        rules = out["routing"]["rules"]

        def find_idx(pred):
            for i, r in enumerate(rules):
                if pred(r):
                    return i
            return -1

        i_lan = find_idx(lambda r: "192.168.0.0/16" in (r.get("ip") or []))
        i_4199 = find_idx(lambda r: r.get("source") == ["192.168.4.199"] and r.get("outboundTag") == "proxy-mobinnet")
        i_4198 = find_idx(lambda r: r.get("source") == ["192.168.4.198"] and r.get("outboundTag") == "dev_TestProf__adsl")
        i_dom = find_idx(lambda r: bool(r.get("domain")))
        i_ir = find_idx(lambda r: "geoip:ir" in (r.get("ip") or []))
        i_4197 = find_idx(lambda r: r.get("source") == ["192.168.4.197"] and r.get("outboundTag") == "dev_TestProf__mobinnet")

        self.assertTrue(all(idx >= 0 for idx in (i_lan, i_4199, i_4198, i_dom, i_ir, i_4197)))
        self.assertLess(i_lan, i_4199)
        self.assertLess(i_4199, i_dom)
        self.assertLess(i_4198, i_dom)
        self.assertLess(i_dom, i_ir)
        self.assertLess(i_ir, i_4197)

    def test_pick_fallback_route_and_reconcile(self):
        srv = self.srv
        orig = (
            srv.PROFILES_DIR,
            srv.get_best_isp_for_profile,
            srv.get_best_config_and_isp,
            srv.load_enabled_isps,
            srv.load_device_routes,
            srv.save_device_routes,
            srv._get_online_isps_set,
            srv.get_active_profile,
            srv.load_auto_test_data,
            srv.mt_ssh,
            srv.reapply_active_xray,
        )
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.PROFILES_DIR = tmpdir
                with open(os.path.join(tmpdir, "HealthyProf.json"), "w", encoding="utf-8") as pf:
                    json.dump(SAMPLE_CLIENT_CFG, pf)

                srv.get_best_isp_for_profile = lambda prof, online_isps=None, allowed_isps=None: ("mobinnet", {"tunnel_ok": True, "speed_mbps": 20.0})
                p, i, _ = srv._pick_fallback_route("JetVPN.json", {"adsl", "mobinnet"}, {"adsl", "mobinnet"})
                self.assertEqual((p, i), ("default", "mobinnet"))

                saved = {}
                mt_cmds = []
                reapplied = []
                srv.load_enabled_isps = lambda: ["adsl", "mobinnet"]
                srv.load_device_routes = lambda: {
                    "192.168.4.189": {
                        "mode": "vpn",
                        "profile": "DeadProf.json",
                        "isp": "adsl",
                        "enabled": True,
                        "auto_isp": True,
                        "auto_config": False,
                        "auto_profiles": [],
                    }
                }
                srv.save_device_routes = lambda d: saved.update(d)
                srv._get_online_isps_set = lambda allowed_isps=None: {"adsl", "mobinnet"}
                srv.get_active_profile = lambda: "JetVPN.json"
                srv.load_auto_test_data = lambda: {
                    "matrix": {
                        "DeadProf.json": {"adsl": {"tunnel_ok": False}, "mobinnet": {"tunnel_ok": False}},
                        "HealthyProf.json": {"mobinnet": {"tunnel_ok": True, "speed_mbps": 30.0, "tunnel_ms": 600}},
                    }
                }
                srv.get_best_isp_for_profile = lambda prof, online_isps=None, allowed_isps=None: (None, None)
                srv.get_best_config_and_isp = lambda proffs, online_isps=None, allowed_isps=None: ("HealthyProf.json", "mobinnet", {"tunnel_ok": True, "speed_mbps": 30.0})
                srv.ISP_INFO["adsl"] = {"id": "adsl", "label": "ADSL", "bind_ip": "192.168.10.11", "gw_ip": "192.168.1.1", "gw_mark": "GW_ADSL", "vpn_mark": "VPN_ADSL"}
                srv.ISP_INFO["mobinnet"] = {"id": "mobinnet", "label": "Mobinnet", "bind_ip": "192.168.10.12", "gw_ip": "192.168.4.80", "gw_mark": "GW_Mobinnet", "vpn_mark": "VPN_Mobinnet"}
                srv.MODE_ISP_TO_MARK[("vpn", "adsl")] = "VPN_ADSL"
                srv.MODE_ISP_TO_MARK[("vpn", "mobinnet")] = "VPN_Mobinnet"
                srv.mt_ssh = lambda cmd, **kw: mt_cmds.append(cmd) or ""
                srv.reapply_active_xray = lambda: reapplied.append(True)

                sw = srv.reconcile_auto_isp_devices(target_profile="DeadProf.json")
                self.assertEqual(len(sw), 1)
                self.assertEqual(saved["192.168.4.189"]["profile"], "HealthyProf.json")
                self.assertEqual(saved["192.168.4.189"]["isp"], "mobinnet")
                self.assertTrue(mt_cmds and "VPN_Mobinnet" in mt_cmds[0])
                self.assertEqual(len(reapplied), 1)
        finally:
            srv._net_cfg_cached = None
            srv.load_network_config()
            (
                srv.PROFILES_DIR,
                srv.get_best_isp_for_profile,
                srv.get_best_config_and_isp,
                srv.load_enabled_isps,
                srv.load_device_routes,
                srv.save_device_routes,
                srv._get_online_isps_set,
                srv.get_active_profile,
                srv.load_auto_test_data,
                srv.mt_ssh,
                srv.reapply_active_xray,
            ) = orig

    def test_mt_set_device_bypass_iran(self):
        srv = self.srv
        orig = (
            srv.mt_ssh,
            srv.load_enabled_isps,
            srv.load_device_routes,
            srv.save_device_routes,
            srv.reapply_active_xray,
        )
        try:
            store = {}
            reapplied = []
            srv.ISP_INFO["adsl"] = {"id": "adsl", "label": "ADSL", "bind_ip": "192.168.10.11", "gw_ip": "192.168.1.1", "gw_mark": "GW_ADSL", "vpn_mark": "VPN_ADSL"}
            srv.ISP_INFO["mobinnet"] = {"id": "mobinnet", "label": "Mobinnet", "bind_ip": "192.168.10.12", "gw_ip": "192.168.4.80", "gw_mark": "GW_Mobinnet", "vpn_mark": "VPN_Mobinnet"}
            srv.MODE_ISP_TO_MARK[("vpn", "adsl")] = "VPN_ADSL"
            srv.MODE_ISP_TO_MARK[("vpn", "mobinnet")] = "VPN_Mobinnet"
            srv.mt_ssh = lambda cmd, **kw: ""
            srv.load_enabled_isps = lambda: ["adsl", "mobinnet"]
            srv.load_device_routes = lambda: dict(store)
            srv.save_device_routes = lambda d: (store.clear(), store.update(d))
            srv.reapply_active_xray = lambda: reapplied.append(True)

            r1 = srv.mt_set_device("192.168.4.199", "vpn", "mobinnet", True, "Dev1", profile="default", bypass_iran=False)
            self.assertFalse(r1["bypass_iran"])
            self.assertFalse(store["192.168.4.199"]["bypass_iran"])
            self.assertEqual(len(reapplied), 1)

            r2 = srv.mt_set_device("192.168.4.199", "vpn", "mobinnet", True, "Dev1", profile="default", bypass_iran=True)
            self.assertTrue(r2["bypass_iran"])
            self.assertNotIn("192.168.4.199", store)
            self.assertEqual(len(reapplied), 2)
        finally:
            srv._net_cfg_cached = None
            srv.load_network_config()
            (
                srv.mt_ssh,
                srv.load_enabled_isps,
                srv.load_device_routes,
                srv.save_device_routes,
                srv.reapply_active_xray,
            ) = orig

    def test_reconcile_force_post_speedtest_bypasses_cooldown_and_hysteresis(self):
        import time as _time
        srv = self.srv
        orig = (
            srv.PROFILES_DIR,
            srv.get_best_config_and_isp,
            srv.load_enabled_isps,
            srv.load_device_routes,
            srv.save_device_routes,
            srv._get_online_isps_set,
            srv.get_active_profile,
            srv.load_auto_test_data,
            srv.mt_ssh,
            srv.reapply_active_xray,
            dict(srv._auto_switch_last_ts),
        )
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                for fn in ("ProfA.json", "ProfB.json"):
                    with open(os.path.join(tmpdir, fn), "w", encoding="utf-8") as f:
                        json.dump(SAMPLE_CLIENT_CFG, f)
                srv.PROFILES_DIR = tmpdir
                store = {
                    "192.168.20.85": {
                        "mode": "vpn",
                        "profile": "ProfA.json",
                        "isp": "adsl",
                        "enabled": True,
                        "auto_isp": True,
                        "auto_config": True,
                        "auto_profiles": ["ProfA.json", "ProfB.json"],
                        "comment": "Workstation",
                    }
                }
                mt_cmds = []
                reapplied = []
                srv._auto_switch_last_ts["192.168.20.85"] = _time.monotonic()
                srv.load_enabled_isps = lambda: ["adsl", "mobinnet"]
                srv.load_device_routes = lambda: {k: dict(v) for k, v in store.items()}
                srv.save_device_routes = lambda d: (store.clear(), store.update(d))
                srv._get_online_isps_set = lambda allowed_isps=None: {"adsl", "mobinnet"}
                srv.get_active_profile = lambda: "ProfA.json"
                srv.load_auto_test_data = lambda: {
                    "matrix": {
                        "ProfA.json": {"adsl": {"tunnel_ok": True, "speed_mbps": 25.0, "tunnel_ms": 600}},
                        "ProfB.json": {"mobinnet": {"tunnel_ok": True, "speed_mbps": 27.5, "tunnel_ms": 500}},
                    }
                }
                srv.get_best_config_and_isp = lambda proffs, online_isps=None, allowed_isps=None: (
                    "ProfB.json",
                    "mobinnet",
                    {"tunnel_ok": True, "speed_mbps": 27.5, "tunnel_ms": 500},
                )
                srv.ISP_INFO["adsl"] = {"id": "adsl", "label": "ADSL", "bind_ip": "192.168.10.11", "gw_ip": "192.168.1.1", "gw_mark": "GW_ADSL", "vpn_mark": "VPN_ADSL"}
                srv.ISP_INFO["mobinnet"] = {"id": "mobinnet", "label": "Mobinnet", "bind_ip": "192.168.10.12", "gw_ip": "192.168.2.1", "gw_mark": "GW_Mobinnet", "vpn_mark": "VPN_Mobinnet"}
                srv.MODE_ISP_TO_MARK[("vpn", "adsl")] = "VPN_ADSL"
                srv.MODE_ISP_TO_MARK[("vpn", "mobinnet")] = "VPN_Mobinnet"
                srv.mt_ssh = lambda cmd, **kw: mt_cmds.append(cmd) or ""
                srv.reapply_active_xray = lambda: reapplied.append(True)

                # Non-forced background check should hold during cooldown while current route works
                sw_bg = srv.reconcile_auto_isp_devices(force=False)
                self.assertEqual(sw_bg, [])

                # Post-speed-test forced reconcile must STILL hold config switch when gain is <15% (25 -> 27.5 = +10%)
                sw_below_15 = srv.reconcile_auto_isp_devices(force=True)
                self.assertEqual(sw_below_15, [])
                self.assertEqual(store["192.168.20.85"]["profile"], "ProfA.json")

                # Once candidate config is >=15% faster (25 -> 29.0 = +16%), forced reconcile switches immediately despite cooldown
                srv.get_best_config_and_isp = lambda proffs, online_isps=None, allowed_isps=None: (
                    "ProfB.json",
                    "mobinnet",
                    {"tunnel_ok": True, "speed_mbps": 29.0, "tunnel_ms": 500},
                )
                sw_forced = srv.reconcile_auto_isp_devices(force=True)
                self.assertEqual(len(sw_forced), 1)
                self.assertEqual(store["192.168.20.85"]["profile"], "ProfB.json")
                self.assertEqual(store["192.168.20.85"]["isp"], "mobinnet")
                self.assertEqual(sw_forced[0]["comment"], "Workstation")
                self.assertTrue(mt_cmds and "VPN_Mobinnet" in mt_cmds[0])
                self.assertEqual(len(reapplied), 1)
        finally:
            srv.load_network_config()
            (
                srv.PROFILES_DIR,
                srv.get_best_config_and_isp,
                srv.load_enabled_isps,
                srv.load_device_routes,
                srv.save_device_routes,
                srv._get_online_isps_set,
                srv.get_active_profile,
                srv.load_auto_test_data,
                srv.mt_ssh,
                srv.reapply_active_xray,
                orig_ts,
            ) = orig
            srv._auto_switch_last_ts.clear()
            srv._auto_switch_last_ts.update(orig_ts)

    def test_dynamic_network_config_and_routeros_script(self):
        srv = self.srv
        orig_file = srv.NETWORK_CONFIG_FILE
        orig_en = srv.ENABLED_ISPS_FILE
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.NETWORK_CONFIG_FILE = os.path.join(tmpdir, "network-config.json")
                srv.ENABLED_ISPS_FILE = os.path.join(tmpdir, "enabled-isps.json")
                srv._net_cfg_cached = None
                srv._net_cfg_mtime_ns = None

                custom = {
                    "gateway": {
                        "name": "LabTunnel",
                        "lan_ip": "10.20.0.10",
                        "iface": "ens18",
                        "subnet_cidr": "10.20.0.0/24",
                        "tproxy_port": 12345,
                        "socks_port": 30808,
                        "dns_port": 53,
                        "xray_api_port": 10085,
                        "serverzone_acl_cidr": "10.20.0.0/24",
                        "serverzone_acl_list": "ServerZone_Allow",
                        "default_mark": "LabVPN",
                    },
                    "mikrotik": {
                        "main_name": "CoreRouter",
                        "main_host": "10.20.0.1",
                        "ssh_port": 2222,
                        "ssh_user": "netops",
                        "ap_enabled": True,
                        "ap_name": "RoofAP",
                        "ap_host": "172.16.50.2",
                        "ap_ssh_port": 22,
                        "ap_ssh_user": "apops",
                        "ap_isp_id": "lte_backup",
                        "ap_iface": "wlan2",
                        "ap_clock_tz": "Europe/Berlin",
                        "night_links": [{"name": "ether1-wan", "label": "Fiber Uplink"}],
                    },
                    "isps": [
                        {
                            "id": "fiber",
                            "label": "Fiber Main",
                            "gw_ip": "192.168.100.1",
                            "mt_host": "",
                            "bind_ip": "10.20.0.11",
                            "tproxy_port": 12341,
                            "tun_name": "tun-fiber",
                            "tun_subnet": "10.250.10.0/30",
                            "tun_local_ip": "10.250.10.2",
                            "tun_remote_ip": "10.250.10.1",
                            "gw_mark": "GW_FIBER",
                            "vpn_mark": "VPN_FIBER",
                        },
                        {
                            "id": "lte_backup",
                            "label": "LTE Modem",
                            "gw_ip": "172.16.50.1",
                            "mt_host": "172.16.50.2",
                            "bind_ip": "10.20.0.12",
                            "tproxy_port": 12342,
                            "tun_name": "tun-lte",
                            "tun_subnet": "10.250.11.0/30",
                            "tun_local_ip": "10.250.11.2",
                            "tun_remote_ip": "10.250.11.1",
                            "gw_mark": "GW_LTE",
                            "vpn_mark": "VPN_LTE",
                        },
                    ],
                }
                res = srv.save_network_config(custom, apply_system=False)
                self.assertEqual(srv.MT_HOST, "10.20.0.1")
                self.assertEqual(srv.MT_AP_HOST, "172.16.50.2")
                self.assertEqual(srv.MT_PORT, "2222")
                self.assertEqual(srv.MT_USER, "netops")
                self.assertIn("fiber", srv.ISP_INFO)
                self.assertIn("lte_backup", srv.ISP_INFO)
                self.assertEqual(srv.MODE_ISP_TO_MARK[("vpn", "lte_backup")], "VPN_LTE")
                self.assertEqual(srv.MODE_ISP_TO_MARK[("vpn", "auto")], "LabVPN")
                self.assertTrue(srv._is_serverzone_net("10.20.0.55"))
                self.assertFalse(srv._is_serverzone_net("192.168.3.55"))
                self.assertIn("add name=ipip-lte_backup local-address=172.16.50.2 remote-address=10.20.0.12", res["routeros_script"])
                self.assertIn("routing-mark=VPN_FIBER", res["routeros_script"])

                # Overlong Linux tunnel interface name (>15 chars) must be rejected
                bad = json.loads(json.dumps(custom))
                bad["isps"][0]["tun_name"] = "tun-waytoolongname16"
                with self.assertRaises(ValueError):
                    srv.validate_network_config(bad)

                # Default branding must stay PivoTunnel
                self.assertEqual(srv.DEFAULT_NETWORK_CONFIG["gateway"]["name"], "PivoTunnel")
        finally:
            srv.NETWORK_CONFIG_FILE = orig_file
            srv.ENABLED_ISPS_FILE = orig_en
            srv._net_cfg_cached = None
            srv._net_cfg_mtime_ns = None
            srv.load_network_config()

    def test_scheduled_auto_test_skips_speed_on_disabled_isps_and_filters_candidates(self):
        srv = self.srv
        orig_pdir = srv.PROFILES_DIR
        orig_at = srv.AUTO_TEST_FILE
        orig_en = srv.ENABLED_ISPS_FILE
        orig_dr = srv.DEVICE_ROUTES_FILE
        orig_am = srv.ACTIVE_MARKER
        orig_tpi = srv.test_profile_isolated
        orig_rec = srv.reconcile_auto_isp_devices
        calls = []
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                pdir = os.path.join(tmpdir, "profiles")
                os.makedirs(pdir)
                for fn in ("p1.json", "p2.json", "p3.json"):
                    with open(os.path.join(pdir, fn), "w", encoding="utf-8") as f:
                        json.dump(SAMPLE_CLIENT_CFG, f)
                srv.PROFILES_DIR = pdir
                srv.AUTO_TEST_FILE = os.path.join(tmpdir, "auto-test.json")
                srv.ENABLED_ISPS_FILE = os.path.join(tmpdir, "enabled-isps.json")
                srv.DEVICE_ROUTES_FILE = os.path.join(tmpdir, "device-routes.json")
                srv.ACTIVE_MARKER = os.path.join(tmpdir, ".active_profile")
                with open(srv.ACTIVE_MARKER, "w", encoding="utf-8") as f:
                    f.write("p1.json")
                isps_list = list(srv.ISP_INFO.keys())
                en_isp = isps_list[0]
                dis_isp = isps_list[1] if len(isps_list) > 1 else isps_list[0]
                with open(srv.ENABLED_ISPS_FILE, "w", encoding="utf-8") as f:
                    json.dump({"enabled_isps": [en_isp]}, f)
                with open(srv.DEVICE_ROUTES_FILE, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "192.168.10.50": {
                                "mode": "vpn",
                                "profile": "p1.json",
                                "isp": en_isp,
                                "enabled": True,
                                "auto_isp": True,
                                "auto_config": True,
                                "auto_profiles": ["p1.json", "p2.json"],
                            }
                        },
                        f,
                    )

                def fake_test(fn, bind_ip=None, with_speed=False, isp_name=None, **kwargs):
                    calls.append((fn, isp_name, with_speed))
                    return {
                        "tcp_ok": True,
                        "tcp_ms": 20,
                        "tunnel_ok": True,
                        "tunnel_ms": 120,
                        "ip": "203.0.113.5",
                        "speed_mbps": 25.0 if with_speed else None,
                    }

                srv.test_profile_isolated = fake_test
                srv.reconcile_auto_isp_devices = lambda force=False: []

                # Scheduled run: only candidate profiles (p1, p2) and speed only on enabled ISP
                srv.run_full_matrix_scan(manual=False)
                self.assertEqual(sorted({fn for fn, _, _ in calls}), ["p1.json", "p2.json"])
                en_speeds = [ws for _, isp, ws in calls if isp == en_isp]
                self.assertTrue(en_speeds and all(en_speeds))
                if dis_isp != en_isp:
                    dis_speeds = [ws for _, isp, ws in calls if isp == dis_isp]
                    self.assertTrue(dis_speeds and not any(dis_speeds))

                # Manual run: all profiles (including p3) & all ISPs run with speed
                calls.clear()
                srv.run_full_matrix_scan(manual=True)
                self.assertEqual(sorted({fn for fn, _, _ in calls}), ["p1.json", "p2.json", "p3.json"])
                self.assertTrue(all(ws for _, _, ws in calls))
        finally:
            srv.PROFILES_DIR = orig_pdir
            srv.AUTO_TEST_FILE = orig_at
            srv.ENABLED_ISPS_FILE = orig_en
            srv.DEVICE_ROUTES_FILE = orig_dr
            srv.ACTIVE_MARKER = orig_am
            srv.test_profile_isolated = orig_tpi
            srv.reconcile_auto_isp_devices = orig_rec

    def test_measure_download_2_streams_byte_cap_4s_and_stats_logging(self):
        import sqlite3
        srv = self.srv
        self.assertEqual(srv.SPEED_TEST_STREAMS, 2)
        total_cap = srv.SPEED_TEST_BYTES_PER_STREAM * srv.SPEED_TEST_STREAMS
        self.assertGreaterEqual(total_cap, 6_000_000)
        self.assertLessEqual(total_cap, 8_000_000)
        self.assertEqual(srv.SPEED_TEST_POST_TTFB_SEC, 4.0)

        orig_probe = srv._curl_speed_probe
        orig_db = srv.STATS_DB_FILE
        orig_pend = dict(srv._pending_isp_deltas)
        orig_tpend = dict(srv._pending_test_deltas)
        try:
            srv._curl_speed_probe = lambda *a, **kw: (3_500_000.0, 0.5, 2.5, 100.0, 102.0)
            mbps, rx_b, tx_b = srv._measure_download_details(socks_port=30808)
            self.assertEqual(rx_b, 7_000_000)
            self.assertGreater(tx_b, 0)
            self.assertEqual(mbps, 28.0)

            target_isp = next(iter(srv.ISP_INFO.keys()))
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.STATS_DB_FILE = os.path.join(tmpdir, "stats.db")
                srv._pending_isp_deltas.clear()
                srv._pending_test_deltas.clear()
                srv._record_isp_probe_traffic(target_isp, rx_b, tx_b, tunnel_name="JetVPN", test_kind="auto_sched")
                srv._record_isp_probe_traffic("auto", 12288, 3072, tunnel_name="Yara10G", test_kind="manual_profile")
                conn = sqlite3.connect(srv.STATS_DB_FILE)
                try:
                    row = conn.execute("SELECT isp_name, SUM(rx_bytes), SUM(tx_bytes) FROM isp_hourly GROUP BY isp_name").fetchone()
                    trows = conn.execute("SELECT isp_name, tunnel_name, test_kind, SUM(rx_bytes), SUM(tx_bytes), SUM(test_count) FROM test_usage_hourly GROUP BY isp_name, tunnel_name, test_kind ORDER BY isp_name").fetchall()
                finally:
                    conn.close()
                self.assertEqual(row, (target_isp, 7_000_000, tx_b))
                self.assertEqual(len(trows), 2)

                rep = srv.get_test_usage_report(hours=24)
                self.assertEqual(rep["tests"], 2)
                self.assertEqual(rep["by_isp"][target_isp]["rx_bytes"], 7_000_000)
                self.assertEqual(rep["by_tunnel"]["JetVPN"]["tests"], 1)
                self.assertEqual(rep["by_tunnel"]["Yara10G"]["rx_bytes"], 12288)

                snap_path = os.path.join(tmpdir, "test-usage.json")
                self.assertTrue(os.path.isfile(snap_path))
                with open(snap_path, "r", encoding="utf-8") as sf:
                    snap = json.load(sf)
                self.assertIn(target_isp, snap["all_time"]["by_isp"])
                self.assertIn("JetVPN", snap["all_time"]["by_tunnel"])
        finally:
            srv._curl_speed_probe = orig_probe
            srv.STATS_DB_FILE = orig_db
            srv._pending_isp_deltas.clear()
            srv._pending_isp_deltas.update(orig_pend)
            srv._pending_test_deltas.clear()
            srv._pending_test_deltas.update(orig_tpend)

    def test_protocol_parsers_hy2_socks_http_wgconf_chain_and_subs(self):
        srv = self.srv
        xa = self.xa

        # 1. SOCKS5 & base64 userinfo variant
        s_cfg = srv.parse_share_uri("socks5://alice:s3cr3t@198.51.100.10:1080#MySocks")
        self.assertEqual(s_cfg["remarks"], "MySocks")
        self.assertEqual(s_cfg["outbounds"][0]["protocol"], "socks")
        self.assertEqual(s_cfg["outbounds"][0]["settings"]["servers"][0]["users"][0]["user"], "alice")
        s_b64 = srv.parse_share_uri("socks://YWxpY2U6czNjcjN0@198.51.100.10:1080#B64Socks")
        self.assertEqual(s_b64["outbounds"][0]["settings"]["servers"][0]["users"][0]["pass"], "s3cr3t")

        # 2. HTTP / HTTPS proxy
        h_cfg = srv.parse_share_uri("https://bob:pw@proxy.example.com:8443?sni=cdn.example.com#HttpsProxy")
        self.assertEqual(h_cfg["outbounds"][0]["protocol"], "http")
        self.assertEqual(h_cfg["outbounds"][0]["streamSettings"]["security"], "tls")
        self.assertEqual(h_cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"], "cdn.example.com")

        # 3. Hysteria2 with salamander obfs, mport, pinSHA256 (no allowInsecure)
        hy = srv.parse_share_uri(
            "hy2://myauth@hy2.example.org:443?sni=hy2.example.org&obfs=salamander&obfs-password=obpw&mport=20000-30000&upmbps=20&downmbps=80&pinSHA256=abc123#MyHy2"
        )
        hy_ob = hy["outbounds"][0]
        self.assertEqual(hy_ob["protocol"], "hysteria")
        self.assertEqual(hy_ob["settings"]["address"], "hy2.example.org")
        self.assertEqual(hy_ob["settings"]["port"], 443)
        self.assertNotIn("allowInsecure", hy_ob["streamSettings"]["tlsSettings"])
        self.assertEqual(hy_ob["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"], "abc123")
        self.assertEqual(hy_ob["streamSettings"]["hysteriaSettings"]["udphop"]["port"], "20000-30000")
        self.assertEqual(hy_ob["streamSettings"]["finalmask"]["udp"][0]["type"], "salamander")
        hy_meta = srv.extract_cfg_meta(hy)
        self.assertEqual(hy_meta["address"], "hy2.example.org")
        self.assertIn("hy2.example.org", xa._extract_outbound_hosts([hy_ob]))

        # 4. WireGuard .conf format
        wg_conf = """
        [Interface]
        PrivateKey = PRIVKEY123=
        Address = 10.7.0.2/32
        MTU = 1380

        [Peer]
        PublicKey = PUBKEY456=
        Endpoint = wg.example.net:51820
        PersistentKeepalive = 20
        """
        wg_cfg = srv.parse_share_uri(wg_conf) if False else srv._parse_wireguard_conf(wg_conf)
        self.assertEqual(wg_cfg["outbounds"][0]["protocol"], "wireguard")
        self.assertEqual(wg_cfg["outbounds"][0]["settings"]["peers"][0]["endpoint"], "wg.example.net:51820")
        self.assertEqual(wg_cfg["outbounds"][0]["settings"]["mtu"], 1380)

        # 5. Chain builder + expand_proxy_chain preserves hops and puts sendThrough on outer hop
        ch_cfg = srv.build_chain_config(
            [
                "hy2://myauth@198.51.100.20:443?sni=hy2.example.org#Entry",
                "socks5://u:p@198.51.100.30:1080#Exit",
            ],
            remarks="TwoHop",
        )
        self.assertEqual(len(ch_cfg["outbounds"]), 2)
        self.assertEqual(ch_cfg["outbounds"][0]["protocol"], "socks")
        self.assertEqual(ch_cfg["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"], "chain_hop_1")
        expanded = xa.expand_proxy_chain(ch_cfg["outbounds"], primary_tag="dev_TwoHop__isp1", bind_ip="192.168.10.11")
        self.assertEqual(len(expanded), 2)
        self.assertEqual(expanded[0]["tag"], "dev_TwoHop__isp1")
        self.assertEqual(expanded[0]["streamSettings"]["sockopt"]["dialerProxy"], "dev_TwoHop__isp1__hop1")
        self.assertNotIn("sendThrough", expanded[0])
        self.assertEqual(expanded[1]["tag"], "dev_TwoHop__isp1__hop1")
        self.assertEqual(expanded[1]["sendThrough"], "192.168.10.11")

        # 6. Subscription payload recognizes new schemes
        sub_txt = "\n".join([
            "hy2://pw@198.51.100.1:443?sni=s.com#HyNode",
            "socks5://u:p@198.51.100.2:1080#SocksNode",
            "http://u:p@198.51.100.3:8080#HttpNode",
        ])
        items, skipped = srv._decode_sub_payload(sub_txt)
        self.assertEqual(skipped, 0)
        self.assertEqual([it["protocol"] for it in items], ["hysteria", "socks", "http"])

    def test_per_device_bandwidth_limit_normalization_queues_and_persistence(self):
        srv = self.srv
        for tier in ("1k", "2k", "4k", "8k", "16k", "32k", "64k", "128k", "256k", "512k", "1M", "2M", "4M", "8M", "16M", "32M", "64M", "100M"):
            self.assertEqual(srv.normalize_bw_limit(tier), tier)
            self.assertEqual(srv.normalize_bw_limit(tier.lower()), tier)
        self.assertEqual(srv.normalize_bw_limit("128kbit"), "128k")
        self.assertEqual(srv.normalize_bw_limit("16 Mbps"), "16M")
        self.assertEqual(srv.normalize_bw_limit("8M/8M"), "8M")
        for unl in ("0", "", None, "unlimited", "نامحدود", "0/0"):
            self.assertEqual(srv.normalize_bw_limit(unl), "0")
        with self.assertRaises(ValueError):
            srv.normalize_bw_limit("999M", strict=True)
        self.assertEqual(srv.normalize_bw_limit("999M", strict=False), "0")

        # Empty/disabled/unlimited -> only cleanup command
        empty_cmd = srv._ros_bw_queues_cmd({
            "192.168.10.50": {"enabled": True, "bw_limit": "0", "comment": "Laptop"},
            "192.168.10.51": {"enabled": False, "bw_limit": "8M", "comment": "DisabledDev"},
        })
        self.assertIn('/queue simple remove [find name~"^PivoBW:"];', empty_cmd)
        self.assertNotIn("PivoBW:LAN-Exempt", empty_cmd)

        # Multi-IP grouping + /32 before /24 + LAN-Exempt first
        q_cmd = srv._ros_bw_queues_cmd({
            "192.168.10.50": {"enabled": True, "bw_limit": "8M", "comment": "Laptop"},
            "192.168.20.50": {"enabled": True, "bw_limit": "8M", "comment": "Laptop"},
            "192.168.20.0/24": {"enabled": True, "bw_limit": "32M", "comment": "GuestNet"},
        })
        self.assertLess(q_cmd.index('name="PivoBW:LAN-Exempt"'), q_cmd.index('name="PivoBW:Laptop"'))
        self.assertLess(q_cmd.index('name="PivoBW:Laptop"'), q_cmd.index('name="PivoBW:GuestNet"'))
        self.assertIn("target=192.168.10.50/32,192.168.20.50/32 max-limit=8M/8M", q_cmd)
        self.assertIn("target=192.168.20.0/24 max-limit=32M/32M", q_cmd)

        # End-to-end mt_set_device & mt_delete_device with direct mode + queue sync (mocked SSH/xray)
        orig_dr = srv.DEVICE_ROUTES_FILE
        orig_en = srv.ENABLED_ISPS_FILE
        orig_mt = srv.mt_ssh
        orig_reapply = srv.reapply_active_xray
        ssh_cmds = []
        xray_calls = []
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.DEVICE_ROUTES_FILE = os.path.join(tmpdir, "device-routes.json")
                srv.ENABLED_ISPS_FILE = os.path.join(tmpdir, "enabled-isps.json")
                first_isp = next(iter(srv.ISP_INFO.keys()))
                with open(srv.ENABLED_ISPS_FILE, "w", encoding="utf-8") as f:
                    json.dump({"enabled_isps": [first_isp]}, f)
                srv.mt_ssh = lambda cmd, **kw: ssh_cmds.append(cmd) or ""
                srv.reapply_active_xray = lambda **kw: xray_calls.append(True)

                res = srv.mt_set_device(
                    "192.168.10.50, 192.168.20.50",
                    "direct",
                    first_isp,
                    True,
                    "MacBook",
                    bw_limit="4M",
                )
                self.assertEqual(res["bw_limit"], "4M")
                self.assertEqual(len(xray_calls), 0)
                self.assertIn("PivoBW:LAN-Exempt", ssh_cmds[-1])
                self.assertIn('name="PivoBW:MacBook" target=192.168.10.50/32,192.168.20.50/32 max-limit=4M/4M', ssh_cmds[-1])
                saved = srv.load_device_routes()
                self.assertEqual(saved["192.168.10.50"]["bw_limit"], "4M")
                self.assertEqual(saved["192.168.20.50"]["mode"], "direct")

                # Setting unlimited removes device-routes entries & clears queues
                res2 = srv.mt_set_device(
                    "192.168.10.50, 192.168.20.50",
                    "direct",
                    first_isp,
                    True,
                    "MacBook",
                    bw_limit="0",
                )
                self.assertEqual(res2["bw_limit"], "0")
                self.assertEqual(srv.load_device_routes(), {})
                self.assertNotIn("PivoBW:LAN-Exempt", ssh_cmds[-1])

                # Re-apply cap and delete device cleans both entry and queue
                srv.mt_set_device("192.168.10.50", "direct", first_isp, True, "MacBook", bw_limit="64k")
                self.assertIn("192.168.10.50", srv.load_device_routes())
                srv.mt_delete_device("192.168.10.50")
                self.assertEqual(srv.load_device_routes(), {})
                self.assertNotIn("PivoBW:LAN-Exempt", ssh_cmds[-1])
        finally:
            srv.DEVICE_ROUTES_FILE = orig_dr
            srv.ENABLED_ISPS_FILE = orig_en
            srv.mt_ssh = orig_mt
            srv.reapply_active_xray = orig_reapply

    def test_site_traffic_parsers_netflow_v5_and_sni_dns(self):
        import socket
        import struct

        srv = self.srv
        # 1. NetFlow v5 binary decode
        hdr = struct.pack("!HHIIIIBBH", 5, 2, 1000, 1700000000, 0, 1, 0, 0, 0)
        rec1 = struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH",
            socket.inet_aton("192.168.10.50"), socket.inet_aton("142.250.1.1"), socket.inet_aton("0.0.0.0"),
            1, 2, 10, 12000, 100, 200, 51234, 443, 0, 0x18, 6, 0, 0, 0, 24, 0, 0,
        )
        rec2 = struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH",
            socket.inet_aton("142.250.1.1"), socket.inet_aton("192.168.10.50"), socket.inet_aton("0.0.0.0"),
            2, 1, 80, 95000, 100, 200, 443, 51234, 0, 0x18, 6, 0, 0, 0, 0, 24, 0,
        )
        recs = srv.decode_netflow_v5_packet(hdr + rec1 + rec2)
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0], ("192.168.10.50", 51234, "142.250.1.1", 443, 6, 12000))
        self.assertEqual(recs[1], ("142.250.1.1", 443, "192.168.10.50", 51234, 6, 95000))

        # 2. DNS A response parser (with pointer compression 0xC00C)
        qname = b"\x03www\x07youtube\x03com\x00"
        dns_hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        dns_q = qname + struct.pack("!HH", 1, 1)
        dns_a = b"\xC0\x0C" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("142.250.1.1")
        self.assertEqual(srv.parse_dns_answers(dns_hdr + dns_q + dns_a), [("youtube.com", "142.250.1.1")])

        # 3. TLS ClientHello SNI parser
        host_b = b"api.openai.com"
        sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
        sni_ext = struct.pack("!HH", 0, len(sni_entry) + 2) + struct.pack("!H", len(sni_entry)) + sni_entry
        ch_body = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
        hs = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
        tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
        self.assertEqual(srv.parse_tls_sni(tls_rec), "api.openai.com")

        # 4. HTTP Host header parser
        self.assertEqual(srv.parse_http_host(b"GET / HTTP/1.1\r\nHost: WWW.Example.ORG:8080\r\n\r\n"), "example.org")

        # 5. DNS CNAME chaining + HTTPS/SVCB ipv4hint
        q_c = b"\x05watch\x07example\x03org\x00"
        hdr_c = struct.pack("!HHHHHH", 0x5678, 0x8180, 1, 2, 0, 0)
        q_sec = q_c + struct.pack("!HH", 65, 1)
        rr1 = b"\xC0\x0C" + struct.pack("!HHIH", 5, 1, 60, len(b"\x03cdn\x06fastly\x03net\x00")) + b"\x03cdn\x06fastly\x03net\x00"
        # HTTPS (type 65): prio=1, root target=\x00, SvcParam key=4 len=4 ip=151.101.1.1
        svcb_rdata = struct.pack("!H", 1) + b"\x00" + struct.pack("!HH", 4, 4) + socket.inet_aton("151.101.1.1")
        rr2 = struct.pack("!H", 0xC000 | (len(hdr_c + q_sec) + 12)) + struct.pack("!HHIH", 65, 1, 60, len(svcb_rdata)) + svcb_rdata
        self.assertEqual(srv.parse_dns_answers(hdr_c + q_sec + rr1 + rr2), [("watch.example.org", "151.101.1.1")])

        # 6. TZSP decoder (version=1, type=0, proto=Ethernet=1, end=1, Ethernet IPv4)
        fake_ip4 = b"\x45\x00\x00\x14" + (b"\x00" * 16)
        tzsp_pkt = b"\x01\x00\x00\x01\x01" + (b"\xaa" * 6) + (b"\xbb" * 6) + b"\x08\x00" + fake_ip4
        self.assertEqual(srv.decode_tzsp_packet(tzsp_pkt), fake_ip4)

        # 7. QUIC v1 Initial SNI decryption check (uses cryptography if installed; exercises OpenSSL libcrypto fallback too)
        ecb_fn, _gcm_dec = srv._get_crypto_backend()
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            AESGCM = None
        if ecb_fn and AESGCM is not None:
            import hashlib, hmac as _hmac
            host_q = b"video.example.com"
            sni_e = struct.pack("!BH", 0, len(host_q)) + host_q
            sni_x = struct.pack("!HH", 0, len(sni_e) + 2) + struct.pack("!H", len(sni_e)) + sni_e
            ch_b = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(sni_x)) + sni_x
            hs_q = b"\x01" + struct.pack("!I", len(ch_b))[1:] + ch_b
            if len(hs_q) > 63:
                crypto_frame = b"\x06\x00" + struct.pack("!H", 0x4000 | len(hs_q)) + hs_q
            else:
                crypto_frame = b"\x06\x00" + bytes([len(hs_q)]) + hs_q
            dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
            salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
            init_sec = _hmac.new(salt, dcid, hashlib.sha256).digest()
            c_sec = srv._hkdf_expand_label(init_sec, b"client in", 32)
            q_key = srv._hkdf_expand_label(c_sec, b"quic key", 16)
            q_iv = srv._hkdf_expand_label(c_sec, b"quic iv", 12)
            q_hp = srv._hkdf_expand_label(c_sec, b"quic hp", 16)
            pn_len = 2
            pn_val = 42
            nonce = bytearray(q_iv)
            pn12 = pn_val.to_bytes(12, "big")
            for idx in range(12):
                nonce[idx] ^= pn12[idx]
            pad_plain = bytes(crypto_frame) + (b"\x00" * 40)
            ct_len = len(pad_plain) + 16
            pkt_len_enc = struct.pack("!H", 0x4000 | (pn_len + ct_len))
            aad_hdr = bytes([0xC0 | (pn_len - 1)]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + b"\x00\x00" + pkt_len_enc
            pn_raw = pn_val.to_bytes(pn_len, "big")
            ct = AESGCM(q_key).encrypt(bytes(nonce), pad_plain, aad_hdr + pn_raw)
            sample = ct[4 - pn_len : 20 - pn_len]
            mask = ecb_fn(q_hp, sample)
            masked_b0 = (aad_hdr[0] ^ (mask[0] & 0x0F))
            masked_pn = bytes(pn_raw[i] ^ mask[1 + i] for i in range(pn_len))
            quic_pkt = bytes([masked_b0]) + aad_hdr[1:] + masked_pn + ct
            self.assertEqual(srv.parse_quic_sni(quic_pkt), "video.example.com")

    def test_site_traffic_ingestion_filtering_sorting_and_timeframes(self):
        import time

        srv = self.srv
        orig_db = srv.STATS_DB_FILE
        orig_ds = srv.DIRECT_SITES_FILE
        orig_bs = srv.BLOCKED_SITES_FILE
        orig_skip_rdns = os.environ.get("PIVOTUNNEL_SKIP_RDNS")
        os.environ["PIVOTUNNEL_SKIP_RDNS"] = "1"
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.STATS_DB_FILE = os.path.join(tmpdir, "stats.db")
                srv.DIRECT_SITES_FILE = os.path.join(tmpdir, "direct-sites.json")
                srv.BLOCKED_SITES_FILE = os.path.join(tmpdir, "blocked-sites.json")
                with srv._stats_lock:
                    srv._pending_site_hourly.clear()
                    srv._pending_site_minute.clear()
                    srv._conn_domain_map.clear()
                    srv._flow_domain_map.clear()
                    srv._ip_domain_map.clear()
                    srv._site_live_buckets.clear()
                    srv._dev_ip_name_map["192.168.10.50"] = "Macbook M3"
                    srv._dev_ip_name_map["192.168.10.51"] = "Phone"

                now_ts = time.time()
                # Shared Cloudflare CDN IP 172.64.155.209 on two concurrent ports: 56001->chatgpt.com, 56002->claude.ai
                srv._record_domain_hint("192.168.10.50", "142.250.1.1", "www.youtube.com", now_ts=now_ts, client_port=50000, proto=6)
                srv._record_domain_hint("192.168.10.50", "172.64.155.209", "chatgpt.com", now_ts=now_ts, client_port=56001, proto=6)
                srv._record_domain_hint("192.168.10.50", "172.64.155.209", "claude.ai", now_ts=now_ts, client_port=56002, proto=6)
                srv._record_domain_hint("192.168.10.51", "93.184.216.34", "example.com", now_ts=now_ts)

                # Ingest recent (within 5m) and older (3 days ago) flows, plus noise that MUST be filtered out
                n1 = srv._ingest_netflow_records([
                    ("192.168.10.50", 50000, "142.250.1.1", 443, 6, 10000),
                    ("142.250.1.1", 443, "192.168.10.50", 50000, 6, 400000),     # youtube.com: tx=10k, rx=400k, tot=410k
                    ("192.168.10.50", 56001, "172.64.155.209", 443, 6, 80000),
                    ("172.64.155.209", 443, "192.168.10.50", 56001, 6, 150000),  # chatgpt.com: tx=80k, rx=150k, tot=230k
                    ("172.64.155.209", 443, "192.168.10.50", 56002, 6, 50000),   # claude.ai:   tx=0,   rx=50k,  tot=50k
                    ("93.184.216.34", 443, "192.168.10.51", 50002, 6, 999999),    # other device Phone
                    ("192.168.10.11", 50795, "198.51.100.1", 443, 6, 888888),     # ISP bind IP (reserved) -> ignored
                    ("192.168.10.50", 50005, "192.168.10.10", 8080, 6, 777777),   # LAN-to-LAN -> ignored
                ], now_ts=now_ts)
                self.assertEqual(n1, 6)

                old_ts = now_ts - 3 * 86400
                srv._record_domain_hint("192.168.10.50", "1.1.1.1", "archive.org", now_ts=old_ts)
                srv._ingest_netflow_records([
                    ("1.1.1.1", 443, "192.168.10.50", 50010, 6, 900000),
                ], now_ts=old_ts)

                with srv._stats_lock:
                    srv._stats_flush_pending_locked()

                # Last 1h for Macbook M3: 5-tuple separated chatgpt.com vs claude.ai behind shared IP!
                r_1h = srv.get_device_sites_stats(device="Macbook M3", range_key="1h")
                self.assertEqual([x["site"] for x in r_1h["sites"]], ["youtube.com", "chatgpt.com", "claude.ai"])
                self.assertEqual(r_1h["sites"][0]["rx_bytes"], 400000)
                self.assertEqual(r_1h["sites"][0]["tx_bytes"], 10000)
                self.assertEqual(r_1h["total_bytes"], 690000)

                # Multi-column sorting checks
                r_tx = srv.get_device_sites_stats(device="Macbook M3", range_key="1h", sort_by="tx_bytes", sort_dir="desc")
                self.assertEqual([x["site"] for x in r_tx["sites"]], ["chatgpt.com", "youtube.com", "claude.ai"])
                r_rx_asc = srv.get_device_sites_stats(device="Macbook M3", range_key="1h", sort_by="rx_bytes", sort_dir="asc")
                self.assertEqual([x["site"] for x in r_rx_asc["sites"]], ["claude.ai", "chatgpt.com", "youtube.com"])
                r_name_asc = srv.get_device_sites_stats(device="Macbook M3", range_key="1h", sort_by="site", sort_dir="asc")
                self.assertEqual([x["site"] for x in r_name_asc["sites"]], ["chatgpt.com", "claude.ai", "youtube.com"])

                # Last 7d for Macbook M3: archive.org (900000) ranks #1
                r_7d = srv.get_device_sites_stats(device="Macbook M3", range_key="7d")
                self.assertEqual([x["site"] for x in r_7d["sites"]], ["archive.org", "youtube.com", "chatgpt.com", "claude.ai"])

                # Custom hours & query filter
                r_q = srv.get_device_sites_stats(device="Macbook M3", hours=48, query="claude")
                self.assertEqual([x["site"] for x in r_q["sites"]], ["claude.ai"])
                self.assertEqual(r_q["total_bytes"], 50000)
                self.assertEqual(r_q["total_rx_bytes"], 50000)
                self.assertEqual(r_q["total_tx_bytes"], 0)
                self.assertEqual(r_1h["total_rx_bytes"], 600000)
                self.assertEqual(r_1h["total_tx_bytes"], 90000)
                self.assertEqual(r_1h["total_bytes"], 690000)
        finally:
            if orig_skip_rdns is None:
                os.environ.pop("PIVOTUNNEL_SKIP_RDNS", None)
            else:
                os.environ["PIVOTUNNEL_SKIP_RDNS"] = orig_skip_rdns
            srv.STATS_DB_FILE = orig_db
            srv.DIRECT_SITES_FILE = orig_ds
            srv.BLOCKED_SITES_FILE = orig_bs
            with srv._stats_lock:
                srv._pending_site_hourly.clear()
                srv._pending_site_minute.clear()
                srv._conn_domain_map.clear()
                srv._flow_domain_map.clear()
                srv._ip_domain_map.clear()
                srv._site_live_buckets.clear()

    def test_blocked_and_direct_site_or_ip_rules_and_xray_order(self):
        srv = self.srv
        xa = self.xa
        orig_ds = srv.DIRECT_SITES_FILE
        orig_bs = srv.BLOCKED_SITES_FILE
        orig_xds = xa.DIRECT_SITES_FILE
        orig_xbs = xa.BLOCKED_SITES_FILE
        orig_xdr = xa.DEVICE_ROUTES_FILE
        orig_xp = xa.PROFILES_DIR
        orig_mt = srv.mt_ssh
        orig_reapply = srv.reapply_active_xray
        ssh_cmds = []
        reapplies = []
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                ds_f = os.path.join(tmpdir, "direct-sites.json")
                bs_f = os.path.join(tmpdir, "blocked-sites.json")
                dr_f = os.path.join(tmpdir, "device-routes.json")
                p_dir = os.path.join(tmpdir, "profiles")
                os.makedirs(p_dir, exist_ok=True)
                srv.DIRECT_SITES_FILE = ds_f
                srv.BLOCKED_SITES_FILE = bs_f
                xa.DIRECT_SITES_FILE = ds_f
                xa.BLOCKED_SITES_FILE = bs_f
                xa.DEVICE_ROUTES_FILE = dr_f
                xa.PROFILES_DIR = p_dir
                with open(dr_f, "w", encoding="utf-8") as f:
                    json.dump({"192.168.10.50": {"mode": "vpn", "profile": "default", "isp": "isp1", "enabled": True, "bypass_iran": False}}, f)
                srv.mt_ssh = lambda cmd, **kw: ssh_cmds.append(cmd) or ""
                srv.reapply_active_xray = lambda **kw: reapplies.append(True)

                srv.ensure_direct_sites()
                res_b = srv.add_blocked_sites("ads.example.com, 160.79.104.10")
                self.assertEqual(set(res_b["added"]), {"ads.example.com", "160.79.104.10"})
                self.assertTrue(any('list="PivoBlock" address="160.79.104.10"' in c for c in ssh_cmds))
                self.assertFalse(any("ads.example.com" in c for c in ssh_cmds))

                # Add a public IP to Direct Sites too
                res_d = srv.add_direct_sites("151.101.1.1")
                self.assertIn("151.101.1.1", res_d["added"])

                built = xa.build_gateway_config(SAMPLE_CLIENT_CFG, include_device_routes=True)
                rules = built["routing"]["rules"]
                idx_blk_dom = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "block" and "domain:ads.example.com" in r.get("domain", []))
                idx_blk_ip = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "block" and "160.79.104.10/32" in r.get("ip", []))
                idx_full_dev = next(i for i, r in enumerate(rules) if "192.168.10.50" in r.get("source", []))
                idx_dir_ip = next(i for i, r in enumerate(rules) if "151.101.1.1/32" in r.get("ip", []) and str(r.get("outboundTag", "")).startswith("direct"))
                self.assertLess(idx_blk_dom, idx_full_dev)
                self.assertLess(idx_blk_ip, idx_full_dev)
                self.assertLess(idx_full_dev, idx_dir_ip)

                # Adding a blocked IP to Direct removes it from blocked-sites & cleans PivoBlock
                srv.add_direct_sites("160.79.104.10")
                st_b = srv.get_blocked_sites_state()
                self.assertNotIn("160.79.104.10", st_b["ips"])
                srv.delete_blocked_site("ads.example.com")
                self.assertEqual(srv.get_blocked_sites_state()["active_count"], 0)
        finally:
            srv.DIRECT_SITES_FILE = orig_ds
            srv.BLOCKED_SITES_FILE = orig_bs
            xa.DIRECT_SITES_FILE = orig_xds
            xa.BLOCKED_SITES_FILE = orig_xbs
            xa.DEVICE_ROUTES_FILE = orig_xdr
            xa.PROFILES_DIR = orig_xp
            srv.mt_ssh = orig_mt
            srv.reapply_active_xray = orig_reapply

    def test_per_device_isp_and_tunnel_breakdown_attribution(self):
        srv = self.srv
        orig_db = srv.STATS_DB_FILE
        orig_dr = srv.DEVICE_ROUTES_FILE
        orig_am = srv.ACTIVE_MARKER
        orig_mt = srv.mt_ssh
        orig_xr = srv._sample_xray_counters
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.STATS_DB_FILE = os.path.join(tmpdir, "stats.db")
                srv.DEVICE_ROUTES_FILE = os.path.join(tmpdir, "device-routes.json")
                srv.ACTIVE_MARKER = os.path.join(tmpdir, ".active_profile")
                with open(srv.ACTIVE_MARKER, "w", encoding="utf-8") as f:
                    f.write("DefaultTun.json")
                with open(srv.DEVICE_ROUTES_FILE, "w", encoding="utf-8") as f:
                    json.dump({"192.168.10.50": {"mode": "vpn", "profile": "GridVPN.json", "isp": "isp1", "enabled": True}}, f)
                with srv._stats_lock:
                    srv._prev_mem_counters.clear()
                    srv._pending_dev_deltas.clear()
                    srv._pending_prof_deltas.clear()
                    srv._pending_isp_deltas.clear()
                    srv._pending_dev_isp_deltas.clear()
                    srv._pending_dev_prof_deltas.clear()
                    srv._last_dev_isp_map.clear()
                    srv._last_dev_prof_map.clear()
                    srv._live_dev_isp_flat.clear()
                    srv._live_dev_prof_flat.clear()

                isp_keys = list(srv.ISP_INFO.keys())
                isp1 = isp_keys[0]
                isp2 = isp_keys[1] if len(isp_keys) > 1 else isp_keys[0]
                vpn1 = srv.ISP_INFO[isp1]["vpn_mark"]
                gw2 = srv.ISP_INFO[isp2]["gw_mark"]

                tick_data = [
                    "\n".join([
                        f"TX|192.168.10.50|1000|{vpn1}|false|Macbook M3",
                        f"TX|192.168.10.51|2000|{gw2}|false|Phone",
                        "RX|192.168.10.50|5000|RX:Macbook M3",
                        "RX|192.168.10.51|8000|RX:Phone",
                    ]),
                    "\n".join([
                        f"TX|192.168.10.50|11000|{vpn1}|false|Macbook M3",
                        f"TX|192.168.10.51|7000|{gw2}|false|Phone",
                        "RX|192.168.10.50|55000|RX:Macbook M3",
                        "RX|192.168.10.51|28000|RX:Phone",
                    ]),
                ]
                idx_box = {"i": 0}
                def fake_mt(_cmd, **_kw):
                    val = tick_data[idx_box["i"]]
                    idx_box["i"] += 1
                    return val

                srv.mt_ssh = fake_mt
                srv._sample_xray_counters = lambda: []
                srv._stats_sample_once(ui_active=False)
                srv._stats_sample_once(ui_active=False)

                summ = srv.get_stats_summary("day")
                bd = summ["device_breakdown"]
                self.assertIn("Macbook M3", bd)
                mb_isp = {x["name"]: x for x in bd["Macbook M3"]["isps"]}
                mb_prof = {x["name"]: x for x in bd["Macbook M3"]["profiles"]}
                self.assertEqual(mb_isp[isp1]["tx_bytes"], 10000)
                self.assertEqual(mb_isp[isp1]["rx_bytes"], 50000)
                self.assertEqual(mb_prof["GridVPN"]["tx_bytes"], 10000)
                self.assertEqual(mb_prof["GridVPN"]["rx_bytes"], 50000)

                # Phone is in Direct mode -> has ISP breakdown, ZERO tunnel breakdown
                ph_isp = {x["name"]: x for x in bd["Phone"]["isps"]}
                self.assertEqual(ph_isp[isp2]["tx_bytes"], 5000)
                self.assertEqual(ph_isp[isp2]["rx_bytes"], 20000)
                self.assertEqual(bd["Phone"]["profiles"], [])
        finally:
            srv.STATS_DB_FILE = orig_db
            srv.DEVICE_ROUTES_FILE = orig_dr
            srv.ACTIVE_MARKER = orig_am
            srv.mt_ssh = orig_mt
            srv._sample_xray_counters = orig_xr

    def test_mt_ensure_traffic_flow_idempotent_and_dedups(self):
        srv = self.srv
        orig_mt = srv.mt_ssh
        orig_skip = os.environ.pop("PIVOTUNNEL_SKIP_NETFLOW_SETUP", None)
        fake_cfg = {
            "gateway": {"lan_ip": "192.0.2.10", "subnet": "192.0.2.0/24"},
            "router": {"host": "192.0.2.1"},
        }
        try:
            # Case 1: already 1 valid v5 target + TF enabled + all 3 TZSP rules -> no write SSH call
            calls = []
            def mt_already_ok(cmd, **_kw):
                calls.append(cmd)
                return "\n".join([
                    "===TF===",
                    "enabled: yes",
                    "===TFT===",
                    " 0   src-address=0.0.0.0 dst-address=198.51.100.5 port=2055 version=9",
                    f" 1   src-address=0.0.0.0 dst-address=192.0.2.10 port={srv.NETFLOW_PORT} version=5",
                    "===TZSP===",
                    " 0   chain=forward action=sniff-tzsp sniff-target=192.0.2.10 comment=PivoTZSP:DNS",
                    " 1   chain=forward action=sniff-tzsp sniff-target=192.0.2.10 comment=PivoTZSP:TCP",
                    " 2   chain=forward action=sniff-tzsp sniff-target=192.0.2.10 comment=PivoTZSP:QUIC",
                ])
            srv.mt_ssh = mt_already_ok
            srv._mt_ensure_traffic_flow(fake_cfg)
            self.assertEqual(len(calls), 1)
            self.assertIn("target print terse without-paging", calls[0])

            # Case 2: 3 duplicate targets for gateway IP -> removes duplicates and re-adds exactly 1
            calls2 = []
            def mt_dups(cmd, **_kw):
                calls2.append(cmd)
                if len(calls2) == 1:
                    return "\n".join([
                        "===TF===",
                        "enabled: yes",
                        "===TFT===",
                        " 0   src-address=0.0.0.0 dst-address=198.51.100.5 port=2055 version=9",
                        f" 1   src-address=0.0.0.0 dst-address=192.0.2.10 port={srv.NETFLOW_PORT} version=5",
                        f" 2   src-address=0.0.0.0 dst-address=192.0.2.10 port={srv.NETFLOW_PORT} version=5",
                        f" 3   src-address=0.0.0.0 dst-address=192.0.2.10 port={srv.NETFLOW_PORT} version=5",
                        "===TZSP===",
                        " 0   chain=forward action=sniff-tzsp sniff-target=192.0.2.10 comment=PivoTZSP:DNS",
                        " 1   chain=forward action=sniff-tzsp sniff-target=192.0.2.10 comment=PivoTZSP:TCP",
                        " 2   chain=forward action=sniff-tzsp sniff-target=192.0.2.10 comment=PivoTZSP:QUIC",
                    ])
                return ""
            srv.mt_ssh = mt_dups
            srv._mt_ensure_traffic_flow(fake_cfg)
            self.assertEqual(len(calls2), 2)
            self.assertIn(f'/ip traffic-flow target remove [find dst-address="192.0.2.10" port={srv.NETFLOW_PORT}]', calls2[1])
            self.assertIn(f'/ip traffic-flow target add dst-address=192.0.2.10 port={srv.NETFLOW_PORT} version=5', calls2[1])

            # Case 3: missing target -> adds without calling target remove
            calls3 = []
            def mt_missing(cmd, **_kw):
                calls3.append(cmd)
                if len(calls3) == 1:
                    return "\n".join([
                        "===TF===",
                        "enabled: no",
                        "===TFT===",
                        " 0   src-address=0.0.0.0 dst-address=198.51.100.5 port=2055 version=9",
                        "===TZSP===",
                    ])
                return ""
            srv.mt_ssh = mt_missing
            srv._mt_ensure_traffic_flow(fake_cfg)
            self.assertEqual(len(calls3), 2)
            self.assertIn('/ip traffic-flow set enabled=yes', calls3[1])
            self.assertNotIn('/ip traffic-flow target remove', calls3[1])
            self.assertIn(f'/ip traffic-flow target add dst-address=192.0.2.10 port={srv.NETFLOW_PORT} version=5', calls3[1])
        finally:
            srv.mt_ssh = orig_mt
            if orig_skip is not None:
                os.environ["PIVOTUNNEL_SKIP_NETFLOW_SETUP"] = orig_skip

    def test_ip_company_lookup_cache_and_app_classification(self):
        import time

        srv = self.srv
        self.assertEqual(srv._parse_ipinfo_org("AS62041 Telegram Messenger Inc"), ("Telegram Messenger Inc", "AS62041"))
        self.assertEqual(srv._classify_site_service("robinfrontend-pa.googleapis.com")[0], "Google Gemini")
        self.assertEqual(srv._classify_site_service("encrypted-tbn0.gstatic.com")[0], "Google Images")
        self.assertEqual(srv._classify_site_service("optimizationguide-pa.googleapis.com")[0], "Google Chrome")
        self.assertEqual(srv._classify_site_service("daily-cloudcode-pa.googleapis.com")[0], "Google Cloud Code")
        self.assertEqual(srv._classify_site_service("149.154.167.92", company="Telegram Messenger Inc", asn="AS62041")[0], "Telegram")
        self.assertEqual(srv._classify_site_service("198.51.100.77", company="Hetzner Online GmbH")[0], "Hetzner Online GmbH")

        orig_db = srv.STATS_DB_FILE
        orig_skip = os.environ.get("PIVOTUNNEL_SKIP_RDNS")
        orig_fetch = srv._fetch_ip_company_info
        os.environ.pop("PIVOTUNNEL_SKIP_RDNS", None)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.STATS_DB_FILE = os.path.join(tmpdir, "stats.db")
                with srv._stats_lock:
                    srv._pending_site_hourly.clear()
                    srv._pending_site_minute.clear()
                    srv._ip_company_mem.clear()
                    srv._dev_ip_name_map["192.168.10.50"] = "Macbook M3"

                now_ts = time.time()
                srv._ingest_netflow_records([
                    ("149.154.167.92", 443, "192.168.10.50", 51001, 6, 1500000),
                    ("142.251.150.1", 443, "192.168.10.50", 51002, 6, 3900000),
                ], now_ts=now_ts)
                srv._record_domain_hint("192.168.10.50", "142.251.150.1", "robinfrontend-pa.googleapis.com", now_ts=now_ts, client_port=51002, proto=6)
                srv._ingest_netflow_records([
                    ("142.251.150.1", 443, "192.168.10.50", 51002, 6, 100000),
                ], now_ts=now_ts)
                with srv._stats_lock:
                    srv._stats_flush_pending_locked()

                # Mock ipinfo/ipwho.is lookup for 149.154.167.92 and verify persistence in SQLite ip_intel_cache
                fetch_calls = []
                def fake_fetch(ip_s):
                    fetch_calls.append(ip_s)
                    if ip_s == "149.154.167.92":
                        return ("Telegram Messenger Inc", "AS62041", "NL", "")
                    return ("Google LLC", "AS15169", "US", "")
                srv._fetch_ip_company_info = fake_fetch

                res = srv.get_device_sites_stats(device="Macbook M3", range_key="1h")
                by_site = {r["site"]: r for r in res["sites"]}
                self.assertEqual(by_site["149.154.167.92"]["company"], "Telegram Messenger Inc")
                self.assertEqual(by_site["149.154.167.92"]["country"], "NL")
                self.assertEqual(by_site["149.154.167.92"]["app"], "Telegram")
                self.assertEqual(by_site["robinfrontend-pa.googleapis.com"]["app"], "Google Gemini")
                self.assertIn("149.154.167.92", fetch_calls)

                # Clear in-memory cache and re-query: must read from SQLite ip_intel_cache without calling _fetch_ip_company_info again
                fetch_calls.clear()
                with srv._stats_lock:
                    srv._ip_company_mem.clear()
                res2 = srv.get_device_sites_stats(device="Macbook M3", range_key="1h", query="telegram")
                self.assertEqual([r["site"] for r in res2["sites"]], ["149.154.167.92"])
                self.assertEqual(fetch_calls, [])

                # Excel-style App/Company multi-select filtering updates totals & preserves full options list
                res_tg = srv.get_device_sites_stats(device="Macbook M3", range_key="1h", apps=["Telegram"])
                self.assertEqual([r["site"] for r in res_tg["sites"]], ["149.154.167.92"])
                self.assertEqual(res_tg["total_bytes"], 1500000)
                self.assertEqual(res_tg["total_rx_bytes"], 1500000)
                self.assertEqual(res_tg["total_tx_bytes"], 0)
                opt_names = {o["value"] for o in res_tg["app_options"]}
                self.assertIn("Telegram", opt_names)
                self.assertIn("Google Gemini", opt_names)

                res_multi = srv.get_device_sites_stats(device="Macbook M3", range_key="1h", apps=["Telegram", "Google Gemini"])
                self.assertEqual({r["site"] for r in res_multi["sites"]}, {"149.154.167.92", "robinfrontend-pa.googleapis.com"})
                self.assertEqual(res_multi["total_bytes"], 1600000)
        finally:
            srv._fetch_ip_company_info = orig_fetch
            srv.STATS_DB_FILE = orig_db
            if orig_skip is None:
                os.environ.pop("PIVOTUNNEL_SKIP_RDNS", None)
            else:
                os.environ["PIVOTUNNEL_SKIP_RDNS"] = orig_skip

    def test_direct_sites_wildcard_and_regex_rules(self):
        srv = self.srv
        xa = self.xa
        self.assertEqual(srv.normalize_site_rule_target("*.filimo.com"), ("*.filimo.com", "domain"))
        self.assertEqual(srv.normalize_site_rule_target("*.filimo.*"), ("*.filimo.*", "domain"))
        self.assertEqual(srv.normalize_site_rule_target("cdn-*.filimo.*"), ("cdn-*.filimo.*", "domain"))
        self.assertEqual(
            srv.normalize_site_rule_target(r"regexp:(?:^|\.)aparat\.[a-z]{2,6}$"),
            (r"regexp:(?:^|\.)aparat\.[a-z]{2,6}$", "domain"),
        )
        self.assertEqual(
            srv.normalize_site_rule_target(r"/(?:^|\.)telewebion\.[a-z]+$/"),
            (r"regexp:(?:^|\.)telewebion\.[a-z]+$", "domain"),
        )
        self.assertEqual(srv.normalize_site_rule_target("*"), (None, None))
        self.assertEqual(srv.normalize_site_rule_target("*.*"), (None, None))
        self.assertEqual(srv.normalize_site_rule_target("*.local"), (None, None))
        self.assertEqual(srv.normalize_site_rule_target("regexp:[unclosed"), (None, None))

        rx_filimo = re.compile(xa._site_pattern_to_xray("*.filimo.*").split(":", 1)[1])
        self.assertIsNotNone(rx_filimo.search("filimo.com"))
        self.assertIsNotNone(rx_filimo.search("www.filimo.com"))
        self.assertIsNotNone(rx_filimo.search("static.cdn.filimo.ir"))
        self.assertIsNotNone(rx_filimo.search("filimo.co.uk"))
        self.assertIsNone(rx_filimo.search("evilfilimo.com"))

        orig_ds = srv.DIRECT_SITES_FILE
        orig_bs = srv.BLOCKED_SITES_FILE
        orig_xds = xa.DIRECT_SITES_FILE
        orig_xdr = xa.DEVICE_ROUTES_FILE
        orig_reapply = srv.reapply_active_xray
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                srv.DIRECT_SITES_FILE = os.path.join(tmpdir, "direct-sites.json")
                srv.BLOCKED_SITES_FILE = os.path.join(tmpdir, "blocked-sites.json")
                xa.DIRECT_SITES_FILE = srv.DIRECT_SITES_FILE
                xa.DEVICE_ROUTES_FILE = os.path.join(tmpdir, "device-routes.json")
                srv.reapply_active_xray = lambda: None

                res = srv.add_direct_sites("*.filimo.com\n*.filimo.*\nregexp:^(?:.+\\.)?aparat\\.[a-z]{2,6}$\nsnapp.ir")
                self.assertEqual(len(res["added"]), 4)
                _, _, pats = xa._load_direct_config()
                self.assertIn(r"regexp:(?:^|\.)filimo\.com$", pats)
                self.assertIn(r"regexp:(?:^|\.)filimo\..+$", pats)
                self.assertIn(r"regexp:^(?:.+\.)?aparat\.[a-z]{2,6}$", pats)
                self.assertIn("domain:snapp.ir", pats)

                # Toggle & delete wildcard/regex rules cleanly
                st_tog = srv.toggle_direct_site("*.filimo.*", False)
                self.assertFalse([x for x in st_tog["domains"] if x["domain"] == "*.filimo.*"][0]["enabled"])
                st_del = srv.delete_direct_site("*.filimo.*")
                self.assertNotIn("*.filimo.*", [x["domain"] for x in st_del["domains"]])
        finally:
            srv.DIRECT_SITES_FILE = orig_ds
            srv.BLOCKED_SITES_FILE = orig_bs
            xa.DIRECT_SITES_FILE = orig_xds
            xa.DEVICE_ROUTES_FILE = orig_xdr
            srv.reapply_active_xray = orig_reapply


if __name__ == "__main__":
    unittest.main()
