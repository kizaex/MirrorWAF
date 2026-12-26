"""Автотесты MirrorWAF:
- аппаратный HWID;
- усиленная изоляция браузера (Kill-Switch, prefs, env, ephemeral wipe);
- защита от path traversal в профилях;
- Geo-Persona и консистентность железа;
- парсинг прокси/подписок и сборка конфига Xray;
- консенсус репутации и «рентген» узла.
"""

from __future__ import annotations

import socket
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from mirrorwaf.browser_isolation import (
    IsolatedBrowserSession,
    TunnelKillSwitchError,
    build_sanitized_env,
)
from mirrorwaf.hwid import get_hardware_hwid
from mirrorwaf.models import IsolationMode, IsolationPolicy


class _MockSocks5Server:
    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                data = conn.recv(3)
                if data.startswith(b"\x05"):
                    conn.sendall(b"\x05\x00")

    def __enter__(self) -> "_MockSocks5Server":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)


class TestHardwareHwid(unittest.TestCase):
    def test_hardware_hwid_stable(self) -> None:
        h1 = get_hardware_hwid()
        h2 = get_hardware_hwid()
        self.assertEqual(h1, h2)
        self.assertTrue(h1.startswith("HWID-"))
        self.assertEqual(len(h1), 37)


class TestBrowserIsolation(unittest.TestCase):
    def test_killswitch_and_ephemeral_wipe(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        with TemporaryDirectory() as tmp:
            with self.assertRaises(TunnelKillSwitchError):
                with IsolatedBrowserSession(IsolationPolicy(socks_port=closed_port), base_dir=Path(tmp)):
                    pass

        with _MockSocks5Server() as socks, TemporaryDirectory() as tmp:
            policy = IsolationPolicy(mode=IsolationMode.EPHEMERAL, socks_port=socks.port, locale="de-DE")
            with IsolatedBrowserSession(policy, base_dir=Path(tmp)) as sess:
                assert sess.audit is not None
                self.assertTrue(sess.audit.passed)
                self.assertEqual(sess.audit.score, 100)
                (sess.profile_dir / "cookies.sqlite").write_bytes(b"SECRET")
                root = sess.root_dir
            self.assertEqual(sess.wiped_files, 1)
            self.assertFalse(root.exists())

    def test_env_sanitization(self) -> None:
        clean = build_sanitized_env(
            IsolationPolicy(),
            temp_dir=Path("C:/tmp/iso"),
            base_env={"HTTP_PROXY": "http://127.0.0.1:8080", "NO_PROXY": "*"},
        )
        self.assertNotIn("HTTP_PROXY", clean)
        self.assertNotIn("NO_PROXY", clean)

    def test_orchestrator_runs_without_auth_gate(self) -> None:
        import orchestrator

        self.assertFalse(hasattr(orchestrator, "ACTIVE_LICENSE"))
        self.assertFalse(hasattr(orchestrator, "_license_guard"))
        parser = orchestrator.build_parser()
        args = parser.parse_args(["--mode", "isolated", "--auto"])
        self.assertEqual(orchestrator.resolve_mode(args), "isolated")
        with self.assertRaises(SystemExit):
            parser.parse_args(["--account"])
        with self.assertRaises(SystemExit):
            parser.parse_args(["--auth-url", "https://example.com"])


class TestPathTraversal(unittest.TestCase):
    def test_path_traversal_blocked_in_browser_isolation(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp) / "sessions"
            base.mkdir()
            # Попытка выйти наверх через ../../Windows санитайзится внутрь base
            sess = IsolatedBrowserSession(IsolationPolicy(), base_dir=base, profile_name="../../Windows/System32")
            self.assertTrue(sess.root_dir.resolve().is_relative_to(base.resolve()))
            self.assertNotIn("..", str(sess.root_dir.relative_to(base)))
            # Чистые точки вообще отклоняются ValueError
            with self.assertRaises(ValueError):
                IsolatedBrowserSession(IsolationPolicy(), base_dir=base, profile_name="...")


class TestProxyParserAndXray(unittest.TestCase):
    def test_all_protocols_and_direct_proxies(self) -> None:
        import base64
        import json
        import subprocess
        from mirrorwaf.proxy_parser import (
            build_xray_config_ex,
            is_direct_proxy_uri,
            parse_proxy_uri,
        )

        self.assertFalse(is_direct_proxy_uri("https://sub.hat.onl/Bz_mgfPmGr0Q3xe5"))
        self.assertTrue(is_direct_proxy_uri("socks5://user:pass@181.46.10.5:1080#AR"))
        self.assertTrue(is_direct_proxy_uri("http://user:pass@181.46.10.5:8080#AR-HTTP"))
        self.assertTrue(is_direct_proxy_uri("http://181.46.10.5:3128"))

        vmess_b64 = base64.b64encode(
            json.dumps(
                {
                    "v": "2",
                    "ps": "vm-test",
                    "add": "1.2.3.4",
                    "port": "443",
                    "id": "11111111-1111-1111-1111-111111111111",
                    "aid": "0",
                    "net": "ws",
                    "host": "ws.ex.com",
                    "path": "/vm",
                    "tls": "tls",
                    "sni": "ws.ex.com",
                }
            ).encode()
        ).decode()
        ss_b64 = base64.b64encode(b"aes-256-gcm:secretpass").decode()

        samples = [
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&sni=google.com&sid=ab12&spx=%2F&flow=xtls-rprx-vision#VL-Real",
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=ws&security=tls&path=%2Fws&host=ws.ex.com&alpn=h2,http/1.1#VL-WS",
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=grpc&security=tls&serviceName=svc#VL-GRPC",
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=xhttp&security=tls&path=%2Fxh&mode=auto#VL-XHTTP",
            "trojan://mypass@1.2.3.4:443?security=tls&sni=tr.ex.com&type=ws&path=%2Ftr#TR",
            f"vmess://{vmess_b64}",
            f"ss://{ss_b64}@1.2.3.4:8388#SS",
            "socks5://ar_user:ar_pass@181.46.10.5:1080#AR-Residential",
            "http://ar_user:ar_pass@181.46.10.5:8080#AR-HTTP",
        ]
        xray_bin = Path(__file__).resolve().parent.parent / "bin" / "xray" / "xray.exe"
        with TemporaryDirectory() as tmp:
            for uri in samples:
                node = parse_proxy_uri(uri)
                self.assertIsNotNone(node, uri)
                assert node is not None
                cfg = build_xray_config_ex(node, port=19080, block_lan=True)
                self.assertEqual(cfg["routing"]["rules"][0]["outboundTag"], "block")
                self.assertEqual(cfg["routing"]["rules"][1]["outboundTag"], "block")
                if xray_bin.is_file():
                    cfg_path = Path(tmp) / f"{node.protocol}_{node.network}.json"
                    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                    res = subprocess.run([str(xray_bin), "run", "-test", "-c", str(cfg_path)], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, f"Xray rejected {uri}: {res.stdout} {res.stderr}")


class TestGeoPersonaAndNewGateways(unittest.TestCase):
    def test_argentina_geo_persona_and_os_coherent_hardware(self) -> None:
        from mirrorwaf.geo_persona import (
            parse_cookies_file,
            persona_for_country,
            select_hardware_preset,
        )

        ar = persona_for_country("AR")
        self.assertEqual(ar.primary_locale, "es-AR")
        self.assertEqual(ar.locales, ("es-AR", "es", "en-US", "en"))
        self.assertEqual(ar.accept_language, "es-AR,es;q=0.9,en-US;q=0.8,en;q=0.7")
        self.assertEqual(ar.default_timezone, "America/Argentina/Buenos_Aires")

        # OS <-> WebGL консистентность: macOS/Linux никогда не получают Direct3D11
        mac_hw = select_hardware_preset("macos", seed="sticky-1")
        self.assertNotIn("Direct3D11", mac_hw.webgl_renderer)
        lin_hw = select_hardware_preset("linux", seed="sticky-1")
        self.assertNotIn("Direct3D11", lin_hw.webgl_renderer)
        win_hw1 = select_hardware_preset("windows", seed="sticky-win")
        win_hw2 = select_hardware_preset("windows", seed="sticky-win")
        self.assertIn("Direct3D11", win_hw1.webgl_renderer)
        self.assertEqual(win_hw1, win_hw2)
        self.assertLessEqual(win_hw1.window_size((1920, 1080))[1], 1032)

        # Парсинг cookies (JSON + Netscape)
        with TemporaryDirectory() as tmp:
            p_json = Path(tmp) / "c.json"
            p_json.write_text('[{"name":"sid","value":"abc","domain":".example.com","path":"/","sameSite":"lax"}]', encoding="utf-8")
            self.assertEqual(len(parse_cookies_file(p_json)), 1)
            p_txt = Path(tmp) / "cookies.txt"
            p_txt.write_text(".example.com\tTRUE\t/\tTRUE\t1893456000\tsid\txyz\n", encoding="utf-8")
            parsed_ns = parse_cookies_file(p_txt)
            self.assertEqual(len(parsed_ns), 1)
            self.assertEqual(parsed_ns[0]["value"], "xyz")

    def test_paranoid_vs_antifraud_isolation_prefs(self) -> None:
        from mirrorwaf.browser_isolation import build_hardened_firefox_prefs

        prefs_af = build_hardened_firefox_prefs(IsolationPolicy(paranoid=False, block_webrtc=False))
        self.assertTrue(prefs_af["media.peerconnection.enabled"])
        self.assertTrue(prefs_af["media.peerconnection.ice.no_host"])
        self.assertTrue(prefs_af["beacon.enabled"])
        self.assertTrue(prefs_af["dom.gamepad.enabled"])
        self.assertFalse(prefs_af["privacy.donottrackheader.enabled"])

        prefs_para = build_hardened_firefox_prefs(IsolationPolicy(paranoid=True))
        self.assertFalse(prefs_para["media.peerconnection.enabled"])
        self.assertFalse(prefs_para["beacon.enabled"])
        self.assertFalse(prefs_para["geo.enabled"])

    def test_reputation_consensus_and_mirror_proxy_chain_fix(self) -> None:
        import orchestrator
        import server
        from mirrorwaf.reputation_gateways import compute_consensus_risk

        risk_clean = compute_consensus_risk({"hosting": False, "proxy": False, "tor": False, "abuser": False, "spam_hits": [], "fraud": 0, "flags_known": True})
        self.assertEqual(risk_clean, 0)
        risk_spam = compute_consensus_risk({"hosting": True, "proxy": True, "tor": False, "abuser": True, "spam_hits": ["dnsbl:spamcop", "stopforumspam"], "fraud": 80, "flags_known": True})
        self.assertEqual(risk_spam, 100)

        # Проверяем фикс бага proxy_chain -> proxy + новые строки automation/worker/lies/intl_geo/antifraud_score
        fake_telemetry = {
            "observed_ip": "181.46.10.5",
            "geo": {"countryCode": "AR", "city": "Buenos Aires", "timezone": "America/Argentina/Buenos_Aires"},
            "antifraud_score": 100,
            "verdicts": [
                {"check": "proxy", "severity": "ok", "title": "Прокси-признаков нет, виден только туннель Cloudflare"},
                {"check": "language", "severity": "ok", "title": "Accept-Language согласован"},
                {"check": "automation", "severity": "ok", "title": "Следов webdriver нет"},
                {"check": "worker", "severity": "ok", "title": "Web Worker согласован"},
                {"check": "lies", "severity": "ok", "title": "Функции нативные"},
                {"check": "intl_geo", "severity": "ok", "title": "Intl=es-AR"},
            ],
            "browser": {
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0",
                "platform": "Win32",
                "timezone": "America/Argentina/Buenos_Aires",
                "language": "es-AR",
                "languages": ["es-AR", "es", "en-US", "en"],
                "screen": {"width": 1920, "height": 1080, "avail_height": 1032, "outer_height": 1032, "uniform": True},
                "webrtc_ips": ["181.46.10.5"],
                "extended": {"canvas_noise": False, "audio_noise": False, "webgl_renderer": "ANGLE (Intel, Arc A750 Direct3D11)"},
            },
            "server": {"headers": {"values": {"accept-language": "es-AR,es;q=0.9,en-US;q=0.8,en;q=0.7"}}},
        }
        trace = orchestrator.Trace(ip="181.46.10.5", geo_country="AR", city="Buenos Aires", timezone="America/Argentina/Buenos_Aires")
        rows = {r.key: r for r in orchestrator.build_ray_rows(trace, fake_telemetry, {"peet": {"ttl": 64, "p0f": "Linux 3.x"}})}
        self.assertEqual(rows["chain"].status, "ok")  # баг proxy_chain исправлен!
        self.assertEqual(rows["automation"].status, "ok")
        self.assertEqual(rows["worker"].status, "ok")
        self.assertEqual(rows["lies"].status, "ok")
        self.assertEqual(rows["intl_geo"].status, "ok")
        self.assertEqual(rows["antifraud_score"].status, "ok")
        self.assertEqual(rows["tcp"].status, "warn")  # Linux TTL=64 при Windows UA пойман!
        self.assertEqual(server.compute_antifraud_score(fake_telemetry["verdicts"]), 100)

    def test_edge_case_fixes_local_proxy_multitab_and_cookies(self) -> None:
        import orchestrator
        from mirrorwaf.browser_isolation import _collect_browser_pages

        # 1. Прямой локальный SOCKS5 с баннерным именем #info не отбрасывается и не крашит resolve_link
        nodes = orchestrator.resolve_link("socks5://127.0.0.1:9050#info")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].address, "127.0.0.1")
        self.assertEqual(nodes[0].port, 9050)

        # 2. _collect_browser_pages работает для Browser (с contexts) и BrowserContext (с pages)
        class _FakePage:
            def __init__(self, closed: bool = False) -> None:
                self._closed = closed
                self.context = self
                self.cookies_added: list[object] = []

            def is_closed(self) -> bool:
                return self._closed

            def add_cookies(self, items: list[object]) -> None:
                self.cookies_added.extend(items)

        class _FakeCtx:
            def __init__(self, pages: list[object]) -> None:
                self.pages = pages

        class _FakeBrowser:
            def __init__(self, contexts: list[object]) -> None:
                self.contexts = contexts

        p1, p2 = _FakePage(closed=True), _FakePage(closed=False)
        self.assertEqual(len(_collect_browser_pages(_FakeBrowser([_FakeCtx([p1, p2])]))), 2)
        self.assertEqual(len(_collect_browser_pages(_FakeCtx([p1, p2]))), 2)

        # 3. Импорт cookies через page.context работает даже без persistent_context
        with TemporaryDirectory() as tmp:
            cf = Path(tmp) / "c.json"
            cf.write_text('[{"name":"s","value":"1","domain":".ex.com","path":"/"}]', encoding="utf-8")
            count = orchestrator._inject_cookies_into_page_context(p2, str(cf))
            self.assertEqual(count, 1)
            self.assertEqual(len(p2.cookies_added), 1)


if __name__ == "__main__":
    unittest.main()


class TestCliHelpers(unittest.TestCase):
    def test_version_flag(self) -> None:
        import contextlib
        import io
        import orchestrator

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                orchestrator.parse_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("MirrorWAF 1.2.0", buf.getvalue())

    def test_config_sets_flag_defaults(self) -> None:
        import json
        import orchestrator

        with TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mw.json"
            cfg.write_text(json.dumps({"port": 19999, "auto": True, "mode": "isolated"}), encoding="utf-8")
            args = orchestrator.parse_cli(["--config", str(cfg)])
            self.assertEqual(args.port, 19999)
            self.assertTrue(args.auto)
            self.assertEqual(orchestrator.resolve_mode(args), "isolated")
            args2 = orchestrator.parse_cli(["--config", str(cfg), "--port", "20000"])
            self.assertEqual(args2.port, 20000)

    def test_config_rejects_unknown_flags(self) -> None:
        import json
        import orchestrator

        with TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "bad.json"
            cfg.write_text(json.dumps({"nope": 1}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                orchestrator.load_config_file(str(cfg))

    def test_doctor_runs(self) -> None:
        import contextlib
        import io
        import orchestrator

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = orchestrator.run_doctor()
        self.assertIn(code, (orchestrator.EXIT_OK, orchestrator.EXIT_ERROR, orchestrator.EXIT_DOCTOR_WARN))
        self.assertIn("Диагностика MirrorWAF", buf.getvalue())
        self.assertIn("коды выхода", buf.getvalue())


# --------------------------------------------------------------------------- #
# Сервер-анализатор стенда: эндпоинты, page-token, rate-limit, телеметрия
# --------------------------------------------------------------------------- #
def _import_server_offline():
    import os

    os.environ["LAB_TUNNEL"] = "off"
    import server

    server.TUNNEL_ENABLED = False
    return server


class TestServerEndpoints(unittest.TestCase):
    EXTERNAL = ("203.0.113.7", 43111)
    LOCAL = ("127.0.0.1", 43112)
    MINIMAL_TELEMETRY = {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
        "platform": "Win32",
        "language": "en-US",
        "languages": ["en-US"],
        "timezone": "UTC",
        "timezone_offset_min": 0,
    }

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _import_server_offline()

    def setUp(self) -> None:
        from starlette.testclient import TestClient

        self._token = self.server.STAND_TOKEN
        server = self.server
        server.STAND_TOKEN = ""
        server.TELEMETRY_LIMITER.reset()
        server.LAST_TELEMETRY["seq"] = 0
        server.LAST_TELEMETRY["data"] = None
        server.GEO_CACHE.clear()
        self.client_ctx = TestClient(server.app, client=self.EXTERNAL)
        self.client = self.client_ctx.__enter__()

    def tearDown(self) -> None:
        self.client_ctx.__exit__(None, None, None)
        self.server.STAND_TOKEN = self._token
        self.server.TELEMETRY_LIMITER.reset()
        self.server.GEO_CACHE.clear()

    def test_healthz(self) -> None:
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["status"], "ok")
        self.assertFalse(body["tunnel"]["enabled"])
        self.assertNotIn("stand", body)

    def test_healthz_local_shows_token_prefix(self) -> None:
        from starlette.testclient import TestClient

        self.server.STAND_TOKEN = "secret-stand-token"
        with TestClient(self.server.app, client=self.LOCAL) as local:
            body = local.get("/healthz").json()
        self.assertEqual(body["stand"], "secret")

    def test_index_replaces_page_token(self) -> None:
        import re

        anonymous = self.client.get("/")
        self.assertEqual(anonymous.status_code, 200)
        self.assertIn(self.server.TOKEN_PLACEHOLDER, anonymous.text)

        self.server.STAND_TOKEN = "secret-stand-token"
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(self.server.TOKEN_PLACEHOLDER, response.text)
        tokens = set(re.findall(r"p1\.[0-9a-f]{64}", response.text))
        self.assertLessEqual(len(tokens), 2)
        self.assertTrue(tokens)

    def test_inspect_snapshot(self) -> None:
        response = self.client.get("/api/inspect", headers={"User-Agent": "probe/1.0"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["ip"]["observed"], self.EXTERNAL[0])
        self.assertEqual(body["http"]["path"], "/api/inspect")
        self.assertIn("probe/1.0", body["headers"]["values"]["user-agent"])
        self.assertIn("proxy_signs", body)

    def test_security_headers(self) -> None:
        response = self.client.get("/api/inspect")
        self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertTrue(response.headers.get("x-request-id"))

    def test_auth_blocks_external_without_token(self) -> None:
        from starlette.testclient import TestClient

        server = self.server
        server.STAND_TOKEN = "secret-stand-token"
        for path in ("/api/inspect", "/api/self-fix", "/api/telemetry/latest"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 403, path)
            self.assertEqual(response.json()["error"]["code"], "bad_token")
        response = self.client.get("/api/inspect", headers={server.TOKEN_HEADER: "wrong"})
        self.assertEqual(response.status_code, 403)
        with TestClient(server.app, client=self.LOCAL) as local:
            self.assertEqual(local.get("/api/inspect").status_code, 200)

    def test_auth_allows_tunnel_token(self) -> None:
        self.server.STAND_TOKEN = "secret-stand-token"
        response = self.client.get(
            "/api/inspect", headers={self.server.TOKEN_HEADER: "secret-stand-token"}
        )
        self.assertEqual(response.status_code, 200)

    def test_page_token_only_for_telemetry_post(self) -> None:
        import re

        server = self.server
        server.STAND_TOKEN = "secret-stand-token"
        html = self.client.get("/").text
        token = re.findall(r"p1\.[0-9a-f]{64}", html)[0]
        headers = {server.TOKEN_HEADER: token}
        self.assertEqual(self.client.get("/api/inspect", headers=headers).status_code, 403)
        self.assertEqual(
            self.client.post("/api/telemetry", json=self.MINIMAL_TELEMETRY, headers=headers).status_code,
            200,
        )
        tampered = token[:-2] + ("00" if token[-2:] != "00" else "11")
        self.assertEqual(
            self.client.post(
                "/api/telemetry", json=self.MINIMAL_TELEMETRY, headers={server.TOKEN_HEADER: tampered}
            ).status_code,
            403,
        )

    def test_page_token_expires(self) -> None:
        from starlette.requests import Request

        server = self.server
        server.STAND_TOKEN = "secret-stand-token"
        request = Request(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/telemetry",
                "headers": [],
                "client": self.EXTERNAL,
                "server": ("testserver", 80),
                "scheme": "http",
                "query_string": b"",
            }
        )
        original_time = server.time.time
        try:
            server.time.time = lambda: 1_000_000.0
            token = server.issue_page_token(request)
            self.assertTrue(server.page_token_valid(token, request))
            server.time.time = lambda: 1_000_000.0 + 2 * server.PAGE_TOKEN_WINDOW
            self.assertFalse(server.page_token_valid(token, request))
        finally:
            server.time.time = original_time

    def test_telemetry_post_and_latest(self) -> None:
        empty = self.client.get("/api/telemetry/latest").json()
        self.assertEqual(empty["seq"], 0)
        self.assertFalse(empty["ready"])

        response = self.client.post("/api/telemetry", json=self.MINIMAL_TELEMETRY)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["observed_ip"], self.EXTERNAL[0])
        self.assertIn("summary", body)
        self.assertIn("verdicts", body)
        self.assertIsInstance(body["antifraud_score"], int)
        self.assertEqual(body["browser"]["timezone"], "UTC")

        latest = self.client.get("/api/telemetry/latest").json()
        self.assertEqual(latest["seq"], 1)
        self.assertTrue(latest["ready"])
        stale = self.client.get("/api/telemetry/latest", params={"since": 1}).json()
        self.assertFalse(stale["ready"])
        self.assertEqual(stale["seq"], 1)

    def test_telemetry_validation_error_contract(self) -> None:
        response = self.client.post("/api/telemetry", json={"unexpected": 1})
        self.assertEqual(response.status_code, 422)
        body = response.json()
        self.assertEqual(body["error"]["code"], "validation_error")
        self.assertTrue(body["error"]["details"])

    def test_telemetry_rate_limit(self) -> None:
        server = self.server
        server.TELEMETRY_LIMITER.limit = 2
        try:
            self.assertEqual(self.client.post("/api/telemetry", json=self.MINIMAL_TELEMETRY).status_code, 200)
            self.assertEqual(self.client.post("/api/telemetry", json=self.MINIMAL_TELEMETRY).status_code, 200)
            limited = self.client.post("/api/telemetry", json=self.MINIMAL_TELEMETRY)
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.json()["error"]["code"], "rate_limited")
            self.assertIn("Retry-After", limited.headers)
        finally:
            server.TELEMETRY_LIMITER.limit = server.TELEMETRY_RATE_LIMIT

    def test_limiter_window(self) -> None:
        limiter = self.server.SlidingWindowLimiter(limit=2, window=10.0)
        self.assertEqual(limiter.allow("a", now=0.0), (True, 0.0))
        self.assertEqual(limiter.allow("a", now=1.0), (True, 0.0))
        allowed, retry = limiter.allow("a", now=2.0)
        self.assertFalse(allowed)
        self.assertAlmostEqual(retry, 8.0)
        self.assertEqual(limiter.allow("b", now=2.0), (True, 0.0))
        self.assertEqual(limiter.allow("a", now=10.5), (True, 0.0))
        self.assertEqual(self.server.SlidingWindowLimiter(0, 10.0).allow("x", now=0.0), (True, 0.0))


class TestServerGeoCache(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = _import_server_offline()
        self.server.GEO_CACHE.clear()

    async def test_non_global_ip_is_not_cached(self) -> None:
        result = await self.server.geo_for("10.0.0.1")
        self.assertEqual(result["status"], "skip")
        self.assertNotIn("10.0.0.1", self.server.GEO_CACHE)

    async def test_invalid_ip(self) -> None:
        result = await self.server.geo_for("not-an-ip")
        self.assertEqual(result["status"], "fail")

    async def test_success_is_cached(self) -> None:
        server = self.server
        calls: list[str] = []

        class FakeResponse:
            status_code = 200

            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict:
                return {
                    "status": "success",
                    "country": "Germany",
                    "countryCode": "DE",
                    "timezone": "Europe/Berlin",
                    "query": calls[-1],
                }

        class FakeClient:
            def __init__(self, *args, **kwargs) -> None:
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args) -> None:
                return None

            async def get(self, url, params=None):
                calls.append(str(url).rsplit("/", 1)[-1])
                return FakeResponse()

        original = server.httpx.AsyncClient
        server.httpx.AsyncClient = FakeClient
        try:
            first = await server.geo_for("8.8.8.8")
            second = await server.geo_for("8.8.8.8")
        finally:
            server.httpx.AsyncClient = original
        self.assertEqual(first["status"], "success")
        self.assertEqual(first, second)
        self.assertEqual(calls, ["8.8.8.8"])


# --------------------------------------------------------------------------- #
# Пробы: WAF-матрица, HTTP-качество, Cloudflare trace, гео-сервисы, leak-load
# --------------------------------------------------------------------------- #
class TestProbes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def test_waf_matrix_blocked_and_passed(self) -> None:
        from mirrorwaf import reputation_gateways as rg

        responses = {
            "https://discord.com/": (403, "Just a moment...", {"cf-mitigated": "challenge"}),
            "https://www.akamai.com/": (200, "ok", {}),
            "https://aws.amazon.com/robots.txt": (200, "User-agent: *", {}),
            "https://www.google.com/recaptcha/api.js": (200, "js", {}),
            "https://example.com/": (403, "Access denied", {}),
        }

        class FakeResponse:
            def __init__(self, url: str) -> None:
                self.status_code, self.text, self.headers = responses[url]

        class FakeClient:
            def __init__(self, port, timeout) -> None:
                self.port = port

            def __enter__(self):
                return self

            def __exit__(self, *args) -> None:
                return None

            def get(self, url):
                return FakeResponse(url)

        original = rg._make_client
        rg._make_client = lambda port, timeout: FakeClient(port, timeout)
        try:
            result = rg.probe_waf_matrix(10808, custom_url="https://example.com/")
        finally:
            rg._make_client = original
        self.assertTrue(result["blocked"])
        self.assertIn("cloudflare", result["blocked_by"])
        self.assertEqual(result["passed"], ["akamai", "cloudfront", "google"])
        self.assertEqual(result["matrix"]["cloudflare"]["verdict"], "blocked")
        self.assertEqual(result["matrix"]["custom"]["verdict"], "blocked")
        self.assertEqual(result["status_code"], 403)

    def test_waf_matrix_all_pass(self) -> None:
        from mirrorwaf import reputation_gateways as rg

        class FakeResponse:
            status_code = 200
            text = "ok"
            headers: dict[str, str] = {}

        class FakeClient:
            def __init__(self, port, timeout) -> None:
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args) -> None:
                return None

            def get(self, url):
                return FakeResponse()

        original = rg._make_client
        rg._make_client = lambda port, timeout: FakeClient(port, timeout)
        try:
            result = rg.probe_waf_matrix(10808)
        finally:
            rg._make_client = original
        self.assertFalse(result["blocked"])
        self.assertEqual(result["blocked_by"], [])
        self.assertEqual(len(result["passed"]), len(rg.WAF_TARGETS))

    def test_waf_matrix_timeouts(self) -> None:
        from mirrorwaf import reputation_gateways as rg

        class FakeClient:
            def __init__(self, port, timeout) -> None:
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args) -> None:
                return None

            def get(self, url):
                raise TimeoutError("timed out")

        original = rg._make_client
        rg._make_client = lambda port, timeout: FakeClient(port, timeout)
        try:
            result = rg.probe_waf_matrix(10808)
        finally:
            rg._make_client = original
        self.assertFalse(result["blocked"])
        self.assertEqual(result["passed"], [])
        self.assertTrue(result["error"])
        self.assertTrue(all(v["verdict"] == "timeout" for v in result["matrix"].values()))

    def test_waf_probe_wrapper(self) -> None:
        from mirrorwaf import reputation_gateways as rg

        orch = self.orch
        original = rg.probe_waf_matrix
        calls: list[tuple] = []
        rg.probe_waf_matrix = lambda port, **kw: calls.append((port, kw)) or {"blocked": False}
        try:
            self.assertEqual(orch.waf_probe(10808), {"blocked": False})
        finally:
            rg.probe_waf_matrix = original
        self.assertEqual(calls[0][0], 10808)

    def test_probe_quality_success(self) -> None:
        orch = self.orch
        clock = {"t": 1000.0}

        def fake_time() -> float:
            clock["t"] += 0.05
            return clock["t"]

        def fake_get(url, port, timeout=15.0):
            if "trace" in url:
                return 200, "ok"
            return 200, "x" * 125_000

        original_get, original_time = orch.http_get, orch.time.time
        orch.http_get = fake_get
        orch.time.time = fake_time
        try:
            result = orch.probe_quality(10808, samples=3)
        finally:
            orch.http_get, orch.time.time = original_get, original_time
        self.assertEqual(result["loss_pct"], 0)
        self.assertEqual(result["samples"], 3)
        self.assertIsNotNone(result["latency_ms"])
        self.assertIsNotNone(result["jitter_ms"])
        self.assertGreaterEqual(result["speed_kbps"], 0)
        self.assertEqual(result["error"], "")

    def test_probe_quality_failure(self) -> None:
        orch = self.orch

        def failing_get(url, port, timeout=15.0):
            raise RuntimeError("network down")

        original_get = orch.http_get
        orch.http_get = failing_get
        try:
            result = orch.probe_quality(10808, samples=3)
        finally:
            orch.http_get = original_get
        self.assertEqual(result["loss_pct"], 100)
        self.assertIsNone(result["latency_ms"])
        self.assertIsNone(result["speed_kbps"])
        self.assertTrue(result["error"])

    def test_cloudflare_trace_ok(self) -> None:
        orch = self.orch
        geo = {
            "success": True,
            "ip": "8.8.8.8",
            "country_code": "DE",
            "city": "Berlin",
            "timezone": {"id": "Europe/Berlin"},
            "latitude": 52.52,
            "longitude": 13.4,
        }
        calls: list[str] = []

        def fake_get(url, port=10808, timeout=25.0):
            calls.append(url)
            if "cdn-cgi/trace" in url:
                return 200, "ip=8.8.8.8\nloc=DE\ncolo=FRA\ntls=TLSv1.3\n"
            return 200, __import__("json").dumps(geo)

        original_get = orch.http_get
        orch.http_get = fake_get
        try:
            trace = orch.cloudflare_trace(10808)
        finally:
            orch.http_get = original_get
        self.assertEqual(trace.http_status, 200)
        self.assertEqual(trace.ip, "8.8.8.8")
        self.assertEqual(trace.colo, "FRA")
        self.assertEqual(trace.tls, "TLSv1.3")
        self.assertEqual(trace.language, "de-DE")
        self.assertFalse(trace.blocked)
        self.assertEqual(len(calls), 2)

    def test_cloudflare_trace_blocked(self) -> None:
        orch = self.orch

        def fake_get(url, port=10808, timeout=25.0):
            return 403, "blocked"

        original_get = orch.http_get
        orch.http_get = fake_get
        try:
            trace = orch.cloudflare_trace(10808)
        finally:
            orch.http_get = original_get
        self.assertTrue(trace.blocked)
        self.assertEqual(trace.http_status, 403)

    def test_cloudflare_trace_network_error(self) -> None:
        orch = self.orch

        def failing_get(url, port=10808, timeout=25.0):
            raise OSError("connection refused")

        original_get = orch.http_get
        orch.http_get = failing_get
        try:
            trace = orch.cloudflare_trace(10808)
        finally:
            orch.http_get = original_get
        self.assertTrue(any("OSError" in str(v) for v in trace.verdicts))

    def test_probe_geo_services(self) -> None:
        orch = self.orch

        def fake_get(url, port=10808, timeout=5.0):
            if "ipify" in url:
                raise OSError("down")
            return 200, "{}"

        original_get = orch.http_get
        orch.http_get = fake_get
        try:
            result = orch.probe_geo_services(10808)
        finally:
            orch.http_get = original_get
        self.assertEqual([name for name, _ in result], ["ipapi.is", "ipinfo.io", "ipify"])
        self.assertTrue(result[0][1].startswith("HTTP 200"))
        self.assertTrue(result[2][1].startswith("OSError"))

    def test_leak_load_cycles(self) -> None:
        orch = self.orch

        class FakePage:
            def __init__(self, fail_at: int | None = None) -> None:
                self.reloads = 0
                self.fail_at = fail_at

            def reload(self, **kwargs) -> None:
                self.reloads += 1
                if self.fail_at == self.reloads:
                    raise RuntimeError("navigation failed")

        slices = iter(
            [
                {"browser": {"webrtc_ips": ["203.0.113.7"]}},
                {"browser": {"webrtc_ips": []}},
                {"browser": {}},
                {"browser": {"webrtc_ips": ["198.51.100.1"]}},
                {"browser": {"webrtc_ips": ["192.0.2.9"]}},
            ]
        )
        original_seq, original_wait, original_dns = (
            orch.telemetry_seq,
            orch.wait_telemetry,
            orch.probe_dns_leak,
        )
        dns_calls: list[tuple] = []
        seqs: list[int] = []

        def fake_seq(port):
            seqs.append(port)
            return len(seqs)

        def fake_wait(since, port, timeout=20.0):
            value = next(slices, None)
            return value

        orch.telemetry_seq = fake_seq
        orch.wait_telemetry = fake_wait
        orch.probe_dns_leak = lambda port, ip, fresh=False: dns_calls.append((port, ip, fresh)) or {"leaked": False}
        try:
            page = FakePage()
            result = orch._leak_load_cycles(page, 8000, 10, 10808, "203.0.113.7")
            self.assertEqual(result["cycles_asked"], 5)
            self.assertEqual(result["cycles_done"], 5)
            self.assertEqual(page.reloads, 5)
            self.assertEqual(result["cycle_ips"], [["203.0.113.7"], [], [], ["198.51.100.1"], ["192.0.2.9"]])
            self.assertEqual(dns_calls, [(10808, "203.0.113.7", True)])

            page2 = FakePage(fail_at=2)
            seqs.clear()
            slices_copy = iter([{"browser": {"webrtc_ips": ["203.0.113.7"]}}])
            orch.wait_telemetry = lambda since, port, timeout=20.0: next(slices_copy, None)
            result2 = orch._leak_load_cycles(page2, 8000, 0, 10808, "203.0.113.7")
            self.assertEqual(result2["cycles_asked"], 3)
            self.assertEqual(result2["cycles_done"], 1)
        finally:
            orch.telemetry_seq, orch.wait_telemetry, orch.probe_dns_leak = (
                original_seq,
                original_wait,
                original_dns,
            )


# --------------------------------------------------------------------------- #
# Системный прокси (реестр Windows подменяется фейком)
# --------------------------------------------------------------------------- #
class FakeKey:
    def __enter__(self):
        return self

    def __exit__(self, *args) -> bool:
        return False


class FakeWinreg:
    HKEY_CURRENT_USER = object()
    KEY_SET_VALUE = 2
    REG_DWORD = 4
    REG_SZ = 1

    def __init__(self, initial: dict | None = None) -> None:
        self.values: dict[str, object] = dict(initial or {})

    def OpenKey(self, root, path, reserved=0, access=0) -> FakeKey:
        if path != FakeWinreg.PROXY_PATH_SENTINEL:
            pass
        return FakeKey()

    def QueryValueEx(self, key, name):
        if name in self.values:
            return self.values[name], 1
        raise FileNotFoundError(name)

    def SetValueEx(self, key, name, reserved, typ, value) -> None:
        self.values[name] = value

    def DeleteValue(self, key, name) -> None:
        if name in self.values:
            del self.values[name]
        else:
            raise FileNotFoundError(name)


class TestSystemProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        orch = self.orch
        self._saved = (orch.winreg, orch.STATE_FILE, orch.RUNTIME_DIR)
        FakeWinreg.PROXY_PATH_SENTINEL = orch.PROXY_REG_PATH
        self.reg = FakeWinreg({"ProxyEnable": 1, "ProxyServer": "old.proxy:8080", "ProxyOverride": "<local>"})
        orch.winreg = self.reg
        orch.STATE_FILE = self.tmp_path / "state.json"
        orch.RUNTIME_DIR = self.tmp_path

    def tearDown(self) -> None:
        orch = self.orch
        orch.winreg, orch.STATE_FILE, orch.RUNTIME_DIR = self._saved
        self.tmp.cleanup()

    def test_enable_and_restore(self) -> None:
        orch = self.orch
        orch.enable_system_proxy(10809, 10808)
        self.assertEqual(self.reg.values["ProxyEnable"], 1)
        self.assertEqual(self.reg.values["ProxyServer"], "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808")
        saved = orch.load_state()["proxy_backup"]
        self.assertEqual(saved["enable"], 1)
        self.assertEqual(saved["server"], "old.proxy:8080")

        orch.restore_system_proxy()
        self.assertEqual(self.reg.values["ProxyEnable"], 1)
        self.assertEqual(self.reg.values["ProxyServer"], "old.proxy:8080")
        self.assertNotIn("proxy_backup", orch.load_state())

    def test_disable_without_prior_values(self) -> None:
        orch = self.orch
        self.reg.values.clear()
        orch.enable_system_proxy(10809, 10808)
        self.assertIsNone(orch.load_state()["proxy_backup"]["enable"])
        self.assertIsNone(orch.load_state()["proxy_backup"]["server"])
        orch.restore_system_proxy()
        self.assertFalse(self.reg.values.get("ProxyEnable"))
        self.assertNotIn("ProxyServer", self.reg.values)

    def test_restore_without_backup_is_noop(self) -> None:
        orch = self.orch
        before = dict(self.reg.values)
        orch.restore_system_proxy()
        self.assertEqual(self.reg.values, before)

    def test_disabled_without_winreg(self) -> None:
        orch = self.orch
        orch.winreg = None
        self.assertIsNone(orch.disable_system_proxy())
        with self.assertRaises(OSError):
            orch.enable_system_proxy(10809, 10808)


# --------------------------------------------------------------------------- #
# Фаззинг парсеров ссылок и подписок
# --------------------------------------------------------------------------- #
class TestParserFuzz(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def test_random_garbage_never_raises(self) -> None:
        import random
        import string

        orch = self.orch
        rng = random.Random(20261225)
        alphabet = string.printable + "абвгд🙂\x00\n\r"
        schemes = ["vless://", "trojan://", "vmess://", "ss://", "socks://", "https://", "v2raytun://crypt/"]
        for _ in range(300):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
            if rng.random() < 0.5:
                text = rng.choice(schemes) + text
            nodes = orch.parse_links_text(text)
            self.assertIsInstance(nodes, list)
            for node in nodes:
                self.assertTrue(node.address)
                self.assertGreater(node.port, 0)
                self.assertLessEqual(node.port, 65535)
                config = orch.build_xray_config(node, 10808)
                self.assertIn("outbounds", config)

    def test_malformed_uris_return_none(self) -> None:
        orch = self.orch
        bad = [
            "",
            "vless://",
            "vless://@",
            "vless://uuid@:443",
            "vless://uuid@host:notaport",
            "trojan://pass@host:99999",
            "vmess://not-base64!!!",
            "ss://bad",
            "socks://",
            "https://",
            "v2raytun://crypt/",
            "v2raytun://crypt/AAAA",
            "http://example.com/sub",
        ]
        for uri in bad:
            with self.subTest(uri=uri):
                self.assertIsNone(orch.parse_proxy_uri(uri))

    def test_subscription_body_fuzz(self) -> None:
        import random

        orch = self.orch
        rng = random.Random(7)
        for _ in range(100):
            body = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
            result = orch.parse_subscription_body(body)
            self.assertIsInstance(result, list)


# --------------------------------------------------------------------------- #
# Контракты: арт-файл, клиентский зонд fp.js, версии сборки
# --------------------------------------------------------------------------- #
class TestContracts(unittest.TestCase):
    def test_art_magic_matches_baker(self) -> None:
        import ast

        import orchestrator

        tree = ast.parse(Path("tools/bake_art.py").read_text(encoding="utf-8"))
        magic = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "MAGIC" for t in node.targets):
                magic = ast.literal_eval(node.value)
        self.assertIsNotNone(magic)
        self.assertEqual(orchestrator.ART_MAGIC, magic)
        raw = Path("static/art.bin").read_bytes()
        self.assertEqual(raw[: len(orchestrator.ART_MAGIC)], orchestrator.ART_MAGIC)
        orch = orchestrator
        original = orch._ART
        orch._ART = None
        try:
            art = orch.load_art_photo()
        finally:
            orch._ART = original
        self.assertIsNotNone(art)
        width, height, rgba, ink = art
        self.assertEqual(len(rgba), width * height * 4)
        self.assertEqual(len(ink), width * height)

    def test_fp_js_syntax_and_contract_keys(self) -> None:
        import re
        import shutil
        import subprocess

        source = Path("static/fp.js").read_text(encoding="utf-8")
        self.assertIn("window.MirrorWAF", source)
        node = shutil.which("node")
        if node:
            check = subprocess.run([node, "--check", "static/fp.js"], capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, check.stderr)

        server = _import_server_offline()

        class_fields = set(server.BrowserTelemetry.model_fields)
        extended_fields = set(server.ExtendedTelemetry.model_fields)
        block = source.split("base.extended = {", 1)[1].split("\n  };", 1)[0]
        js_keys = set(re.findall(r"^\s{4}([a-z_0-9]+):", block, flags=re.M))
        self.assertTrue(extended_fields)
        self.assertEqual(js_keys, extended_fields)
        self.assertIn("user_agent", class_fields)
        self.assertIn("base.user_agent", source)

    def test_pyproject_version_matches_changelog(self) -> None:
        import tomllib

        with open("pyproject.toml", "rb") as handle:
            version = tomllib.load(handle)["project"]["version"]
        changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## {version}", changelog)


# --------------------------------------------------------------------------- #
# Этап 3: экспорт отчёта, история прогонов, --dry-run, профили сценариев
# --------------------------------------------------------------------------- #
class TestReportAndHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        orch = self.orch
        self._saved = (orch.HISTORY_FILE, orch.HISTORY_LIMIT, orch.STATE_FILE, orch.RUNTIME_DIR)
        orch.HISTORY_FILE = self.tmp_path / "history.jsonl"
        orch.HISTORY_LIMIT = 500
        orch.STATE_FILE = self.tmp_path / "state.json"
        orch.RUNTIME_DIR = self.tmp_path

    def tearDown(self) -> None:
        orch = self.orch
        orch.HISTORY_FILE, orch.HISTORY_LIMIT, orch.STATE_FILE, orch.RUNTIME_DIR = self._saved
        self.tmp.cleanup()

    def _report(self) -> dict:
        orch = self.orch
        node = orch.Node(remark="Германия <script>", address="203.0.113.5", port=443, protocol="vless")
        trace = orch.Trace(ip="203.0.113.5", geo_country="DE", country="Германия", colo="FRA", tls="TLSv1.3")
        trace.add("alert", "webrtc", "утечка локального IP <b>")
        trace.add("ok", "timezone", "совпадает")
        rows = [
            orch.RayRow(key="timezone", name="Часовой пояс", fact="UTC", expected="Europe/Berlin", status="alert"),
            orch.RayRow(key="ua", name="User-Agent", fact="Chrome/124", expected="Chrome", status="ok", metric={"major": 124}),
            orch.RayRow(key="dns_leak", name="DNS", fact="нет данных", expected="—", status="unknown"),
        ]
        return orch.build_report(mode="mirror", node=node, trace=trace, stand_url="http://127.0.0.1:8000", rows=rows, measured=True)

    def test_build_report_summary_and_schema(self) -> None:
        report = self._report()
        self.assertEqual(report["schema"], self.orch.REPORT_SCHEMA)
        self.assertEqual(report["summary"], {"ok": 1, "warn": 0, "alert": 1, "unknown": 1})
        self.assertEqual(report["node"]["protocol"], "vless")
        self.assertEqual(len(report["rows"]), 3)
        self.assertTrue(report["measured"])
        self.assertEqual(report["trace"]["verdicts"][0][0], "alert")

    def test_export_json_and_html(self) -> None:
        import json

        report = self._report()
        json_path = self.tmp_path / "out" / "report.json"
        html_path = self.tmp_path / "out" / "report.html"
        written = self.orch.export_report(None, report, json_path=str(json_path), html_path=str(html_path))
        self.assertEqual([p.name for p in written], ["report.json", "report.html"])
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["trace"]["ip"], "203.0.113.5")
        page = html_path.read_text(encoding="utf-8")
        self.assertIn("<!doctype html>", page)
        self.assertIn("viewport", page)
        self.assertNotIn('src="http', page)
        self.assertNotIn('href="http', page)
        self.assertNotIn("<link", page)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("критично", page)
        self.assertIn("Часовой пояс", page)

    def test_export_args_paths(self) -> None:
        import argparse

        args = argparse.Namespace(export_json=str(self.tmp_path / "r.json"), export_html=str(self.tmp_path / "r.htm"))
        report = self._report()
        written = self.orch.export_report(args, report)
        self.assertEqual(len(written), 2)
        self.assertTrue(all(p.is_file() for p in written))

    def test_history_append_load_trim_and_corrupt(self) -> None:
        orch = self.orch
        for index in range(5):
            orch.record_history(orch.build_report(mode="browser", node=orch.Node(remark=f"n{index}", address="203.0.113.5", port=443, protocol="vless"), trace=orch.Trace(ip=f"198.51.100.{index}")))
        self.assertEqual(len(orch.load_history()), 5)
        self.assertEqual(orch.load_history(2)[-1]["exit_ip"], "198.51.100.4")
        with open(orch.HISTORY_FILE, "a", encoding="utf-8") as handle:
            handle.write("не json\n\n")
        entries = orch.load_history(10)
        self.assertEqual(len(entries), 5)

        orch.HISTORY_LIMIT = 3
        orch.record_history(orch.build_report(mode="browser", node=orch.Node(remark="last", address="203.0.113.5", port=443, protocol="vless"), trace=orch.Trace(ip="192.0.2.1")))
        lines = [line for line in orch.HISTORY_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(orch.load_history(10)[-1]["node"], "last")

    def test_history_cli(self) -> None:
        orch = self.orch
        self.assertEqual(orch.main(["--history"]), 0)
        orch.record_history(orch.build_report(mode="mirror", node=orch.Node(remark="de-1", address="203.0.113.5", port=443, protocol="vless"), trace=orch.Trace(ip="203.0.113.5", geo_country="DE")))
        self.assertEqual(orch.main(["--history", "5"]), 0)

    def test_dry_run_plan(self) -> None:
        import argparse

        orch = self.orch
        nodes = [
            orch.Node(remark="de-1", address="203.0.113.5", port=443, protocol="vless"),
            orch.Node(remark="nl-2", address="203.0.113.6", port=8443, protocol="trojan"),
        ]
        args = orch.build_parser().parse_args(["--dry-run", "--node", "2", "--system-proxy", "--export-json", "r.json"])
        self.assertEqual(orch.dry_run_plan(args, nodes), 0)
        args.node = 9
        self.assertEqual(orch.dry_run_plan(args, nodes), 2)

    def test_scenario_profiles_in_config(self) -> None:
        import json

        config = self.tmp_path / "cfg.json"
        config.write_text(
            json.dumps(
                {
                    "port": 10808,
                    "profiles": {
                        "quick": {"mode": "browser", "no_stand": True, "port": 2080},
                        "mirror": {"mode": "mirror"},
                    },
                }
            ),
            encoding="utf-8",
        )
        args = self.orch.parse_cli(["--config", str(config), "--scenario", "quick"])
        self.assertEqual(args.mode, "browser")
        self.assertTrue(args.no_stand)
        self.assertEqual(args.port, 2080)
        # CLI-флаг важнее профиля
        args = self.orch.parse_cli(["--config", str(config), "--scenario", "quick", "--port", "3000"])
        self.assertEqual(args.port, 3000)
        base = self.orch.parse_cli(["--config", str(config)])
        self.assertEqual(base.port, 10808)
        self.assertEqual(base.mode, None if not hasattr(base, "mode") else base.mode)

        with self.assertRaises(SystemExit) as ctx:
            self.orch.parse_cli(["--config", str(config), "--scenario", "missing"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit):
            self.orch.parse_cli(["--scenario", "quick"])

    def test_scenario_profile_unknown_key(self) -> None:
        import json

        config = self.tmp_path / "bad.json"
        config.write_text(json.dumps({"profiles": {"x": {"no_such_flag": 1}}}), encoding="utf-8")
        with self.assertRaises(RuntimeError):
            self.orch.resolve_scenario_config(config, "x")


# --------------------------------------------------------------------------- #
# Geo-Persona: справочник стран согласован и покрывает все записи
# --------------------------------------------------------------------------- #
class TestGeoPersonaCountries(unittest.TestCase):
    def test_all_personas_are_consistent(self) -> None:
        import zoneinfo

        from mirrorwaf import geo_persona as gp

        self.assertGreaterEqual(len(gp.COUNTRY_PERSONAS), 60)
        for code, persona in gp.COUNTRY_PERSONAS.items():
            with self.subTest(country=code):
                self.assertEqual(persona.country_code, code)
                self.assertRegex(code, r"^[A-Z]{2}$")
                zoneinfo.ZoneInfo(persona.default_timezone)
                lang_tag, _, region = persona.primary_locale.partition("-")
                self.assertRegex(lang_tag, r"^[a-z]{2,3}$")
                self.assertEqual(region.upper(), code)
                self.assertEqual(persona.locales[0], persona.primary_locale)
                self.assertTrue(persona.accept_language.startswith(persona.primary_locale))
                self.assertEqual(len(persona.locales), len(set(persona.locales)))
                self.assertIn(persona.decimal_sep, {".", ","})
                self.assertGreaterEqual(persona.default_lat, -90)
                self.assertLessEqual(persona.default_lat, 90)
                self.assertGreaterEqual(persona.default_lon, -180)
                self.assertLessEqual(persona.default_lon, 180)
                self.assertTrue(persona.default_city)

    def test_lookup_by_country_and_locale(self) -> None:
        from mirrorwaf import geo_persona as gp

        for code, persona in gp.COUNTRY_PERSONAS.items():
            self.assertIs(gp.persona_for_country(code), persona)
            self.assertIs(gp.persona_for_country(code.lower()), persona)
            self.assertIs(gp.persona_for_locale(persona.primary_locale), persona)
        self.assertIs(gp.persona_for_country("ZZ"), gp.DEFAULT_PERSONA)
        self.assertIs(gp.persona_for_country(None), gp.DEFAULT_PERSONA)
        self.assertIs(gp.persona_for_locale("ru_RU"), gp.COUNTRY_PERSONAS["RU"])
        self.assertIs(gp.persona_for_locale(""), gp.DEFAULT_PERSONA)

    def test_hardware_preset_coherent_with_os(self) -> None:
        from mirrorwaf import geo_persona as gp

        for plat in gp.OS_VERIFIED_GPUS:
            for seed in ("one", "two", "three", "four", "five"):
                preset = gp.select_hardware_preset(plat, seed=seed)
                self.assertEqual(preset.os_platform, plat)
                self.assertIn(preset.webgl_pair(), gp.OS_VERIFIED_GPUS[plat])
                self.assertIn(preset.cores, gp.OS_CORES_POOL[plat])
                self.assertEqual(preset.taskbar_height, gp.OS_TASKBAR_HEIGHT[plat][0])
                width, height = preset.window_size((1920, 1080))
                self.assertEqual(width, 1920)
                self.assertLessEqual(height, 1080 - preset.taskbar_height)
        # GPU чужой ОС заменяется на корректный для выбранной платформы
        foreign = gp.OS_VERIFIED_GPUS["macos"][0]
        preset = gp.select_hardware_preset("windows", seed="fixed", explicit_webgl=foreign)
        self.assertIn(preset.webgl_pair(), gp.OS_VERIFIED_GPUS["windows"])


# --------------------------------------------------------------------------- #
# Этапы 3–6: verify_crypt_keys, --doctor --json, коды выхода, кэш и --offline,
# сравнение истории, пакет проб, буфер обмена, системный прокси не-Windows, API-доки
# --------------------------------------------------------------------------- #
def _der_len_bytes(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len_bytes(len(body)) + body


def synthetic_pkcs8_key(bits: int, private: int = 3) -> str:
    """Синтетический RSA-ключ PKCS#8 (base64): проверяются только заголовок, длины и показатели."""
    import base64

    modulus = (1 << (bits - 1)) | 1

    def der_int(value: int) -> bytes:
        return _der_tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))

    pkcs1 = _der_tlv(0x30, der_int(0) + der_int(modulus) + der_int(65537) + der_int(private))
    algorithm = _der_tlv(0x30, bytes.fromhex("06092a864886f70d010101") + _der_tlv(0x05, b""))
    outer = _der_tlv(0x30, der_int(0) + algorithm + _der_tlv(0x04, pkcs1))
    return base64.b64encode(outer).decode("ascii")


class TestCryptKeysAndDoctor(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write(self, payload: object) -> Path:
        import json

        path = self.tmp_path / "crypt_keys.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_valid_and_duplicate_keys(self) -> None:
        key = synthetic_pkcs8_key(2048)
        ok, detail = self.orch.verify_crypt_keys(self._write({"a": key}))
        self.assertTrue(ok, detail)
        self.assertIn("ключей: 1", detail)
        ok, detail = self.orch.verify_crypt_keys(self._write({"a": key, "b": key}))
        self.assertFalse(ok)
        self.assertIn("дубль", detail)

    def test_missing_and_broken_keys(self) -> None:
        ok, detail = self.orch.verify_crypt_keys(self.tmp_path / "nope.json")
        self.assertFalse(ok)
        self.assertIn("не найден", detail)
        bad = self.tmp_path / "crypt_keys.json"
        bad.write_text("{oops", encoding="utf-8")
        ok, detail = self.orch.verify_crypt_keys(bad)
        self.assertFalse(ok)
        self.assertIn("не читается как JSON", detail)
        for payload in ({}, [], {"a": 123}, {"a": "   "}, {"a": "not-base64-key"}, {"a": "AAAA"}):
            ok, detail = self.orch.verify_crypt_keys(self._write(payload))
            self.assertFalse(ok, repr(payload))

    def test_short_key_and_bad_private_exponent(self) -> None:
        ok, detail = self.orch.verify_crypt_keys(self._write({"small": synthetic_pkcs8_key(1024)}))
        self.assertFalse(ok)
        self.assertIn("1024 бит", detail)
        ok, detail = self.orch.verify_crypt_keys(self._write({"bad": synthetic_pkcs8_key(2048, private=1)}))
        self.assertFalse(ok)
        self.assertIn("закрытый показатель", detail)

    def test_doctor_report_schema(self) -> None:
        orch = self.orch
        checks = [
            {"name": "python", "title": "Python", "status": "ok", "detail": "3.12"},
            {"name": "xray", "title": "Xray", "status": "warn", "detail": "нет"},
        ]
        report = orch.doctor_report(checks, orch.EXIT_DOCTOR_WARN, ["строка предупреждения"])
        self.assertEqual(report["schema"], orch.DOCTOR_SCHEMA)
        self.assertFalse(report["ok"])
        self.assertEqual(report["exit_code"], orch.EXIT_DOCTOR_WARN)
        self.assertEqual(report["counts"], {"ok": 1, "warn": 1, "fail": 0})
        self.assertEqual(report["warnings"], ["строка предупреждения"])
        good = orch.doctor_report(checks[:1], orch.EXIT_OK)
        self.assertTrue(good["ok"])
        self.assertEqual(good["warnings"], [])

    def test_doctor_json_output_is_single_object(self) -> None:
        import contextlib
        import io
        import json

        orch = self.orch
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = orch.run_doctor(json_output=True)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["schema"], orch.DOCTOR_SCHEMA)
        self.assertEqual(data["exit_code"], code)
        self.assertEqual(data["ok"], code == orch.EXIT_OK)
        self.assertIn(code, (orch.EXIT_OK, orch.EXIT_ERROR, orch.EXIT_DOCTOR_WARN))
        self.assertIsInstance(data["checks"], list)
        self.assertTrue(any(c["name"] == "crypt_keys" for c in data["checks"]))

    def test_exit_codes_match_help(self) -> None:
        orch = self.orch
        self.assertEqual(
            (
                orch.EXIT_OK,
                orch.EXIT_ERROR,
                orch.EXIT_USAGE,
                orch.EXIT_DOCTOR_WARN,
                orch.EXIT_ALREADY_RUNNING,
                orch.EXIT_INTERRUPTED,
            ),
            (0, 1, 2, 3, 4, 130),
        )
        for token in ("0 —", "1 —", "2 —", "3 —", "4 —", "130 —"):
            self.assertIn(token, orch.EXIT_CODES_HELP)

    def test_new_cli_flags_parse(self) -> None:
        orch = self.orch
        args = orch.parse_cli(["--doctor", "--json", "--copy", "--offline", "--history", "5"])
        self.assertTrue(args.doctor)
        self.assertTrue(args.json)
        self.assertTrue(args.copy)
        self.assertTrue(args.offline)
        self.assertEqual(args.history, 5)


class TestProbeCacheAndOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        orch = self.orch
        self._saved = (orch.PROBES_CACHE_FILE, orch.RUNTIME_DIR, orch.is_offline())
        orch.PROBES_CACHE_FILE = self.tmp_path / "probes_cache.json"
        orch.RUNTIME_DIR = self.tmp_path
        orch.set_offline(False)

    def tearDown(self) -> None:
        orch = self.orch
        orch.PROBES_CACHE_FILE, orch.RUNTIME_DIR = self._saved[0], self._saved[1]
        orch.set_offline(self._saved[2])
        self.tmp.cleanup()

    def test_cache_roundtrip_and_ttl(self) -> None:
        import json
        import time

        orch = self.orch
        self.assertIsNone(orch.cache_get("rep:1.2.3.4", orch.REPUTATION_TTL))
        orch.cache_set("rep:1.2.3.4", {"score": 80})
        self.assertEqual(orch.cache_get("rep:1.2.3.4", orch.REPUTATION_TTL), {"score": 80})
        value, age = orch.cache_get_any("rep:1.2.3.4")
        self.assertEqual(value, {"score": 80})
        self.assertIsNotNone(age)
        data = json.loads(orch.PROBES_CACHE_FILE.read_text(encoding="utf-8"))
        data["rep:1.2.3.4"]["at"] = time.time() - orch.REPUTATION_TTL - 60
        orch.PROBES_CACHE_FILE.write_text(json.dumps(data), encoding="utf-8")
        self.assertIsNone(orch.cache_get("rep:1.2.3.4", orch.REPUTATION_TTL))
        stale, stale_age = orch.cache_get_any("rep:1.2.3.4", orch.OFFLINE_CACHE_MAX_AGE)
        self.assertEqual(stale, {"score": 80})
        self.assertGreater(stale_age, orch.REPUTATION_TTL)
        self.assertEqual(orch.cache_get_any("rep:1.2.3.4", 1.0), (None, None))

    def test_corrupt_cache_is_empty(self) -> None:
        orch = self.orch
        orch.PROBES_CACHE_FILE.write_text("{broken", encoding="utf-8")
        self.assertEqual(orch._cache_read(), {})
        self.assertIsNone(orch.cache_get("x", 60))
        orch.PROBES_CACHE_FILE.write_text("[1, 2, 3]", encoding="utf-8")
        self.assertEqual(orch._cache_read(), {})

    def test_offline_makes_no_network_calls(self) -> None:
        orch = self.orch
        orch.set_offline(True)
        self.assertTrue(orch.is_offline())
        self.assertIsNone(orch.get_json("https://example.com/api"))
        with self.assertRaises(RuntimeError) as ctx:
            orch.probe_http.socks_get("example.com", "/", offline=True)
        self.assertIn(orch.OFFLINE_MARK, str(ctx.exception))
        with self.assertRaises(RuntimeError):
            orch.probe_http.http_get("https://example.com", offline=True)
        self.assertIsNone(orch.probe_http.proxy_client(offline=True))


class TestHistoryComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        self._lang = self.orch._LANG
        self.orch.set_lang("ru")

    def tearDown(self) -> None:
        self.orch.set_lang(self._lang)

    @staticmethod
    def _entry(**over: object) -> dict:
        entry = {
            "ts": "2026-01-01T10:00:00",
            "mode": "mirror",
            "node": "de-1",
            "exit_ip": "203.0.113.5",
            "country": "DE",
            "colo": "FRA",
            "summary": {"ok": 5, "warn": 1, "alert": 0},
        }
        entry.update(over)
        return entry

    def test_history_delta_changes(self) -> None:
        orch = self.orch
        prev = self._entry()
        self.assertEqual(orch.history_delta(None, prev), [])
        self.assertEqual(orch.history_delta(prev, self._entry()), [])
        cur = self._entry(
            exit_ip="198.51.100.7",
            country="NL",
            colo="AMS",
            node="nl-2",
            summary={"ok": 4, "warn": 1, "alert": 1},
        )
        changes = orch.history_delta(prev, cur)
        self.assertEqual(
            changes,
            [
                "выход 203.0.113.5 -> 198.51.100.7",
                "страна DE -> NL",
                "colo FRA -> AMS",
                "узел de-1 -> nl-2",
                "норма -1",
                "критично +1",
            ],
        )

    def test_history_overview_and_table(self) -> None:
        orch = self.orch
        entries = [
            self._entry(),
            self._entry(
                exit_ip="198.51.100.7",
                node="nl-2",
                summary={"ok": 4, "warn": 1, "alert": 1},
            ),
        ]
        overview = (
            "сравнение: выход 198.51.100.7, 203.0.113.5; смен выхода 1; "
            "смен узла 1; критично 0 -> 1"
        )
        self.assertEqual(orch.history_overview(entries), overview)
        table = orch.history_table_text(entries)
        lines = table.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[-1], overview)
        self.assertIn("203.0.113.5 (DE)", lines[1])
        self.assertIn("узел de-1 -> nl-2", lines[2])


class TestProbesPackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from mirrorwaf import probes

        cls.probes = probes

    def test_protocol_and_run_probe(self) -> None:
        probes = self.probes

        class Good:
            name = "good"

            def __call__(self, ctx):
                return probes.ProbeResult(self.name, "ok", ctx.port, "fine")

        class Boom:
            name = "boom"

            def __call__(self, ctx):
                raise RuntimeError("сломалось")

        class Wrong:
            name = "wrong"

            def __call__(self, ctx):
                return 42

        ctx = probes.ProbeContext(port=1234, offline=True)
        self.assertIsInstance(Good(), probes.Probe)
        result = probes.run_probe(Good(), ctx)
        self.assertEqual((result.status, result.value, result.detail), ("ok", 1234, "fine"))
        failed = probes.run_probe(Boom(), ctx)
        self.assertEqual((failed.name, failed.status, failed.value), ("boom", "unknown", None))
        self.assertIn("RuntimeError: сломалось", failed.detail)
        wrong = probes.run_probe(Wrong(), ctx)
        self.assertEqual((wrong.status, wrong.value), ("unknown", 42))
        self.assertIn("не ProbeResult", wrong.detail)

    def test_probe_result_validates_status(self) -> None:
        probes = self.probes
        self.assertEqual(probes.STATUSES, ("ok", "warn", "alert", "unknown"))
        with self.assertRaises(ValueError):
            probes.ProbeResult("x", "bad")
        self.assertEqual(probes.ProbeResult("x").status, "unknown")

    def test_offline_helpers_do_not_touch_network(self) -> None:
        probes = self.probes
        self.assertIsNone(probes.get_json("https://example.com", offline=True))
        self.assertIsNone(probes.proxy_client(offline=True))
        with self.assertRaises(RuntimeError) as ctx:
            probes.http_get("https://example.com", offline=True)
        self.assertIn(probes.OFFLINE_MARK, str(ctx.exception))
        with self.assertRaises(RuntimeError):
            probes.socks_get("example.com", "/", offline=True)


class TestClipboardCopy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def test_clipboard_command_choices(self) -> None:
        from unittest import mock

        orch = self.orch
        with mock.patch.object(orch.sys, "platform", "darwin"):
            self.assertEqual(orch._clipboard_command(), ["pbcopy"])
        with (
            mock.patch.object(orch.sys, "platform", "linux"),
            mock.patch.object(orch.os, "name", "posix"),
            mock.patch.object(orch.shutil, "which", return_value=None),
        ):
            self.assertIsNone(orch._clipboard_command())
        with (
            mock.patch.object(orch.sys, "platform", "linux"),
            mock.patch.object(orch.os, "name", "posix"),
            mock.patch.object(
                orch.shutil, "which", side_effect=lambda tool: "/usr/bin/xclip" if tool == "xclip" else None
            ),
        ):
            self.assertEqual(orch._clipboard_command(), ["xclip", "-selection", "clipboard"])

    def test_copy_to_clipboard_paths(self) -> None:
        from unittest import mock

        orch = self.orch
        done = mock.Mock(returncode=0)
        with (
            mock.patch.object(orch, "_copy_with_tk", return_value=False),
            mock.patch.object(orch, "_clipboard_command", return_value=["fake-clip"]),
            mock.patch.object(orch.subprocess, "run", return_value=done) as run,
        ):
            self.assertEqual(orch.copy_to_clipboard("привет"), "fake-clip")
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["input"], "привет".encode("utf-8"))
        failed = mock.Mock(returncode=1)
        with (
            mock.patch.object(orch, "_copy_with_tk", return_value=False),
            mock.patch.object(orch, "_clipboard_command", return_value=["fake-clip"]),
            mock.patch.object(orch.subprocess, "run", return_value=failed),
        ):
            self.assertIsNone(orch.copy_to_clipboard("привет"))
        with (
            mock.patch.object(orch, "_copy_with_tk", return_value=False),
            mock.patch.object(orch, "_clipboard_command", return_value=None),
        ):
            self.assertIsNone(orch.copy_to_clipboard("привет"))

    def test_copy_text_or_warn_reports_both_outcomes(self) -> None:
        import contextlib
        import io
        from unittest import mock

        orch = self.orch
        buf = io.StringIO()
        with mock.patch.object(orch, "copy_to_clipboard", return_value=None):
            with contextlib.redirect_stdout(buf):
                self.assertFalse(orch.copy_text_or_warn("текст", "таблица отчёта"))
        self.assertIn("недоступен", buf.getvalue())
        buf = io.StringIO()
        with mock.patch.object(orch, "copy_to_clipboard", return_value="tkinter"):
            with contextlib.redirect_stdout(buf):
                self.assertTrue(orch.copy_text_or_warn("текст", "таблица отчёта"))
        self.assertIn("tkinter", buf.getvalue())


class TestSystemProxyNonWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from mirrorwaf import system_proxy

        cls.sp = system_proxy

    def test_unsupported_raises(self) -> None:
        from unittest import mock

        sp = self.sp
        with (
            mock.patch.object(sp, "macos_available", return_value=False),
            mock.patch.object(sp, "gnome_available", return_value=False),
        ):
            self.assertFalse(sp.available())
            self.assertEqual(sp.describe(), "")
            with self.assertRaises(sp.SystemProxyUnsupported):
                sp.backup()
            with self.assertRaises(sp.SystemProxyUnsupported):
                sp.enable(10809, 10808)
            with self.assertRaises(sp.SystemProxyUnsupported):
                sp.disable()
            with self.assertRaises(sp.SystemProxyUnsupported):
                sp.restore({"kind": "other"})

    def test_macos_enable_backup_restore(self) -> None:
        from unittest import mock

        sp = self.sp
        calls: list[list[str]] = []

        def fake_run(cmd, timeout=15.0):
            calls.append(cmd)
            if "-listallnetworkservices" in cmd:
                return "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n"
            if "-getsocksfirewallproxy" in cmd:
                return "Enabled: No\nServer: \nPort: 0\n"
            return ""

        with (
            mock.patch.object(sp, "macos_available", return_value=True),
            mock.patch.object(sp, "gnome_available", return_value=False),
            mock.patch.object(sp, "_run", side_effect=fake_run),
        ):
            self.assertTrue(sp.available())
            self.assertEqual(sp.describe(), "macOS networksetup")
            snap = sp.backup()
            self.assertEqual(
                snap,
                {"kind": "macos", "service": "Wi-Fi", "enabled": False, "server": "", "port": 0},
            )
            sp.enable(10809, 10808)
            sp.disable()
        self.assertEqual(
            calls[2:],
            [
                ["networksetup", "-listallnetworkservices"],
                ["networksetup", "-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "10808"],
                ["networksetup", "-setsocksfirewallproxystate", "Wi-Fi", "on"],
                ["networksetup", "-listallnetworkservices"],
                ["networksetup", "-setsocksfirewallproxystate", "Wi-Fi", "off"],
            ],
        )
        calls.clear()
        with (
            mock.patch.object(sp, "macos_available", return_value=True),
            mock.patch.object(sp, "gnome_available", return_value=False),
            mock.patch.object(sp, "_run", side_effect=fake_run),
        ):
            sp.restore(snap)
        self.assertEqual(
            calls,
            [
                ["networksetup", "-setsocksfirewallproxy", "Wi-Fi", "", "0"],
                ["networksetup", "-setsocksfirewallproxystate", "Wi-Fi", "off"],
            ],
        )

    def test_gnome_enable_backup_restore(self) -> None:
        from unittest import mock

        sp = self.sp
        answers = {
            ("org.gnome.system.proxy", "mode"): "'none'\n",
            ("org.gnome.system.proxy.socks", "host"): "'127.0.0.1'\n",
            ("org.gnome.system.proxy.socks", "port"): "1080\n",
        }
        calls: list[list[str]] = []

        def fake_run(cmd, timeout=15.0):
            calls.append(cmd)
            return answers.get((cmd[2], cmd[3]), "")

        with (
            mock.patch.object(sp, "macos_available", return_value=False),
            mock.patch.object(sp, "gnome_available", return_value=True),
            mock.patch.object(sp, "_run", side_effect=fake_run),
        ):
            self.assertEqual(sp.describe(), "GNOME gsettings")
            snap = sp.backup()
            self.assertEqual(
                snap,
                {
                    "kind": "gnome",
                    "mode": "'none'",
                    "socks_host": "'127.0.0.1'",
                    "socks_port": "1080",
                },
            )
            sp.enable(10809, 10808)
            sp.disable()
            sets = [c for c in calls if c[1] == "set"]
            self.assertIn(["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"], sets)
            self.assertIn(
                ["gsettings", "set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"], sets
            )
            self.assertIn(["gsettings", "set", "org.gnome.system.proxy.socks", "port", "10808"], sets)
            self.assertEqual(sets[-1], ["gsettings", "set", "org.gnome.system.proxy", "mode", "none"])
            calls.clear()
            sp.restore(snap)
        self.assertEqual(
            calls,
            [
                ["gsettings", "set", "org.gnome.system.proxy.socks", "host", "'127.0.0.1'"],
                ["gsettings", "set", "org.gnome.system.proxy.socks", "port", "1080"],
                ["gsettings", "set", "org.gnome.system.proxy", "mode", "none"],
            ],
        )

    def test_run_error_includes_stderr(self) -> None:
        from unittest import mock

        sp = self.sp
        proc = mock.Mock(returncode=2, stderr="нет дисплея", stdout="")
        with mock.patch.object(sp.subprocess, "run", return_value=proc):
            with self.assertRaises(RuntimeError) as ctx:
                sp._run(["gsettings", "get"])
        self.assertIn("код 2", str(ctx.exception))
        self.assertIn("нет дисплея", str(ctx.exception))


class TestApiDocsContract(unittest.TestCase):
    def _module(self):
        import importlib.util

        root = Path(__file__).resolve().parent.parent
        path = root / "tools" / "gen_api_docs.py"
        spec = importlib.util.spec_from_file_location("gen_api_docs", path)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_api_docs_match_openapi(self) -> None:
        module = self._module()
        expected = module.render_api_markdown(module.load_openapi())
        actual = Path(module.DOC_PATH).read_text(encoding="utf-8")
        self.assertEqual(actual, expected)
        self.assertEqual(module.main(["--check"]), 0)


class _ChunkedSock:
    """Сокет-заглушка, отдающий данные порциями (проверка неполных recv)."""

    def __init__(self, data: bytes, chunk: int = 1) -> None:
        self._data = data
        self._chunk = chunk

    def recv(self, size: int) -> bytes:
        if not self._data:
            return b""
        take = min(size, self._chunk)
        out, self._data = self._data[:take], self._data[take:]
        return out


class TestSocks5ReplyParsing(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from mirrorwaf.probes import http as probe_http

        cls.http = probe_http

    def test_ipv4_ipv6_and_domain_replies(self) -> None:
        http = self.http
        domain = b"example.com"
        cases = [
            (
                b"\x05\x00\x00" + bytes([http.ATYP_IPV4]) + b"\x7f\x00\x00\x01" + b"\x1f\x90",
                http.ATYP_IPV4,
                b"\x7f\x00\x00\x01",
                8080,
            ),
            (
                b"\x05\x00\x00" + bytes([http.ATYP_IPV6]) + b"\x00" * 15 + b"\x01" + b"\x00\x50",
                http.ATYP_IPV6,
                b"\x00" * 15 + b"\x01",
                80,
            ),
            (
                b"\x05\x00\x00"
                + bytes([http.ATYP_DOMAIN])
                + bytes([len(domain)])
                + domain
                + b"\x01\xbb",
                http.ATYP_DOMAIN,
                domain,
                443,
            ),
        ]
        for raw, atyp, address, port in cases:
            for chunk in (1, 2, 64):
                sock = _ChunkedSock(raw, chunk)
                self.assertEqual(http.read_socks5_reply(sock), (atyp, address, port))
                self.assertEqual(sock.recv(1), b"")

    def test_reply_errors(self) -> None:
        http = self.http
        with self.assertRaises(RuntimeError) as ctx:
            http.read_socks5_reply(_ChunkedSock(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00"))
        self.assertIn("код ошибки 5", str(ctx.exception))
        with self.assertRaises(RuntimeError) as ctx:
            http.read_socks5_reply(_ChunkedSock(b"\x04\x00\x00\x01\x00\x00\x00\x00\x00\x00"))
        self.assertIn("неверная версия ответа 4", str(ctx.exception))
        with self.assertRaises(RuntimeError) as ctx:
            http.read_socks5_reply(_ChunkedSock(b"\x05\x00\x00\x02\x00\x00"))
        self.assertIn("неизвестный тип адреса 2", str(ctx.exception))
        with self.assertRaises(RuntimeError) as ctx:
            http.read_socks5_reply(_ChunkedSock(b"\x05\x00\x00\x01\x7f\x00"))
        self.assertIn("закрыто до конца ответа", str(ctx.exception))
        with self.assertRaises(RuntimeError) as ctx:
            http.read_socks5_reply(_ChunkedSock(b"\x05"))
        self.assertIn("закрыто до конца ответа", str(ctx.exception))


class TestInteractiveShell(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        orch = self.orch
        self._saved = (orch.STATE_FILE, orch.RUNTIME_DIR, orch.HISTORY_FILE, orch._LANG)
        orch.STATE_FILE = self.tmp_path / "state.json"
        orch.RUNTIME_DIR = self.tmp_path
        orch.HISTORY_FILE = self.tmp_path / "history.jsonl"
        orch.set_lang("ru")

    def tearDown(self) -> None:
        orch = self.orch
        orch.STATE_FILE, orch.RUNTIME_DIR, orch.HISTORY_FILE = self._saved[:3]
        orch.set_lang(self._saved[3])
        self.tmp.cleanup()

    @staticmethod
    def _reader(lines: list[str]):
        queue = list(lines)

        def read(_prompt: str) -> str:
            if not queue:
                raise EOFError
            return queue.pop(0)

        return read

    def test_classify_input(self) -> None:
        orch = self.orch
        self.assertEqual(orch.classify_shell_input("   "), ("empty", "", ""))
        self.assertEqual(orch.classify_shell_input("/help"), ("command", "help", ""))
        self.assertEqual(orch.classify_shell_input("  /MODE Browser "), ("command", "mode", "Browser"))
        self.assertEqual(orch.classify_shell_input("/lang en"), ("command", "lang", "en"))
        self.assertEqual(orch.classify_shell_input("vless://u@h:443#x"), ("link", "vless://u@h:443#x", ""))
        self.assertEqual(orch.classify_shell_input("v2raytun://crypt/abc"), ("link", "v2raytun://crypt/abc", ""))
        self.assertEqual(orch.classify_shell_input("привет"), ("text", "привет", ""))
        self.assertFalse(orch.is_link_like("просто текст"))
        self.assertFalse(orch.is_link_like("vless://a b"))

    def test_help_unknown_text_and_quit(self) -> None:
        orch = self.orch
        with orch.console.capture() as cap:
            code = orch.interactive_shell(reader=self._reader(["/help", "/nope", "не ссылка", "/quit"]))
        self.assertEqual(code, 0)
        out = cap.get()
        self.assertIn("/doctor", out)
        self.assertIn("неизвестная команда /nope", out)
        self.assertIn("не похоже на ссылку", out)

    def test_mode_and_lang_persist(self) -> None:
        import json

        orch = self.orch
        with orch.console.capture() as cap:
            code = orch.interactive_shell(reader=self._reader(["/mode browser", "/lang en", "/quit"]))
        self.assertEqual(code, 0)
        state = json.loads(orch.STATE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(state["mode"], "browser")
        self.assertEqual(state["lang"], "en")
        self.assertEqual(orch.lang(), "en")
        self.assertIn("commands and examples", cap.get())

    def test_link_uses_saved_mode(self) -> None:
        import json

        orch = self.orch
        orch.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        orch.STATE_FILE.write_text(json.dumps({"mode": "isolated"}), encoding="utf-8")
        calls = []

        def fake_run(args):
            calls.append(args)
            return 0

        original = orch.run
        orch.run = fake_run
        try:
            with orch.console.capture():
                code = orch.interactive_shell(
                    reader=self._reader(
                        ["vless://uuid@de.example:443?security=reality#de-1", "/quit"]
                    )
                )
        finally:
            orch.run = original
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].link, "vless://uuid@de.example:443?security=reality#de-1")
        self.assertEqual(calls[0].mode, "isolated")
        self.assertFalse(calls[0].header)
        self.assertTrue(calls[0].no_wait)


class TestEnglishDiagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import orchestrator

        cls.orch = orchestrator

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        orch = self.orch
        self._saved = (orch.STATE_FILE, orch.RUNTIME_DIR, orch.HISTORY_FILE, orch._LANG)
        orch.STATE_FILE = self.tmp_path / "state.json"
        orch.RUNTIME_DIR = self.tmp_path
        orch.HISTORY_FILE = self.tmp_path / "history.jsonl"
        orch.set_lang("ru")

    def tearDown(self) -> None:
        orch = self.orch
        orch.STATE_FILE, orch.RUNTIME_DIR, orch.HISTORY_FILE = self._saved[:3]
        orch.set_lang(self._saved[3])
        self.tmp.cleanup()

    def test_doctor_json_english_has_no_cyrillic(self) -> None:
        import io
        import json
        import re
        from contextlib import redirect_stdout

        orch = self.orch
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = orch.main(["--doctor", "--json", "--lang", "en"])
        self.assertIn(code, (orch.EXIT_OK, orch.EXIT_DOCTOR_WARN, orch.EXIT_ERROR))
        data = json.loads(buf.getvalue())
        cyr = re.compile(r"[А-Яа-яЁё]")
        bad = [
            f"{c['name']} | {c['detail']}"
            for c in data["checks"]
            if cyr.search(c["name"] + c["detail"])
        ]
        self.assertEqual(bad, [])
        self.assertEqual(orch.lang(), "en")

    def test_doctor_human_english(self) -> None:
        import io
        from contextlib import redirect_stdout

        orch = self.orch
        buf = io.StringIO()
        with redirect_stdout(buf):
            orch.main(["--doctor", "--lang", "en"])
        out = buf.getvalue()
        self.assertIn("MirrorWAF diagnostics", out)
        self.assertNotIn("Диагностика", out)

    def test_deep_diagnostic_messages_english(self) -> None:
        orch = self.orch
        orch.set_lang("en")
        self.assertEqual(
            orch.translate_text("SOCKS5 127.0.0.1:10809 подтверждён"),
            "SOCKS5 127.0.0.1:10809 confirmed",
        )
        self.assertEqual(
            orch.translate_text("пропущено 2 из 4, блокируют: akamai"),
            "passed 2 of 4, blocked by: akamai",
        )
        self.assertEqual(
            orch.translate_text("Аудит изоляции браузера — 90/100 (БЛОК)"),
            "Browser isolation audit — 90/100 (BLOCKED)",
        )
        self.assertEqual(
            orch.translate_text("узел de-1 -> выход 203.0.113.5 (попытка 2)"),
            "node de-1 -> exit 203.0.113.5 (attempt 2)",
        )
