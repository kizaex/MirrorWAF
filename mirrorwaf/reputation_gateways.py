"""Многошлюзовая клиентская проверка репутации IP, спам-баз (DNSBL/StopForumSpam) и WAF.

Принцип архитектуры:
- 0% нагрузки на Auth/Admin VPS — все проверки выполняются на клиенте;
- 100% бесплатно без API-ключей (опциональные хуки AbuseIPDB / IPQS / ProxyCheck / Spur из .env);
- все запросы маршрутизируются через SOCKS5 проверяемого узла (домашний IP пользователя не палится);
- параллельный опрос через ThreadPoolExecutor: полная проверка по 8+ источникам занимает ~2–5 с;
- аккуратная обработка кодов возврата Spamhaus (PBL != спам, 127.255.255.* = rate-limit резолвера).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import httpx

PROBE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"

#: Веса итогового риска репутации (0..100).
HOSTING_WEIGHT = 28
PROXY_WEIGHT = 25
TOR_WEIGHT = 45
ABUSER_WEIGHT = 40
SPAM_HIT_WEIGHT = 18
FRAUD_WEIGHT = 0.35
UNKNOWN_PENALTY = 12

HOSTING_TYPES = {"hosting", "vpn", "compromised server", "public proxy", "datacenter"}
HOSTING_NAME_HINTS = (
    "hosting", "hostes", "datacenter", "data center", "colocation",
    "cloud", "vps", "server", "dedicated", "backbone", "hetzner",
    "digitalocean", "ovh", "linode", "vultr", "contabo", "choopa",
    "m247", "leaseweb", "scaleway", "aeza", "pq hosting", "stark industries",
)

#: DNSBL-зоны для проверки спам-репутации IPv4 (через DoH поверх SOCKS5).
DNSBL_ZONES: tuple[tuple[str, str], ...] = (
    ("spamhaus_zen", "zen.spamhaus.org"),
    ("spamcop", "bl.spamcop.net"),
    ("barracuda", "b.barracudacentral.org"),
    ("uceprotect1", "dnsbl-1.uceprotect.net"),
    ("psbl", "psbl.surriel.com"),
    ("s5h", "all.s5h.net"),
    ("cbl", "cbl.abuseat.org"),
    ("tor_exit", "dnsel.torproject.org"),
)

#: DoH-резолверы (основной + резерв) для DNSBL без UDP-утечек.
DOH_ENDPOINTS: tuple[str, ...] = (
    "https://dns.quad9.net:5053/dns-query",
    "https://cloudflare-dns.com/dns-query",
)

#: WAF-проба переехала в mirrorwaf/probes/waf.py; имена оставлены здесь для
#: совместимости импорта и подмены в тестах (probe_waf_matrix, WAF_TARGETS).
from mirrorwaf.probes.waf import WAF_TARGETS, _probe_single_waf, probe_waf_matrix  # noqa: E402,F401

_SCAMALYTICS_LOCK = threading.Lock()
_LAST_SCAMALYTICS_CALL = 0.0
_SCAMALYTICS_MIN_INTERVAL = 1.0


def _make_client(port: int | None, timeout: float) -> httpx.Client:
    headers = {
        "User-Agent": PROBE_UA,
        "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if port:
        return httpx.Client(
            proxy=f"socks5://127.0.0.1:{port}",
            timeout=timeout,
            follow_redirects=True,
            headers=headers,
        )
    return httpx.Client(timeout=timeout, follow_redirects=True, headers=headers)


def _get_json(
    url: str,
    *,
    port: int | None = None,
    timeout: float = 8.0,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    try:
        with _make_client(port, timeout) as client:
            resp = client.get(url, headers=headers, params=params)
            resp.raise_for_status()
            return resp.json()
    except Exception:  # noqa: BLE001
        return None


def _parse_float_prefix(value: Any) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    match = re.search(r"(\d+(?:\.\d+)?)", str(value or ""))
    if not match:
        return None
    try:
        return float(match.group(1))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Отдельные бесплатные шлюзы
# ---------------------------------------------------------------------------


def probe_ipapi_is(ip: str, *, port: int | None = None, timeout: float = 8.0) -> dict[str, Any]:
    """Бесплатный шлюз ipapi.is (поддерживает и плоскую free-tier схему, и расширенную)."""
    api_key = os.environ.get("IPAPI_IS_KEY", "").strip()
    url = f"https://api.ipapi.is/?q={ip}" + (f"&key={api_key}" if api_key else "")
    data = _get_json(url, port=port, timeout=timeout)
    if not isinstance(data, dict) or data.get("error"):
        return {}
    raw_asn = data.get("asn")
    raw_comp = data.get("company")
    raw_loc = data.get("location")
    if isinstance(raw_asn, dict):
        asn_num = raw_asn.get("asn")
        asn_org = str(raw_asn.get("org") or "")
        asn_str = f"AS{asn_num} {asn_org}".strip() if asn_num else asn_org
        abuser_raw = raw_asn.get("abuser_score")
        asn_type = str(raw_asn.get("type") or "").lower()
    else:
        asn_str = str(raw_asn or "")
        asn_org = asn_str
        abuser_raw = None
        asn_type = ""
    if isinstance(raw_comp, dict):
        isp = str(raw_comp.get("name") or asn_org)
        comp_type = str(raw_comp.get("type") or asn_type).lower()
        abuser_raw = abuser_raw or raw_comp.get("abuser_score")
    else:
        isp = str(raw_comp or asn_org)
        comp_type = asn_type
    loc_obj = raw_loc if isinstance(raw_loc, dict) else data
    abuser_val = _parse_float_prefix(abuser_raw)
    has_rich_flags = any(k in data for k in ("is_datacenter", "is_vpn", "is_proxy", "is_tor", "is_abuser"))
    return {
        "source": "ipapi.is",
        "asn": asn_str,
        "isp": isp,
        "hosting": bool(data.get("is_datacenter")) or comp_type == "hosting",
        "proxy": bool(data.get("is_proxy")) or bool(data.get("is_vpn")),
        "vpn": bool(data.get("is_vpn")),
        "tor": bool(data.get("is_tor")),
        "abuser": bool(data.get("is_abuser")) or (abuser_val is not None and abuser_val >= 0.05),
        "mobile": bool(data.get("is_mobile")) if "is_mobile" in data else None,
        "company_type": comp_type,
        "has_rich_flags": has_rich_flags,
        "geo": {
            "country_code": str(loc_obj.get("country_code") or "").upper(),
            "city": str(loc_obj.get("city") or ""),
            "timezone": str(loc_obj.get("timezone") or ""),
            "latitude": loc_obj.get("latitude") if "latitude" in loc_obj else loc_obj.get("lat"),
            "longitude": loc_obj.get("longitude") if "longitude" in loc_obj else loc_obj.get("lon"),
        },
    }


def probe_shodan_internetdb(ip: str, *, port: int | None = None, timeout: float = 6.0) -> dict[str, Any]:
    """Бесплатный шлюз Shodan InternetDB: открытые порты, теги (vpn/tor/proxy/cloud/honeypot/compromised), CVE."""
    data = _get_json(f"https://internetdb.shodan.io/{ip}", port=port, timeout=timeout)
    if not isinstance(data, dict) or data.get("detail"):
        return {}
    tags = {str(t).lower() for t in (data.get("tags") or [])}
    ports = [int(p) for p in (data.get("ports") or []) if isinstance(p, int)]
    vulns = list(data.get("vulns") or [])
    return {
        "source": "shodan",
        "tags": sorted(tags),
        "ports": ports,
        "vulns_count": len(vulns),
        "hosting": bool(tags & {"cloud", "cdn", "self-signed"}) or len(ports) >= 8,
        "proxy": bool(tags & {"proxy", "vpn", "open-proxy"}),
        "vpn": "vpn" in tags,
        "tor": "tor" in tags,
        "abuser": bool(tags & {"compromised", "honeypot", "malware", "botnet", "scanner"}),
    }


def probe_blackbox(ip: str, *, port: int | None = None, timeout: float = 5.0) -> dict[str, Any]:
    """Бесплатный шлюз Blackbox (blackbox.ipinfo.app): быстрый флаг Y/N для прокси/VPN/датацентров."""
    try:
        with _make_client(port, timeout) as client:
            resp = client.get(f"https://blackbox.ipinfo.app/lookup/{ip}")
            if resp.status_code != 200:
                return {}
            val = resp.text.strip().upper()
            if val not in {"Y", "N"}:
                return {}
            return {"source": "blackbox", "proxy_or_dc": val == "Y"}
    except Exception:  # noqa: BLE001
        return {}


def probe_ip_api(ip: str, *, port: int | None = None, timeout: float = 8.0) -> dict[str, Any]:
    """Бесплатный шлюз ip-api.com: ASN, hosting, proxy, mobile, гео и таймзона."""
    fields = "status,countryCode,city,lat,lon,timezone,as,asname,isp,org,reverse,proxy,hosting,mobile"
    data = _get_json(f"http://ip-api.com/json/{ip}?fields={fields}", port=port, timeout=timeout)
    if not isinstance(data, dict) or data.get("status") != "success":
        return {}
    return {
        "source": "ip-api",
        "asn": str(data.get("as") or ""),
        "isp": str(data.get("isp") or data.get("org") or ""),
        "hosting": bool(data.get("hosting")),
        "proxy": bool(data.get("proxy")),
        "mobile": data.get("mobile"),
        "geo": {
            "country_code": str(data.get("countryCode") or "").upper(),
            "city": str(data.get("city") or ""),
            "timezone": str(data.get("timezone") or ""),
            "latitude": data.get("lat"),
            "longitude": data.get("lon"),
        },
    }


def probe_proxycheck_https(ip: str, *, port: int | None = None, timeout: float = 8.0) -> dict[str, Any]:
    """Шлюз proxycheck.io по HTTPS (ключ опционален через PROXYCHECK_API_KEY)."""
    api_key = os.environ.get("PROXYCHECK_API_KEY", "").strip()
    url = f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1"
    if api_key:
        url += f"&key={api_key}&risk=1"
    data = _get_json(url, port=port, timeout=timeout)
    if not isinstance(data, dict) or data.get("status") != "ok":
        return {}
    node = data.get(ip)
    if not isinstance(node, dict):
        return {}
    kind = str(node.get("type") or "").strip().lower()
    risk_val = node.get("risk") if api_key else None
    return {
        "source": "proxycheck.io",
        "proxy": str(node.get("proxy") or "").strip().lower() == "yes" or kind == "vpn",
        "hosting": kind in HOSTING_TYPES,
        "abuser": kind == "compromised server",
        "type": kind,
        "provider": str(node.get("provider") or ""),
        "risk": int(risk_val) if isinstance(risk_val, (int, float)) else None,
    }


def probe_scamalytics(ip: str, *, port: int | None = None, timeout: float = 10.0) -> dict[str, Any]:
    """Scamalytics Fraud Score 0..100 — строго через SOCKS5, если порт задан (без утечки домашнего IP)."""
    global _LAST_SCAMALYTICS_CALL
    if not ip:
        return {}
    with _SCAMALYTICS_LOCK:
        wait = _SCAMALYTICS_MIN_INTERVAL - (time.time() - _LAST_SCAMALYTICS_CALL)
        if wait > 0:
            time.sleep(wait)
        _LAST_SCAMALYTICS_CALL = time.time()

    url = f"https://scamalytics.com/ip/{ip}"
    text = ""
    try:
        with _make_client(port, timeout) as client:
            resp = client.get(url)
            if resp.status_code == 200:
                text = resp.text
    except Exception:  # noqa: BLE001
        return {}
    if not text:
        return {}

    score: int | None = None
    pre_match = re.search(r"<pre[^>]*>(\s*\{.*?\}\s*)</pre>", text, re.S)
    if pre_match:
        try:
            blob = json.loads(pre_match.group(1))
            if isinstance(blob, dict) and blob.get("score") is not None:
                val = int(str(blob["score"]).strip())
                if 0 <= val <= 100:
                    score = val
        except (ValueError, TypeError):
            pass
    if score is None:
        m = re.search(r"Fraud Score[^0-9]{0,140}?(\d{1,3})", text)
        if m:
            val = int(m.group(1))
            if 0 <= val <= 100:
                score = val
    if score is None:
        return {}

    low = text.lower()

    def _table_yes(label: str) -> bool:
        return bool(re.search(rf"{re.escape(label)}[^<]{{0,80}}?(?:yes|true)", low, re.S))

    return {
        "source": "scamalytics",
        "fraud": score,
        "vpn": _table_yes("anonymizing vpn"),
        "tor": _table_yes("tor exit node"),
        "hosting": _table_yes("server") and "yes" in low[:8000],
        "proxy": _table_yes("public proxy") or _table_yes("web proxy"),
    }


def probe_stopforumspam(ip: str, *, port: int | None = None, timeout: float = 8.0) -> dict[str, Any]:
    """Бесплатный спам-шлюз StopForumSpam (JSON API без ключа)."""
    data = _get_json(f"https://api.stopforumspam.org/api?ip={ip}&json", port=port, timeout=timeout)
    if not isinstance(data, dict) or not data.get("success"):
        return {}
    ip_obj = data.get("ip") or {}
    appears = bool(ip_obj.get("appears"))
    frequency = int(ip_obj.get("frequency") or 0)
    confidence = float(ip_obj.get("confidence") or 0.0)
    return {
        "source": "stopforumspam",
        "listed": appears and (frequency > 0 or confidence >= 15.0),
        "frequency": frequency,
        "confidence": confidence,
    }


def _reverse_ipv4(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if addr.version != 4 or not addr.is_global:
        return None
    return ".".join(reversed(str(addr).split(".")))


def _query_dnsbl_zone(
    rev_ip: str,
    label: str,
    zone: str,
    *,
    port: int | None = None,
    timeout: float = 5.0,
) -> tuple[str, str, list[str]]:
    """Запрашивает A-запись ``<rev_ip>.<zone>`` через DoH (без утечек UDP DNS)."""
    qname = f"{rev_ip}.{zone}"
    for endpoint in DOH_ENDPOINTS:
        data = _get_json(
            endpoint,
            port=port,
            timeout=timeout,
            headers={"Accept": "application/dns-json"},
            params={"name": qname, "type": "A"},
        )
        if not isinstance(data, dict):
            continue
        status = int(data.get("Status", -1))
        if status == 3:  # NXDOMAIN = чисто
            return label, "clean", []
        if status == 0:
            ips = [
                str(ans.get("data") or "").strip()
                for ans in (data.get("Answer") or [])
                if int(ans.get("type", 0)) == 1
            ]
            if not ips:
                return label, "clean", []
            # Spamhaus 127.255.255.252/254/255 — отказ публичного резолвера, НЕ спам!
            if any(code.startswith("127.255.255.") for code in ips):
                continue  # пробуем второй DoH или пропускаем без ложного срабатывания
            if label == "spamhaus_zen":
                # 127.0.0.10 / .11 = PBL (домашние динамические IP), НЕ спам-лист!
                bad_codes = [c for c in ips if c in {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7", "127.0.0.9"}]
                if not bad_codes:
                    return label, "pbl_residential", ips
                return label, "listed", bad_codes
            return label, "listed", ips
    return label, "skip", []


def probe_dnsbl(ip: str, *, port: int | None = None, timeout: float = 5.0) -> dict[str, Any]:
    """Параллельная проверка IPv4 по 8 DNSBL/RBL спам- и Tor-базам через DoH поверх SOCKS5."""
    rev = _reverse_ipv4(ip)
    if not rev:
        return {"checked": 0, "listed": [], "tor": False, "pbl": False, "details": {}}

    listed: list[str] = []
    details: dict[str, str] = {}
    checked = 0
    tor = False
    pbl = False

    with ThreadPoolExecutor(max_workers=len(DNSBL_ZONES)) as pool:
        futures = [
            pool.submit(_query_dnsbl_zone, rev, label, zone, port=port, timeout=timeout)
            for label, zone in DNSBL_ZONES
        ]
        for fut in as_completed(futures):
            try:
                label, verdict, codes = fut.result()
            except Exception:  # noqa: BLE001
                continue
            details[label] = verdict if not codes else f"{verdict}({','.join(codes)})"
            if verdict != "skip":
                checked += 1
            if verdict == "listed":
                if label == "tor_exit":
                    tor = True
                else:
                    listed.append(label)
            elif verdict == "pbl_residential":
                pbl = True

    return {
        "source": "dnsbl",
        "checked": checked,
        "listed": sorted(listed),
        "tor": tor,
        "pbl": pbl,
        "details": details,
    }


def probe_fallback_geo(ip: str, *, port: int | None = None, timeout: float = 6.0) -> dict[str, Any]:
    """Резервный источник ASN и гео: ipwho.is -> ipinfo.io."""
    who = _get_json(f"https://ipwho.is/{ip}", port=port, timeout=timeout)
    if isinstance(who, dict) and who.get("success", True):
        conn = who.get("connection") or {}
        tz = (who.get("timezone") or {}).get("id") if isinstance(who.get("timezone"), dict) else ""
        asn = f"AS{conn.get('asn')} {conn.get('org') or ''}".strip() if conn.get("asn") else ""
        return {
            "source": "ipwho.is",
            "asn": asn,
            "isp": str(conn.get("isp") or conn.get("org") or ""),
            "geo": {
                "country_code": str(who.get("country_code") or "").upper(),
                "city": str(who.get("city") or ""),
                "timezone": str(tz or ""),
                "latitude": who.get("latitude"),
                "longitude": who.get("longitude"),
            },
        }
    info = _get_json(f"https://ipinfo.io/{ip}/json", port=port, timeout=timeout)
    if isinstance(info, dict) and info.get("org"):
        tag, _, name = str(info["org"]).partition(" ")
        lat, lon = None, None
        loc = str(info.get("loc") or "")
        if "," in loc:
            parts = loc.split(",", 1)
            lat, lon = _parse_float_prefix(parts[0]), _parse_float_prefix(parts[1])
        return {
            "source": "ipinfo.io",
            "asn": f"{tag} {name}".strip(),
            "isp": name,
            "geo": {
                "country_code": str(info.get("country") or "").upper(),
                "city": str(info.get("city") or ""),
                "timezone": str(info.get("timezone") or ""),
                "latitude": lat,
                "longitude": lon,
            },
        }
    return {}


# ---------------------------------------------------------------------------
# Опциональные API-хуки по ключам (0 запросов и 0 нагрузки, если ключей нет в .env)
# ---------------------------------------------------------------------------


def probe_optional_keyed_gateways(ip: str, *, port: int | None = None, timeout: float = 8.0) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if abuse_key:
        data = _get_json(
            "https://api.abuseipdb.com/api/v2/check",
            port=port,
            timeout=timeout,
            headers={"Key": abuse_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
        )
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            d = data["data"]
            score = int(d.get("abuseConfidenceScore") or 0)
            results.append(
                {
                    "source": "abuseipdb",
                    "abuser": score >= 25,
                    "fraud": score,
                    "tor": bool(d.get("isTor")),
                    "reports": int(d.get("totalReports") or 0),
                }
            )
    ipqs_key = os.environ.get("IPQS_API_KEY", "").strip()
    if ipqs_key:
        data = _get_json(
            f"https://ipqualityscore.com/api/json/ip/{ipqs_key}/{ip}?strictness=1&fast=true",
            port=port,
            timeout=timeout,
        )
        if isinstance(data, dict) and data.get("success"):
            results.append(
                {
                    "source": "ipqs",
                    "fraud": int(data.get("fraud_score") or 0),
                    "proxy": bool(data.get("proxy")) or bool(data.get("vpn")),
                    "vpn": bool(data.get("vpn")),
                    "tor": bool(data.get("tor")),
                    "abuser": bool(data.get("recent_abuse")) or bool(data.get("bot_status")),
                    "mobile": bool(data.get("mobile")),
                }
            )
    return results


# Мульти-WAF матрица через SOCKS5 переехала в mirrorwaf/probes/waf.py.
# Имена WAF_TARGETS, _probe_single_waf, probe_waf_matrix реэкспортированы выше,
# чтобы старый импорт и подмена _make_client в этом модуле продолжали работать.


# ---------------------------------------------------------------------------
# Сводный консенсус-движок
# ---------------------------------------------------------------------------


def compute_consensus_risk(result: dict[str, Any]) -> int:
    risk = 0
    if result.get("hosting"):
        risk += HOSTING_WEIGHT
    if result.get("proxy"):
        risk += PROXY_WEIGHT
    if result.get("tor"):
        risk += TOR_WEIGHT
    if result.get("abuser"):
        risk += ABUSER_WEIGHT
    spam_hits = result.get("spam_hits") or []
    if spam_hits:
        risk += min(50, len(spam_hits) * SPAM_HIT_WEIGHT)
    fraud = result.get("fraud")
    if isinstance(fraud, int):
        risk += int(fraud * FRAUD_WEIGHT)
    if not result.get("flags_known"):
        risk += UNKNOWN_PENALTY
    return min(risk, 100)


def evaluate_ip_reputation(
    ip: str,
    *,
    port: int | None = None,
    timeout: float = 8.0,
    include_dnsbl: bool = True,
) -> dict[str, Any]:
    """Параллельный опрос всех бесплатных IP/спам/DNSBL-шлюзов через SOCKS5 и расчёт консенсуса."""
    result: dict[str, Any] = {
        "ip": ip,
        "asn": "",
        "isp": "",
        "hosting": False,
        "proxy": False,
        "vpn": False,
        "tor": False,
        "mobile": None,
        "fraud": None,
        "risk": None,
        "clean": False,
        "abuser": False,
        "ip_type": "unknown",
        "spam_hits": [],
        "dnsbl_checked": 0,
        "dnsbl_details": {},
        "pbl_residential": False,
        "flags": [],
        "sources": [],
        "flags_known": False,
        "geo": {},
    }
    if not ip:
        return result

    tasks: dict[str, Any] = {
        "ipapi_is": lambda: probe_ipapi_is(ip, port=port, timeout=timeout),
        "ip_api": lambda: probe_ip_api(ip, port=port, timeout=timeout),
        "proxycheck": lambda: probe_proxycheck_https(ip, port=port, timeout=timeout),
        "scamalytics": lambda: probe_scamalytics(ip, port=port, timeout=max(timeout, 9.0)),
        "stopforumspam": lambda: probe_stopforumspam(ip, port=port, timeout=timeout),
        "shodan": lambda: probe_shodan_internetdb(ip, port=port, timeout=min(timeout, 6.0)),
        "blackbox": lambda: probe_blackbox(ip, port=port, timeout=min(timeout, 5.0)),
        "optional": lambda: probe_optional_keyed_gateways(ip, port=port, timeout=timeout),
    }
    if include_dnsbl:
        tasks["dnsbl"] = lambda: probe_dnsbl(ip, port=port, timeout=min(timeout, 6.0))

    raw: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futs = {pool.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                raw[name] = fut.result()
            except Exception:  # noqa: BLE001
                raw[name] = {}

    def _merge_geo(g: dict[str, Any]) -> None:
        if not isinstance(g, dict):
            return
        for k in ("country_code", "city", "timezone", "latitude", "longitude"):
            if g.get(k) not in (None, "") and result["geo"].get(k) in (None, ""):
                result["geo"][k] = g[k]

    # 1. ipapi.is
    d_ipapi = raw.get("ipapi_is") or {}
    if d_ipapi:
        result["sources"].append("ipapi.is")
        result["asn"] = result["asn"] or d_ipapi.get("asn", "")
        result["isp"] = result["isp"] or d_ipapi.get("isp", "")
        if d_ipapi.get("has_rich_flags"):
            result["hosting"] = result["hosting"] or bool(d_ipapi.get("hosting"))
            result["proxy"] = result["proxy"] or bool(d_ipapi.get("proxy"))
            result["vpn"] = result["vpn"] or bool(d_ipapi.get("vpn"))
            result["tor"] = result["tor"] or bool(d_ipapi.get("tor"))
            result["abuser"] = result["abuser"] or bool(d_ipapi.get("abuser"))
            if d_ipapi.get("mobile") is not None:
                result["mobile"] = bool(d_ipapi["mobile"])
            if d_ipapi.get("company_type"):
                result["ip_type"] = d_ipapi["company_type"]
            result["flags_known"] = True
        _merge_geo(d_ipapi.get("geo") or {})

    # 2. ip-api.com
    d_ip_api = raw.get("ip_api") or {}
    if d_ip_api:
        result["sources"].append("ip-api")
        result["asn"] = result["asn"] or d_ip_api.get("asn", "")
        result["isp"] = result["isp"] or d_ip_api.get("isp", "")
        result["hosting"] = result["hosting"] or bool(d_ip_api.get("hosting"))
        result["proxy"] = result["proxy"] or bool(d_ip_api.get("proxy"))
        if result["mobile"] is None and d_ip_api.get("mobile") is not None:
            result["mobile"] = bool(d_ip_api["mobile"])
        result["flags_known"] = True
        _merge_geo(d_ip_api.get("geo") or {})

    # 3. Fallback ASN/geo если оба молчали
    if not result["asn"] or not result["geo"].get("timezone"):
        fb = probe_fallback_geo(ip, port=port, timeout=min(timeout, 6.0))
        if fb:
            result["sources"].append(fb["source"])
            result["asn"] = result["asn"] or fb.get("asn", "")
            result["isp"] = result["isp"] or fb.get("isp", "")
            _merge_geo(fb.get("geo") or {})

    # Эвристика датацентра по имени ASN/ISP
    haystack = f"{result['asn']} {result['isp']}".lower()
    if any(hint in haystack for hint in HOSTING_NAME_HINTS):
        result["hosting"] = True
        result["flags_known"] = True

    # 4. proxycheck.io (HTTPS)
    d_pc = raw.get("proxycheck") or {}
    if d_pc:
        result["sources"].append("proxycheck.io")
        if d_pc.get("hosting"):
            result["hosting"] = True
            result["flags_known"] = True
        if d_pc.get("proxy"):
            result["proxy"] = True
            result["flags_known"] = True
        if d_pc.get("abuser"):
            result["abuser"] = True

    # 5. Scamalytics
    d_scam = raw.get("scamalytics") or {}
    if d_scam and isinstance(d_scam.get("fraud"), int):
        result["sources"].append("scamalytics")
        result["fraud"] = d_scam["fraud"]
        if d_scam.get("tor"):
            result["tor"] = True
        if d_scam.get("vpn"):
            result["vpn"] = True
            result["proxy"] = True
        if d_scam.get("proxy"):
            result["proxy"] = True

    # 6. StopForumSpam
    d_sfs = raw.get("stopforumspam") or {}
    if d_sfs:
        result["sources"].append("stopforumspam")
        if d_sfs.get("listed"):
            result["spam_hits"].append(
                f"stopforumspam(freq={d_sfs.get('frequency', 0)},conf={d_sfs.get('confidence', 0):.0f}%)"
            )
            result["abuser"] = True

    # 7. DNSBL / RBL
    d_dnsbl = raw.get("dnsbl") or {}
    if d_dnsbl.get("checked", 0) > 0:
        result["sources"].append(f"dnsbl({d_dnsbl['checked']})")
        result["dnsbl_checked"] = int(d_dnsbl["checked"])
        result["dnsbl_details"] = d_dnsbl.get("details") or {}
        result["pbl_residential"] = bool(d_dnsbl.get("pbl"))
        if d_dnsbl.get("tor"):
            result["tor"] = True
        for zone in d_dnsbl.get("listed") or []:
            result["spam_hits"].append(f"dnsbl:{zone}")
        if d_dnsbl.get("listed"):
            result["abuser"] = True

    # 7b. Shodan InternetDB
    d_shodan = raw.get("shodan") or {}
    if d_shodan:
        result["sources"].append("shodan")
        result["shodan_ports"] = d_shodan.get("ports") or []
        result["shodan_tags"] = d_shodan.get("tags") or []
        if d_shodan.get("hosting"):
            result["hosting"] = True
            result["flags_known"] = True
        if d_shodan.get("proxy"):
            result["proxy"] = True
            result["flags_known"] = True
        if d_shodan.get("vpn"):
            result["vpn"] = True
        if d_shodan.get("tor"):
            result["tor"] = True
        if d_shodan.get("abuser"):
            result["abuser"] = True
            result["spam_hits"].append(f"shodan:{','.join(d_shodan.get('tags') or [])}")

    # 7c. Blackbox (proxy/VPN/DC flag — не перетирает чистый хостинг флагом VPN, если ip-api/proxycheck сказали proxy=False)
    d_bb = raw.get("blackbox") or {}
    if d_bb:
        result["sources"].append("blackbox")
        result["flags_known"] = True
        if d_bb.get("proxy_or_dc"):
            if not result["hosting"]:
                result["proxy"] = True

    # 8. Опциональные платные ключи (если прописаны)
    for ext in raw.get("optional") or []:
        result["sources"].append(ext["source"])
        if ext.get("abuser"):
            result["abuser"] = True
        if ext.get("proxy"):
            result["proxy"] = True
        if ext.get("tor"):
            result["tor"] = True
        if isinstance(ext.get("fraud"), int):
            result["fraud"] = max(result["fraud"] or 0, ext["fraud"])

    # Определяем человеческий тип IP
    if result["tor"]:
        result["ip_type"] = "tor"
    elif result["hosting"]:
        result["ip_type"] = "hosting"
    elif result["mobile"]:
        result["ip_type"] = "mobile"
    elif result["vpn"] or result["proxy"]:
        result["ip_type"] = "vpn/proxy"
    elif result["ip_type"] in ("isp", "residential") or result["pbl_residential"]:
        result["ip_type"] = "residential"
    elif result["flags_known"] and not result["hosting"] and not result["proxy"]:
        result["ip_type"] = "isp/residential"

    flags = []
    if result["hosting"]:
        flags.append("хостинг/датацентр")
    if result["proxy"] or result["vpn"]:
        flags.append("прокси/VPN")
    if result["tor"]:
        flags.append("Tor Exit")
    if result["abuser"]:
        flags.append("абуз")
    if result["spam_hits"]:
        flags.append(f"спам-базы ({len(result['spam_hits'])})")
    result["flags"] = flags

    result["risk"] = compute_consensus_risk(result)
    result["clean"] = (
        result["risk"] == 0
        and result["flags_known"]
        and not result["hosting"]
        and not result["proxy"]
        and not result["tor"]
        and not result["abuser"]
        and not result["spam_hits"]
        and len(result["sources"]) >= 2
    )
    return result
