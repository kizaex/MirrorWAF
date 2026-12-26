"""Полный парсер прокси-ссылок и генератор конфигов Xray-core для MirrorWAF.

Поддерживает:
- ``vless://`` (tcp/raw, ws, grpc, xhttp/splithttp, httpupgrade; reality + spx, tls + alpn/allowInsecure, flow);
- ``trojan://`` (tcp, ws, grpc; tls/reality, sni, alpn, fp, allowInsecure);
- ``vmess://`` (base64 JSON формата v2rayN: tcp, ws, grpc, tls, sni, alpn, fp, scy);
- ``ss://`` (Shadowsocks SIP002 и legacy base64);
- прямые прокси ``socks5://``, ``socks5h://``, ``socks://``, ``http://``, ``https://`` (в т.ч. с ``user:pass@``)
  для резидентских/мобильных/ISP-прокси — пробрасываются через Xray outbound, чтобы Camoufox всегда
  ходил в локальный ``127.0.0.1:PORT`` с рабочим IPv6- и LAN Anti-Scan Kill-Switch;
- JSON-конфиги Xray и sing-box (outbounds).
"""

from __future__ import annotations

import base64
import functools
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

#: Локальные и приватные диапазоны для LAN Anti-Scan Kill-Switch (защита от ThreatMetrix/банковского скана портов).
LAN_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

SUPPORTED_DIRECT_SCHEMES: tuple[str, ...] = (
    "vless://",
    "trojan://",
    "vmess://",
    "ss://",
    "socks5://",
    "socks5h://",
    "socks://",
    "http://",
    "https://",
)


@dataclass
class ProxyNode:
    """Универсальное описание узла/прокси для генерации Xray outbound."""

    remark: str
    address: str
    port: int
    uuid: str = ""
    protocol: str = "vless"  # vless | trojan | vmess | shadowsocks | socks | http
    flow: str = ""
    security: str = ""  # none | tls | reality | xtls
    sni: str = ""
    fingerprint: str = ""
    public_key: str = ""
    short_id: str = ""
    spider_x: str = ""
    network: str = "tcp"  # tcp | raw | ws | grpc | xhttp | splithttp | httpupgrade
    path: str = ""
    host: str = ""
    service_name: str = ""
    mode: str = ""
    alpn: str = ""
    allow_insecure: bool = False
    username: str = ""
    password: str = ""
    method: str = ""
    vmess_security: str = "auto"
    alter_id: int = 0
    latency_ms: int | None = None

    def internet_address(self) -> str:
        return f"{self.address}:{self.port}"


def b64_decode_any(text: str) -> bytes:
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned)


def _truthy(val: str | None) -> bool:
    return str(val or "").strip().lower() in {"1", "true", "yes", "on"}


def _first(query: dict[str, list[str]], *keys: str) -> str:
    for key in keys:
        vals = query.get(key)
        if vals and vals[0]:
            return vals[0]
    return ""


def _guarded_parse(default: Any):
    """Битая ссылка (кривой порт, незакрытый IPv6, не-ASCII в хосте) не должна ронять разбор."""

    def decorate(fn):
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return fn(*args, **kwargs)
            except (ValueError, IndexError, TypeError, UnicodeError):
                return default

        return wrapper

    return decorate


@_guarded_parse(None)
def parse_vless_uri(uri: str) -> ProxyNode | None:
    if not uri.lower().startswith("vless://"):
        return None
    parsed = urllib.parse.urlsplit(uri)
    query = urllib.parse.parse_qs(parsed.query)
    host = parsed.hostname or ""
    if not host:
        return None
    remark = urllib.parse.unquote(parsed.fragment) or host
    network = (_first(query, "type", "net") or "tcp").lower()
    if network == "splithttp":
        network = "xhttp"
    return ProxyNode(
        remark=remark,
        address=host,
        port=parsed.port or 443,
        uuid=urllib.parse.unquote(parsed.username or ""),
        protocol="vless",
        flow=_first(query, "flow"),
        security=(_first(query, "security") or "none").lower(),
        sni=_first(query, "sni", "peer") or host,
        fingerprint=_first(query, "fp"),
        public_key=_first(query, "pbk"),
        short_id=_first(query, "sid"),
        spider_x=urllib.parse.unquote(_first(query, "spx")),
        network=network,
        path=urllib.parse.unquote(_first(query, "path")),
        host=_first(query, "host"),
        service_name=urllib.parse.unquote(_first(query, "serviceName", "service_name")),
        mode=_first(query, "mode"),
        alpn=urllib.parse.unquote(_first(query, "alpn")),
        allow_insecure=_truthy(_first(query, "allowInsecure", "insecure")),
    )


@_guarded_parse(None)
def parse_trojan_uri(uri: str) -> ProxyNode | None:
    if not uri.lower().startswith("trojan://"):
        return None
    parsed = urllib.parse.urlsplit(uri)
    query = urllib.parse.parse_qs(parsed.query)
    host = parsed.hostname or ""
    password = urllib.parse.unquote(parsed.username or "")
    if not host or not password:
        return None
    remark = urllib.parse.unquote(parsed.fragment) or host
    network = (_first(query, "type", "net") or "tcp").lower()
    security = (_first(query, "security") or "tls").lower()
    return ProxyNode(
        remark=remark,
        address=host,
        port=parsed.port or 443,
        uuid=password,
        password=password,
        protocol="trojan",
        security=security,
        sni=_first(query, "sni", "peer") or host,
        fingerprint=_first(query, "fp"),
        public_key=_first(query, "pbk"),
        short_id=_first(query, "sid"),
        spider_x=urllib.parse.unquote(_first(query, "spx")),
        network=network,
        path=urllib.parse.unquote(_first(query, "path")),
        host=_first(query, "host"),
        service_name=urllib.parse.unquote(_first(query, "serviceName", "service_name")),
        mode=_first(query, "mode"),
        alpn=urllib.parse.unquote(_first(query, "alpn")),
        allow_insecure=_truthy(_first(query, "allowInsecure", "insecure")),
    )


@_guarded_parse(None)
def parse_vmess_uri(uri: str) -> ProxyNode | None:
    if not uri.lower().startswith("vmess://"):
        return None
    raw = uri[8:].strip()
    frag = ""
    if "#" in raw:
        raw, frag = raw.split("#", 1)
    try:
        payload = json.loads(b64_decode_any(raw).decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    host = str(payload.get("add") or "").strip()
    uid = str(payload.get("id") or "").strip()
    if not host or not uid:
        return None
    try:
        port = int(payload.get("port") or 443)
    except (TypeError, ValueError):
        port = 443
    tls_val = str(payload.get("tls") or "").strip().lower()
    security = "tls" if tls_val in {"tls", "1", "true"} else "none"
    net = str(payload.get("net") or "tcp").strip().lower()
    remark = str(payload.get("ps") or "").strip() or urllib.parse.unquote(frag) or host
    sni = str(payload.get("sni") or payload.get("host") or host).strip()
    try:
        aid = int(payload.get("aid") or 0)
    except (TypeError, ValueError):
        aid = 0
    return ProxyNode(
        remark=remark,
        address=host,
        port=port,
        uuid=uid,
        protocol="vmess",
        security=security,
        sni=sni,
        fingerprint=str(payload.get("fp") or "").strip(),
        network=net,
        path=str(payload.get("path") or "").strip(),
        host=str(payload.get("host") or "").strip(),
        service_name=str(payload.get("path") or "").strip() if net == "grpc" else "",
        mode=str(payload.get("type") or "").strip(),
        alpn=str(payload.get("alpn") or "").strip(),
        allow_insecure=_truthy(str(payload.get("allowInsecure") or "")),
        vmess_security=str(payload.get("scy") or "auto").strip() or "auto",
        alter_id=aid,
    )


@_guarded_parse(None)
def parse_ss_uri(uri: str) -> ProxyNode | None:
    """Парсит Shadowsocks (SIP002 ``ss://b64(method:pass)@host:port#tag`` и legacy ``ss://b64(method:pass@host:port)#tag``)."""
    if not uri.lower().startswith("ss://"):
        return None
    body = uri[5:].strip()
    remark = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        remark = urllib.parse.unquote(frag)
    if "?" in body:
        body, _ = body.split("?", 1)

    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" in userinfo and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", userinfo):
            method, password = userinfo.split(":", 1)
            method = urllib.parse.unquote(method)
            password = urllib.parse.unquote(password)
        else:
            try:
                decoded_ui = b64_decode_any(userinfo).decode("utf-8", "replace")
            except ValueError:
                return None
            if ":" not in decoded_ui:
                return None
            method, password = decoded_ui.split(":", 1)
    else:
        try:
            decoded_full = b64_decode_any(body).decode("utf-8", "replace")
        except ValueError:
            return None
        if "@" not in decoded_full:
            return None
        userinfo, hostport = decoded_full.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)

    parsed_hp = urllib.parse.urlsplit(f"//{hostport}")
    host = parsed_hp.hostname or ""
    port = parsed_hp.port or 0
    if not host or not port or not method:
        return None
    return ProxyNode(
        remark=remark or host,
        address=host,
        port=port,
        uuid=f"ss-{method}",
        protocol="shadowsocks",
        security="none",
        network="tcp",
        method=method.strip(),
        password=password,
    )


@_guarded_parse(False)
def is_direct_proxy_uri(raw: str) -> bool:
    """Определяет, является ли строка прямым SOCKS5/HTTP-прокси (а не URL подписки).

    Отличительный признак ``http://``/``https://`` прямого прокси от URL подписки:
    - явная схема ``socks5://``, ``socks5h://``, ``socks://`` -> всегда прямой прокси;
    - ``http://``/``https://`` с логином/паролем (``user:pass@host:port``) ИЛИ с нестандартным портом
      и пустым путём (``http://1.2.3.4:8080`` / ``http://proxy.isp.net:3128#AR``) -> прямой прокси.
    """
    low = raw.strip().lower()
    if low.startswith(("socks5://", "socks5h://", "socks://")):
        return True
    if not low.startswith(("http://", "https://")):
        return False
    parsed = urllib.parse.urlsplit(raw.strip())
    if not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return True
    if parsed.port and parsed.port not in (80, 443) and parsed.path in ("", "/") and not parsed.query:
        return True
    return False


@_guarded_parse(None)
def parse_direct_proxy_uri(uri: str) -> ProxyNode | None:
    """Парсит прямой прокси: ``socks5://[user:pass@]host:port[#remark]`` или ``http://[user:pass@]host:port[#remark]``."""
    raw = uri.strip()
    if not is_direct_proxy_uri(raw):
        return None
    parsed = urllib.parse.urlsplit(raw)
    host = parsed.hostname or ""
    if not host:
        return None
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        proto = "socks"
        default_port = 1080
    else:
        proto = "http"
        default_port = 443 if scheme == "https" else 8080
    port = parsed.port or default_port
    user = urllib.parse.unquote(parsed.username or "")
    pwd = urllib.parse.unquote(parsed.password or "")
    remark = urllib.parse.unquote(parsed.fragment) or f"{proto.upper()} {host}:{port}"
    return ProxyNode(
        remark=remark,
        address=host,
        port=port,
        uuid=user or f"{proto}-{host}",
        protocol=proto,
        security="tls" if scheme == "https" else "none",
        sni=host if scheme == "https" else "",
        network="tcp",
        username=user,
        password=pwd,
    )


#: Протоколы, которых нет в Xray-core: узнаём их, чтобы назвать по имени,
#: а не отвечать общим «неизвестный формат ссылки».
UNSUPPORTED_SCHEMES: dict[str, str] = {
    "hysteria2://": "hysteria2",
    "hy2://": "hysteria2",
    "hysteria://": "hysteria",
    "tuic://": "tuic",
    "wireguard://": "wireguard",
    "wg://": "wireguard",
    "juicity://": "juicity",
    "anytls://": "anytls",
    "naive+https://": "naive",
    "naive://": "naive",
}
#: Типы outbound в JSON (sing-box/Xray), которые Xray-core не поднимает.
UNSUPPORTED_OUTBOUND_TYPES: frozenset[str] = frozenset(
    {"hysteria", "hysteria2", "tuic", "wireguard", "juicity", "anytls", "naive"}
)


def unsupported_protocol(uri: str) -> str | None:
    """Имя протокола, если ссылка ведёт на транспорт вне Xray-core (иначе None)."""
    low = uri.strip().lower()
    for scheme, name in UNSUPPORTED_SCHEMES.items():
        if low.startswith(scheme):
            return name
    return None


def unsupported_outbound_type(outbound: dict[str, Any]) -> str | None:
    """Тип outbound, которого нет в Xray-core (hysteria2, tuic, ...), или None."""
    kind = str(outbound.get("type") or outbound.get("protocol") or "").strip().lower()
    return kind if kind in UNSUPPORTED_OUTBOUND_TYPES else None


@_guarded_parse(None)
def parse_proxy_uri(uri: str) -> ProxyNode | None:
    """Единый парсер одной ссылки любого поддерживаемого протокола."""
    line = uri.strip()
    if not line or line.startswith("#"):
        return None
    low = line.lower()
    if low.startswith("vless://"):
        return parse_vless_uri(line)
    if low.startswith("trojan://"):
        return parse_trojan_uri(line)
    if low.startswith("vmess://"):
        return parse_vmess_uri(line)
    if low.startswith("ss://"):
        return parse_ss_uri(line)
    if is_direct_proxy_uri(line):
        return parse_direct_proxy_uri(line)
    return None


def node_from_outbound_dict(item: dict[str, Any]) -> ProxyNode | None:
    """Конвертирует outbound из Xray или sing-box JSON в ProxyNode."""
    kind = str(item.get("protocol") or item.get("type") or "").lower()
    if kind not in {"vless", "trojan", "vmess", "shadowsocks", "socks", "http"}:
        return None

    # Формат Xray
    if "settings" in item:
        settings = item.get("settings") or {}
        stream = item.get("streamSettings") or {}
        reality = stream.get("realitySettings") or {}
        tls = stream.get("tlsSettings") or {}
        ws = stream.get("wsSettings") or {}
        grpc = stream.get("grpcSettings") or {}
        xhttp = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
        httpup = stream.get("httpupgradeSettings") or {}
        net = str(stream.get("network") or "tcp").lower()
        path = str(ws.get("path") or xhttp.get("path") or httpup.get("path") or "")
        host_hdr = str((ws.get("headers") or {}).get("Host") or ws.get("host") or xhttp.get("host") or httpup.get("host") or "")
        sni = str(reality.get("serverName") or tls.get("serverName") or "")
        fp = str(reality.get("fingerprint") or tls.get("fingerprint") or (tls.get("settings") or {}).get("fingerprint") or "")
        alpn_val = tls.get("alpn")
        alpn = ",".join(alpn_val) if isinstance(alpn_val, list) else str(alpn_val or "")

        if kind in {"vless", "vmess"}:
            vnext = (settings.get("vnext") or [{}])[0]
            user = (vnext.get("users") or [{}])[0]
            return ProxyNode(
                remark="",
                address=str(vnext.get("address") or ""),
                port=int(vnext.get("port") or 443),
                uuid=str(user.get("id") or ""),
                protocol=kind,
                flow=str(user.get("flow") or ""),
                security=str(stream.get("security") or "none").lower(),
                sni=sni,
                fingerprint=fp,
                public_key=str(reality.get("publicKey") or ""),
                short_id=str(reality.get("shortId") or ""),
                spider_x=str(reality.get("spiderX") or ""),
                network=net,
                path=path,
                host=host_hdr,
                service_name=str(grpc.get("serviceName") or ""),
                mode=str(grpc.get("mode") or xhttp.get("mode") or ""),
                alpn=alpn,
                allow_insecure=bool(tls.get("allowInsecure")),
                vmess_security=str(user.get("security") or "auto"),
                alter_id=int(user.get("alterId") or 0),
            )
        if kind in {"trojan", "shadowsocks", "socks", "http"}:
            srv = (settings.get("servers") or [{}])[0]
            users = srv.get("users") or []
            u0 = users[0] if users and isinstance(users[0], dict) else {}
            return ProxyNode(
                remark="",
                address=str(srv.get("address") or ""),
                port=int(srv.get("port") or (1080 if kind == "socks" else 443)),
                uuid=str(srv.get("password") or u0.get("user") or kind),
                protocol=kind,
                security=str(stream.get("security") or ("tls" if kind == "trojan" else "none")).lower(),
                sni=sni,
                fingerprint=fp,
                public_key=str(reality.get("publicKey") or ""),
                short_id=str(reality.get("shortId") or ""),
                spider_x=str(reality.get("spiderX") or ""),
                network=net,
                path=path,
                host=host_hdr,
                service_name=str(grpc.get("serviceName") or ""),
                alpn=alpn,
                allow_insecure=bool(tls.get("allowInsecure")),
                username=str(u0.get("user") or ""),
                password=str(srv.get("password") or u0.get("pass") or ""),
                method=str(srv.get("method") or ""),
            )

    # Формат sing-box
    tls = item.get("tls") or {}
    reality = tls.get("reality") or {}
    utls = tls.get("utls") or {}
    transport = item.get("transport") or {}
    net = str(transport.get("type") or "tcp").lower()
    sec = "reality" if reality.get("enabled") else ("tls" if tls.get("enabled") else "none")
    alpn_sb = tls.get("alpn")
    alpn = ",".join(alpn_sb) if isinstance(alpn_sb, list) else str(alpn_sb or "")
    return ProxyNode(
        remark=str(item.get("tag") or ""),
        address=str(item.get("server") or ""),
        port=int(item.get("server_port") or 443),
        uuid=str(item.get("uuid") or item.get("password") or item.get("username") or kind),
        protocol=kind,
        flow=str(item.get("flow") or ""),
        security=sec,
        sni=str(tls.get("server_name") or ""),
        fingerprint=str(utls.get("fingerprint") or ""),
        public_key=str(reality.get("public_key") or ""),
        short_id=str(reality.get("short_id") or ""),
        network=net,
        path=str(transport.get("path") or ""),
        host=str((transport.get("headers") or {}).get("Host") or transport.get("host") or ""),
        service_name=str(transport.get("service_name") or ""),
        alpn=alpn,
        allow_insecure=bool(tls.get("insecure")),
        username=str(item.get("username") or ""),
        password=str(item.get("password") or ""),
        method=str(item.get("method") or ""),
        vmess_security=str(item.get("security") or "auto"),
        alter_id=int(item.get("alter_id") or 0),
    )


def _build_stream_settings(node: ProxyNode) -> dict[str, Any]:
    net = (node.network or "tcp").lower()
    if net in ("tcp", ""):
        xray_net = "raw"
    elif net == "splithttp":
        xray_net = "xhttp"
    else:
        xray_net = net

    stream: dict[str, Any] = {"network": xray_net}
    if node.security and node.security != "none":
        stream["security"] = node.security

    if node.security == "reality":
        reality: dict[str, Any] = {
            "serverName": node.sni or node.address,
            "fingerprint": node.fingerprint or "chrome",
            "publicKey": node.public_key,
            "shortId": node.short_id,
        }
        if node.spider_x:
            reality["spiderX"] = node.spider_x
        stream["realitySettings"] = reality
    elif node.security in ("tls", "xtls"):
        tls_cfg: dict[str, Any] = {
            "serverName": node.sni or node.address,
            "fingerprint": node.fingerprint or "chrome",
        }
        if node.alpn:
            alpn_list = [part.strip() for part in node.alpn.split(",") if part.strip()]
            if alpn_list:
                tls_cfg["alpn"] = alpn_list
        if node.allow_insecure:
            tls_cfg["allowInsecure"] = True
        stream["tlsSettings"] = tls_cfg

    if xray_net == "ws":
        ws_cfg: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            ws_cfg["host"] = node.host
            ws_cfg["headers"] = {"Host": node.host}
        stream["wsSettings"] = ws_cfg
    elif xray_net == "grpc":
        grpc_cfg: dict[str, Any] = {"serviceName": node.service_name or node.path.lstrip("/")}
        if node.mode == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif xray_net == "xhttp":
        xhttp_cfg: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            xhttp_cfg["host"] = node.host
        if node.mode:
            xhttp_cfg["mode"] = node.mode
        stream["xhttpSettings"] = xhttp_cfg
    elif xray_net == "httpupgrade":
        hu_cfg: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            hu_cfg["host"] = node.host
        stream["httpupgradeSettings"] = hu_cfg

    return stream


def build_xray_outbound(node: ProxyNode) -> dict[str, Any]:
    """Строит секцию proxy outbound Xray для любого поддерживаемого протокола."""
    proto = (node.protocol or "vless").lower()

    if proto == "vless":
        user: dict[str, Any] = {"id": node.uuid, "encryption": "none"}
        if node.flow:
            user["flow"] = node.flow
        return {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{"address": node.address, "port": int(node.port), "users": [user]}]
            },
            "streamSettings": _build_stream_settings(node),
        }

    if proto == "trojan":
        return {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": node.address,
                        "port": int(node.port),
                        "password": node.password or node.uuid,
                    }
                ]
            },
            "streamSettings": _build_stream_settings(node),
        }

    if proto == "vmess":
        return {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": node.address,
                        "port": int(node.port),
                        "users": [
                            {
                                "id": node.uuid,
                                "alterId": int(node.alter_id or 0),
                                "security": node.vmess_security or "auto",
                            }
                        ],
                    }
                ]
            },
            "streamSettings": _build_stream_settings(node),
        }

    if proto == "shadowsocks":
        return {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": node.address,
                        "port": int(node.port),
                        "method": node.method or "aes-256-gcm",
                        "password": node.password,
                    }
                ]
            },
        }

    if proto == "socks":
        srv: dict[str, Any] = {"address": node.address, "port": int(node.port)}
        if node.username or node.password:
            srv["users"] = [{"user": node.username, "pass": node.password}]
        return {
            "tag": "proxy",
            "protocol": "socks",
            "settings": {"servers": [srv]},
        }

    if proto == "http":
        srv_h: dict[str, Any] = {"address": node.address, "port": int(node.port)}
        if node.username or node.password:
            srv_h["users"] = [{"user": node.username, "pass": node.password}]
        out: dict[str, Any] = {
            "tag": "proxy",
            "protocol": "http",
            "settings": {"servers": [srv_h]},
        }
        if node.security == "tls":
            out["streamSettings"] = _build_stream_settings(node)
        return out

    raise ValueError(f"Неподдерживаемый протокол Xray: {proto!r}")


def build_xray_config_ex(
    node: ProxyNode,
    port: int = 10808,
    http_port: int | None = None,
    *,
    block_lan: bool = False,
) -> dict[str, Any]:
    """Полный конфиг Xray-core с поддержкой всех протоколов, IPv6 kill-switch и LAN Anti-Scan."""
    inbounds: list[dict[str, Any]] = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": int(port),
            "protocol": "socks",
            "settings": {"udp": True, "auth": "noauth"},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        }
    ]
    if http_port:
        inbounds.append(
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": int(http_port),
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        )

    lan_outbound = "block" if block_lan else "direct"
    rules: list[dict[str, Any]] = [
        {
            # В изолированном / антифрод режиме блокируем локальные подсети (защита от LAN port scan
            # сайтами вроде ThreatMetrix/LexisNexis). В обычном/системном режиме LAN остаётся direct.
            "type": "field",
            "ip": list(LAN_CIDRS),
            "outboundTag": lan_outbound,
        },
        {
            # Килсвитч IPv6: не даём IPv6 уходить напрямую мимо туннеля.
            "type": "field",
            "ip": ["::/0"],
            "outboundTag": "block",
        },
    ]

    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [
            build_xray_outbound(node),
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    }
