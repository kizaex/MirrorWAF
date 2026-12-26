"""HTTP-примитивы проб: SOCKS5-клиент без зависимостей, httpx через SOCKS, GET с fallback.

Все функции принимают ``offline=True`` и тогда не делают ни одного сетевого
запроса: ``socks_get``/``http_get`` бросают ``RuntimeError(OFFLINE_MARK)``,
``proxy_client`` и ``get_json`` возвращают ``None``. Вызывающие коды не
отличают офлайн от сетевой ошибки — оба случая означают «нет данных».
"""
from __future__ import annotations

import re
import socket
import ssl
import struct
import urllib.parse
from typing import Any

from .base import DEFAULT_RU_PORT, OFFLINE_MARK

try:
    import httpx
except ImportError:  # pragma: no cover - httpx обязателен
    httpx = None  # type: ignore[assignment]

#: User-Agent наших прямых запросов (не браузерных проб).
DEFAULT_UA = "MirrorWAF/1.0"


#: Протокол SOCKS5 по RFC 1928: версия, код успешного ответа, методы аутентификации, команда CONNECT.
SOCKS5_VERSION = 0x05
REP_SUCCEEDED = 0x00
AUTH_NO_AUTH = 0x00
CMD_CONNECT = 0x01
#: Типы адреса ATYP из RFC 1928: IPv4, доменное имя, IPv6.
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
#: Максимальная длина доменного имени в байте длины ATYP_DOMAIN.
MAX_DOMAIN_LEN = 0xFF


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Читает ровно ``size`` байт: один recv() может вернуть только часть ответа."""
    chunks = b""
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise RuntimeError("SOCKS5: соединение закрыто до конца ответа")
        chunks += chunk
    return chunks


def read_socks5_reply(sock: socket.socket) -> tuple[int, bytes, int]:
    """Читает ответ на CONNECT по RFC 1928: VER REP RSV ATYP BND.ADDR BND.PORT.

    Длина адреса зависит от ATYP: 4 байта для IPv4, 16 для IPv6, для доменного имени
    сначала идёт байт длины, затем само имя. Возвращает (atyp, адрес, порт).
    """
    ver, rep, _, atyp = _recv_exact(sock, 4)
    if ver != SOCKS5_VERSION:
        raise RuntimeError(f"SOCKS5: неверная версия ответа {ver}")
    if rep != REP_SUCCEEDED:
        raise RuntimeError(f"SOCKS5: код ошибки {rep}")
    if atyp == ATYP_IPV4:
        address = _recv_exact(sock, 4)
    elif atyp == ATYP_IPV6:
        address = _recv_exact(sock, 16)
    elif atyp == ATYP_DOMAIN:
        address = _recv_exact(sock, _recv_exact(sock, 1)[0])
    else:
        raise RuntimeError(f"SOCKS5: неизвестный тип адреса {atyp}")
    port = struct.unpack(">H", _recv_exact(sock, 2))[0]
    return atyp, address, port


def socks_get(
    host: str, path: str, port: int = DEFAULT_RU_PORT, timeout: float = 20.0, *, offline: bool = False
) -> str:
    """Минимальный SOCKS5 + TLS клиент без внешних зависимостей (fallback)."""
    if offline:
        raise RuntimeError(OFFLINE_MARK)
    sock = socket.create_connection(("127.0.0.1", port), timeout)
    try:
        sock.sendall(bytes([SOCKS5_VERSION, CMD_CONNECT, AUTH_NO_AUTH]))
        if _recv_exact(sock, 2) != bytes([SOCKS5_VERSION, AUTH_NO_AUTH]):
            raise RuntimeError("SOCKS5: метод авторизации отклонён")
        target = host.encode()
        if len(target) > MAX_DOMAIN_LEN:
            raise RuntimeError("SOCKS5: имя хоста длиннее 255 байт")
        sock.sendall(
            bytes([SOCKS5_VERSION, CMD_CONNECT, 0, ATYP_DOMAIN, len(target)])
            + target
            + struct.pack(">H", 443)
        )
        read_socks5_reply(sock)
        tls = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        tls.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {DEFAULT_UA}\r\n"
            f"Connection: close\r\n\r\n".encode()
        )
        chunks = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks += chunk
        tls.close()
        return chunks.decode("utf-8", "replace")
    finally:
        sock.close()


def proxy_client(port: int = DEFAULT_RU_PORT, timeout: float = 25.0, *, offline: bool = False):
    """httpx-клиент через локальный SOCKS5 или None, если httpx/сеть недоступны."""
    if offline or httpx is None:
        return None
    try:
        return httpx.Client(proxy=f"socks5://127.0.0.1:{port}", timeout=timeout, follow_redirects=True)
    except Exception:
        return None


def http_get(url: str, port: int = DEFAULT_RU_PORT, timeout: float = 25.0, *, offline: bool = False) -> tuple[int, str]:
    """GET через SOCKS-прокси; при отсутствии httpx[socks] — ручной SOCKS5.

    Таймаут параметром: при оценке десятков узлов один мёртвый не должен
    занимать воркер на 45 секунд (httpx + fallback).
    """
    if offline:
        raise RuntimeError(OFFLINE_MARK)
    client = proxy_client(port, timeout, offline=offline)
    if client is not None:
        try:
            with client:
                response = client.get(url, headers={"User-Agent": DEFAULT_UA})
                return response.status_code, response.text
        except Exception:
            pass
    parsed = urllib.parse.urlsplit(url)
    raw = socks_get(
        parsed.hostname or "",
        parsed.path or "/" + (f"?{parsed.query}" if parsed.query else ""),
        port,
        timeout,
        offline=offline,
    )
    head, _, body = raw.partition("\r\n\r\n")
    match = re.match(r"HTTP/\d\.\d (\d{3})", head)
    return (int(match.group(1)) if match else 0), body


def get_json(
    url: str,
    port: int | None = None,
    timeout: float = 12.0,
    *,
    offline: bool = False,
    user_agent: str = DEFAULT_UA,
) -> Any:
    """JSON по HTTP напрямую или через SOCKS-прокси; None — нет данных."""
    if offline or httpx is None:
        return None
    try:
        if port:
            client = proxy_client(port, timeout=timeout, offline=offline)
            if client is None:
                return None
            with client:
                return client.get(url, headers={"User-Agent": user_agent}, follow_redirects=True).json()
        with httpx.Client(timeout=timeout, follow_redirects=True,
                          headers={"User-Agent": user_agent}) as client:
            return client.get(url).json()
    except Exception:  # noqa: BLE001 - любая сетевая ошибка = «нет данных»
        return None
