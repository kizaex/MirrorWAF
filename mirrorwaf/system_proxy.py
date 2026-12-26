"""Системный прокси для сценария «Системный VPN» на не-Windows ОС (экспериментально).

Windows (реестр WinINET) живёт в orchestrator.py и проверен на реальных машинах.
Этот модуль закрывает остальные ОС:

* macOS — ``networksetup`` (SOCKS-прокси активного сетевого сервиса);
* Linux с GNOME — ``gsettings`` (``org.gnome.system.proxy`` в режиме manual).

Если управлять прокси нечем (Linux без gsettings, headless-сервер), функции
кидают :class:`SystemProxyUnsupported` с понятным текстом: ``--system-proxy``
завершается ошибкой до запуска Xray, а не оставляет трафик мимо туннеля.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import Any


class SystemProxyUnsupported(RuntimeError):
    """На этой ОС или рабочем столе нечем включить системный прокси."""


def _run(cmd: list[str], timeout: float = 15.0) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:200]
        raise RuntimeError(f"{' '.join(cmd)}: код {proc.returncode}: {detail}")
    return proc.stdout


def macos_available() -> bool:
    return sys.platform == "darwin" and shutil.which("networksetup") is not None


def gnome_available() -> bool:
    if not sys.platform.startswith("linux") or shutil.which("gsettings") is None:
        return False
    return bool(
        os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        or os.environ.get("XDG_CURRENT_DESKTOP")
        or os.environ.get("DISPLAY")
        or os.environ.get("WAYLAND_DISPLAY")
    )


def available() -> bool:
    return macos_available() or gnome_available()


def describe() -> str:
    if macos_available():
        return "macOS networksetup"
    if gnome_available():
        return "GNOME gsettings"
    return ""


def _macos_service() -> str:
    """Первый активный сетевой сервис (Wi-Fi или Ethernet)."""
    out = _run(["networksetup", "-listallnetworkservices"])
    for line in out.splitlines():
        name = line.strip()
        if not name or name.startswith("An asterisk") or name.startswith("*"):
            continue
        return name
    raise SystemProxyUnsupported("macOS: не найден активный сетевой сервис")


def _macos_proxy_state(service: str) -> dict[str, Any]:
    out = _run(["networksetup", "-getsocksfirewallproxy", service])
    data: dict[str, Any] = {"enabled": False, "server": "", "port": 0}
    for line in out.splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "enabled":
            data["enabled"] = value.lower() == "yes"
        elif key == "server":
            data["server"] = value
        elif key == "port":
            try:
                data["port"] = int(value)
            except ValueError:
                data["port"] = 0
    return data


def backup() -> dict[str, Any]:
    """Текущие настройки прокси для restore(); на неподдерживаемой ОС — ошибка."""
    if macos_available():
        service = _macos_service()
        return {"kind": "macos", "service": service, **_macos_proxy_state(service)}
    if gnome_available():
        return {
            "kind": "gnome",
            "mode": _run(["gsettings", "get", "org.gnome.system.proxy", "mode"]).strip(),
            "socks_host": _run(["gsettings", "get", "org.gnome.system.proxy.socks", "host"]).strip(),
            "socks_port": _run(["gsettings", "get", "org.gnome.system.proxy.socks", "port"]).strip(),
        }
    raise SystemProxyUnsupported(
        "системный прокси на этой ОС недоступен: нужен macOS (networksetup) или GNOME (gsettings); "
        "запусти без --system-proxy"
    )


def enable(http_port: int, socks_port: int) -> None:
    """Включает системный прокси на 127.0.0.1; http_port оставлен для сигнатуры Windows."""
    if macos_available():
        service = _macos_service()
        _run(["networksetup", "-setsocksfirewallproxy", service, "127.0.0.1", str(socks_port)])
        _run(["networksetup", "-setsocksfirewallproxystate", service, "on"])
        return
    if gnome_available():
        _run(["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"])
        _run(["gsettings", "set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"])
        _run(["gsettings", "set", "org.gnome.system.proxy.socks", "port", str(socks_port)])
        return
    raise SystemProxyUnsupported(
        "системный прокси на этой ОС недоступен: нужен macOS (networksetup) или GNOME (gsettings); "
        "запусти без --system-proxy"
    )


def disable() -> None:
    """Выключает системный прокси (не трогая сохранённый снимок)."""
    if macos_available():
        service = _macos_service()
        _run(["networksetup", "-setsocksfirewallproxystate", service, "off"])
        return
    if gnome_available():
        _run(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"])
        return
    raise SystemProxyUnsupported(
        "системный прокси на этой ОС недоступен: нужен macOS (networksetup) или GNOME (gsettings)"
    )


def restore(backup_data: dict[str, Any]) -> None:
    """Возвращает настройки прокси к снимку из :func:`backup`."""
    kind = backup_data.get("kind")
    if kind == "macos":
        service = str(backup_data.get("service") or "")
        if not service:
            return
        _run(["networksetup", "-setsocksfirewallproxy", service, str(backup_data.get("server") or ""),
              str(int(backup_data.get("port") or 0))])
        _run(["networksetup", "-setsocksfirewallproxystate", service,
              "on" if backup_data.get("enabled") else "off"])
        return
    if kind == "gnome":
        _run(["gsettings", "set", "org.gnome.system.proxy.socks", "host", str(backup_data.get("socks_host") or "")])
        _run(["gsettings", "set", "org.gnome.system.proxy.socks", "port", str(backup_data.get("socks_port") or "0")])
        mode = str(backup_data.get("mode") or "'none'").strip().strip("'")
        _run(["gsettings", "set", "org.gnome.system.proxy", "mode", mode])
        return
    raise SystemProxyUnsupported("снимок системного прокси не от этой ОС")
