"""Аппаратный HWID устройства (не хранится в редактируемом JSON).

На Windows собирается из:
- ``HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid``;
- серийного номера системного тома (``GetVolumeInformationW``);
- идентификатора процессора и архитектуры.

Хэшируется в SHA-256 с солью приложения -> ``HWID-<32 HEX>``.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import sys
from pathlib import Path

_SALT = "mirrorwaf-pro-hwid-v2"


def _win_machine_guid() -> str:
    if sys.platform != "win32":
        return ""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        ) as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(val).strip()
    except OSError:
        return ""


def _win_volume_serial() -> str:
    if sys.platform != "win32":
        return ""
    try:
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        serial = ctypes.c_uint32(0)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(  # type: ignore[attr-defined]
            ctypes.c_wchar_p(sys_drive),
            None,
            0,
            ctypes.byref(serial),
            None,
            None,
            None,
            0,
        )
        if ok and serial.value:
            return f"{serial.value:08X}"
    except Exception:  # noqa: BLE001
        pass
    return ""


def _posix_machine_id() -> str:
    for path in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            text = path.read_text(encoding="utf-8").strip()
            if text:
                return text
        except OSError:
            continue
    return ""


def get_hardware_hwid() -> str:
    """Возвращает стабильный аппаратный HWID машины (``HWID-<32 HEX>``)."""
    parts: list[str] = [_SALT]
    if sys.platform == "win32":
        guid = _win_machine_guid()
        vol = _win_volume_serial()
        if guid:
            parts.append(f"guid:{guid}")
        if vol:
            parts.append(f"vol:{vol}")
    else:
        mid = _posix_machine_id()
        if mid:
            parts.append(f"mid:{mid}")
    parts.append(f"arch:{platform.machine()}")
    parts.append(f"proc:{platform.processor() or 'unknown'}")
    # Фолбэк, только если ни один системный ID не прочитался
    if len(parts) <= 3:
        parts.append(f"node:{platform.node()}")
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32].upper()
    return f"HWID-{digest}"
