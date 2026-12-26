"""Модели данных MirrorWAF: изоляция антидетект-браузера."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class IsolationMode(str, Enum):
    EPHEMERAL = "ephemeral"
    PERSISTENT_HARDENED = "persistent_hardened"


class IsolationPolicy(BaseModel):
    """Политика полной изоляции сессии Camoufox (Isolated Sandbox + опциональный --paranoid)."""

    mode: IsolationMode = IsolationMode.EPHEMERAL
    socks_host: str = "127.0.0.1"
    socks_port: int = 10808
    require_tunnel_killswitch: bool = True
    #: False (по умолчанию): C++ WebRTC IP-спуфинг на exit_ip (живой API без утечки LAN/Real IP).
    #: True (режим --paranoid): полное вырезание RTCPeerConnection на уровне движка.
    block_webrtc: bool = False
    paranoid: bool = False
    disable_doh_bypass: bool = True
    disable_telemetry: bool = True
    enable_total_cookie_protection: bool = True
    sanitize_environment: bool = True
    use_windows_job_object: bool = True
    secure_wipe_on_exit: bool = True
    lock_download_dir: bool = True
    strip_proxy_bypass_list: bool = True
    os_platform: str = "windows"
    resolution: tuple[int, int] = (1920, 1080)
    locale: str = "en-US"
    country_code: str = ""
    timezone_name: str = "UTC"
    exit_ip: str = ""
    latitude: float | None = None
    longitude: float | None = None
    hardware_seed: str = ""
    webgl_vendor: str = ""
    webgl_renderer: str = ""
    cores: int | None = None


class IsolationCheckItem(BaseModel):
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str


class IsolationAuditReport(BaseModel):
    passed: bool
    score: int = Field(ge=0, le=100)
    checks: list[IsolationCheckItem] = Field(default_factory=list)
