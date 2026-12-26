"""MirrorWAF — сервер-анализатор стенда (Этап 1).

Схема стенда (замкнутый контур):
    браузер (AdsPower) -> SOCKS5 v2rayN 127.0.0.1:10808 -> внешний VPS ->
    интернет -> Cloudflare edge -> quick tunnel (*.trycloudflare.com) ->
    cloudflared на этой машине -> http://127.0.0.1:8000 (этот процесс)

Процесс фиксирует серверную истину: какой IP реально пришёл, через какие
заголовки, в каком порядке, что говорит CF-слой, и что даёт геолокация IP.
Затем принимает браузерную телеметрию (POST /api/telemetry) и сверяет
источники друг с другом (таймзона, ОС, WebRTC против HTTP).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
import zoneinfo
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


LAB_HOST = os.getenv("LAB_HOST", "127.0.0.1")
LAB_PORT = int(os.getenv("LAB_PORT", "8000"))
TUNNEL_ENABLED = os.getenv("LAB_TUNNEL", "on").strip().lower() not in {"off", "0", "false"}
TUNNEL_START_TIMEOUT = float(os.getenv("LAB_TUNNEL_TIMEOUT", "60"))
#: Одноразовый токен прогона. Пусто — стенд запущен вручную, токен не требуется.
STAND_TOKEN = os.getenv("LAB_TOKEN", "").strip()
TOKEN_HEADER = "x-stand-token"
TOKEN_PLACEHOLDER = "__STAND_TOKEN__"
#: Страница получает не сам токен прогона, а HMAC-производную, привязанную к
#: наблюдаемому IP клиента и скользящему окну времени. Живёт только для
#: POST /api/telemetry; читать через неё /api/inspect и /api/telemetry/latest нельзя.
PAGE_TOKEN_WINDOW = _env_int("LAB_PAGE_TOKEN_TTL", 1800, 60)
PAGE_TOKEN_PREFIX = "p1."
#: Предел частоты POST /api/telemetry с одного клиента: LAB_RATE_LIMIT запросов
#: за LAB_RATE_WINDOW секунд. 0 отключает ограничитель.
TELEMETRY_RATE_LIMIT = _env_int("LAB_RATE_LIMIT", 60, 0)
TELEMETRY_RATE_WINDOW = _env_int("LAB_RATE_WINDOW", 60, 1)
#: Прямым loopback-запросам (оркестратор, ручной запуск) токен не нужен.
#: LAB_TRUSTED_PROXIES расширяет список только для доверия X-Forwarded-*, не для
#: обхода авторизации.
TRUSTED_PROXY_HOSTS = frozenset(
    item.strip() for item in os.getenv("LAB_TRUSTED_PROXIES", "127.0.0.1,::1").split(",") if item.strip()
)
TRUST_FORWARDED_HEADERS = os.getenv("LAB_TRUST_PROXY_HEADERS", "").strip().lower() in {"1", "true", "yes", "on"}
#: Ротация журнала: /api/inspect и телеметрия не должны растить файл без предела.
LOG_MAX_BYTES = _env_int("LAB_LOG_MAX_BYTES", 5_000_000, 65_536)
LOG_BACKUPS = _env_int("LAB_LOG_BACKUPS", 3, 0)
PIDS_FILE = Path(__file__).resolve().parent / ".runtime" / "pids.json"


def _pid_registry() -> list[dict[str, Any]]:
    try:
        data = json.loads(PIDS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def register_child(pid: int, kind: str, path: Path, port: int | None = None) -> None:
    """Пишет дочерний процесс в общий реестр `.runtime/pids.json`.

    Его читает оркестратор: зачистка следующего запуска идёт по реестру, без
    ручного `taskkill` и без поиска «похожих» процессов.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return
    items = [item for item in _pid_registry() if int(item.get("pid") or 0) != pid]
    items.append(
        {
            "pid": pid,
            "kind": kind,
            "path": str(path),
            "port": port,
            "started": datetime.now(dt_timezone.utc).isoformat(timespec="seconds"),
        }
    )
    try:
        PIDS_FILE.parent.mkdir(parents=True, exist_ok=True)
        PIDS_FILE.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def forget_child(pid: int) -> None:
    items = _pid_registry()
    rest = [item for item in items if int(item.get("pid") or 0) != int(pid)]
    if len(rest) == len(items):
        return
    try:
        PIDS_FILE.write_text(json.dumps(rest, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass

_HERE = Path(__file__).resolve().parent
_FROZEN = bool(getattr(sys, "frozen", False))
_BUNDLE = Path(getattr(sys, "_MEIPASS", _HERE))
_APP = Path(sys.executable).resolve().parent if _FROZEN else _HERE
BIN_DIR = _APP / "bin"
#: Строки туннеля, журнал событий и баннер идут сюда, когда стенд запущен из
#: оркестратора: в консоли остаётся только интерфейс и таблица рентгена.
LOG_PATH = os.environ.get("LAB_LOG", "").strip()
IS_WINDOWS = os.name == "nt"
CLOUDFLARED_NAME = "cloudflared.exe" if IS_WINDOWS else "cloudflared"
CLOUDFLARED_ASSET = "cloudflared-windows-amd64.exe" if IS_WINDOWS else "cloudflared-linux-amd64"
#: Версию можно закрепить через LAB_CLOUDFLARED_VERSION. Для downloads/latest
#: эталонный SHA-256 берётся из публикуемого cloudflared-checksums.txt.
CLOUDFLARED_VERSION = os.getenv("LAB_CLOUDFLARED_VERSION", "").strip()
CLOUDFLARED_RELEASE_BASE = (
    "https://github.com/cloudflare/cloudflared/releases/download/" + CLOUDFLARED_VERSION
    if CLOUDFLARED_VERSION
    else "https://github.com/cloudflare/cloudflared/releases/latest/download"
)
CLOUDFLARED_URL = CLOUDFLARED_RELEASE_BASE + "/" + CLOUDFLARED_ASSET
CLOUDFLARED_CHECKSUMS_URL = CLOUDFLARED_RELEASE_BASE + "/cloudflared-checksums.txt"
CLOUDFLARED_SHA256 = os.getenv("LAB_CLOUDFLARED_SHA256", "").strip().lower()
#: Аварийный выход только для офлайн-установки, когда хеш взять негде.
CLOUDFLARED_INSECURE = os.getenv("LAB_CLOUDFLARED_INSECURE", "").strip().lower() in {"1", "true", "yes", "on"}
TUNNEL_URL_RE = re.compile(r"https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com", re.IGNORECASE)

GEO_ENDPOINT = "http://ip-api.com/json/{ip}"
GEO_FIELDS = (
    "status,message,country,countryCode,regionName,city,timezone,offset,"
    "isp,org,as,asname,mobile,proxy,hosting,query"
)
GEO_TTL_OK = 900.0
GEO_TTL_FAIL = 30.0
GEO_CACHE: dict[str, tuple[float, float, dict[str, Any]]] = {}

IP_SOURCE_HEADERS = ("cf-connecting-ip", "true-client-ip", "x-real-ip", "x-client-ip", "x-forwarded-for")
STRONG_PROXY_HEADERS = ("via", "proxy-connection", "x-proxy-id", "x-bluecoat-via", "forwarded")
FORWARDING_HEADERS = (
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "x-client-ip",
)
TUNNEL_HEADERS = ("cf-connecting-ip", "cf-ray", "cf-visitor", "cf-ipcountry", "cf-request-id", "cdn-loop")

Severity = Literal["ok", "info", "warn", "alert"]


if IS_WINDOWS:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


_LOG_LOCK = threading.Lock()


def _rotate_log(path: Path) -> None:
    """Не даёт LAB_LOG расти без предела: path.N — старшие копии."""
    try:
        if path.stat().st_size < LOG_MAX_BYTES:
            return
    except OSError:
        return
    if LOG_BACKUPS <= 0:
        try:
            path.unlink()
        except OSError:
            pass
        return
    for index in range(LOG_BACKUPS - 1, 0, -1):
        src = path.with_name(f"{path.name}.{index}")
        dst = path.with_name(f"{path.name}.{index + 1}")
        try:
            if src.exists():
                os.replace(src, dst)
        except OSError:
            pass
    try:
        os.replace(path, path.with_name(f"{path.name}.1"))
    except OSError:
        pass


def log_line(text: str, *, stream: Any = None) -> None:
    """Одна строка служебного журнала: в LAB_LOG, а без него — в консоль."""
    if LOG_PATH:
        try:
            with _LOG_LOCK:
                _rotate_log(Path(LOG_PATH))
                with open(LOG_PATH, "a", encoding="utf-8") as handle:
                    handle.write(text.rstrip("\n") + "\n")
            return
        except OSError:
            pass
    print(text, file=stream or sys.stdout, flush=True)


def log_event(event: str, **fields: Any) -> None:
    payload = {
        "ts": datetime.now(dt_timezone.utc).isoformat(timespec="milliseconds"),
        "event": event,
        **fields,
    }
    log_line(json.dumps(payload, ensure_ascii=False))


def _log_client(request: Request) -> str | None:
    """Обезличенный клиент для журнала: IP не пишется в .runtime открытым текстом."""
    host = request.client.host if request.client else None
    if not host:
        return None
    if host in {"127.0.0.1", "::1"}:
        return "local"
    return "sha256:" + hashlib.sha256(host.encode("utf-8")).hexdigest()[:12]


# --------------------------------------------------------------------------- #
# Reverse-туннель: cloudflared quick tunnel (без регистрации и без аккаунта)
# --------------------------------------------------------------------------- #
class TunnelManager:
    def __init__(self, port: int) -> None:
        self.port = port
        self.url: str | None = None
        self.error: str | None = None
        self.proc: subprocess.Popen[str] | None = None
        self._ready = threading.Event()
        self._stop = threading.Event()

    def wait_ready(self, timeout: float) -> bool:
        return self._ready.wait(timeout)

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _checksum_from_release() -> str:
        timeout = httpx.Timeout(30.0, connect=15.0)
        with httpx.Client(follow_redirects=True, timeout=timeout) as client:
            response = client.get(CLOUDFLARED_CHECKSUMS_URL)
            response.raise_for_status()
            text = response.text
        for line in text.splitlines():
            if CLOUDFLARED_ASSET not in line:
                continue
            match = re.search(r"\b[0-9a-fA-F]{64}\b", line)
            if match:
                return match.group(0).lower()
        raise RuntimeError(f"в cloudflared-checksums.txt нет хеша для {CLOUDFLARED_ASSET}")

    def _verify_existing(self, path: Path, *, strict: bool) -> None:
        """Сверяет уже лежащий бинарь с эталоном; sidecar пишется после скачивания."""
        sidecar = path.with_name(path.name + ".sha256")
        expected = CLOUDFLARED_SHA256
        source = "LAB_CLOUDFLARED_SHA256"
        if not expected:
            try:
                expected = sidecar.read_text(encoding="utf-8").split()[0].strip().lower()
                source = sidecar.name
            except (OSError, IndexError):
                expected = ""
        if not expected and not strict:
            log_line(f"[tunnel] {path} найден в PATH — эталонный хеш не задан, сверка пропущена")
            return
        if not expected:
            try:
                expected = self._checksum_from_release()
                source = "cloudflared-checksums.txt"
            except Exception as exc:  # noqa: BLE001 - сеть/формат эталонов
                message = f"не удалось сверить SHA-256 cloudflared: {exc}"
                if not CLOUDFLARED_INSECURE:
                    raise RuntimeError(
                        message + "; задайте LAB_CLOUDFLARED_SHA256 или LAB_CLOUDFLARED_INSECURE=1"
                    ) from exc
                log_line(f"[tunnel] предупреждение: {message} — запускаю без сверки")
                return
        actual = self._sha256(path)
        if not secrets.compare_digest(actual, expected):
            raise RuntimeError(f"SHA-256 {path.name} не совпадает с {source}: {actual}")
        if not sidecar.exists() and path.parent == BIN_DIR:
            try:
                sidecar.write_text(f"{actual}  {path.name}\n", encoding="utf-8")
            except OSError:
                pass

    def _binary(self) -> Path:
        local = BIN_DIR / CLOUDFLARED_NAME
        if local.exists():
            self._verify_existing(local, strict=True)
            return local
        found = shutil.which(CLOUDFLARED_NAME)
        if found:
            path = Path(found)
            self._verify_existing(path, strict=bool(CLOUDFLARED_SHA256))
            return path
        self._download(local)
        return local

    def _download(self, target: Path) -> None:
        BIN_DIR.mkdir(parents=True, exist_ok=True)
        part = target.with_name(target.name + ".part")
        sidecar = target.with_name(target.name + ".sha256")
        log_line(f"[tunnel] cloudflared не найден, скачиваю {CLOUDFLARED_ASSET} с GitHub Releases")
        try:
            timeout = httpx.Timeout(600.0, connect=30.0)
            with httpx.Client(follow_redirects=True, timeout=timeout) as client:
                with client.stream("GET", CLOUDFLARED_URL) as response:
                    response.raise_for_status()
                    with part.open("wb") as fh:
                        for chunk in response.iter_bytes(1 << 16):
                            fh.write(chunk)
            expected = CLOUDFLARED_SHA256
            if not expected:
                try:
                    expected = self._checksum_from_release()
                except Exception as exc:  # noqa: BLE001 - сеть/формат эталонов
                    if not CLOUDFLARED_INSECURE:
                        raise RuntimeError(
                            f"не удалось получить эталонный SHA-256 cloudflared: {exc}"
                        ) from exc
                    log_line(
                        f"[tunnel] предупреждение: эталонный хеш не получен ({exc}) — "
                        "запускаю скачанный файл без сверки (LAB_CLOUDFLARED_INSECURE=1)"
                    )
            actual = self._sha256(part)
            if expected and not secrets.compare_digest(actual, expected):
                raise RuntimeError(
                    f"SHA-256 скачанного cloudflared не совпадает с эталоном: {actual}"
                )
            part.replace(target)
            if expected:
                try:
                    sidecar.write_text(f"{actual}  {target.name}\n", encoding="utf-8")
                except OSError:
                    pass
        except Exception:
            try:
                part.unlink()
            except OSError:
                pass
            raise
        if not IS_WINDOWS:
            target.chmod(0o755)
        log_line(f"[tunnel] cloudflared сохранён в {target} (SHA-256 сверен)")

    def start(self) -> None:
        try:
            binary = self._binary()
        except Exception as exc:  # noqa: BLE001 - любая ошибка подготовки бинаря
            self.error = f"не удалось подготовить cloudflared: {exc}"
            log_line(f"[tunnel] {self.error}", stream=sys.stderr)
            self._ready.set()
            return

        cmd = [
            str(binary),
            "tunnel",
            "--url",
            f"http://{LAB_HOST}:{self.port}",
            "--no-autoupdate",
            "--loglevel",
            "info",
        ]
        flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=flags,
            )
        except OSError as exc:
            self.error = f"не удалось запустить cloudflared: {exc}"
            log_line(f"[tunnel] {self.error}", stream=sys.stderr)
            self._ready.set()
            return

        assert self.proc.stdout is not None
        register_child(self.proc.pid, "cloudflared", binary, self.port)
        for raw_line in self.proc.stdout:
            if self._stop.is_set():
                break
            line = raw_line.rstrip()
            if not line:
                continue
            match = TUNNEL_URL_RE.search(line)
            if match and self.url is None:
                self.url = match.group(0)
                self._ready.set()
            elif self.url is None and ("ERR" in line or "failed" in line.lower()):
                self.error = line.strip()
            log_line(f"[cloudflared] {line}")
        if self.url is None and self.error is None:
            self.error = "cloudflared завершился, не выдав адрес туннеля"
        self._ready.set()

    def stop(self) -> None:
        self._stop.set()
        if self.proc is not None:
            pid = self.proc.pid
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            forget_child(pid)


# --------------------------------------------------------------------------- #
# Контракт телеметрии браузера (Этап 2 шлёт ровно эту структуру)
# --------------------------------------------------------------------------- #
class ScreenInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    width: float | None = Field(default=None, ge=0, le=100_000)
    height: float | None = Field(default=None, ge=0, le=100_000)
    avail_width: float | None = Field(default=None, ge=0, le=100_000)
    avail_height: float | None = Field(default=None, ge=0, le=100_000)
    outer_width: float | None = Field(default=None, ge=0, le=100_000)
    outer_height: float | None = Field(default=None, ge=0, le=100_000)
    inner_width: float | None = Field(default=None, ge=0, le=100_000)
    inner_height: float | None = Field(default=None, ge=0, le=100_000)
    uniform: bool | None = None
    pixel_ratio: float | None = Field(default=None, ge=0, le=100)


class UADataInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str | None = Field(default=None, max_length=128)
    mobile: bool | None = None
    brands: list[str] = Field(default_factory=list, max_length=32)


class BrowserTelemetry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_agent: str = Field(min_length=8, max_length=1024)
    platform: str | None = Field(default=None, max_length=128)
    ua_data: UADataInfo | None = None
    language: str | None = Field(default=None, max_length=64)
    languages: list[str] | None = Field(default=None, max_length=16)
    timezone: str | None = Field(default=None, max_length=64)
    timezone_offset_min: int | None = Field(default=None, ge=-1440, le=1440)
    screen: ScreenInfo | None = None
    webrtc_ips: list[str] = Field(default_factory=list, max_length=64)
    session_hint: str | None = Field(default=None, max_length=128)
    extended: "ExtendedTelemetry | None" = None

    def validated_ips(self) -> list[str]:
        return [ip for ip in self.webrtc_ips if ip.strip()]


class ExtendedTelemetry(BaseModel):
    """Расширенные клиентские метрики: отпечатки и устройства.

    Хэши canvas_*_first/second и audio_*_first/second — два независимых
    замера одной процедуры: несовпадение пары означает нестабильный
    случайный шум (антидетект-защита) вместо детерминированного отпечатка.
    """

    model_config = ConfigDict(extra="forbid")

    canvas_hash_first: str | None = Field(default=None, max_length=256)
    canvas_hash_second: str | None = Field(default=None, max_length=256)
    canvas_noise: bool | None = None
    audio_hash_first: str | None = Field(default=None, max_length=256)
    audio_hash_second: str | None = Field(default=None, max_length=256)
    audio_noise: bool | None = None
    webgl_vendor: str | None = Field(default=None, max_length=256)
    webgl_renderer: str | None = Field(default=None, max_length=256)
    webgl_image_hash: str | None = Field(default=None, max_length=256)
    webgl_params_hash: str | None = Field(default=None, max_length=256)
    fonts_detected: list[str] = Field(default_factory=list, max_length=256)
    client_rects_hash: str | None = Field(default=None, max_length=256)
    client_rects_sample: list[float] = Field(default_factory=list, max_length=64)
    media_devices: dict[str, int] = Field(default_factory=dict)
    media_device_labels_exposed: bool | None = None
    speech_voices: list[str] = Field(default_factory=list, max_length=512)
    voice_locales: list[str] = Field(default_factory=list, max_length=256)
    hardware_concurrency: int | None = Field(default=None, ge=0, le=4096)
    device_memory_gb: float | None = Field(default=None, ge=0, le=4096)
    color_depth: int | None = Field(default=None, ge=0, le=256)
    do_not_track: str | None = Field(default=None, max_length=16)
    webdriver: bool | None = None
    automation_markers: list[str] = Field(default_factory=list, max_length=64)
    native_lies: list[str] = Field(default_factory=list, max_length=64)
    worker_mismatches: list[str] = Field(default_factory=list, max_length=32)
    worker_timezone: str | None = Field(default=None, max_length=64)
    worker_language: str | None = Field(default=None, max_length=64)
    webrtc_api_present: bool | None = None
    beacon_api_present: bool | None = None
    intl_locale: str | None = Field(default=None, max_length=64)
    intl_number_sample: str | None = Field(default=None, max_length=64)
    intl_date_sample: str | None = Field(default=None, max_length=64)
    permissions_geo: str | None = Field(default=None, max_length=32)
    history_length: int | None = Field(default=None, ge=0, le=100_000)


BrowserTelemetry.model_rebuild()


# --------------------------------------------------------------------------- #
# Геолокация IP (ip-api.com: ASN, страна, таймзона, флаги proxy/hosting)
# --------------------------------------------------------------------------- #
async def geo_for(ip: str | None) -> dict[str, Any]:
    if not ip:
        return {"status": "skip", "reason": "IP не определён"}
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return {"status": "fail", "reason": f"некорректный IP: {ip}", "ip": ip}
    if not address.is_global:
        return {
            "status": "skip",
            "reason": "служебный/локальный адрес — геолокация не имеет смысла",
            "ip": ip,
        }

    now = time.monotonic()
    cached = GEO_CACHE.get(ip)
    if cached:
        cached_at, ttl, data = cached
        if now - cached_at < ttl:
            return data

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=4.0)) as client:
            response = await client.get(GEO_ENDPOINT.format(ip=ip), params={"fields": GEO_FIELDS})
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        result = {"status": "fail", "reason": f"геосервис недоступен: {type(exc).__name__}", "ip": ip}
        GEO_CACHE[ip] = (now, GEO_TTL_FAIL, result)
        return result

    if data.get("status") != "success":
        result = {"status": "fail", "reason": data.get("message", "unknown"), "ip": ip}
        GEO_CACHE[ip] = (now, GEO_TTL_FAIL, result)
        return result

    result = dict(data)
    GEO_CACHE[ip] = (now, GEO_TTL_OK, result)
    return result


# --------------------------------------------------------------------------- #
# Разбор запроса: заголовки, порядок, IP, признаки прокси
# --------------------------------------------------------------------------- #
def header_pairs(request: Request) -> list[tuple[str, str]]:
    return [
        (key.decode("latin-1"), value.decode("latin-1", "replace"))
        for key, value in request.scope.get("headers", [])
    ]


def resolve_client_ip(request: Request) -> dict[str, Any]:
    """Наблюдаемый IP доверяет пересылаемым заголовкам только от доверенного прокси.

    Клиент может прислать X-Real-IP или X-Forwarded-For с любым значением, поэтому
    им верят только если запрос пришёл от loopback-прокси: через cloudflared
    (маркер cf-ray, IP выставляет Cloudflare) либо при явном
    LAB_TRUST_PROXY_HEADERS=1 / LAB_TRUSTED_PROXIES.
    """
    headers = request.headers
    candidates: dict[str, Any] = {}
    for name in IP_SOURCE_HEADERS:
        value = headers.get(name)
        if not value:
            continue
        if name == "x-forwarded-for":
            chain = [part.strip() for part in value.split(",") if part.strip()]
            candidates[name] = chain
        else:
            candidates[name] = value

    socket_host = request.client.host if request.client else None
    peer_trusted = socket_host in TRUSTED_PROXY_HOSTS
    cf_signed = peer_trusted and "cf-ray" in headers and bool(candidates.get("cf-connecting-ip"))
    forward_trusted = cf_signed or (peer_trusted and TRUST_FORWARDED_HEADERS)

    observed: str | None = None
    source: str | None = None
    if forward_trusted:
        if cf_signed:
            observed, source = candidates["cf-connecting-ip"], "cf-connecting-ip"
        else:
            for name in ("true-client-ip", "x-real-ip", "x-client-ip"):
                value = candidates.get(name)
                if isinstance(value, str):
                    observed, source = value, name
                    break
            if observed is None:
                chain = candidates.get("x-forwarded-for")
                if isinstance(chain, list) and chain:
                    observed, source = chain[-1], "x-forwarded-for[-1]"
    if observed is None and socket_host:
        observed, source = socket_host, "socket"

    untrusted = {
        name: value for name, value in candidates.items() if not forward_trusted
    }
    return {
        "observed": observed,
        "source": source,
        "candidates": candidates,
        "forwarded_trusted": forward_trusted,
        "untrusted_forwarded": untrusted or None,
        "socket": {
            "host": socket_host,
            "port": request.client.port if request.client else None,
        },
    }


def request_via_tunnel(request: Request) -> bool:
    return any(name in request.headers for name in TUNNEL_HEADERS)


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in {"localhost", "testclient"}


def is_direct_local(request: Request) -> bool:
    """Прямой loopback-запрос: оркестратор, ручной оператор, локальная проверка.

    Запрос через cloudflared тоже приходит с 127.0.0.1, но несёт cf-* заголовки,
    поэтому локальным не считается.
    """
    host = request.client.host if request.client else None
    return is_loopback_host(host) and not request_via_tunnel(request)


def _page_token_client(request: Request) -> str:
    return str(resolve_client_ip(request).get("observed") or "")


def issue_page_token(request: Request) -> str:
    """HMAC-производная токена прогона для страницы-зонда.

    В HTML не попадает сам STAND_TOKEN: производная привязана к наблюдаемому IP
    и окну времени и годится только для POST /api/telemetry.
    """
    if not STAND_TOKEN:
        return TOKEN_PLACEHOLDER
    window = int(time.time() // PAGE_TOKEN_WINDOW)
    message = f"telemetry|{window}|{_page_token_client(request)}".encode("utf-8")
    digest = hmac.new(STAND_TOKEN.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return PAGE_TOKEN_PREFIX + digest


def page_token_valid(token: str, request: Request) -> bool:
    if not STAND_TOKEN or not token.startswith(PAGE_TOKEN_PREFIX):
        return False
    client = _page_token_client(request)
    window = int(time.time() // PAGE_TOKEN_WINDOW)
    for candidate in (window, window - 1):
        message = f"telemetry|{candidate}|{client}".encode("utf-8")
        expected = PAGE_TOKEN_PREFIX + hmac.new(
            STAND_TOKEN.encode("utf-8"), message, hashlib.sha256
        ).hexdigest()
        if secrets.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
            return True
    return False


def _token_matches(provided: str) -> bool:
    if not provided:
        return False
    try:
        return secrets.compare_digest(provided.encode("utf-8"), STAND_TOKEN.encode("utf-8"))
    except (TypeError, ValueError):
        return False


def api_request_allowed(request: Request) -> bool:
    """Единая авторизация /api/*: токен прогона или локальный прямой вызов."""
    if not STAND_TOKEN:
        return True
    if not request.url.path.startswith("/api/"):
        return True
    if is_direct_local(request):
        return True
    provided = request.headers.get(TOKEN_HEADER, "")
    if _token_matches(provided):
        return True
    if request.url.path == "/api/telemetry" and request.method == "POST":
        return page_token_valid(provided, request)
    return False


def detect_proxy_signs(headers: dict[str, str]) -> dict[str, Any]:
    strong = {name: headers[name] for name in STRONG_PROXY_HEADERS if name in headers}
    forwarding = {name: headers[name] for name in FORWARDING_HEADERS if name in headers}
    tunnel = {name: headers[name] for name in TUNNEL_HEADERS if name in headers}
    return {
        "strong_proxy_markers": strong,
        "forwarding_chain": forwarding,
        "tunnel_markers": tunnel,
        "tunnel_terminated_tls": bool(tunnel) and "cf-ray" in tunnel,
    }


def header_fingerprint(names: list[str]) -> str:
    joined = ",".join(name.lower() for name in names)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


async def build_snapshot(request: Request) -> dict[str, Any]:
    pairs = header_pairs(request)
    names = [name for name, _ in pairs]
    grouped: dict[str, list[str]] = {}
    for name, value in pairs:
        grouped.setdefault(name.lower(), []).append(value)
    flat: dict[str, str | list[str]] = {
        key: values[0] if len(values) == 1 else values for key, values in grouped.items()
    }
    ip_info = resolve_client_ip(request)
    scope = request.scope
    server = scope.get("server") or (None, None)
    geo = await geo_for(ip_info["observed"])
    if geo.get("status") != "success" and "cf-ipcountry" in flat:
        cf_country = flat["cf-ipcountry"]
        geo = {
            **geo,
            "status": "partial",
            "countryCode": cf_country,
            "country_source": "cf-ipcountry",
            "reason": "полная геолокация недоступна, страна взята из заголовка Cloudflare",
        }
    return {
        "request_id": uuid.uuid4().hex[:12],
        "received_at": datetime.now(dt_timezone.utc).isoformat(timespec="seconds"),
        "http": {
            "method": request.method,
            "path": request.url.path,
            "query": request.url.query,
            "http_version": scope.get("http_version"),
            "scheme": request.url.scheme,
            "server": list(server[:2]),
        },
        "ip": ip_info,
        "geo": geo,
        "headers": {
            "count": len(pairs),
            "order": names,
            "order_fingerprint": header_fingerprint(names),
            "values": flat,
            "duplicates": {key: values for key, values in grouped.items() if len(values) > 1},
        },
        "proxy_signs": detect_proxy_signs(flat),
    }


# --------------------------------------------------------------------------- #
# Сверка данных (математика консистентности)
# --------------------------------------------------------------------------- #
def verdict(check: str, severity: Severity, title: str, **details: Any) -> dict[str, Any]:
    return {"check": check, "severity": severity, "title": title, "details": details}


# Что делать с найденным расхождением. Ключ — имя проверки, затем уровень.
FIX_HINTS: dict[str, dict[str, str]] = {
    "timezone": {
        "alert": "Выстави в профиле таймзону выходного IP (camoufox: geoip=true) и включи "
                 "часовой пояс системы в тот же пояс.",
        "warn": "Сверь смещение: таймзона профиля должна совпадать с поясом выходного IP.",
        "info": "Ничего не делай, это справка: пояс совпадает с выходом.",
    },
    "os": {
        "alert": "Собери UA, navigator.platform и userAgentData из одного источника: "
                 "платформа профиля = ОС сборки браузера.",
        "warn": "Проверь, что UA и navigator.platform описывают одну ОС.",
    },
    "webrtc": {
        "alert": "WebRTC раскрыл IP мимо прокси: включи защиту WebRTC (camoufox: block_webrtc=false "
                 "с прокси или политику WebRTC=disable_non_proxied_udp).",
        "warn": "Ограничь ICE-кандидатов только через прокси (WebRTC IP handling policy).",
    },
    "proxy": {
        "alert": "Запрос идёт мимо прокси: проверь, что браузер реально использует SOCKS/HTTP "
                 "inbound Xray, а не прямой выход.",
        "warn": "Убери лишние заголовки пересылки на своём прокси/туннеле.",
    },
    "noise": {
        "alert": "Canvas/Audio-отпечаток нестабилен: антидетект подмешивает случайный шум. "
                 "Выключи рандомизацию или используй браузер без шума (camoufox).",
        "warn": "Шум отпечатка может выдать маскировку: сверь два замера в одном профиле.",
    },
    "fonts": {
        "alert": "Набор шрифтов не соответствует заявленной ОС: поставь профиль с той ОС, "
                 "чей набор шрифтов реально виден.",
        "warn": "Проверь шрифты профиля: они должны совпадать с ОС из User-Agent.",
    },
    "devices": {
        "warn": "Имена медиаустройств видны без разрешения — типично для антидетекта. "
                "Отключи подмену mediaDevices или используй реальный профиль.",
        "info": "Список устройств пуст — это нормально до выдачи разрешения.",
    },
    "screen": {
        "alert": "Разрешение дробное или больше экрана: подмена через CDP/viewport. "
                 "Выстави целое разрешение и не масштабируй окно.",
        "warn": "Приведи разрешение, окно и число ядер к типичным для десктопа значениям "
                "(1920x1080, 8 ядер).",
    },
}


def attach_fix_hints(verdicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for item in verdicts:
        hint = FIX_HINTS.get(item["check"], {}).get(item["severity"])
        if hint:
            item["fix_hint"] = hint
    return verdicts


def zone_utc_offset_minutes(tz_name: str | None) -> int | None:
    if not tz_name:
        return None
    try:
        tz = zoneinfo.ZoneInfo(tz_name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return None
    offset = datetime.now(dt_timezone.utc).astimezone(tz).utcoffset()
    return int(offset.total_seconds() // 60) if offset is not None else 0


UA_OS_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Windows NT", re.IGNORECASE), "windows"),
    (re.compile(r"Android", re.IGNORECASE), "android"),
    (re.compile(r"(iPhone|iPad|iPod)", re.IGNORECASE), "ios"),
    (re.compile(r"Mac OS X|Macintosh", re.IGNORECASE), "macos"),
    (re.compile(r"CrOS", re.IGNORECASE), "chromeos"),
    (re.compile(r"Linux", re.IGNORECASE), "linux"),
)


def os_from_user_agent(user_agent: str) -> str | None:
    for pattern, name in UA_OS_RULES:
        if pattern.search(user_agent):
            return name
    return None


def normalize_platform(value: str | None) -> str | None:
    if not value:
        return None
    normalized = value.strip().lower()
    if normalized.startswith("win"):
        return "windows"
    if normalized.startswith(("iphone", "ipad", "ipod")):
        return "ios"
    if normalized.startswith("android"):
        return "android"
    if normalized.startswith(("chrome os", "chromium os")):
        return "chromeos"
    if normalized.startswith("mac"):
        return "macos"
    if normalized.startswith("linux") or "armv" in normalized or "aarch" in normalized:
        return "linux"
    return None


def classify_ip(raw: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    value = raw.strip()
    if value.lower().rstrip(".").endswith(".local"):
        return "mdns", None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "invalid", None
    if address.is_global:
        return "public", address
    if address.is_loopback:
        return "loopback", address
    if address.is_link_local:
        return "linklocal", address
    if address.is_private:
        return "private", address
    return "reserved", address


def check_timezone(telemetry: BrowserTelemetry, geo: dict[str, Any]) -> list[dict[str, Any]]:
    browser_tz = telemetry.timezone
    browser_offset_get = telemetry.timezone_offset_min  # Date.getTimezoneOffset(): UTC - local
    geo_ok = geo.get("status") == "success"
    ip_tz = geo.get("timezone") if geo_ok else None
    ip_offset_sec = geo.get("offset") if geo_ok else None
    ip_utc = int(ip_offset_sec) // 60 if isinstance(ip_offset_sec, int) else None
    browser_utc = -browser_offset_get if browser_offset_get is not None else None
    name_utc = zone_utc_offset_minutes(browser_tz)
    details: dict[str, Any] = {
        "browser_timezone": browser_tz,
        "browser_utc_offset_min": browser_utc,
        "browser_name_utc_offset_min": name_utc,
        "ip_timezone": ip_tz,
        "ip_utc_offset_min": ip_utc,
    }
    out: list[dict[str, Any]] = []

    if browser_tz is None and browser_utc is None:
        return [verdict("timezone", "info", "Браузер не передал таймзону", **details)]

    if browser_utc is not None and name_utc is not None and browser_utc != name_utc:
        out.append(
            verdict(
                "timezone",
                "alert",
                "Имя таймзоны не соответствует переданному смещению",
                **details,
            )
        )

    if ip_tz is None:
        # Fail-closed: недоступная геобаза — это непроверенная таймзона, а не «ок».
        # Локальный/служебный адрес — единственный случай, когда сверка бессмысленна.
        if geo.get("status") == "skip":
            out.append(
                verdict(
                    "timezone",
                    "info",
                    "Таймзона IP не сверяется: адрес служебный или локальный",
                    geo_status="skip",
                    geo_reason=geo.get("reason"),
                    **details,
                )
            )
        else:
            out.append(
                verdict(
                    "timezone",
                    "warn",
                    "Таймзона IP не проверена: геобаза недоступна",
                    geo_status=geo.get("status"),
                    geo_reason=geo.get("reason"),
                    **details,
                )
            )
        return out

    if browser_tz and browser_tz == ip_tz:
        out.append(verdict("timezone", "ok", "Таймзона браузера совпадает с таймзоной IP", **details))
        return out

    if browser_utc is None or ip_utc is None:
        out.append(
            verdict(
                "timezone",
                "warn",
                "Смещение таймзоны не сверено: не хватает данных",
                **details,
            )
        )
        return out

    delta = abs(browser_utc - ip_utc)
    if delta == 0:
        out.append(
            verdict(
                "timezone",
                "ok",
                "Смещение таймзоны совпадает с IP (имя отличается — норма для зон с одним UTC)",
                delta_min=delta,
                **details,
            )
        )
    elif delta <= 60:
        out.append(
            verdict(
                "timezone",
                "warn",
                "Таймзона браузера отличается от таймзоны IP на один час",
                delta_min=delta,
                **details,
            )
        )
    else:
        out.append(
            verdict(
                "timezone",
                "alert",
                "Таймзона браузера расходится с таймзоной IP",
                delta_min=delta,
                **details,
            )
        )
    return out


def check_os(telemetry: BrowserTelemetry, snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    ua = telemetry.user_agent
    server_ua = snapshot["headers"]["values"].get("user-agent")
    ua_os = os_from_user_agent(ua)
    platform_os = normalize_platform(telemetry.platform)
    uach_platform = telemetry.ua_data.platform if telemetry.ua_data else None
    uach_os = normalize_platform(uach_platform)
    mobile = telemetry.ua_data.mobile if telemetry.ua_data else None

    sources = {
        "user_agent": ua_os,
        "navigator.platform": platform_os,
        "userAgentData.platform": uach_os,
    }
    known = {source: os_name for source, os_name in sources.items() if os_name}
    details: dict[str, Any] = {
        "os_by_source": sources,
        "navigator_platform": telemetry.platform,
        "uach_platform": uach_platform,
        "mobile_flag": mobile,
        "telemetry_user_agent": ua,
        "server_user_agent": server_ua,
    }
    out: list[dict[str, Any]] = []

    if isinstance(server_ua, str) and server_ua != ua:
        out.append(
            verdict(
                "os",
                "alert",
                "User-Agent телеметрии не совпадает с заголовком запроса",
                **details,
            )
        )

    distinct = set(known.values())
    if len(distinct) > 1:
        out.append(verdict("os", "alert", "ОС расходится между UA и навигационными API", **details))
    elif len(distinct) == 1:
        out.append(verdict("os", "ok", "ОС согласована между UA, navigator.platform и userAgentData", **details))
    else:
        out.append(verdict("os", "info", "ОС не определяется из переданных полей", **details))

    if mobile is not None and len(distinct) == 1:
        expected_mobile = next(iter(distinct)) in {"android", "ios"}
        if mobile != expected_mobile:
            out.append(
                verdict(
                    "os",
                    "warn",
                    "Флаг mobile не соответствует определённой ОС (признак подмены UA)",
                    expected_mobile=expected_mobile,
                    **details,
                )
            )
    return out


def _primary_tag(tag: str) -> str:
    """«ru-RU» и «ru» — один язык: сравниваем базовый тег, иначе ложные ошибки."""
    return tag.strip().split(";")[0].split(",")[0].strip().lower().split("-")[0]


def check_languages(telemetry: BrowserTelemetry, snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Accept-Language заголовка против navigator.languages.

    Расхождение — прямой признак подмены: антидетект-браузер выставил язык в JS,
    но заголовок ушёл дефолтный (или наоборот), и WAF видит два разных человека.
    """
    raw_header = snapshot["headers"]["values"].get("accept-language")
    if isinstance(raw_header, list):
        raw_header = raw_header[0] if raw_header else None
    header = str(raw_header or "")
    declared = [tag for tag in (telemetry.languages or []) if tag and tag.strip()]
    if not declared and telemetry.language:
        declared = [telemetry.language]
    if not header or not declared:
        return [verdict("language", "info", "Accept-Language или navigator.languages не переданы")]
    header_tags = [part.strip() for part in header.split(",") if part.strip()]
    header_primary = _primary_tag(header_tags[0]) if header_tags else ""
    js_primary = _primary_tag(declared[0])
    details: dict[str, Any] = {
        "accept_language_header": header,
        "navigator_languages": declared,
        "navigator_language": telemetry.language,
        "header_primary": header_primary,
        "js_primary": js_primary,
    }
    if header_primary and js_primary and header_primary != js_primary:
        return [
            verdict(
                "language",
                "alert",
                f"Заголовок Accept-Language просит {header_primary}, "
                f"а navigator.languages отдаёт {js_primary}",
                **details,
            )
        ]
    return [verdict("language", "ok", "Accept-Language согласован с navigator.languages", **details)]


WEBGL_OS_MARKERS: dict[str, tuple[str, ...]] = {
    "windows": ("direct3d", "d3d11", "d3d9"),
    "linux": ("mesa", "llvmpipe", "gallium"),
    "macos": ("metal", "apple m"),
}


def check_webgl(
    extended: ExtendedTelemetry | None, telemetry: BrowserTelemetry
) -> list[dict[str, Any]]:
    """WebGL-рендерер называет видеодрайвер платформы — сверяем с заявленной ОС."""
    if extended is None or not extended.webgl_renderer:
        return [verdict("webgl", "info", "WebGL-рендерер не передан")]
    renderer = extended.webgl_renderer.lower()
    hinted = {
        os_name for os_name, markers in WEBGL_OS_MARKERS.items() if any(m in renderer for m in markers)
    }
    declared = normalize_platform(telemetry.platform) or os_from_user_agent(telemetry.user_agent)
    details: dict[str, Any] = {
        "webgl_vendor": extended.webgl_vendor,
        "webgl_renderer": extended.webgl_renderer,
        "platform_by_renderer": sorted(hinted),
        "declared_platform": declared,
    }
    if not hinted:
        return [verdict("webgl", "info", "Рендерер не выдаёт платформу (software/SwiftShader)", **details)]
    if declared and declared not in hinted:
        return [
            verdict(
                "webgl",
                "alert",
                f"WebGL-рендерер выдаёт {', '.join(sorted(hinted))}, а UA и API заявляют {declared}",
                **details,
            )
        ]
    return [verdict("webgl", "ok", "WebGL-рендерер согласован с заявленной ОС", **details)]


def check_webrtc(telemetry: BrowserTelemetry, snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    ips = telemetry.validated_ips()
    observed = snapshot["ip"]["observed"]
    buckets: dict[str, list[str]] = {}
    for raw in ips:
        kind, _ = classify_ip(raw)
        buckets.setdefault(kind, []).append(raw.strip())

    public = buckets.get("public", [])
    private = buckets.get("private", []) + buckets.get("linklocal", []) + buckets.get("reserved", [])
    mdns = buckets.get("mdns", [])
    observed_public = classify_ip(observed)[0] == "public" if observed else False
    details: dict[str, Any] = {
        "observed_http_ip": observed,
        "webrtc_all": ips,
        "webrtc_public": public,
        "webrtc_private": private,
        "webrtc_mdns": mdns,
    }
    out: list[dict[str, Any]] = []

    if not ips:
        out.append(
            verdict(
                "webrtc",
                "info",
                "WebRTC не передал ICE-кандидатов — сверка IP неполная",
                **details,
            )
        )
    elif not public:
        out.append(verdict("webrtc", "ok", "WebRTC не раскрыл публичный IP", **details))
    elif not observed_public:
        out.append(
            verdict(
                "webrtc",
                "info",
                "HTTP-IP локальный (прямой доступ), сверка WebRTC отложена до прохода через туннель",
                **details,
            )
        )
    elif observed in public:
        out.append(verdict("webrtc", "ok", "WebRTC-IP совпадает с HTTP-IP", **details))
    else:
        out.append(
            verdict(
                "webrtc",
                "alert",
                "WebRTC-IP не совпадает с HTTP-IP — трафик идёт мимо туннеля",
                **details,
            )
        )

    if private:
        out.append(
            verdict(
                "webrtc",
                "warn",
                "WebRTC раскрыл локальные адреса интерфейсов",
                **details,
            )
        )
    return out


def check_proxy_chain(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    signs = snapshot["proxy_signs"]
    strong = signs["strong_proxy_markers"]
    forwarding = signs["forwarding_chain"]
    details = {
        "strong_proxy_markers": strong,
        "forwarding_chain": forwarding,
        "tunnel_markers": signs["tunnel_markers"],
        "tls_terminated_at_edge": signs["tunnel_terminated_tls"],
    }
    out: list[dict[str, Any]] = []
    if strong:
        out.append(verdict("proxy", "warn", "На пути есть незамаскированный прокси-хоп", **details))
    elif forwarding:
        out.append(
            verdict(
                "proxy",
                "warn",
                "В запросе есть цепочка X-Forwarded-* (прокси или балансировщик не скрыт)",
                **details,
            )
        )
    elif signs["tunnel_markers"]:
        out.append(verdict("proxy", "ok", "Прокси-признаков нет, виден только туннель Cloudflare", **details))
    else:
        out.append(
            verdict(
                "proxy",
                "info",
                "Запрос пришёл напрямую (без туннеля Cloudflare) — вероятен локальный доступ",
                **details,
            )
        )
    return out


def check_noise(extended: ExtendedTelemetry | None) -> list[dict[str, Any]]:
    if extended is None:
        return [
            verdict(
                "noise",
                "info",
                "Расширенные отпечатки не переданы — детерминированность не проверена",
            )
        ]
    details = {
        "canvas_hash_first": extended.canvas_hash_first,
        "canvas_hash_second": extended.canvas_hash_second,
        "canvas_noise": extended.canvas_noise,
        "audio_hash_first": extended.audio_hash_first,
        "audio_hash_second": extended.audio_hash_second,
        "audio_noise": extended.audio_noise,
    }
    out: list[dict[str, Any]] = []
    if extended.canvas_noise:
        out.append(
            verdict(
                "noise",
                "alert",
                "Canvas-отпечаток нестабилен: повторный рендеринг дал другой хэш (случайный шум)",
                **details,
            )
        )
    elif extended.canvas_hash_first is None:
        out.append(verdict("noise", "info", "Canvas-отпечаток не измерен", **details))
    else:
        out.append(verdict("noise", "ok", "Canvas-отпечаток детерминирован (два замера совпали)", **details))

    if extended.audio_noise:
        out.append(
            verdict(
                "noise",
                "alert",
                "AudioContext-отпечаток нестабилен: повторный рендеринг дал другой хэш (случайный шум)",
                **details,
            )
        )
    elif extended.audio_hash_first is None:
        out.append(verdict("noise", "info", "AudioContext-отпечаток не измерен", **details))
    else:
        out.append(verdict("noise", "ok", "AudioContext-отпечаток детерминирован (два замера совпали)", **details))
    return out


FONT_MARKERS: dict[str, tuple[str, ...]] = {
    "windows": ("Segoe UI", "Calibri", "Cambria", "Consolas", "Comic Sans MS", "Candara"),
    "macos": ("Helvetica Neue", "Menlo", "Geneva", "Lucida Grande", "Monaco", "San Francisco"),
    "linux": ("Ubuntu", "Cantarell", "DejaVu Sans", "Liberation Sans", "FreeSerif", "Noto Sans CJK SC"),
    "android": ("Roboto", "Noto Sans"),
}


def platform_from_fonts(fonts: list[str]) -> tuple[str | None, int, int]:
    present = {name.lower() for name in fonts}
    scores: dict[str, int] = {}
    for platform, markers in FONT_MARKERS.items():
        scores[platform] = sum(1 for marker in markers if marker.lower() in present)
    best = max(scores, key=lambda name: scores[name])
    if scores[best] == 0:
        return None, 0, 0
    return best, scores[best], sum(scores.values())


def check_fonts(extended: ExtendedTelemetry | None, os_verdicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if extended is None or not extended.fonts_detected:
        return [verdict("fonts", "info", "Список системных шрифтов не передан")]
    fonts_os, markers_hit, _ = platform_from_fonts(extended.fonts_detected)
    declared: set[str] = set()
    for item in os_verdicts:
        by_source = item["details"].get("os_by_source", {})
        declared.update(value for value in by_source.values() if value)
    details: dict[str, Any] = {
        "fonts_count": len(extended.fonts_detected),
        "fonts_marker_hits": markers_hit,
        "platform_by_fonts": fonts_os,
        "platform_by_ua": sorted(declared),
        "fonts_detected": extended.fonts_detected,
    }
    if fonts_os is None:
        return [verdict("fonts", "info", "Шрифты не дали подсказки о платформе", **details)]
    if declared and fonts_os not in declared:
        return [
            verdict(
                "fonts",
                "alert",
                f"Набор системных шрифтов характерен для {fonts_os}, но UA и API заявляют "
                f"{', '.join(sorted(declared))}",
                **details,
            )
        ]
    return [verdict("fonts", "ok", "Набор системных шрифтов согласован с заявленной ОС", **details)]


def check_devices(extended: ExtendedTelemetry | None, telemetry: BrowserTelemetry) -> list[dict[str, Any]]:
    if extended is None:
        return [verdict("devices", "info", "Данные устройств не переданы")]
    details: dict[str, Any] = {
        "media_devices": extended.media_devices,
        "media_device_labels_exposed": extended.media_device_labels_exposed,
        "voices_count": len(extended.speech_voices),
        "voice_locales": extended.voice_locales,
        "browser_language": telemetry.language,
        "hardware_concurrency": extended.hardware_concurrency,
        "device_memory_gb": extended.device_memory_gb,
    }
    out: list[dict[str, Any]] = []

    if extended.media_device_labels_exposed:
        out.append(
            verdict(
                "devices",
                "warn",
                "Имена медиаустройств видны без разрешения — браузер настроен нестандартно",
                **details,
            )
        )
    else:
        out.append(verdict("devices", "ok", "Медиаустройства опрошены, имена скрыты (норма)", **details))

    lang = (telemetry.language or "").split("-")[0].lower()
    if extended.voice_locales:
        if any(loc.lower().startswith(lang) for loc in extended.voice_locales if lang):
            out.append(
                verdict(
                    "devices",
                    "ok",
                    "Среди голосов синтеза речи есть голос для языка интерфейса",
                    **details,
                )
            )
        else:
            out.append(
                verdict(
                    "devices",
                    "warn",
                    "Синтезатор речи не знает языка интерфейса браузера",
                    **details,
                )
            )
    else:
        out.append(verdict("devices", "info", "Список голосов SpeechSynthesis пуст", **details))
    return out


def check_screen(telemetry: BrowserTelemetry, extended: ExtendedTelemetry | None) -> list[dict[str, Any]]:
    """Целостность разрешения: дробные пиксели и ядра выдают эмуляцию."""
    out: list[dict[str, Any]] = []
    screen_info = telemetry.screen
    if not screen_info or not screen_info.width or not screen_info.height:
        return out

    width, height = float(screen_info.width), float(screen_info.height)
    details = {"screen": screen_info.model_dump()}
    if extended and extended.hardware_concurrency is not None:
        details["hardware_concurrency"] = extended.hardware_concurrency

    whole = width.is_integer() and height.is_integer()
    if not whole or screen_info.uniform is False:
        out.append(
            verdict(
                "screen",
                "alert",
                f"Разрешение не целое: {width:g}x{height:g} — след CDP-эмуляции viewport",
                **details,
            )
        )
    else:
        out.append(verdict("screen", "ok", f"Разрешение целое: {screen_info.width:g}x{screen_info.height:g}", **details))

    if screen_info.avail_width and screen_info.avail_width > width:
        out.append(verdict("screen", "alert", "availWidth больше width — окно шире экрана", **details))
    if screen_info.avail_height and screen_info.avail_height > height:
        out.append(verdict("screen", "alert", "availHeight больше height — окно выше экрана", **details))
    if screen_info.outer_height and screen_info.avail_height and screen_info.outer_height > screen_info.avail_height:
        out.append(
            verdict(
                "screen",
                "warn",
                f"outerHeight ({screen_info.outer_height:g}) больше availHeight ({screen_info.avail_height:g}) — окно перекрывает панель задач",
                **details,
            )
        )
    if screen_info.outer_width and abs(screen_info.outer_width - width) > 400:
        out.append(
            verdict(
                "screen",
                "warn",
                f"Внешняя ширина окна {screen_info.outer_width:g} расходится с экраном {width:g}",
                **details,
            )
        )

    cores = extended.hardware_concurrency if extended else None
    if cores is not None:
        if cores < 4:
            out.append(verdict("screen", "warn", f"hardwareConcurrency={cores} — для десктопа нетипично", **details))
        elif cores % 2:
            out.append(verdict("screen", "info", f"hardwareConcurrency={cores} — нечётное число ядер", **details))
    return out


def check_automation(extended: ExtendedTelemetry | None) -> list[dict[str, Any]]:
    if extended is None:
        return [verdict("automation", "info", "Маркеры автоматизации не переданы")]
    markers = list(extended.automation_markers or [])
    if extended.webdriver:
        if "navigator.webdriver=true" not in markers:
            markers.insert(0, "navigator.webdriver=true")
    if markers:
        return [
            verdict(
                "automation",
                "alert",
                f"Обнаружены следы автоматизации: {', '.join(markers[:4])}",
                markers=markers,
                webdriver=extended.webdriver,
            )
        ]
    return [verdict("automation", "ok", "Следов webdriver / Playwright / Marionette нет", markers=[])]


def check_worker_consistency(extended: ExtendedTelemetry | None, telemetry: BrowserTelemetry) -> list[dict[str, Any]]:
    if extended is None:
        return [verdict("worker", "info", "Web Worker не проверялся")]
    mismatches = list(extended.worker_mismatches or [])
    details = {
        "worker_mismatches": mismatches,
        "worker_timezone": extended.worker_timezone,
        "worker_language": extended.worker_language,
        "window_timezone": telemetry.timezone,
        "window_language": telemetry.language,
    }
    if mismatches:
        return [
            verdict(
                "worker",
                "alert",
                f"Web Worker расходится с окном: {', '.join(mismatches)}",
                **details,
            )
        ]
    if extended.worker_timezone or extended.worker_language:
        return [verdict("worker", "ok", "Web Worker полностью согласован с основным окном", **details)]
    return [verdict("worker", "info", "Web Worker недоступен или не ответил", **details)]


def check_native_lies(extended: ExtendedTelemetry | None) -> list[dict[str, Any]]:
    if extended is None:
        return [verdict("lies", "info", "Проверка нативности функций не выполнена")]
    lies = list(extended.native_lies or [])
    if lies:
        return [
            verdict(
                "lies",
                "alert",
                f"Обнаружены JS-подмены (не [native code]): {', '.join(lies[:5])}",
                native_lies=lies,
            )
        ]
    if extended.beacon_api_present is False:
        return [
            verdict(
                "lies",
                "warn",
                "navigator.sendBeacon отключён — DataDome/Akamai помечают это как аномалию",
                native_lies=[],
                beacon_api_present=False,
            )
        ]
    if extended.webrtc_api_present is False:
        return [
            verdict(
                "lies",
                "warn",
                "RTCPeerConnection вырезан (режим --paranoid) — часть антифродов снижает доверие",
                native_lies=[],
                webrtc_api_present=False,
            )
        ]
    return [
        verdict(
            "lies",
            "ok",
            "Функции нативные ([native code]), WebRTC и Beacon API живые",
            native_lies=[],
            webrtc_api_present=extended.webrtc_api_present,
            beacon_api_present=extended.beacon_api_present,
        )
    ]


def check_intl_geo(
    extended: ExtendedTelemetry | None,
    telemetry: BrowserTelemetry,
    geo: dict[str, Any],
) -> list[dict[str, Any]]:
    """Сверяет Intl-локаль (формат чисел/дат) с navigator.language и страной выходного IP."""
    if extended is None or not extended.intl_locale:
        return [verdict("intl_geo", "info", "Intl-локаль не передана")]
    intl_loc = extended.intl_locale
    nav_loc = telemetry.language or ""
    details = {
        "intl_locale": intl_loc,
        "intl_number_sample": extended.intl_number_sample,
        "intl_date_sample": extended.intl_date_sample,
        "navigator_language": nav_loc,
        "ip_country": geo.get("countryCode"),
        "permissions_geo": extended.permissions_geo,
    }
    if nav_loc and _primary_tag(intl_loc) != _primary_tag(nav_loc):
        return [
            verdict(
                "intl_geo",
                "alert",
                f"Intl.DateTimeFormat ({intl_loc}) расходится с navigator.language ({nav_loc})",
                **details,
            )
        ]
    geo_status = geo.get("status")
    if geo_status == "skip":
        return [
            verdict(
                "intl_geo",
                "info",
                "Локаль и страна IP не сверяются: адрес служебный или локальный",
                **details,
            )
        ]
    if geo_status not in {"success", "partial"}:
        # Fail-closed: без страны IP локаль остаётся непроверенной наполовину.
        return [
            verdict(
                "intl_geo",
                "warn",
                "Страна выходного IP не сверена: геобаза недоступна",
                geo_status=geo_status,
                geo_reason=geo.get("reason"),
                **details,
            )
        ]
    return [
        verdict(
            "intl_geo",
            "ok",
            f"Intl={intl_loc} ({extended.intl_number_sample or '—'} · {extended.intl_date_sample or '—'})",
            **details,
        )
    ]


def compute_antifraud_score(verdicts: list[dict[str, Any]]) -> int:
    """Сводный Antifraud Trust Score (0..100%) на основе всех браузерных и серверных проверок."""
    score = 100
    for item in verdicts:
        sev = item.get("severity")
        if sev == "alert":
            score -= 18
        elif sev == "warn":
            score -= 7
    return max(0, min(100, score))


def summarize(verdicts: list[dict[str, Any]]) -> dict[str, int]:
    summary = {"ok": 0, "info": 0, "warn": 0, "alert": 0}
    for item in verdicts:
        summary[item["severity"]] += 1
    return summary


# --------------------------------------------------------------------------- #
# Приложение
# --------------------------------------------------------------------------- #
@asynccontextmanager
async def lifespan(app: FastAPI):
    tunnel = TunnelManager(LAB_PORT)
    app.state.tunnel = tunnel
    banner = [
        "",
        "=" * 78,
        "MirrorWAF — сервер-анализатор стенда (Этап 1)",
        f"Локально:            http://{LAB_HOST}:{LAB_PORT}/",
        f"Снимок запроса:      http://{LAB_HOST}:{LAB_PORT}/api/inspect",
        f"Телеметрия браузера: POST http://{LAB_HOST}:{LAB_PORT}/api/telemetry",
    ]
    if TUNNEL_ENABLED:
        threading.Thread(target=tunnel.start, name="cloudflared", daemon=True).start()
        ready = await asyncio.to_thread(tunnel.wait_ready, TUNNEL_START_TIMEOUT)
        if tunnel.url:
            banner.append(f"Внешний HTTPS:       {tunnel.url}/   <-- открыть этот адрес в AdsPower")
        else:
            reason = tunnel.error or ("таймаут ожидания адреса туннеля" if not ready else "адрес не получен")
            banner.append(f"Внешний HTTPS:       не поднялся ({reason})")
            banner.append(f"                     доступен только локальный режим: http://{LAB_HOST}:{LAB_PORT}/")
    else:
        banner.append("Внешний HTTPS:       отключён переменной LAB_TUNNEL=off")
    banner.append("=" * 78)
    banner.append("")
    log_line("\n".join(banner))

    yield

    tunnel.stop()


app = FastAPI(
    title="MirrorWAF",
    description="Локальный стенд аудита утечек метаданных: сервер-анализатор MirrorWAF.",
    version="1.2.0",
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    details = [
        {"loc": list(error.get("loc", [])), "msg": error.get("msg", ""), "type": error.get("type", "")}
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "validation_error",
                "message": "Тело запроса не соответствует контракту /api/telemetry",
                "details": details,
            }
        },
    )


@app.exception_handler(Exception)
async def unhandled_error_handler(_: Request, exc: Exception) -> JSONResponse:
    log_event("unhandled_exception", error=type(exc).__name__, message=str(exc)[:500])
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "internal_error", "message": "Внутренняя ошибка анализатора", "details": {}}},
    )


class SlidingWindowLimiter:
    """Скользящее окно запросов по ключу клиента (без внешних зависимостей)."""

    def __init__(self, limit: int, window: float) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, float]:
        """(пропущено, через сколько секунд повторить)."""
        if self.limit <= 0:
            return True, 0.0
        moment = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and moment - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False, max(0.0, self.window - (moment - hits[0]))
            hits.append(moment)
            if len(self._hits) > 4096:
                for stale in [k for k, v in self._hits.items() if not v or moment - v[-1] >= self.window]:
                    self._hits.pop(stale, None)
            return True, 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


TELEMETRY_LIMITER = SlidingWindowLimiter(TELEMETRY_RATE_LIMIT, float(TELEMETRY_RATE_WINDOW))


@app.middleware("http")
async def request_logger(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
    started = time.perf_counter()
    # Токен проверяем до разбора тела: иначе FastAPI сначала отдаёт 422 на
    # чужой payload и только потом доходит до проверки. Через туннель закрыты
    # все /api/*, включая чтение среза, inspect и self-fix.
    if not api_request_allowed(request):
        log_event(
            "api_rejected",
            reason="token",
            method=request.method,
            path=request.url.path,
            client=_log_client(request),
            ip_source=resolve_client_ip(request).get("source"),
        )
        return JSONResponse(
            status_code=403,
            content={"error": {"code": "bad_token", "message": "неверный токен стенда", "details": {}}},
            headers={"x-request-id": request_id, "Cache-Control": "no-store"},
        )
    if request.method == "POST" and request.url.path == "/api/telemetry":
        client_key = str(resolve_client_ip(request).get("observed") or "unknown")
        allowed, retry_after = TELEMETRY_LIMITER.allow(client_key)
        if not allowed:
            log_event("api_rejected", reason="rate_limit", path=request.url.path, client=_log_client(request))
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "code": "rate_limited",
                        "message": "слишком много телеметрии за короткое время",
                        "details": {"retry_after": round(retry_after, 1)},
                    }
                },
                headers={
                    "x-request-id": request_id,
                    "Cache-Control": "no-store",
                    "Retry-After": str(int(retry_after) + 1),
                },
            )
    response = await call_next(request)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    response.headers["x-request-id"] = request_id
    log_event(
        "http_request",
        request_id=request_id,
        method=request.method,
        path=request.url.path,
        status=response.status_code,
        duration_ms=elapsed_ms,
        client=_log_client(request),
    )
    return response


SECURITY_CSP = (
    "default-src 'none'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Заголовки безопасности для страницы-зонда и API стенда."""
    response = await call_next(request)
    headers = response.headers
    headers.setdefault("Content-Security-Policy", SECURITY_CSP)
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "no-referrer")
    headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    cf_visitor = request.headers.get("cf-visitor", "").replace(" ", "")
    if request.url.scheme == "https" or forwarded_proto == "https" or '"scheme":"https"' in cf_visitor:
        headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if request.url.path.startswith("/api/"):
        headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/static/art.txt", summary="Логотип стенда (текст)")
async def art_txt() -> FileResponse:
    return FileResponse(STATIC_DIR / "art.txt", media_type="text/plain")


@app.get("/static/fp.js", response_class=FileResponse, summary="Сбор отпечатка браузера (JS)")
async def fp_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "fp.js", media_type="application/javascript")


@app.get("/healthz", summary="Проверка живости стенда")
async def healthz(request: Request) -> dict[str, Any]:
    tunnel: TunnelManager = request.app.state.tunnel
    payload: dict[str, Any] = {
        "status": "ok",
        "auth_required": bool(STAND_TOKEN),
        "tunnel": {
            "enabled": TUNNEL_ENABLED,
            "url": tunnel.url,
            "error": tunnel.error,
        },
    }
    # Префикс токена видит только прямой loopback-вызов оркестратора: по нему он
    # отличает свой стенд от чужого. Через туннель и с внешних адресов — никогда.
    if STAND_TOKEN and is_direct_local(request):
        payload["stand"] = STAND_TOKEN[:6]
    return payload


@app.get("/api/self-fix", summary="Журнал автоисправлений оркестратора")
async def self_fix_log() -> dict[str, Any]:
    """Журнал автоисправлений оркестратора из .runtime/self_fix.json."""
    try:
        items = json.loads(SELF_FIX_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        items = []
    return {"items": items if isinstance(items, list) else [], "path": str(SELF_FIX_FILE.name)}


@app.get("/api/inspect", summary="Снимок запроса: IP, заголовки, гео и признаки прокси")
async def inspect(request: Request) -> dict[str, Any]:
    snapshot = await build_snapshot(request)
    log_event(
        "inspect",
        request_id=snapshot["request_id"],
        observed_ip=snapshot["ip"]["observed"],
        ip_source=snapshot["ip"]["source"],
        header_count=snapshot["headers"]["count"],
        order_fingerprint=snapshot["headers"]["order_fingerprint"],
    )
    return snapshot


@app.get("/api/telemetry/latest", summary="Последний срез телеметрии")
async def telemetry_latest(since: int = 0) -> dict[str, Any]:
    """Последний срез телеметрии для оркестратора (режим «Зеркало»).

    ``since`` — значение ``seq`` до прогона: оркестратор ждёт, пока придёт
    строго новый срез, а не ответ от прошлого запуска.
    """
    with LAST_TELEMETRY_LOCK:
        seq = LAST_TELEMETRY["seq"]
        data = LAST_TELEMETRY["data"]
    return {"seq": seq, "ready": data is not None and seq > since, "data": data}


@app.post("/api/telemetry", summary="Телеметрия браузера → вердикты и оценка")
async def telemetry(request: Request, payload: BrowserTelemetry) -> dict[str, Any]:
    snapshot = await build_snapshot(request)
    geo = snapshot["geo"]
    verdicts: list[dict[str, Any]] = []
    verdicts += check_timezone(payload, geo)
    verdicts += check_os(payload, snapshot)
    verdicts += check_languages(payload, snapshot)
    verdicts += check_webgl(payload.extended, payload)
    verdicts += check_webrtc(payload, snapshot)
    verdicts += check_proxy_chain(snapshot)
    verdicts += check_noise(payload.extended)
    verdicts += check_fonts(payload.extended, verdicts)
    verdicts += check_devices(payload.extended, payload)
    verdicts += check_screen(payload, payload.extended)
    verdicts += check_automation(payload.extended)
    verdicts += check_worker_consistency(payload.extended, payload)
    verdicts += check_native_lies(payload.extended)
    verdicts += check_intl_geo(payload.extended, payload, geo)
    verdicts = attach_fix_hints(verdicts)

    summary = summarize(verdicts)
    antifraud_score = compute_antifraud_score(verdicts)
    session_id = uuid.uuid4().hex[:16]
    log_event(
        "telemetry_verdict",
        session_id=session_id,
        request_id=snapshot["request_id"],
        observed_ip=snapshot["ip"]["observed"],
        summary=summary,
        antifraud_score=antifraud_score,
        checks={item["check"]: item["severity"] for item in verdicts},
    )
    result = {
        "session_id": session_id,
        "request_id": snapshot["request_id"],
        "received_at": snapshot["received_at"],
        "observed_ip": snapshot["ip"]["observed"],
        "geo": geo,
        "verdicts": verdicts,
        "summary": summary,
        "antifraud_score": antifraud_score,
        "browser": payload.model_dump(),
        "server": snapshot,
    }
    with LAST_TELEMETRY_LOCK:
        LAST_TELEMETRY["seq"] += 1
        LAST_TELEMETRY["data"] = result
    return result


#: В .exe static/ распакован в sys._MEIPASS, а .runtime/ живёт рядом с .exe.
STATIC_DIR = _BUNDLE / "static"
SELF_FIX_FILE = _APP / ".runtime" / "self_fix.json"

#: Последний срез телеметрии — его забирает оркестратор в режиме «Зеркало».
LAST_TELEMETRY: dict[str, Any] = {"seq": 0, "data": None}
LAST_TELEMETRY_LOCK = threading.Lock()


@app.get("/", summary="Страница-зонд с одноразовым page-token")
async def index(request: Request) -> HTMLResponse:
    """Отдаёт страницу-зонд с одноразовым токеном страницы.

    Стенд живёт за публичным trycloudflare, поэтому в HTML кладётся не сам
    STAND_TOKEN, а HMAC-производная, привязанная к IP клиента и окну времени:
    её хватает на POST /api/telemetry и нельзя использовать для чтения среза,
    /api/inspect или /api/self-fix.
    """
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    if STAND_TOKEN:
        html = html.replace(TOKEN_PLACEHOLDER, issue_page_token(request))
    return HTMLResponse(
        html,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


if __name__ == "__main__":
    uvicorn.run(app, host=LAB_HOST, port=LAB_PORT, log_level="info")
