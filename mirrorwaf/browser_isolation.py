"""Усиленная система полной изоляции антидетект-браузера (Camoufox) для MirrorWAF.

Два сбалансированных режима работы:
1. Стандартный **Isolated Sandbox (`paranoid=False`)**:
   - наследует 100% Geo-Resident антифрод-чистоту (живой WebRTC с C++ спуфингом на ``exit_ip``,
     живой ``sendBeacon``/``gamepad``/``geolocation``, OS-согласованный WebGL из БД Camoufox,
     реалистичная геометрия панели задач, реалистичная цепочка ``Accept-Language``);
   - добавляет Pre-flight SOCKS5 Kill-Switch, запрет DoH/DNS-утечек, очистку ``os.environ``,
     изолированные ``TEMP``/``downloads``, Win32 Job Object (``KILL_ON_JOB_CLOSE`` с реальной
     привязкой дерева процессов Firefox) и крипто-затирание SQLite-БД в ephemeral-режиме.
2. Параноидальный режим (**``paranoid=True`` / ``--paranoid``**):
   - поверх этого полностью вырезает ``RTCPeerConnection``, ``sendBeacon``, ``gamepad``, ``geo``,
     когда приватность важнее прохождения жёстких поведенческих антифродов.
"""

from __future__ import annotations

import contextlib
import ctypes
import fnmatch
import hashlib
import os
import re
import shutil
import socket
import sys
import time
import unicodedata
import uuid
from pathlib import Path
from typing import Any

from .geo_persona import (
    persona_for_country,
    persona_for_locale,
    resolve_geo_coords,
    select_hardware_preset,
)
from .models import (
    IsolationAuditReport,
    IsolationCheckItem,
    IsolationMode,
    IsolationPolicy,
)

#: Переменные окружения хоста, которые могут перехватить прокси или выдать пути/телеметрию.
STRIPPED_ENV_VARS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "MOZ_CRASHREPORTER",
    "MOZ_CRASHREPORTER_URL",
    "SSLKEYLOGFILE",
)

#: Переменные окружения с реальными путями пользователя: браузер не должен видеть домашний каталог хоста.
HOST_PATH_ENV_VARS: tuple[str, ...] = (
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "HOME",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
)

#: Чувствительные файлы профиля Firefox/Camoufox для затирания в ephemeral-режиме.
SENSITIVE_PROFILE_FILES: tuple[str, ...] = (
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "cookies.sqlite-shm",
    "places.sqlite",
    "places.sqlite-wal",
    "places.sqlite-shm",
    "webappsstore.sqlite",
    "formhistory.sqlite",
    "logins.json",
    "key4.db",
    "cert9.db",
    "cert8.db",
    "permissions.sqlite",
    "content-prefs.sqlite",
    "favicons.sqlite",
    "downloads.sqlite",
    "protections.sqlite",
    "sessionstore.jsonlz4",
    "sessionstore.baklz4",
    "recovery.jsonlz4",
    "recovery.baklz4",
    "storage.sqlite",
    "prefs.js",
    "addons.json",
    "extension-preferences.json",
    "times.json",
    "handlers.json",
)

#: Каталоги, содержимое которых затирается полностью (вкладки, localStorage/IndexedDB, кэш, сессии).
SENSITIVE_PROFILE_DIRS: tuple[str, ...] = (
    "sessionstore-backups",
    "storage",
    "cache2",
    "startupCache",
    "thumbnails",
    "crashes",
    "minidumps",
    "datareporting",
    "saved-telemetry-pings",
)

#: Дополнительные шаблоны: журналы/WAL всех SQLite-баз и резервные копии сессий.
SENSITIVE_PROFILE_GLOBS: tuple[str, ...] = (
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.sqlite-journal",
    "sessionstore-backups/*",
)


class TunnelKillSwitchError(RuntimeError):
    """Выбрасывается, если SOCKS5-туннель Xray недоступен — запуск браузера заблокирован."""


def verify_socks5_tunnel(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    """Проверяет, что локальный Xray SOCKS5 отвечает корректным хэндшейком (RFC 1928)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            reply = sock.recv(2)
            if len(reply) != 2 or reply[0] != 0x05:
                return False, f"Некорректный ответ SOCKS5: {reply!r}"
            if reply[1] == 0xFF:
                return False, "SOCKS5 отклонил метод авторизации NO_AUTH"
            return True, f"SOCKS5 {host}:{port} активен"
    except OSError as exc:
        return False, f"SOCKS5 {host}:{port} недоступен: {exc}"


def build_hardened_firefox_prefs(
    policy: IsolationPolicy,
    *,
    download_dir: Path | None = None,
    accept_languages: str | None = None,
) -> dict[str, Any]:
    """Собирает ``firefox_user_prefs``: сетевая изоляция без палевных антифрод-артефактов."""
    prefs: dict[str, Any] = {
        # --- Сетевой и DNS-контур (не видны из JS, полностью убирают DNS/UDP утечки) ---
        "network.proxy.socks_remote_dns": True,
        "network.proxy.socks_version": 5,
        "network.dns.disablePrefetch": True,
        "network.dns.disablePrefetchFromHTTPS": True,
        "network.prefetch-next": False,
        "network.predictor.enabled": False,
        "network.http.speculative-parallel-limit": 0,
        # Отключаем DoNotTrack (у >90% живых пользователей он выключен)
        "privacy.donottrackheader.enabled": False,
    }

    if policy.strip_proxy_bypass_list:
        prefs["network.proxy.no_proxies_on"] = ""

    if policy.disable_doh_bypass:
        # 5 = DoH полностью выключен (иначе Firefox может обходить SOCKS5 DNS)
        prefs["network.trr.mode"] = 5

    # WebRTC: по умолчанию (paranoid=False и block_webrtc=False) оставляем API живым,
    # но запрещаем утечку LAN/host кандидатов — Camoufox C++ подставляет exit_ip!
    if policy.paranoid or policy.block_webrtc:
        prefs.update(
            {
                "media.peerconnection.enabled": False,
                "media.peerconnection.ice.default_address_only": True,
                "media.peerconnection.ice.no_host": True,
                "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
            }
        )
    else:
        prefs.update(
            {
                "media.peerconnection.enabled": True,
                "media.peerconnection.ice.default_address_only": True,
                "media.peerconnection.ice.no_host": True,
                "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
            }
        )

    if policy.disable_telemetry:
        # Фоновая телеметрия Mozilla (не детектится JS-антифродами на сайтах!)
        prefs.update(
            {
                "toolkit.telemetry.enabled": False,
                "toolkit.telemetry.unified": False,
                "toolkit.telemetry.archive.enabled": False,
                "datareporting.healthreport.uploadEnabled": False,
                "datareporting.policy.dataSubmissionEnabled": False,
                "app.shield.optoutstudies.enabled": False,
                "network.captive-portal-service.enabled": False,
                "network.connectivity-service.enabled": False,
                "browser.safebrowsing.malware.enabled": False,
                "browser.safebrowsing.phishing.enabled": False,
                "browser.safebrowsing.downloads.remote.enabled": False,
            }
        )
        if policy.paranoid:
            # Эти флаги видны антифродам (DataDome/Akamai/CreepJS) — включаем ТОЛЬКО в --paranoid!
            prefs.update(
                {
                    "beacon.enabled": False,
                    "dom.battery.enabled": False,
                    "dom.gamepad.enabled": False,
                    "geo.enabled": False,
                    "browser.send_pings": False,
                }
            )
        else:
            # В антифрод-режиме стандартные веб-API живые как в стоковом Firefox
            prefs.update(
                {
                    "beacon.enabled": True,
                    "dom.gamepad.enabled": True,
                    "geo.enabled": True,
                }
            )

    if policy.enable_total_cookie_protection:
        # cookieBehavior=5 (dFPI / Total Cookie Protection) включён по умолчанию в стоковом Firefox!
        prefs.update(
            {
                "network.cookie.cookieBehavior": 5,
                "privacy.partition.network_state": True,
            }
        )
        if policy.paranoid:
            prefs["privacy.query_stripping.enabled"] = True

    if accept_languages or policy.locale:
        prefs["intl.accept_languages"] = accept_languages or policy.locale
        prefs["intl.locale.requested"] = policy.locale

    # При включённой изоляции окружения всегда направляем загрузки в песочницу: без этого
    # Firefox резолвит «Downloads» через API ОС и пишет файлы в реальный профиль пользователя.
    if download_dir is not None and (policy.lock_download_dir or policy.sanitize_environment):
        prefs.update(
            {
                "browser.download.folderList": 2,
                "browser.download.dir": str(download_dir),
                "browser.download.useDownloadDir": True,
                "browser.download.always_ask_before_handling_new_types": True,
            }
        )

    return prefs


def _sandbox_home(temp_dir: Path | None) -> Path:
    """Возвращает подставной домашний каталог, не содержащий имени реального пользователя."""
    if temp_dir is not None:
        return Path(temp_dir) / "home"
    # Без temp_dir используем системный не-пользовательский каталог, чтобы не светить профиль хоста.
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot") or "C:/Windows"
        return Path(system_root) / "Temp" / "mirrorwaf-sandbox-home"
    return Path("/tmp/mirrorwaf-sandbox-home")


def _path_within(entry: str, roots: tuple[str, ...]) -> bool:
    """Проверяет, указывает ли элемент PATH внутрь одного из реальных пользовательских каталогов."""
    cleaned = os.path.normcase(os.path.abspath(entry.strip().strip('"')))
    if not cleaned:
        return False
    for root in roots:
        normalized_root = os.path.normcase(os.path.abspath(root))
        if cleaned == normalized_root or cleaned.startswith(normalized_root + os.sep):
            return True
    return False


def _sanitize_path_value(value: str, real_roots: tuple[str, ...]) -> str:
    """Убирает из PATH каталоги, ведущие в реальный профиль пользователя (остаются системные пути)."""
    parts = [
        entry
        for entry in value.split(os.pathsep)
        if entry and not _path_within(entry, real_roots)
    ]
    return os.pathsep.join(parts)


def build_sanitized_env(
    policy: IsolationPolicy,
    *,
    temp_dir: Path | None = None,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Возвращает очищенное окружение для дочернего процесса браузера.

    Помимо прокси-переменных нейтрализуются реальные пути профиля хоста (``USERPROFILE``,
    ``HOMEDRIVE``/``HOMEPATH``, ``APPDATA``, ``LOCALAPPDATA``, ``HOME``, ``PATH``), чтобы диалоги
    браузера не открывались в папках пользователя. ``MOZ_DISABLE_CONTENT_SANDBOX`` не выставляется:
    сам факт наличия этой переменной отключает контент-песочницу.
    """
    env = dict(os.environ if base_env is None else base_env)
    if not policy.sanitize_environment:
        return env

    real_roots_list: list[str] = []
    for key in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"):
        value = env.get(key)
        if value:
            real_roots_list.append(value)
    home_drive = env.get("HOMEDRIVE", "")
    home_path = env.get("HOMEPATH", "")
    if home_drive and home_path:
        real_roots_list.append(f"{home_drive}{home_path}")
    real_roots = tuple(real_roots_list)

    for key in STRIPPED_ENV_VARS:
        env.pop(key, None)
    for key in ("MOZ_DISABLE_CONTENT_SANDBOX", "moz_disable_content_sandbox"):
        env.pop(key, None)

    env["MOZ_CRASHREPORTER_DISABLE"] = "1"

    sandbox_home = _sandbox_home(temp_dir)
    if not sandbox_home.is_absolute():
        sandbox_home = sandbox_home.absolute()
    sandbox_home_str = str(sandbox_home)
    env["USERPROFILE"] = sandbox_home_str
    env["HOME"] = sandbox_home_str
    env["APPDATA"] = str(sandbox_home / "AppData" / "Roaming")
    env["LOCALAPPDATA"] = str(sandbox_home / "AppData" / "Local")
    env["XDG_CONFIG_HOME"] = str(sandbox_home / ".config")
    env["XDG_CACHE_HOME"] = str(sandbox_home / ".cache")
    env["XDG_DATA_HOME"] = str(sandbox_home / ".local" / "share")
    if os.name == "nt":
        drive = sandbox_home.drive or Path.home().drive or "C:"
        env["HOMEDRIVE"] = drive
        env["HOMEPATH"] = sandbox_home_str[len(drive):] or "\\"

    if temp_dir is not None:
        temp_str = str(temp_dir)
        env["TEMP"] = temp_str
        env["TMP"] = temp_str
        env["TMPDIR"] = temp_str

    for path_key in ("PATH", "Path"):
        path_value = env.get(path_key)
        if path_value:
            env[path_key] = _sanitize_path_value(path_value, real_roots)
    return env


_WIPE_CHUNK = b"\x00" * (1024 * 1024)


def _wipe_file_contents(file_path: Path) -> bool:
    """Затирает файл нулями ПОЛНОСТЬЮ (порциями по 1 МиБ) и сбрасывает на диск."""
    try:
        size = file_path.stat().st_size
        if size <= 0:
            return False
        with file_path.open("r+b", buffering=0) as fh:
            remaining = size
            while remaining > 0:
                written = fh.write(_WIPE_CHUNK[: min(remaining, len(_WIPE_CHUNK))])
                if not written:
                    break
                remaining -= written
            os.fsync(fh.fileno())
        return True
    except OSError:
        return False


def _iter_sensitive_paths(root: Path) -> list[Path]:
    """Один обход дерева профиля: точные имена, SQLite-журналы и чувствительные каталоги."""
    file_names = {name.casefold() for name in SENSITIVE_PROFILE_FILES}
    dir_names = {name.casefold() for name in SENSITIVE_PROFILE_DIRS}
    globs = tuple(pattern.casefold() for pattern in SENSITIVE_PROFILE_GLOBS)
    found: list[Path] = []
    seen: set[str] = set()
    for dirpath, _dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        parent_parts = {part.casefold() for part in rel_dir.parts}
        in_sensitive_dir = bool(parent_parts & dir_names)
        for filename in filenames:
            rel_name = f"{rel_dir.as_posix().casefold()}/{filename.casefold()}" if rel_dir.parts else filename.casefold()
            if not (
                in_sensitive_dir
                or filename.casefold() in file_names
                or any(fnmatch.fnmatch(filename.casefold(), pattern) for pattern in globs)
                or any(fnmatch.fnmatch(rel_name, pattern) for pattern in globs)
            ):
                continue
            file_path = Path(dirpath) / filename
            key = os.path.normcase(str(file_path))
            if key in seen:
                continue
            seen.add(key)
            found.append(file_path)
    return found


def secure_wipe_directory(root: Path) -> int:
    """Перезаписывает чувствительные файлы профиля нулями + fsync и удаляет каталог.

    Покрывает не только ``cookies.sqlite`` и логины, но и открытые вкладки
    (``sessionstore-backups/``), localStorage/IndexedDB (``storage/``), ``prefs.js`` и кэш;
    каждый файл затирается целиком, а не первые 4 МиБ.
    """
    wiped_files = 0
    if not root.exists():
        return 0
    for file_path in _iter_sensitive_paths(root):
        if _wipe_file_contents(file_path):
            wiped_files += 1
    shutil.rmtree(root, ignore_errors=True)
    return wiped_files


def list_descendant_pids(root_pid: int) -> list[int]:
    """Возвращает все дочерние PID процесса ``root_pid`` на Windows (через Toolhelp32Snapshot)."""
    if sys.platform != "win32":
        return []
    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_uint32),
            ("cntUsage", ctypes.c_uint32),
            ("th32ProcessID", ctypes.c_uint32),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.c_uint32),
            ("cntThreads", ctypes.c_uint32),
            ("th32ParentProcessID", ctypes.c_uint32),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_uint32),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return []
        children_map: dict[int, list[int]] = {}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                children_map.setdefault(int(entry.th32ParentProcessID), []).append(int(entry.th32ProcessID))
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)

        found: list[int] = []
        queue = list(children_map.get(int(root_pid), []))
        seen: set[int] = set()
        while queue:
            pid = queue.pop(0)
            if pid in seen or pid == root_pid:
                continue
            seen.add(pid)
            found.append(pid)
            queue.extend(children_map.get(pid, []))
        return found
    except Exception:  # noqa: BLE001
        return []


class WindowsJobGuard:
    """Обёртка над Win32 Job Object с флагом ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``.

    Привязывает дерево процессов Camoufox/Firefox к Job Object: при аварийном падении
    оркестратора ОС гарантированно завершает все дочерние процессы браузера.
    """

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectExtendedLimitInformation = 9

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled and sys.platform == "win32"
        self.handle: int | None = None
        self.assigned_pids: set[int] = set()

    def open(self) -> bool:
        if not self.enabled:
            return False
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                return False

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [
                    (n, ctypes.c_uint64)
                    for n in (
                        "ReadOperationCount",
                        "WriteOperationCount",
                        "OtherOperationCount",
                        "ReadTransferCount",
                        "WriteTransferCount",
                        "OtherTransferCount",
                    )
                ]

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", ctypes.c_uint32),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", ctypes.c_uint32),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", ctypes.c_uint32),
                    ("SchedulingClass", ctypes.c_uint32),
                ]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = kernel32.SetInformationJobObject(
                handle,
                self.JobObjectExtendedLimitInformation,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                kernel32.CloseHandle(handle)
                return False
            self.handle = int(handle)
            return True
        except Exception:  # noqa: BLE001
            return False

    def assign_pid(self, pid: int) -> bool:
        if not self.handle or sys.platform != "win32" or pid in self.assigned_pids:
            return pid in self.assigned_pids
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
            if not proc:
                return False
            try:
                ok = bool(kernel32.AssignProcessToJobObject(self.handle, proc))
                if ok:
                    self.assigned_pids.add(int(pid))
                return ok
            finally:
                kernel32.CloseHandle(proc)
        except Exception:  # noqa: BLE001
            return False

    def assign_new_descendants(self, *, baseline_pids: set[int] | None = None) -> int:
        """Привязывает все новые дочерние процессы (Playwright/Camoufox/Firefox) текущего оркестратора."""
        if not self.handle or sys.platform != "win32":
            return 0
        skip = baseline_pids or set()
        added = 0
        for pid in list_descendant_pids(os.getpid()):
            if pid in skip or pid in self.assigned_pids:
                continue
            if self.assign_pid(pid):
                added += 1
        return added

    def close(self) -> None:
        if self.handle and sys.platform == "win32":
            try:
                ctypes.windll.kernel32.CloseHandle(self.handle)  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass
            self.handle = None
            self.assigned_pids.clear()


def _collect_browser_pages(browser_or_context: Any) -> list[Any]:
    """Возвращает все открытые вкладки для BrowserContext (persistent) и Browser (non-persistent)."""
    direct_pages = getattr(browser_or_context, "pages", None)
    if isinstance(direct_pages, list):
        return list(direct_pages)
    contexts = getattr(browser_or_context, "contexts", None)
    if isinstance(contexts, list):
        out: list[Any] = []
        for ctx in contexts:
            ctx_pages = getattr(ctx, "pages", None)
            if isinstance(ctx_pages, list):
                out.extend(ctx_pages)
        return out
    return []


def wait_until_browser_closed(
    browser_or_context: Any,
    *,
    page: Any | None = None,
    job_guard: WindowsJobGuard | None = None,
    baseline_pids: set[int] | None = None,
    poll_interval: float = 0.4,
) -> None:
    """Ждёт естественного закрытия всех вкладок/окна браузера пользователем (или Ctrl+C).

    Корректно работает и с ``Browser`` (без профиля), и с ``BrowserContext`` (с профилем/изоляцией):
    если пользователь открыл вкладку 2 и закрыл вкладку 1 — браузер НЕ закрывается преждевременно,
    а event-loop Playwright стабильно прокачивается через ``wait_for_timeout``.
    """
    closed = False

    def _mark_closed(*_args: Any) -> None:
        nonlocal closed
        closed = True

    with contextlib.suppress(Exception):
        browser_or_context.on("close", _mark_closed)
    with contextlib.suppress(Exception):
        browser_or_context.on("disconnected", _mark_closed)

    if job_guard is not None:
        job_guard.assign_new_descendants(baseline_pids=baseline_pids)

    try:
        while not closed:
            if job_guard is not None:
                job_guard.assign_new_descendants(baseline_pids=baseline_pids)
            try:
                if hasattr(browser_or_context, "is_connected") and not browser_or_context.is_connected():
                    break
                all_pages = _collect_browser_pages(browser_or_context)
                if not all_pages and page is not None:
                    all_pages = [page]
                alive = [p for p in all_pages if not p.is_closed()]
                if not alive:
                    break
                # Прокачиваем sync event-loop Playwright через первую живую вкладку
                alive[0].wait_for_timeout(int(poll_interval * 1000))
            except Exception:  # noqa: BLE001
                break
    except KeyboardInterrupt:
        pass


def audit_isolation(
    policy: IsolationPolicy,
    prefs: dict[str, Any],
    env: dict[str, str],
    *,
    tunnel_ok: bool,
) -> IsolationAuditReport:
    """Проводит статический аудит изоляции перед запуском браузера."""
    checks: list[IsolationCheckItem] = []

    def add(name: str, ok: bool, ok_msg: str, fail_msg: str, *, critical: bool = True) -> None:
        checks.append(
            IsolationCheckItem(
                name=name,
                status="ok" if ok else ("fail" if critical else "warn"),
                detail=ok_msg if ok else fail_msg,
            )
        )

    add(
        "socks5_killswitch",
        tunnel_ok,
        f"SOCKS5 {policy.socks_host}:{policy.socks_port} подтверждён",
        f"SOCKS5 {policy.socks_host}:{policy.socks_port} не отвечает — риск утечки реального IP",
        critical=True,
    )
    add(
        "remote_dns",
        bool(prefs.get("network.proxy.socks_remote_dns")) and prefs.get("network.trr.mode") == 5,
        "DNS идёт строго через SOCKS5, DoH отключён",
        "Возможна утечка DNS мимо туннеля",
        critical=True,
    )
    webrtc_hard_blocked = prefs.get("media.peerconnection.enabled") is False
    webrtc_spoof_safe = (
        prefs.get("media.peerconnection.ice.no_host") is True
        and prefs.get("media.peerconnection.ice.proxy_only_if_behind_proxy") is True
    )
    add(
        "webrtc_isolation",
        webrtc_hard_blocked or webrtc_spoof_safe,
        "WebRTC вырезан (--paranoid)" if webrtc_hard_blocked else "WebRTC C++ спуфинг (LAN/host заблокированы, API живой)",
        "WebRTC открыт без защиты — возможна утечка локального/внешнего IP",
        critical=True,
    )
    add(
        "proxy_bypass_empty",
        prefs.get("network.proxy.no_proxies_on") == "",
        "Список исключений прокси пуст",
        "Есть исключения no_proxies_on — часть трафика может идти напрямую",
        critical=False,
    )
    add(
        "telemetry_silenced",
        prefs.get("toolkit.telemetry.enabled") is False
        and prefs.get("network.captive-portal-service.enabled") is False,
        "Телеметрия Mozilla и captive portal отключены",
        "Фоновая телеметрия Firefox не отключена полностью",
        critical=False,
    )
    leaked_env = [k for k in STRIPPED_ENV_VARS if k in env]
    leaked_env += [k for k in HOST_PATH_ENV_VARS if k != "HOMEDRIVE" and k in env and env.get(k) == os.environ.get(k)]
    if "MOZ_DISABLE_CONTENT_SANDBOX" in env:
        leaked_env.append("MOZ_DISABLE_CONTENT_SANDBOX")
    add(
        "env_sanitized",
        len(leaked_env) == 0,
        "Окружение очищено от прокси-переменных и реальных путей профиля хоста",
        f"В окружении остались переменные: {', '.join(leaked_env)}",
        critical=False,
    )
    add(
        "cookie_partitioning",
        prefs.get("network.cookie.cookieBehavior") == 5,
        "Включён Total Cookie Protection (dFPI — как в стоковом Firefox)",
        "Total Cookie Protection не активен",
        critical=False,
    )
    add(
        "antifraud_stealth",
        (prefs.get("beacon.enabled") is True and prefs.get("dom.gamepad.enabled") is True)
        if not policy.paranoid
        else (prefs.get("beacon.enabled") is False),
        "Параноидальный режим (--paranoid)" if policy.paranoid else "Антифрод-чистота: WebRTC/Beacon/Gamepad/Geo без аномалий",
        "Несогласованные флаги приватности/антифрода",
        critical=False,
    )

    ok_count = sum(1 for c in checks if c.status == "ok")
    has_fail = any(c.status == "fail" for c in checks)
    score = int(round((ok_count / len(checks)) * 100)) if checks else 100
    return IsolationAuditReport(passed=not has_fail, score=score, checks=checks)


#: Транслитерация кириллицы: без неё имена вроде «Работа» превращались в одни подчёркивания.
_CYRILLIC_TRANSLIT: dict[str, str] = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "yo",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    "і": "i", "ї": "yi", "є": "ye", "ґ": "g", "ў": "u", "ђ": "dj", "ј": "j",
    "љ": "lj", "њ": "nj", "ћ": "c", "џ": "dz", "ѕ": "dz",
}

_SESSION_ID_MAX = 64
_SESSION_ID_HASH_LEN = 12


def _sanitize_session_id(raw: str) -> str:
    """Детерминированное и коллизионно-устойчивое имя каталога сессии.

    - NFKC + casefold: ``Work`` и ``work`` — один профиль (как в case-insensitive ФС Windows);
    - транслитерация кириллицы вместо ``_``: «Работа» больше не даёт ValueError;
    - суффикс SHA-256 от точного casefold-имени: «Работа 1» и «Работа/1» не сливаются,
      длинные имена не схлопываются после обрезки;
    - path traversal (``..``, ``/``, ``\\``, диски, UNC) остаётся невозможен.
    """
    normalized = unicodedata.normalize("NFKC", raw).strip()
    if not normalized:
        raise ValueError(f"Небезопасное имя профиля: {raw!r}")
    folded = normalized.casefold()

    transliterated = "".join(_CYRILLIC_TRANSLIT.get(char, char) for char in folded)
    ascii_text = unicodedata.normalize("NFKD", transliterated).encode("ascii", "ignore").decode("ascii")
    cleaned = re.sub(r"[^a-z0-9._-]", "_", ascii_text)
    cleaned = re.sub(r"\.{2,}", "_", cleaned).strip("._")
    if not cleaned:
        raise ValueError(f"Небезопасное имя профиля: {raw!r}")

    digest = hashlib.sha256(folded.encode("utf-8")).hexdigest()[:_SESSION_ID_HASH_LEN]
    slug_budget = _SESSION_ID_MAX - len(digest) - 1
    slug = cleaned[:slug_budget].strip("._") or "session"
    return f"{slug}-{digest}"


class IsolatedBrowserSession:
    """Контекст-менеджер полностью изолированной сессии браузера (Isolated Sandbox)."""

    def __init__(
        self,
        policy: IsolationPolicy,
        *,
        base_dir: Path = Path(".runtime/isolated_sessions"),
        profile_name: str | None = None,
    ) -> None:
        self.policy = policy
        self.base_dir = base_dir.resolve()
        self.session_id = (
            _sanitize_session_id(profile_name)
            if profile_name is not None
            else f"ephemeral-{uuid.uuid4().hex[:10]}"
        )
        candidate = (self.base_dir / self.session_id).resolve()
        if not candidate.is_relative_to(self.base_dir) or candidate == self.base_dir:
            raise ValueError(f"Выход пути сессии за пределы base_dir: {profile_name!r}")
        self.root_dir = candidate
        self.profile_dir = self.root_dir / "profile"
        self.download_dir = self.root_dir / "downloads"
        self.temp_dir = self.root_dir / "tmp"
        self.home_dir = self.temp_dir / "home"
        self.job_guard = WindowsJobGuard(enabled=policy.use_windows_job_object)
        self.prefs: dict[str, Any] = {}
        self.env: dict[str, str] = {}
        self.audit: IsolationAuditReport | None = None
        self.wiped_files: int = 0
        self.baseline_pids: set[int] = set()

    def __enter__(self) -> "IsolatedBrowserSession":
        tunnel_ok, msg = verify_socks5_tunnel(self.policy.socks_host, self.policy.socks_port)
        if self.policy.require_tunnel_killswitch and not tunnel_ok:
            raise TunnelKillSwitchError(f"Kill-Switch заблокировал запуск браузера: {msg}")

        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        (self.home_dir / "Downloads").mkdir(parents=True, exist_ok=True)

        persona = (
            persona_for_country(self.policy.country_code)
            if self.policy.country_code
            else persona_for_locale(self.policy.locale)
        )
        self.prefs = build_hardened_firefox_prefs(
            self.policy,
            download_dir=self.download_dir,
            accept_languages=", ".join(persona.locales),
        )
        self.env = build_sanitized_env(self.policy, temp_dir=self.temp_dir)
        self.audit = audit_isolation(self.policy, self.prefs, self.env, tunnel_ok=tunnel_ok)
        self.baseline_pids = set(list_descendant_pids(os.getpid()))
        self.job_guard.open()
        return self

    def build_camoufox_kwargs(self, *, headless: bool = False) -> dict[str, Any]:
        """Возвращает полностью согласованный словарь аргументов для ``Camoufox(**kwargs)``."""
        persona = (
            persona_for_country(self.policy.country_code)
            if self.policy.country_code
            else persona_for_locale(self.policy.locale)
        )
        explicit_webgl = (
            (self.policy.webgl_vendor, self.policy.webgl_renderer)
            if (self.policy.webgl_vendor and self.policy.webgl_renderer)
            else None
        )
        hw = select_hardware_preset(
            self.policy.os_platform,
            seed=self.policy.hardware_seed or self.session_id,
            explicit_webgl=explicit_webgl,
            explicit_cores=self.policy.cores,
        )
        geo = resolve_geo_coords(
            self.policy.exit_ip,
            persona.country_code,
            lat=self.policy.latitude,
            lon=self.policy.longitude,
            timezone_name=self.policy.timezone_name if self.policy.timezone_name != "UTC" else "",
        )
        win_w, win_h = hw.window_size(self.policy.resolution)
        block_webrtc = bool(self.policy.paranoid or self.policy.block_webrtc)

        config: dict[str, Any] = {
            "window.devicePixelRatio": 1,
            "navigator.hardwareConcurrency": hw.cores,
            "navigator.language": persona.primary_locale,
            "headers.Accept-Language": persona.accept_language,
        }
        use_geoip: str | bool = False if self.policy.paranoid else geo["geoip"]
        # Если MaxMind не знает exit_ip (или включён --paranoid без geoip) — задаём таймзону/гео/WebRTC вручную
        if not use_geoip:
            config["timezone"] = geo["timezone"]
            if not self.policy.paranoid:
                config["geolocation:latitude"] = geo["latitude"]
                config["geolocation:longitude"] = geo["longitude"]
                config["geolocation:accuracy"] = geo["accuracy"]
            if not block_webrtc and self.policy.exit_ip:
                if ":" in self.policy.exit_ip:
                    config["webrtc:ipv6"] = self.policy.exit_ip
                else:
                    config["webrtc:ipv4"] = self.policy.exit_ip

        kwargs: dict[str, Any] = {
            "headless": headless,
            "proxy": {"server": f"socks5://{self.policy.socks_host}:{self.policy.socks_port}"},
            "geoip": use_geoip,
            "locale": list(persona.locales),
            "humanize": True,
            "os": hw.os_platform,
            "webgl_config": hw.webgl_pair(),
            "canvas_noise": False,
            "block_webrtc": block_webrtc,
            "window": (win_w, win_h),
            "persistent_context": True,
            "user_data_dir": str(self.profile_dir),
            "i_know_what_im_doing": True,
            "firefox_user_prefs": dict(self.prefs),
            "config": config,
        }
        return kwargs

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.job_guard.close()
        if self.policy.mode == IsolationMode.EPHEMERAL and self.policy.secure_wipe_on_exit:
            self.wiped_files = secure_wipe_directory(self.root_dir)
        elif self.policy.mode == IsolationMode.PERSISTENT_HARDENED:
            for sub in (self.temp_dir, self.profile_dir / "cache2", self.profile_dir / "startupCache"):
                with contextlib.suppress(OSError):
                    shutil.rmtree(sub, ignore_errors=True)
