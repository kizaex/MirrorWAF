"""MirrorWAF — автономный CLI-оркестратор замкнутого стенда «Зеркало».

Один файл, один запуск: подписка (vless://, https://, v2raytun://crypt/...) ->
ядро Xray из GitHub -> выбор узла -> SOCKS5 127.0.0.1:10808 -> проверка выхода через
Cloudflare. Дальше — один из трёх сценариев:

    mirror   замкнутый тест «Зеркало»: headless Camoufox идёт в стенд по VPN-петле,
             в консоли таблица «факт / эталон / статус» и кнопка [F] «Починить»;
    browser  стерильный Camoufox 1920x1080 на pixelscan.net — работать сразу;
    system   весь Windows через Xray, настройки прокси вернутся при выходе.

Запуск:  uv run python orchestrator.py
"""

from __future__ import annotations

import argparse
import atexit
import base64
import colorsys
import hashlib
import html
import inspect
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.parse
import zoneinfo
import urllib.request
import warnings
import zipfile
import zlib
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

try:
    import httpx
except ImportError:  # pragma: no cover - httpx обязателен
    httpx = None  # type: ignore[assignment]

try:
    import winreg
except ImportError:  # pragma: no cover - не Windows
    winreg = None  # type: ignore[assignment]

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Prompt
from rich.table import Table

#: В .exe (PyInstaller --onefile) код распакован в sys._MEIPASS, а рядом с
#: MirrorWAF.exe лежат bin/, .runtime/ и crypt_keys.json. Поэтому путей два:
#: FROZEN — читать ресурсы из бандла, писать и запускать xray из папки .exe.
FROZEN = bool(getattr(sys, "frozen", False))
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
ROOT = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent
BIN_DIR = ROOT / "bin"
RUNTIME_DIR = ROOT / ".runtime"
STATE_FILE = RUNTIME_DIR / "state.json"
HISTORY_FILE = RUNTIME_DIR / "history.jsonl"
#: Сколько последних прогонов хранить в истории; старые строки обрезаются.
HISTORY_LIMIT = 500
#: Коды выхода процесса. Их читают скрипты и CI, поэтому числа зафиксированы и
#: описаны в --help и README (раздел «Exit codes» / «Коды выхода»).
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_DOCTOR_WARN = 3
EXIT_ALREADY_RUNNING = 4
EXIT_INTERRUPTED = 130
EXIT_CODES_HELP = (
    "коды выхода: 0 — успех; 1 — ошибка или --doctor нашёл FAIL; "
    "2 — неверные аргументы/конфиг, нет ссылки или узел заблокирован; "
    "3 — --doctor нашёл только предупреждения; "
    "4 — уже запущен другой экземпляр или локальный порт занят; "
    "130 — прервано (Ctrl+C)"
)
SHELL_HELP = (
    "без аргументов в терминале открывается сессия: вставь ссылку в строку «›» "
    "или набери /help (команды: /mode, /lang, /doctor, /history, /stop, /clear, /quit).\n"
    "примеры: orchestrator.py --link \"vless://…\" --mode mirror | "
    "orchestrator.py --link \"https://panel/sub\" --auto --lang en | "
    "orchestrator.py --doctor --json | orchestrator.py --history 10.\n"
)
XRAY_CONFIG = RUNTIME_DIR / "xray-config.json"
XRAY_LOG = RUNTIME_DIR / "xray.log"
CRYPT_KEYS = ROOT / "crypt_keys.json"
BUNDLED_CRYPT_KEYS = BUNDLE_DIR / "crypt_keys.json"
#: Пользовательский ключ: лежит в .runtime и не попадает в дистрибутив вместе с .exe.
USER_CRYPT_KEYS = RUNTIME_DIR / "crypt_keys.json"

DEFAULT_PORT = 10808
DEFAULT_STAND_PORT = 8000
XRAY_RELEASE = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip"
#: Метаданные релиза: digest ассета в GitHub API — единственный хэш, который нельзя
#: подменить вместе с самим архивом (он подписан учёткой XTLS).
XRAY_RELEASE_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
XRAY_ASSET = "Xray-windows-64.zip"
#: Явный пин оператора: bin/xray.sha256 (hex или «sha256:<hex>») сильнее автообновления.
XRAY_PIN_FILE = BIN_DIR / "xray.sha256"
#: Предел размера архива: защита от ответа-бесконечности и забивания диска.
XRAY_MAX_BYTES = 256 * 1024 * 1024
ADSPOWER_API = "http://127.0.0.1:50325"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
PROXY_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
STAND_TOKEN_ENV = "LAB_TOKEN"
STAND_LOCK = "orchestrator.lock"
#: Цель проверки WAF. Сервис под Cloudflare, который пускает обычный GET (200) и отдаёт
#: 403/«Sorry, you have been blocked» только заблокированному IP — так 403 значит именно
#: репутацию узла, а не «клиент не браузер». nowsecure.nl из многих сетей не открывается
#: вообще (таймаут), и проверка молча превращалась в «нет данных» для всех узлов.
PROTECTED_PROBE_URL = "https://discord.com/"
#: С какого fraud-балла выход считается грязным. 21, а не 31: антифрод-системы
#: режут уже с 25–30, и такой узел должен попадать в список починки, а не в «ок».
REPUTATION_ALERT_SCORE = 21
#: Вклады в риск репутации. Раньше это были нижние границы (хостинг — всегда 45,
#: прокси — всегда 60), и они стирали середину: датацентр с чистым адресом и узел
#: с высоким Fraud Score показывали одинаковые числа. Теперь вклады складываются,
#: и риск отражает, сколько признаков у антифрода сразу, а не самый тяжёлый из них.
REPUTATION_HOSTING_WEIGHT = 28
REPUTATION_PROXY_WEIGHT = 25
REPUTATION_ABUSER_WEIGHT = 40
REPUTATION_FRAUD_WEIGHT = 0.35
#: С какого итогового риска строка «Репутация IP» красная. Флаг абуза и fraud
#: выше порога красят её и раньше — вклады лишь складывают признаки.
REPUTATION_ALERT_RISK = 85
#: Типы proxycheck.io, которые означают «датацентр», даже когда своего флага
#: hosting в ответе нет.
REPUTATION_HOSTING_TYPES = {"hosting", "vpn", "compromised server", "public proxy"}
#: Признаки датацентра в имени провайдера. Нужны потому, что единственный
#: источник, который прямо ставит флаг хостинга (ip-api), отвечает не всегда,
#: а ipwho.is тип узла не сообщает — без эвристики серверный выход проходит за жилой.
REPUTATION_HOSTING_NAME_HINTS = (
    "hosting", "hostes", "datacenter", "data center", "colocation",
    "cloud", "vps", "server", "dedicated", "backbone",
)
#: Добавка к риску, когда о флагах узла не сказал ни один источник: «неизвестно»
#: не равно «чисто», и такой узел не должен стоять в таблице выше проверенного.
REPUTATION_UNKNOWN_PENALTY = 12
SOCKS_PORT_RANGE = (DEFAULT_PORT, DEFAULT_PORT + 20)

# --------------------------------------------------------------------------
# язык интерфейса: RU по локаль системы, EN для всех остальных
# --------------------------------------------------------------------------

UI_LANGS = ("ru", "en")
LANG_NAMES = {"ru": "Русский", "en": "English"}
_LANG = "ru"


def normalize_lang(value: str | None) -> str:
    """Любая метка локали -> ``ru`` или ``en`` (всё не русское считаем английским)."""
    tag = str(value or "").strip().lower().replace("_", "-")
    return "ru" if tag.startswith("ru") else "en"


def detect_lang() -> str:
    """Определяет язык системы: русская локаль -> ru, любая другая -> en."""
    for name in ("MIRRORWAF_LANG", "TRACELOOP_LANG", "LAB_LANG"):
        if os.environ.get(name):
            return normalize_lang(os.environ[name])
    for name in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(name) or ""
        if value.strip():
            return normalize_lang(value)
    if os.name == "nt":
        try:
            import ctypes

            lang_id = int(ctypes.windll.kernel32.GetUserDefaultUILanguage())
        except Exception:  # noqa: BLE001 - локаль не критична для работы
            pass
        else:
            # 0x19 — русский первичный язык Windows, независимо от региона.
            return "ru" if (lang_id & 0x3FF) == 0x19 else "en"
    try:
        import locale

        tag = locale.getlocale()[0] or ""
    except (ValueError, TypeError):
        tag = ""
    return normalize_lang(tag)


def lang() -> str:
    return _LANG


def set_lang(value: str | None) -> str:
    global _LANG
    _LANG = normalize_lang(value)
    return _LANG


#: Каталог перевода: русский шаблон с ``%s`` -> английский с теми же ``%s``.
#: Переводятся готовые сообщения (их печатает локализованная консоль), поэтому
#: новые строки кода работают сразу: нет пары в каталоге — строка остаётся как есть.
TRANSLATIONS: tuple[tuple[str, str], ...] = (
    # --- шапка и контур -----------------------------------------------------
    ("Camoufox [dim]→[/dim] SOCKS5 127.0.0.1:%s [dim]→[/dim] узел Xray [dim]→[/dim] "
     "Cloudflare [dim]→[/dim] стенд",
     "Camoufox [dim]→[/dim] SOCKS5 127.0.0.1:%s [dim]→[/dim] Xray node [dim]→[/dim] "
     "Cloudflare [dim]→[/dim] stand"),
    ("MirrorWAF: подписка -> Xray -> проверка Cloudflare -> один из трёх сценариев %s",
     "MirrorWAF: subscription -> Xray -> Cloudflare check -> one of three scenarios %s"),
    ("[bold green]контур готов[/bold green]", "[bold green]contour ready[/bold green]"),
    ("[dim]Системный прокси включён: весь трафик Windows идёт через узел. "
     "Настройки вернутся к прежним при выходе.[/dim]",
     "[dim]System proxy is on: all Windows traffic goes through the node. "
     "Settings are restored on exit.[/dim]"),
    ("[dim]Camoufox откроется сам с таймзоной и языком выхода.[/dim]",
     "[dim]Camoufox opens itself with the exit timezone and language.[/dim]"),
    ("[dim]Ссылки вручную не нужны: headless-прогон и рентген идут автоматически.[/dim]",
     "[dim]No manual links needed: the headless run and the X-ray are automatic.[/dim]"),
    ("сценарий", "scenario"),
    ("прокси", "proxy"),
    ("система", "system"),
    ("узел", "node"),
    ("выход", "exit"),
    ("таймзона", "timezone"),
    ("язык", "language"),
    ("стенд", "stand"),
    ("поднят, адрес скрыт — нужен только контуру", "up, address hidden — contour only"),
    ("не поднят", "not up"),
    ("[bold]Windows-прокси включён[/bold]   http/https 127.0.0.1:%s, socks 127.0.0.1:%s "
     "— вернётся при выходе",
     "[bold]Windows proxy is on[/bold]   http/https 127.0.0.1:%s, socks 127.0.0.1:%s "
     "— restored on exit"),
    # --- стартовое меню -----------------------------------------------------
    ("сценарий работы", "run scenario"),
    ("что делает", "what it does"),
    ("Зеркало", "Mirror"),
    ("Стерильный браузер", "Sterile browser"),
    ("Системный VPN", "System-wide VPN"),
    ("замкнутый тест и таблица «что видел стенд / эталон» + автопочинка [F]",
     "closed-loop test and the «seen by stand / reference» table + auto-fix"),
    ("чистый узел, Camoufox 1920x1080, сразу pixelscan.net — работать",
     "clean node, Camoufox 1920x1080, straight to pixelscan.net — get to work"),
    ("весь Windows через Xray; настройки прокси вернутся при выходе",
     "all of Windows through Xray; proxy settings come back on exit"),
    ("hwid — HWID устройства", "hwid — device HWID"),
    ("какой идентификатор уходит в подписку; взять его из Happ или прописать наш в Happ, "
     "чтобы клиенты занимали один слот",
     "which id goes to the subscription; read it from Happ or write ours into Happ "
     "so both clients share one device slot"),
    ("lang — язык интерфейса", "lang — interface language"),
    ("English / Русский; выбор сохраняется в .runtime/state.json",
     "English / Russian; the choice is saved in .runtime/state.json"),
    ("номер сценария", "scenario number"),
    ("номер сценария, Enter — закрыть", "scenario number, Enter — close"),
    ("Enter — закрыть, 1–3 — новый прогон", "Enter — close, 1–3 — new run"),
    ("Enter — закрыть", "Enter — close"),
    ("[yellow]введи число от 1 до %s[/yellow]", "[yellow]enter a number from 1 to %s[/yellow]"),
    ("язык интерфейса / interface language", "interface language / язык интерфейса"),
    ("[green]язык: %s[/green]", "[green]language: %s[/green]"),
    # --- узлы подписки ------------------------------------------------------
    ("узлы подписки", "subscription nodes"),
    ("адрес", "address"),
    ("протокол", "protocol"),
    ("задержка", "latency"),
    ("узлы подписки: чистота выхода важнее пинга",
     "subscription nodes: exit cleanliness beats ping"),
    ("IP · ASN", "IP · ASN"),
    ("риск", "risk"),
    ("репутация", "reputation"),
    ("мс", "ms"),
    ("чисто", "clean"),
    ("хостинг", "hosting"),
    ("прокси", "proxy"),
    ("шум", "noise"),
    ("н/д", "n/a"),
    ("прошёл", "pass"),
    ("блок", "blocked"),
    ("замер: только что · [bold]R[/bold] — обновить", "measured: just now · [bold]R[/bold] — refresh"),
    ("[dim]замера узлов ещё не было — [bold]R[/bold] посчитает заново[/dim]",
     "[dim]no node measurement yet — [bold]R[/bold] measures now[/dim]"),
    ("[dim]служебных строк подписки отброшено: %s[/dim]",
     "[dim]subscription banner rows dropped: %s[/dim]"),
    ("[green]получено узлов: %s[/green]", "[green]nodes received: %s[/green]"),
    ("умная таблица узлов", "smart node table"),
    ("просканировать все %s узлов (5–10 мин)", "scan all %s nodes (5–10 min)"),
    ("первые %s узлов — быстро, таблица сразу",
     "first %s nodes — fast, table right away"),
    ("без оценки: таблица по пингу, чистоту не проверять",
     "no scoring: ping table only, cleanliness unchecked"),
    ("объём скана", "scan scope"),
    ("номер узла (Enter — самый быстрый)", "node number (Enter — the fastest)"),
    ("[dim]неинтерактивный запуск — беру самый быстрый: %s[/dim]",
     "[dim]non-interactive run — taking the fastest: %s[/dim]"),
    ("[dim]нет ввода — беру самый быстрый: %s[/dim]",
     "[dim]no input — taking the fastest: %s[/dim]"),
    ("[yellow]нужен номер из таблицы[/yellow]", "[yellow]need a number from the table[/yellow]"),
    ("[yellow]в списке %s узлов[/yellow]", "[yellow]the list has %s nodes[/yellow]"),
    ("номер узла из таблицы (R — обновить замер)",
     "node number from the table (R — refresh measurement)"),
    ("номер узла для «Зеркала» (R — обновить замер, Enter — оставить текущий)",
     "node number for Mirror (R — refresh measurement, Enter — keep current)"),
    ("номер узла (R — обновить замер), P — профиль, Enter — остаться",
     "node number (R — refresh measurement), P — profile, Enter — stay"),
    ("[yellow]такого узла нет — беру лучший из таблицы[/yellow]",
     "[yellow]no such node — taking the best from the table[/yellow]"),
    ("[yellow]такого узла нет в таблице[/yellow]", "[yellow]no such node in the table[/yellow]"),
    ("[dim]этот узел уже стоит[/dim]", "[dim]this node is already in use[/dim]"),
    ("[dim]этот узел уже выбран[/dim]", "[dim]this node is already selected[/dim]"),
    ("[dim]переоцениваю узлы: IP, репутация, WAF, пинг[/dim]",
     "[dim]re-measuring nodes: IP, reputation, WAF, ping[/dim]"),
    ("[yellow]узлы не ответили — оценить нечего[/yellow]",
     "[yellow]no node answered — nothing to score[/yellow]"),
    ("[yellow]не tty: узел не подменяю, оставляю текущий[/yellow]",
     "[yellow]not a tty: keeping the current node[/yellow]"),
    ("[dim]ядерный замер: %s[/dim]", "[dim]node probe: %s[/dim]"),
    ("[dim]ядро: %s[/dim]", "[dim]core: %s[/dim]"),
    # --- рентген и меню починки --------------------------------------------
    ("зеркало: что видит браузер (%s)", "Mirror: what the browser sees (%s)"),
    ("контур: наши пробы через узел (к браузеру не относится)",
     "contour: our probes through the node (not the browser)"),
    ("параметр", "parameter"),
    ("факт: что видел стенд", "fact: seen by the stand"),
    ("эталон", "reference"),
    ("статус", "status"),
    ("ПРЕДУПР.", "WARN"),
    ("ОШИБКА", "ERROR"),
    ("ИСПРАВЛЕНО", "FIXED"),
    ("инфо", "info"),
    ("нет данных", "no data"),
    ("[yellow]ошибок %s, предупреждений %s[/yellow]",
     "[yellow]errors %s, warnings %s[/yellow]"),
    ("[bold green]все критические параметры зелёные — контур собран[/bold green]",
     "[bold green]all critical rows are green — contour is built[/bold green]"),
    ("[bold green]утечек и расхождений нет[/bold green]",
     "[bold green]no leaks and no mismatches[/bold green]"),
    ("что дальше", "what next"),
    ("починить: окружение и конфиг — сам, узел — выбором из таблицы",
     "fix: environment and config automatically, node by choosing from the table"),
    ("открыть браузер (Camoufox) на этом узле", "open the browser (Camoufox) on this node"),
    ("повторить замер «Зеркало»", "repeat the Mirror measurement"),
    ("сменить узел или профиль", "change node or profile"),
    ("выход: гашу процессы и возвращаю сеть", "exit: kill processes and restore the network"),
    (" [dim](чинить нечего: строки зелёные)[/dim]", " [dim](nothing to fix: rows are green)[/dim]"),
    ("цифра 1-5 [dim](Enter — %s)[/dim]", "digit 1-5 [dim](Enter — %s)[/dim]"),
    ("[yellow]нужна цифра от 1 до 5[/yellow]", "[yellow]need a digit from 1 to 5[/yellow]"),
    ("[dim]чинить нечего: все критические строки зелёные[/dim]",
     "[dim]nothing to fix: all critical rows are green[/dim]"),
    ("[yellow]красные строки про выходной узел: %s. Конфиг и профиль "
     "здесь не помогут — нужен другой выходной IP[/yellow]",
     "[yellow]red rows are about the exit node: %s. Config and profile will not help "
     "here — you need a different exit IP[/yellow]"),
    ("[yellow]в --auto узел сам не подменяю: укажите сервер подписки "
     "(--node N) или выберите его в интерактивном пункте 4[/yellow]",
     "[yellow]--auto does not swap nodes on its own: pass the subscription server "
     "(--node N) or pick it in interactive item 4[/yellow]"),
    ("[yellow]автопочинка остановлена: %s попыток, проблем %s. Пункт 4 сменит узел, "
     "пункт 5 — выход[/yellow]",
     "[yellow]auto-fix stopped: %s attempts, %s problems. Item 4 changes the node, "
     "item 5 exits[/yellow]"),
    ("[yellow]автопочинка остановлена: %s попыток, проблем %s[/yellow]",
     "[yellow]auto-fix stopped: %s attempts, %s problems[/yellow]"),
    ("починяю контур, попытка %s...", "fixing the contour, attempt %s..."),
    ("[dim]починка %s: %s[/dim]", "[dim]fix %s: %s[/dim]"),
    ("[yellow]узел выбран, но телеметрии нет (%s: %s) — таблица осталась прежней[/yellow]",
     "[yellow]node selected but there is no telemetry (%s: %s) — table left as is[/yellow]"),
    ("[yellow]телеметрии нет (%s: %s), но сетевые пробы нашли проблемы — "
     "покажу список узлов на выбор, браузерные строки останутся без данных[/yellow]",
     "[yellow]no telemetry (%s: %s) but network probes found problems — "
     "showing the node list to choose from, browser rows stay without data[/yellow]"),
    ("узел выбран вручную", "node chosen manually"),
    # --- системное и служебное ---------------------------------------------
    ("[dim]системный прокси и так выключен[/dim]", "[dim]system proxy is already off[/dim]"),
    ("[green]системный прокси отключён (прежние значения сохранены)[/green]",
     "[green]system proxy disabled (previous values saved)[/green]"),
    ("[green]DNS-кэш сброшен[/green]", "[green]DNS cache flushed[/green]"),
    ("[green]Xray запущен[/green] (pid %s, %s)", "[green]Xray started[/green] (pid %s, %s)"),
    ("[yellow]ядро Xray не найдено — скачиваю релиз с GitHub[/yellow]",
     "[yellow]Xray core not found — downloading the GitHub release[/yellow]"),
    ("запрашиваю подписку (HWID %s…)", "fetching the subscription (HWID %s…)"),
    ("замеряю TCP-задержку узлов...", "measuring node TCP latency..."),
    ("[dim]прогон завершён — Xray остановлен, настройки Windows на месте[/dim]",
     "[dim]run finished — Xray stopped, Windows settings untouched[/dim]"),
    ("[yellow]прервано[/yellow]", "[yellow]interrupted[/yellow]"),
    ("[bold red]ошибка:[/bold red] %s: %s", "[bold red]error:[/bold red] %s: %s"),
    ("Нажми Enter, чтобы закрыть окно… ", "Press Enter to close the window… "),
    ("[yellow]стенд не отвечает — запускаю его на порту %s[/yellow]",
     "[yellow]stand is not responding — starting it on port %s[/yellow]"),
    ("[yellow]порт %s занят — проверяю, чей это процесс[/yellow]",
     "[yellow]port %s is busy — checking whose process it is[/yellow]"),
    ("[dim]браузер открыт; Ctrl+C, чтобы закрыть[/dim]",
     "[dim]browser is open; Ctrl+C to close[/dim]"),
    ("[yellow]Camoufox не открылся — смотри строку ошибки выше[/yellow]",
     "[yellow]Camoufox did not open — see the error line above[/yellow]"),
    ("[dim]пробы: WAF, DNS, репутация, TLS-отпечаток…[/dim]",
     "[dim]probes: WAF, DNS, reputation, TLS fingerprint…[/dim]"),
    ("[dim]замер: %s мин назад (кэш держим %s мин) · [bold]R[/bold] — обновить[/dim]",
     "[dim]measured: %s min ago (cache kept %s min) · [bold]R[/bold] — refresh[/dim]"),
    # --- строки рентгена ----------------------------------------------------
    ("IP выхода", "Exit IP"),
    ("узел %s -> выход %s (попытка %s)", "node %s -> exit %s (attempt %s)"),
    ("узел %s -> выход %s", "node %s -> exit %s"),
    ("профиль %s", "profile %s"),
    ("Страна/город", "Country/city"),
    ("Таймзона", "Timezone"),
    ("Язык", "Language"),
    ("Экран", "Screen"),
    ("Репутация IP", "IP reputation"),
    ("WAF-проверка", "WAF check"),
    ("DNS через SOCKS", "DNS over SOCKS"),
    ("Fonts", "Fonts"),
    ("не измерено", "not measured"),
    ("не проверено", "not checked"),
    ("не совпадает", "mismatch"),
    ("совпадает", "match"),
    ("браузерный прогон не выполнен", "browser run did not finish"),
    ("[yellow]не tty: пункты меню недоступны, таблица выше — итог прогона[/yellow]",
     "[yellow]not a tty: menu items unavailable, the table above is the run summary[/yellow]"),
    ("[dim]windows-прокси включён, возвращаю как было[/dim]",
     "[dim]windows proxy was on, restoring it[/dim]"),
    ("[dim]выключаю системный прокси[/dim]", "[dim]disabling the system proxy[/dim]"),
    ("[green]настройки Windows возвращены[/green]", "[green]Windows settings restored[/green]"),
    ("[yellow]crypt_keys.json: %s[/yellow] не найден — расшифровать подписку нечем",
     "[yellow]crypt_keys.json: %s[/yellow] is missing — nothing to decrypt the subscription with"),
    ("[red]не удалось получить подписку: %s[/red]", "[red]could not fetch the subscription: %s[/red]"),
    ("[red]подписка пуста[/red]", "[red]the subscription is empty[/red]"),
    ("[red]в подписке нет ни одного рабочего узла[/red]",
     "[red]the subscription has no working node[/red]"),
    ("неизвестная ошибка", "unknown error"),
    # --- пробы: строки «Рентгена» ------------------------------------------
    ("Canvas/Audio шум", "Canvas/Audio noise"),
    ("Intl / формат локали", "Intl / locale format"),
    ("JA4 нашего клиента", "JA4 of our client"),
    ("TCP-стек выхода (p0f)", "Exit TCP stack (p0f)"),
    ("TLS до Cloudflare", "TLS to Cloudflare"),
    ("TLS-отпечаток (JA4)", "TLS fingerprint (JA4)"),
    ("WAF-матрица", "WAF matrix"),
    ("Автоматизация (webdriver)", "Automation (webdriver)"),
    ("Нативность API / Lies", "API nativeness / Lies"),
    ("Репутация IP и спам-базы", "IP reputation and spam lists"),
    ("Системный прокси", "System proxy"),
    ("Утечки под нагрузкой", "Leaks under load"),
    ("Цепочка прокси/DNS", "Proxy/DNS chain"),
    ("HTTP %s, отклонён защитой%s", "HTTP %s, blocked by protection%s"),
    ("HTTP %s, прошёл%s", "HTTP %s, passed%s"),
    ("HTTP %s, отклонён защитой", "HTTP %s, blocked by protection"),
    ("HTTP %s, прошёл", "HTTP %s, passed"),
    ("не выполнялась", "not run"),
    ("нет данных: %s", "no data: %s"),
    ("нет ответа: %s", "no response: %s"),
    ("офлайн-режим: в кэше .runtime/ нет репутации для этого выхода",
     "offline mode: no cached reputation for this exit in .runtime/"),
    ("провайдеры репутации не ответили", "reputation providers did not answer"),
    ("%s (или базовый %s)", "%s (or base %s)"),
    ("%sx%s, целые пиксели", "%sx%s, whole pixels"),
    ("%sx%s, целые, окно ≤ availHeight", "%sx%s, whole, window ≤ availHeight"),
    ("Cloudflare / Akamai / CloudFront / Google пускают",
     "Cloudflare / Akamai / CloudFront / Google let through"),
    ("Cloudflare edge + туннель, без локальных маркеров",
     "Cloudflare edge + tunnel, no local markers"),
    ("Intl согласован с %s", "Intl matches %s"),
    ("JA4 настоящего Firefox", "real Firefox JA4"),
    ("UA, таймзона, язык и ядра в Worker = window",
     "UA, timezone, language and cores in Worker = window"),
    ("[native code], живые WebRTC и Beacon API", "[native code], live WebRTC and Beacon API"),
    ("webdriver=false, без следов Playwright/Marionette",
     "webdriver=false, no Playwright/Marionette traces"),
    ("выключен, контур изолирован", "off, contour isolated"),
    ("заголовок = navigator.languages", "header = navigator.languages"),
    ("заголовок и navigator.languages — один язык",
     "header and navigator.languages — one language"),
    ("защищённые сайты пускают", "protected sites let through"),
    ("к браузеру не относится: подпись Python-клиента",
     "not about the browser: Python client signature"),
    ("набор шрифтов = заявленная ОС", "font set = declared OS"),
    ("набор шрифтов соответствует заявленной ОС", "font set matches the declared OS"),
    ("отпечаток стабилен: два замера совпали, маскировки нет",
     "fingerprint stable: two measurements matched, no masking"),
    ("после N перезагрузок ICE = IP выхода, DNS резолвит выход",
     "after N reloads ICE = exit IP, DNS resolves via the exit"),
    ("резолвер выходного узла, провайдер не видит имён",
     "resolver of the exit node, the ISP does not see hostnames"),
    ("рендерер = заявленная ОС", "renderer = declared OS"),
    ("скрыт, равен выходному IP или из его /24", "hidden, equals the exit IP or its /24"),
    ("≥ 90% (без расхождений по всем слоям)", "≥ 90% (no mismatches across layers)"),
    # --- вердикты trace ------------------------------------------------------
    ("Cloudflare loc=%s, гео-сервис %s — разные egress-пути, ориентируйся на гео-сервис",
     "Cloudflare loc=%s, geo service %s — different egress paths, trust the geo service"),
    ("Cloudflare видит %s, гео-сервис %s", "Cloudflare sees %s, geo service %s"),
    ("выход %s (%s, %s)", "exit %s (%s, %s)"),
    ("выходной IP приватный/локальный — прокси не работает",
     "exit IP is private/local — the proxy is not working"),
    ("геоданные не получены: %s", "geo data not received: %s"),
    ("запрос через прокси не прошёл: %s: %s", "request via proxy failed: %s: %s"),
    ("согласовано %s", "matched %s"),
    ("таймзона выхода %s", "exit timezone %s"),
    ("узел заблокирован Cloudflare (HTTP %s)", "node blocked by Cloudflare (HTTP %s)"),
    # --- ошибки и сообщения проб ---------------------------------------------
    ("офлайн-режим: сеть отключена (--offline)", "offline mode: network is off (--offline)"),
    ("[yellow]%s[/yellow] — данные проб только из кэша .runtime/",
     "[yellow]%s[/yellow] — probe data comes from the .runtime/ cache only"),
    ("гео-сервисы через узел: %s", "geo services via the node: %s"),
    ("офлайн-режим: Xray не найден, скачать его без сети нельзя — укажи --xray",
     "offline mode: Xray is not found and cannot be downloaded without network — pass --xray"),
    ("нет ответа Cloudflare через узел", "no Cloudflare response through the node"),
    ("нет ответа tls.peet.ws", "no response from tls.peet.ws"),
    ("ответ не JSON", "response is not JSON"),
    ("httpx недоступен", "httpx is unavailable"),
    ("SOCKS5: код ошибки %s", "SOCKS5: error code %s"),
    ("SOCKS5: метод авторизации отклонён", "SOCKS5: auth method rejected"),
    ("Xray завершился с кодом %s:\n%s", "Xray exited with code %s:\n%s"),
    ("Xray не открыл порт %s за 20 с", "Xray did not open port %s within 20 s"),
    ("xray завершился при старте", "xray exited on start"),
    ("xray не открыл порт", "xray did not open the port"),
    ("Kill-Switch заблокировал запуск браузера: %s", "Kill-Switch blocked browser launch: %s"),
    ("Выход пути сессии за пределы base_dir: %s", "Session path escapes base_dir: %s"),
    ("Небезопасное имя профиля: %s", "Unsafe profile name: %s"),
    ("Неподдерживаемый протокол Xray: %s", "Unsupported Xray protocol: %s"),
    ("%s — зарезервированное имя Windows, выбери другое",
     "%s is a reserved Windows name, choose another"),
    ("%s. Возьми другой порт: --port/--http-port", "%s. Use another port: --port/--http-port"),
    ("неизвестные параметры конфига: %s", "unknown config parameters: %s"),
    ("неизвестные параметры профиля %s: %s", "unknown profile parameters %s: %s"),
    ("--hwid: пробелы и управляющие символы недопустимы",
     "--hwid: spaces and control characters are not allowed"),
    ("--hwid: пустая строка", "--hwid: empty string"),
    ("--hwid: строка длиннее 128 символов — это не похоже на HWID",
     "--hwid: the string is longer than 128 characters — that does not look like an HWID"),
    ("AdsPower не принял API-ключ. Открой AdsPower -> Настройки -> API (Local API), "
     "скопируй ключ и передай его: uv run python orchestrator.py --adspower-key <ключ>",
     "AdsPower rejected the API key. Open AdsPower -> Settings -> API (Local API), "
     "copy the key and pass it: uv run python orchestrator.py --adspower-key <key>"),
    ("SHA-256 Xray-core не совпал с %s: ожидался %s, получен %s. Архив удалён; "
     "закрепи верный хэш в bin/xray.sha256 или MIRRORWAF_XRAY_SHA256",
     "Xray-core SHA-256 does not match %s: expected %s, got %s. The archive was removed; "
     "pin the right hash in bin/xray.sha256 or MIRRORWAF_XRAY_SHA256"),
    ("не удалось получить SHA-256 архива Xray-core, скачивание отменено: непроверенное ядро "
     "видит весь трафик. Задай ожидаемый хэш MIRRORWAF_XRAY_SHA256=<sha256> или положи его в "
     "bin/xray.sha256; для осознанного обхода выставь MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1",
     "could not get the Xray-core archive SHA-256, download cancelled: an unverified core sees "
     "all traffic. Set the expected hash MIRRORWAF_XRAY_SHA256=<sha256> or put it into "
     "bin/xray.sha256; to bypass deliberately set MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1"),
    ("архив Xray-core превысил %s МиБ — похоже на подмену ответа",
     "the Xray-core archive exceeds %s MiB — looks like a tampered response"),
    ("в архиве не найден xray.exe", "xray.exe not found in the archive"),
    ("автоскачивание ядра реализовано для Windows x64",
     "core auto-download is implemented for Windows x64 only"),
    ("конфиг не найден: %s", "config not found: %s"),
    ("конфиг должен быть объектом: имя флага -> значение",
     "config must be an object: flag name -> value"),
    ("profiles должен быть объектом: имя сценария -> параметры",
     "profiles must be an object: scenario name -> parameters"),
    ("неверный padding", "bad padding"),
    ("нет разделителя padding", "no padding separator"),
    ("расшифровка не похожа на ссылку", "decrypted text does not look like a link"),
    ("ожидался AlgorithmIdentifier", "expected AlgorithmIdentifier"),
    ("ожидался DER INTEGER", "expected DER INTEGER"),
    ("ожидался OCTET STRING", "expected OCTET STRING"),
    ("нет crypt_keys.json: положи свой ключ в %s или укажи путь в MIRRORWAF_CRYPT_KEYS",
     "crypt_keys.json is missing: put your key into %s or set the path in MIRRORWAF_CRYPT_KEYS"),
    ("Это ссылка формата Happ (happ://crypt3/…), и она не открывается: Happ шифрует подписку "
     "своим ключом, который лежит внутри приложения, — закрытого ключа Happ у нас нет, а без "
     "него блок не расшифровать.\nЧто делать: в личном кабинете панели возьми ссылку другого "
     "формата — %s — и вставь её сюда: откроется так же, как открывалась в Happ.\nЕсли у тебя "
     "есть закрытый ключ Happ, положи его в crypt_keys.json под любым именем — парсер "
     "перебирает все ключи файла.",
     "This is a Happ link (happ://crypt3/…) and it cannot be opened: Happ encrypts the "
     "subscription with a key inside the app — we have no Happ private key, and without it the "
     "block cannot be decrypted.\nWhat to do: in the panel's account page take a link in another "
     "format — %s — and paste it here: it will open just like it did in Happ.\nIf you do have "
     "a Happ private key, put it into crypt_keys.json under any name — the parser tries every "
     "key in the file."),
    ("панель подписки не выдала рабочие серверы (вернулись только служебные сообщения):%s\n"
     "Подсказка: если превышен лимит устройств (X-HWID) — открой пункт меню [hwid] и возьми "
     "HWID из Happ / задай свой, либо сбрось устройства в боте подписки.",
     "the subscription panel returned no working servers (only service messages came back):%s\n"
     "Hint: if the device limit (X-HWID) is exceeded — open the [hwid] menu item and take the "
     "HWID from Happ / set your own, or reset devices in the subscription bot."),
    ("в ответе нет узлов. Если это HWID-панель — проверь, что устройство зарегистрировано, "
     "и что ссылка не заблокирована по лимиту устройств",
     "no nodes in the response. If this is an HWID panel — check that the device is registered "
     "and the link is not blocked by the device limit"),
    ("в %s нет ссылок подписки", "no subscription links in %s"),
    ("файл подписок недоступен: %s", "subscription file is unavailable: %s"),
    ("неизвестный формат ссылки: ожидался vless://, trojan://, vmess://, ss://, "
     "socks5://[user:pass@]host:port, http://[user:pass@]host:port, https:// подписка "
     "или v2raytun://crypt/",
     "unknown link format: expected vless://, trojan://, vmess://, ss://, "
     "socks5://[user:pass@]host:port, http://[user:pass@]host:port, https:// subscription "
     "or v2raytun://crypt/"),
    ("некорректный адрес или порт в ссылке: %s:%s", "invalid host or port in the link: %s:%s"),
    ("нет свободного HTTP-порта рядом с %s", "no free HTTP port next to %s"),
    ("порт %s держит %s (pid %s) — это не Xray, его не трогаю. Закрой приложение само "
     "или укажи другой порт: --port",
     "port %s is held by %s (pid %s) — that is not Xray, leaving it alone. Close the app "
     "or pass another port: --port"),
    ("порты %s–%s заняты — освободи хотя бы один или укажи другой через --port",
     "ports %s–%s are busy — free at least one or pass another via --port"),
    ("свободных портов для профилей не осталось", "no free ports left for profiles"),
    ("профиля %s нет", "profile %s does not exist"),
    ("пустое имя профиля", "empty profile name"),
    ("недопустимое имя профиля %s: разрешены буквы, цифры, пробел, точка, дефис и «_»; "
     "пути, «..», ведущие «.»/«-» и точка на конце запрещены",
     "invalid profile name %s: letters, digits, space, dot, hyphen and «_» are allowed; "
     "paths, «..», leading «.»/«-» and a trailing dot are forbidden"),
    ("не удалось переименовать папку профиля: %s", "could not rename the profile folder: %s"),
    ("узла №%s нет: в подписке %s", "node #%s does not exist: the subscription has %s"),
    ("файл cookies %s уже привязан к профилю %s: один файл — один аккаунт, иначе площадки "
     "свяжут персоны. Возьми отдельный экспорт",
     "cookies file %s is already bound to profile %s: one file is one account, otherwise "
     "sites link the personas. Export another one"),
    ("реестр Happ недоступен на запись (%s): запусти MirrorWAF от того же пользователя, "
     "что и Happ, без ограничений песочницы",
     "the Happ registry is not writable (%s): run MirrorWAF as the same user as Happ, "
     "without sandbox restrictions"),
    ("реестр Windows недоступен", "the Windows registry is unavailable"),
    ("реестр недоступен: связка с Happ работает только на Windows",
     "registry unavailable: Happ linking works on Windows only"),
    ("не удалось остановить xray (pid %s): нет прав. Запусти терминал от администратора "
     "или закрой процесс вручную",
     "could not stop xray (pid %s): access denied. Run the terminal as administrator or "
     "close the process manually"),
    ("static/art.bin обрезан: перезапеки tools/bake_art.py",
     "static/art.bin is truncated: re-bake it with tools/bake_art.py"),
    ("static/art.bin старого формата: перезапеки tools/bake_art.py",
     "static/art.bin uses the old format: re-bake it with tools/bake_art.py"),
    # --- CLI: новые флаги, коды выхода, копирование и история ------------------
    ("[red]--json работает только вместе с --doctor[/red]",
     "[red]--json only works together with --doctor[/red]"),
    ("[green]скопировано в буфер обмена: %s[/green] [dim](%s)[/dim]",
     "[green]copied to clipboard: %s[/green] [dim](%s)[/dim]"),
    ("[yellow]буфер обмена недоступен — текст не скопирован[/yellow]",
     "[yellow]clipboard is unavailable — the text was not copied[/yellow]"),
    ("коды выхода: 0 — успех; 1 — ошибка или --doctor нашёл FAIL; 2 — неверные "
     "аргументы/конфиг, нет ссылки или узел заблокирован; 3 — --doctor нашёл только "
     "предупреждения; 4 — уже запущен другой экземпляр или локальный порт занят; "
     "130 — прервано (Ctrl+C)",
     "exit codes: 0 — success; 1 — error or --doctor found FAIL; 2 — bad arguments/config, "
     "no link or the node is blocked; 3 — --doctor found warnings only; 4 — another instance "
     "is running or the local port is busy; 130 — interrupted (Ctrl+C)"),
    ("сравнение: выход %s; смен выхода %s; смен узла %s; критично %s -> %s",
     "comparison: exit %s; exit switches %s; node switches %s; alert %s -> %s"),
    ("выход %s -> %s", "exit %s -> %s"),
    ("страна %s -> %s", "country %s -> %s"),
    ("colo %s -> %s", "colo %s -> %s"),
    ("узел %s -> %s", "node %s -> %s"),
    ("режим %s -> %s", "mode %s -> %s"),
    ("норма +%s", "ok +%s"),
    ("норма -%s", "ok -%s"),
    ("внимание +%s", "warn +%s"),
    ("внимание -%s", "warn -%s"),
    ("критично +%s", "alert +%s"),
    ("критично -%s", "alert -%s"),
    ("  [yellow]%s[/yellow] — %s", "  [yellow]%s[/yellow] — %s"),
    ("история проверок", "check history"),
    ("история проверок (последние %s)", "check history (last %s)"),
    ("[dim]история пока пуста — прогонов ещё не было[/dim]",
     "[dim]history is empty — no runs yet[/dim]"),
    ("таблица отчёта", "report table"),
    ("Запись в .runtime", "Write to .runtime"),
    ("Порт SOCKS5", "SOCKS5 port"),
    ("Стенд", "Stand"),
    ("порт %s: свободен", "port %s: free"),
    ("порт %s: занят", "port %s: busy"),
    ("%s свободен", "%s is free"),
    ("нет свободного порта", "no free port"),
    ("не найден: скачается сам или укажи --xray",
     "not found: it will be downloaded or pass --xray"),
    ("пакет и бинарник на месте", "package and binary are in place"),
    ("пакет есть, бинарник не скачан (uv run python -m camoufox fetch)",
     "package is installed, binary not fetched (uv run python -m camoufox fetch)"),
    ("пакет не установлен: uv sync --extra browser",
     "package is not installed: uv sync --extra browser"),
    ("нет ключей для v2raytun://crypt/ и happ://crypt3/",
     "no keys for v2raytun://crypt/ and happ://crypt3/"),
    ("Диагностика MirrorWAF", "MirrorWAF diagnostics"),
    ("проверка", "check"),
    ("статус", "status"),
    ("детали", "details"),
    ("[yellow]crypt_keys.json лежит в дистрибутиве (%s)[/yellow]: передашь каталог — "
     "передашь приватный ключ и возможность читать чужие подписки. Перенеси файл в %s",
     "[yellow]crypt_keys.json is shipped in the distribution (%s)[/yellow]: sharing the "
     "folder means sharing a private key and the ability to read other people's "
     "subscriptions. Move the file to %s"),
    ("статус\tпроверка\tфакт\tожидание", "status\tcheck\tfact\texpected"),
    ("вердикты:", "verdicts:"),
    ("сводка: норма %s · внимание %s · критично %s · нет данных %s",
     "summary: ok %s · warn %s · alert %s · no data %s"),
    ("MirrorWAF · %s · узел %s", "MirrorWAF · %s · node %s"),
    ("выход: %s (%s)", "exit: %s (%s)"),
    ("выход: %s", "exit: %s"),
    ("когда\tрежим\tузел\tвыход\tнорма/внимание/критично\tизменения",
     "when\tmode\tnode\texit\tok/warn/alert\tchanges"),
    ("норма", "ok"),
    ("внимание", "warn"),
    ("исправлено", "fixed"),
    ("нет данных", "no data"),
    # --- не-Windows: системный прокси (экспериментально) и неподдерживаемые протоколы
    ("ОС", "OS"),
    ("не Windows: системный прокси экспериментально — macOS networksetup",
     "not Windows: system proxy is experimental — macOS networksetup"),
    ("не Windows: системный прокси экспериментально — GNOME gsettings",
     "not Windows: system proxy is experimental — GNOME gsettings"),
    ("не Windows: системный прокси недоступен (нужен macOS networksetup или GNOME gsettings)",
     "not Windows: system proxy is unavailable (needs macOS networksetup or GNOME gsettings)"),
    ("[dim]системный прокси: не-Windows и нет networksetup/gsettings — пропускаю[/dim]",
     "[dim]system proxy: not Windows and no networksetup/gsettings — skipping[/dim]"),
    ("[green]системный прокси отключён (прежние значения сохранены)[/green]",
     "[green]system proxy disabled (previous values saved)[/green]"),
    ("[yellow]не удалось сохранить настройки системного прокси: %s[/yellow]",
     "[yellow]could not save the system proxy settings: %s[/yellow]"),
    ("[yellow]не удалось отключить системный прокси: %s[/yellow]",
     "[yellow]could not disable the system proxy: %s[/yellow]"),
    ("[bold red]не удалось включить системный прокси:[/bold red] %s",
     "[bold red]could not enable the system proxy:[/bold red] %s"),
    ("[green]системный прокси включён[/green] [dim](%s, экспериментально)[/dim]: 127.0.0.1:%s",
     "[green]system proxy enabled[/green] [dim](%s, experimental)[/dim]: 127.0.0.1:%s"),
    ("[green]настройки прокси восстановлены[/green]", "[green]proxy settings restored[/green]"),
    ("[bold red]не удалось восстановить прокси:[/bold red] %s. Верни вручную: Параметры → Сеть и Интернет → Прокси",
     "[bold red]could not restore the proxy:[/bold red] %s. Restore it manually: Settings → Network & Internet → Proxy"),
    ("[bold red]не удалось восстановить прокси:[/bold red] %s",
     "[bold red]could not restore the proxy:[/bold red] %s"),
    ("протокол %s не поддерживается: MirrorWAF работает на Xray-core, который не поднимает "
     "hysteria/hysteria2, tuic и sing-box; возьми в подписке узел vless://, trojan://, "
     "vmess:// или ss://",
     "protocol %s is not supported: MirrorWAF runs on Xray-core, which cannot bring up "
     "hysteria/hysteria2, tuic or sing-box; take a vless://, trojan://, vmess:// or ss:// "
     "node from the subscription"),
    ("в подписке только неподдерживаемые протоколы (%s): Xray-core не поднимает "
     "hysteria/hysteria2, tuic и sing-box; нужен узел vless://, trojan://, vmess:// или ss://",
     "the subscription has only unsupported protocols (%s): Xray-core cannot bring up "
     "hysteria/hysteria2, tuic or sing-box; a vless://, trojan://, vmess:// or ss:// node "
     "is needed"),
    ("[yellow]пропущено узлов неподдерживаемых протоколов: %s[/yellow]",
     "[yellow]skipped nodes with unsupported protocols: %s[/yellow]"),
    ("%s — файл ключей не найден", "%s — keys file not found"),
    ("%s — не читается как JSON: %s", "%s — not readable as JSON: %s"),
    ("%s — ожидался непустой объект {имя: ключ}",
     "%s — expected a non-empty {name: key} object"),
    ("%s — %s: не строка", "%s — %s: not a string"),
    ("%s — %s: не RSA-ключ в PKCS#8", "%s — %s: not an RSA PKCS#8 key"),
    ("%s — %s: ключ %s бит, нужен ≥ 2048", "%s — %s: key is %s bits, need ≥ 2048"),
    ("%s — %s: повреждён закрытый показатель", "%s — %s: corrupted private exponent"),
    ("%s — %s: дубль ключа %s", "%s — %s: duplicate of key %s"),
    ("%s — ключей: %s, все RSA PKCS#8 ≥ 2048 бит",
     "%s — keys: %s, all RSA PKCS#8 ≥ 2048 bits"),
    # --- интерактивная сессия в стиле Codex CLI (запуск без аргументов)
    ("[dim]вставь ссылку подписки или набери /help — команды и примеры[/dim]",
     "[dim]paste a subscription link or type /help — commands and examples[/dim]"),
    ("команды", "commands"),
    ("команда", "command"),
    ("что делает", "what it does"),
    ("этот список и примеры", "this list and examples"),
    ("сценарий работы: mirror, browser, isolated, system",
     "scenario: mirror, browser, isolated, system"),
    ("язык интерфейса", "interface language"),
    ("самодиагностика окружения", "environment self-check"),
    ("последние N прогонов (по умолчанию 20)", "last N runs (20 by default)"),
    ("остановить фоновый Xray и вернуть прокси", "stop background Xray and restore the proxy"),
    ("очистить экран", "clear the screen"),
    ("выход (или Ctrl+D)", "exit (or Ctrl+D)"),
    ("[dim]сейчас: сценарий %s · язык %s[/dim]", "[dim]now: scenario %s · language %s[/dim]"),
    ("[dim]ссылку можно вставить прямо в строку «›» и нажать Enter[/dim]",
     "[dim]paste a link right at the «›» prompt and press Enter[/dim]"),
    ("[dim]Tab дополняет команду, ↑/↓ — история ввода, Ctrl+D или /quit — выход[/dim]",
     "[dim]Tab completes commands, ↑/↓ — input history, Ctrl+D or /quit — exit[/dim]"),
    ("[dim]выход[/dim]", "[dim]bye[/dim]"),
    ("[dim]Ctrl+D или /quit — выход[/dim]", "[dim]Ctrl+D or /quit — exit[/dim]"),
    ("[yellow]это не похоже на ссылку — вставь vless://, trojan://, vmess://, ss:// "
     "или https://, либо набери /help[/yellow]",
     "[yellow]this does not look like a link — paste vless://, trojan://, vmess://, ss:// "
     "or https://, or type /help[/yellow]"),
    ("[yellow]неизвестная команда /%s — набери /help[/yellow]",
     "[yellow]unknown command /%s — type /help[/yellow]"),
    ("[yellow]сценарий не найден: %s — доступны: %s[/yellow]",
     "[yellow]no such scenario: %s — available: %s[/yellow]"),
    ("[green]сценарий: %s[/green]", "[green]scenario: %s[/green]"),
    ("[yellow]неизвестный язык: %s — доступны: ru, en[/yellow]",
     "[yellow]unknown language: %s — available: ru, en[/yellow]"),
    ("[green]язык: %s[/green]", "[green]language: %s[/green]"),
    # --- глубокий отчёт, прогон и сообщения рантайма
    ("[dim]self-fix: автоматических исправлений не потребовалось[/dim]",
     "[dim]self-fix: no automatic fixes were needed[/dim]"),
    ("время", "time"),
    ("правило", "rule"),
    ("что сделано", "what was done"),
    ("[dim]весь журнал: %s[/dim]", "[dim]full journal: %s[/dim]"),
    ("[red]Xray-core скачан без проверки SHA-256[/red] (MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1)",
     "[red]Xray-core downloaded without SHA-256 verification[/red] (MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1)"),
    ("[dim]SHA-256 Xray-core совпал с %s[/dim]", "[dim]Xray-core SHA-256 matches %s[/dim]"),
    ("[dim]crypt-ссылка расшифрована ключом %s[/dim]", "[dim]crypt link decrypted with key %s[/dim]"),
    ("[yellow]flushdns не выполнен: %s[/yellow]", "[yellow]flushdns failed: %s[/yellow]"),
    ("[green]системный прокси включён:[/green] %s", "[green]system proxy enabled:[/green] %s"),
    ("[green]настройки прокси восстановлены[/green] (ProxyEnable=%s, ProxyServer=%s)",
     "[green]proxy settings restored[/green] (ProxyEnable=%s, ProxyServer=%s)"),
    ("[dim]--auto: пробую %s (%s)[/dim]", "[dim]--auto: trying %s (%s)[/dim]"),
    ("[yellow]не запустился: %s: %s[/yellow]", "[yellow]failed to start: %s: %s[/yellow]"),
    ("[dim]карточки Location и Proxy в тестах отпечатка ждут ответа этих сервисов: если через узел молчит хотя бы один, такая карточка останется в «Collecting Data…». Это маршрут узла, а не отпечаток браузера.[/dim]",
     "[dim]the Location and Proxy cards in fingerprint tests wait for these services: if at least one is silent through the node, the card stays at «Collecting Data…». This is the node route, not the browser fingerprint.[/dim]"),
    ("результат", "result"),
    ("[dim]реестр: pid %s (%s) больше не наш — оставляю как есть[/dim]",
     "[dim]registry: pid %s (%s) is no longer ours — leaving it as is[/dim]"),
    ("[red]server.py не найден рядом с оркестратором — стенд поднять нечем.[/red]",
     "[red]server.py not found next to the orchestrator — cannot start the stand.[/red]"),
    ("[yellow]на порту %s висит прошлый стенд с другим токеном — поднимаю свой на свободном порту[/yellow]",
     "[yellow]a previous stand with another token is on port %s — starting ours on a free port[/yellow]"),
    ("[yellow]туннель стенда: %s[/yellow]", "[yellow]stand tunnel: %s[/yellow]"),
    ("[red]стенд не занял порт %s — смотри %s[/red]", "[red]stand did not take port %s — see %s[/red]"),
    ("[green]профиль AdsPower обновлён[/green] (id %s)", "[green]AdsPower profile updated[/green] (id %s)"),
    ("[green]профиль AdsPower создан[/green] (id %s)", "[green]AdsPower profile created[/green] (id %s)"),
    ("AdsPower: нужен API-ключ", "AdsPower: API key required"),
    ("[dim]стенд не запущен — профиль откроется на пустой странице[/dim]",
     "[dim]stand is not running — the profile will open on a blank page[/dim]"),
    ("[green]браузер AdsPower запущен[/green] (debug_port %s, puppeteer %s)",
     "[green]AdsPower browser started[/green] (debug_port %s, puppeteer %s)"),
    ("[dim]папка профиля %s удалена[/dim]", "[dim]profile folder %s deleted[/dim]"),
    ("Canvas шум: [bold]%s[/bold] [dim](выкл = 0 флагов Masking detected)[/dim]",
     "Canvas noise: [bold]%s[/bold] [dim](off = 0 Masking detected flags)[/dim]"),
    ("Разрешение: [bold]%sx%s[/bold]", "Resolution: [bold]%sx%s[/bold]"),
    ("ОС платформа: [bold]%s[/bold]", "OS platform: [bold]%s[/bold]"),
    ("Cookies файл: [bold]%s[/bold] [dim](JSON / Netscape cookies.txt)[/dim]",
     "Cookies file: [bold]%s[/bold] [dim](JSON / Netscape cookies.txt)[/dim]"),
    ("Sticky-железо: [bold]%sc · %s[/bold] [dim](перегенерировать)[/dim]",
     "Sticky hardware: [bold]%sc · %s[/bold] [dim](regenerate)[/dim]"),
    ("переименовать профиль [dim](папка cookies переедет)[/dim]",
     "rename profile [dim](cookies folder moves)[/dim]"),
    ("клонировать настройки [dim](без cookies и истории)[/dim]",
     "clone settings [dim](without cookies and history)[/dim]"),
    ("удалить профиль [bold red](необратимо, с cookies)[/bold red]",
     "delete profile [bold red](irreversible, with cookies)[/bold red]"),
    ("[dim]%s: %s · порт %s[/dim]", "[dim]%s: %s · port %s[/dim]"),
    ("1-9, Enter — готово", "1-9, Enter — done"),
    ("Путь к файлу cookies (пусто — очистить)", "Path to the cookies file (empty — clear)"),
    ("[red]Файл cookies уже привязан к профилю %s: один файл — один аккаунт, иначе персоны связываются. Возьми отдельный экспорт.[/red]",
     "[red]Cookies file is already bound to profile %s: one file — one account, otherwise personas get linked. Use a separate export.[/red]"),
    ("[green]Cookies привязаны к профилю:[/green] %s", "[green]Cookies bound to profile:[/green] %s"),
    ("[yellow]Файл не найден: %s[/yellow]", "[yellow]File not found: %s[/yellow]"),
    ("[yellow]нужна цифра 1-9 или Enter[/yellow]", "[yellow]enter a digit 1-9 or press Enter[/yellow]"),
    ("новый профиль", "new profile"),
    ("своя папка cookies и свой отпечаток", "own cookies folder and own fingerprint"),
    ("D номер", "D number"),
    ("удалить профиль", "delete profile"),
    ("вместе с cookies и историей", "together with cookies and history"),
    ("R номер", "R number"),
    ("переименовать", "rename"),
    ("папка cookies переезжает", "cookies folder moves"),
    ("C номер", "C number"),
    ("клонировать", "clone"),
    ("настройки без cookies и истории", "settings without cookies and history"),
    ("без профиля", "no profile"),
    ("чистый браузер, cookies не сохраняются", "clean browser, cookies are not saved"),
    ("[bold]профили[/bold]", "[bold]profiles[/bold]"),
    ("номер профиля, N или D/R/C номер", "profile number, N, or D/R/C number"),
    ("имя профиля", "profile name"),
    ("настроить отпечаток сейчас? (y/N)", "configure the fingerprint now? (y/N)"),
    ("[yellow]нет профиля с таким номером[/yellow]", "[yellow]no profile with that number[/yellow]"),
    ("удалить профиль %s вместе с cookies? (y/N)", "delete profile %s together with cookies? (y/N)"),
    ("[green]профиль удалён:[/green] %s", "[green]profile deleted:[/green] %s"),
    ("новое имя профиля", "new profile name"),
    ("[green]профиль переименован:[/green] %s", "[green]profile renamed:[/green] %s"),
    ("имя клона", "clone name"),
    ("[green]клон создан:[/green] %s — настройки скопированы, cookies и история пустые",
     "[green]clone created:[/green] %s — settings copied, cookies and history are empty"),
    ("[yellow]нужен номер из списка, N, D/R/C номер или Enter[/yellow]",
     "[yellow]enter a list number, N, D/R/C number or press Enter[/yellow]"),
    ("[yellow]профиль удалён из меню: запуск продолжится без него[/yellow]",
     "[yellow]profile removed from the menu: the run will continue without it[/yellow]"),
    ("профиль: [bold]%s[/bold] (%s, порт %s)", "profile: [bold]%s[/bold] (%s, port %s)"),
    ("[yellow]импорт cookies (%s): %s[/yellow]", "[yellow]cookies import (%s): %s[/yellow]"),
    ("[yellow]Антидетект-браузер Camoufox ещё не скачан (~90 МБ).[/yellow]",
     "[yellow]The Camoufox anti-detect browser is not downloaded yet (~90 MB).[/yellow]"),
    ("Скачать и установить Camoufox автоматически в 1 клик?",
     "Download and install Camoufox automatically in one click?"),
    ("браузер", "browser"),
    ("[cyan]Изолированный Camoufox [%s]:[/cyan] %sx%s (%s), гео %s, таймзона %s, WebRTC: %s",
     "[cyan]Isolated Camoufox [%s]:[/cyan] %sx%s (%s), geo %s, timezone %s, WebRTC: %s"),
    ("[dim]изолированный браузер открыт (Job Object: %s PID); закрой окно браузера или нажми Ctrl+C[/dim]",
     "[dim]isolated browser is open (Job Object: %s PID); close the browser window or press Ctrl+C[/dim]"),
    ("[green]Ephemeral-сессия уничтожена (затёрто чувствительных БД: %s)[/green]",
     "[green]Ephemeral session destroyed (sensitive DBs wiped: %s)[/green]"),
    ("[bold red]изолированный браузер не запустился:[/bold red] %s: %s",
     "[bold red]isolated browser did not start:[/bold red] %s: %s"),
    ("[cyan]Geo-Resident Camoufox:[/cyan] экран %sx%s (%s), гео %s, таймзона %s, локали %s, WebRTC: %s",
     "[cyan]Geo-Resident Camoufox:[/cyan] screen %sx%s (%s), geo %s, timezone %s, locales %s, WebRTC: %s"),
    ("[dim]импортировано cookies: %s[/dim]", "[dim]cookies imported: %s[/dim]"),
    ("[dim]браузер открыт — закрой окно браузера или нажми Ctrl+C[/dim]",
     "[dim]browser is open — close the browser window or press Ctrl+C[/dim]"),
    ("[bold red]браузер не запустился:[/bold red] %s: %s",
     "[bold red]browser did not start:[/bold red] %s: %s"),
    ("[dim]проверь параметры без окна: uv run python smoke_camoufox.py[/dim]",
     "[dim]check the options headless: uv run python smoke_camoufox.py[/dim]"),
    ("[dim]стенд %s пока не отвечает через SOCKS (%s), попытка %s/%s, жду %s с[/dim]",
     "[dim]stand %s does not answer via SOCKS yet (%s), attempt %s/%s, waiting %s s[/dim]"),
    ("[yellow]Camoufox не установлен — рентген без браузерной части (uv sync --extra browser)[/yellow]",
     "[yellow]Camoufox is not installed — X-ray without the browser part (uv sync --extra browser)[/yellow]"),
    ("[red]стенд недоступен через SOCKS5: %s[/red]", "[red]stand is unreachable via SOCKS5: %s[/red]"),
    ("[yellow]новый trycloudflare-адрес иногда оживает через 5–10 с; подожди и повтори, либо подними стенд заново[/yellow]",
     "[yellow]a new trycloudflare address sometimes comes alive after 5–10 s; wait and retry, or restart the stand[/yellow]"),
    ("[red]Camoufox не открыл %s: %s[/red]", "[red]Camoufox did not open %s: %s[/red]"),
    ("[dim]это DNS или таймаут туннеля: до стенда браузер не дошёл, телеметрии не будет[/dim]",
     "[dim]this is DNS or a tunnel timeout: the browser did not reach the stand, no telemetry will come[/dim]"),
    ("[yellow]headless-прогон не удался: %s: %s[/yellow]", "[yellow]headless run failed: %s: %s[/yellow]"),
    ("[red]стенд не прислал телеметрию за %s с: %s[/red]",
     "[red]the stand sent no telemetry within %s s: %s[/red]"),
    ("[dim]страница стенда открылась; подробности — «Стенд» и GET/POST в .runtime/stand.log[/dim]",
     "[dim]the stand page opened; details are under «Stand» and GET/POST in .runtime/stand.log[/dim]"),
    ("переключаю на %s...", "switching to %s..."),
    ("[yellow]Xray не поднялся на %s: %s[/yellow]", "[yellow]Xray did not start on %s: %s[/yellow]"),
    ("[yellow]%s: выход заблокирован — выберите другой узел[/yellow]",
     "[yellow]%s: exit blocked — choose another node[/yellow]"),
    ("[green]узел: %s, выход %s (%s)[/green]", "[green]node: %s, exit %s (%s)[/green]"),
    ("[dim]профиль %s, прокси socks5://127.0.0.1:%s, таймзона %s, язык %s[/dim]",
     "[dim]profile %s, proxy socks5://127.0.0.1:%s, timezone %s, language %s[/dim]"),
    ("[yellow]повторный замер не дал телеметрии (%s: %s)[/yellow]",
     "[yellow]the re-measurement gave no telemetry (%s: %s)[/yellow]"),
    ("[green]профиль: %s[/green] — пункт 2 откроет браузер с его папкой cookies и отпечатком",
     "[green]profile: %s[/green] — option 2 opens the browser with its cookies folder and fingerprint"),
    ("[yellow]нужен номер узла подписки или P[/yellow]", "[yellow]enter a subscription node number or P[/yellow]"),
    ("[yellow]%s: выход заблокирован — узел не сменён[/yellow]",
     "[yellow]%s: exit blocked — node not changed[/yellow]"),
    ("[yellow]браузерный прогон не дал телеметрии (%s: %s): автопочинке нечего сверять. Проверь стенд, туннель и Camoufox (uv sync --extra browser).[/yellow]",
     "[yellow]the browser run gave no telemetry (%s: %s): auto-fix has nothing to compare. Check the stand, tunnel and Camoufox (uv sync --extra browser).[/yellow]"),
    ("[yellow]из клиента не чинится: %s. Это свойство выходного узла (TCP-стек, ASN, отпечаток httpx-пробы) — поможет только другой узел или residential-прокси.[/yellow]",
     "[yellow]not fixable from the client: %s. This is a property of the exit node (TCP stack, ASN, httpx probe fingerprint) — only another node or a residential proxy will help.[/yellow]"),
    ("[bold]%s[/bold]   UDP включён, TLS-сниффинг", "[bold]%s[/bold]   UDP enabled, TLS sniffing"),
    ("[yellow]свободных портов меньше, чем узлов: оценю %s[/yellow]",
     "[yellow]fewer free ports than nodes: measuring %s[/yellow]"),
    ("связь", "link"),
    ("[yellow]в подписке нет чистых выходов: «чисто» ставится только когда риск 0 подтвердили два источника репутации. Для «серых» сайтов нужен residential-прокси.[/yellow]",
     "[yellow]the subscription has no clean exits: «clean» is set only when risk 0 is confirmed by two reputation sources. «Grey» sites need a residential proxy.[/yellow]"),
    ("[dim]top-3: %s. %s — %s %s риск %s[/dim]", "[dim]top-3: %s. %s — %s %s risk %s[/dim]"),
    ("[dim]оценка узлов из кэша: %s шт., замер %s ([bold]--score[/bold] — обновить)[/dim]",
     "[dim]node scores from cache: %s items, measured %s ([bold]--score[/bold] to refresh)[/dim]"),
    ("значение", "value"),
    ("HWID в Happ", "HWID in Happ"),
    ("[bold]1[/bold] свой HWID, [bold]2[/bold] взять из Happ, [bold]3[/bold] прописать наш в Happ, Enter — назад",
     "[bold]1[/bold] own HWID, [bold]2[/bold] take from Happ, [bold]3[/bold] write ours into Happ, Enter — back"),
    ("HWID (как в панели или в Happ: Copy HWID)", "HWID (as in the panel or in Happ: Copy HWID)"),
    ("[green]HWID сохранён:[/green] %s", "[green]HWID saved:[/green] %s"),
    ("[yellow]Happ не хранит HWID на диске: открой Happ → подписка → Copy HWID и вставь пунктом 1[/yellow]",
     "[yellow]Happ does not keep HWID on disk: open Happ → subscription → Copy HWID and paste via option 1[/yellow]"),
    ("[green]HWID взят из Happ:[/green] %s", "[green]HWID taken from Happ:[/green] %s"),
    ("[yellow]Happ на диске не найден — прописывать некуда[/yellow]",
     "[yellow]Happ was not found on disk — nowhere to write it[/yellow]"),
    ("[yellow]прежнего HWID в Happ не сохранено[/yellow]", "[yellow]no previous HWID was saved in Happ[/yellow]"),
    ("[green]в Happ возвращён прежний HWID[/green] %s", "[green]previous HWID restored in Happ[/green] %s"),
    ("[yellow]1, 2, 3, 4 или Enter[/yellow]", "[yellow]1, 2, 3, 4 or Enter[/yellow]"),
    ("[bold]язык интерфейса / interface language[/bold]", "[bold]interface language[/bold]"),
    ("components — компоненты", "components"),
    ("статус и докачка Xray/Camoufox в 1 клик", "status and one-click download of Xray/Camoufox"),
    ("hwid — HWID для VPN-подписки", "hwid — HWID for the VPN subscription"),
    ("идентификатор X-HWID, который уходит в VLESS-подписку / Happ",
     "the X-HWID identifier sent in the VLESS subscription / Happ"),
    ("[dim]из state.json убрана полная ссылка подписки: осталась маска[/dim]",
     "[dim]the full subscription link was removed from state.json: only a mask remains[/dim]"),
    ("[dim]полная ссылка не сохраняется: в state.json осталась маска без UUID/токена. Повтор без вставки — MIRRORWAF_STORE_SUBSCRIPTION=1[/dim]",
     "[dim]the full link is not stored: state.json keeps a mask without UUID/token. Reuse without pasting — MIRRORWAF_STORE_SUBSCRIPTION=1[/dim]"),
    ("[yellow]последняя ссылка хранится открытым текстом:[/yellow] %s (сохранена %s)",
     "[yellow]the last link is stored in plain text:[/yellow] %s (saved %s)"),
    ("Ссылка [dim](Enter — взять последнюю)[/dim]", "Link [dim](Enter — use the last one)[/dim]"),
    ("[dim]беру последнюю сохранённую ссылку[/dim]", "[dim]using the last saved link[/dim]"),
    ("[dim]последняя ссылка скрыта (%s, %s) — UUID и токен в state.json не пишутся, вставь ссылку заново[/dim]",
     "[dim]the last link is hidden (%s, %s) — UUID and token are not written to state.json, paste the link again[/dim]"),
    ("Вставь ссылку (vless/trojan/vmess/ss/socks5/http-прокси, https:// подписка, v2raytun://crypt/...)",
     "Paste a link (vless/trojan/vmess/ss/socks5/http proxy, https:// subscription, v2raytun://crypt/...)"),
    ("[red]ссылки нет, а консоль не интерактивна.[/red] Передай её аргументом: orchestrator.py --link <ссылка>",
     "[red]no link given and the console is not interactive.[/red] Pass it as an argument: orchestrator.py --link <link>"),
    ("[dim]Happ стоит на этой машине: HWID можно взять из него или прописать наш в Happ — пункт %s меню[/dim]",
     "[dim]Happ is installed on this machine: HWID can be taken from it or ours written into Happ — menu option %s[/dim]"),
    ("[green]снято по реестру: %s[/green]", "[green]taken from the registry: %s[/green]"),
    ("[bold red]уже работает другой MirrorWAF[/bold red] — закрой его окно. Блокировка снимается сама, когда тот процесс завершится",
     "[bold red]another MirrorWAF is already running[/bold red] — close its window. The lock is released automatically when that process exits"),
    ("[yellow]зачистка процессов прошлого запуска: %s[/yellow]", "[yellow]cleaning up processes from the previous run: %s[/yellow]"),
    ("[dim]X-HWID перезаписан: %s — сохранён в %s[/dim]", "[dim]X-HWID overwritten: %s — saved to %s[/dim]"),
    ("[dim]оценка узлов: IP, ASN, флаги хостинга, fraud score и WAF[/dim]",
     "[dim]node scoring: IP, ASN, hosting flags, fraud score and WAF[/dim]"),
    ("[bold red]ни один узел не прошёл замер (нет выхода в сеть)[/bold red]",
     "[bold red]no node passed the measurement (no network exit)[/bold red]"),
    ("[dim]чистых выходов нет — беру с наименьшим риском[/dim]",
     "[dim]no clean exits — taking the lowest risk[/dim]"),
    ("[dim]режим --auto: перебираю узлы, пока не найду живой[/dim]",
     "[dim]--auto mode: trying nodes until a live one is found[/dim]"),
    ("[bold red]--auto: живых узлов не найдено[/bold red]", "[bold red]--auto: no live nodes found[/bold red]"),
    ("выбран: [bold]%s[/bold] (%s)", "selected: [bold]%s[/bold] (%s)"),
    ("[dim]весь трафик Windows пойдёт через Xray; настройки вернутся при выходе[/dim]",
     "[dim]all Windows traffic will go through Xray; settings will be restored on exit[/dim]"),
    ("[bold red]узел заблокирован — выбери другой[/bold red]", "[bold red]node is blocked — choose another[/bold red]"),
    ("поднимаю стенд и туннель...", "starting the stand and tunnel..."),
    ("[yellow]внешний адрес стенда не получен — повторяю попытку[/yellow]",
     "[yellow]the stand public address was not obtained — retrying[/yellow]"),
    ("повторяю туннель...", "retrying the tunnel..."),
    ("[green]стенд поднят и связан с контуром[/green]", "[green]stand is up and linked to the contour[/green]"),
    ("[yellow]внешний адрес стенда не получен — проверь tunnel в server.py[/yellow]",
     "[yellow]the stand public address was not obtained — check tunnel in server.py[/yellow]"),
    ("замкнутый прогон: headless-браузер через VPN-петлю...",
     "closed-loop run: headless browser through the VPN loop..."),
    ("[yellow]«Зеркало» без внешнего адреса стенда: рентген не собрать, проверь tunnel в server.py[/yellow]",
     "[yellow]«Mirror» without a public stand address: cannot collect the X-ray, check tunnel in server.py[/yellow]"),
    ("Enter — остановить Xray и восстановить прокси", "Enter — stop Xray and restore the proxy"),
    ("[dim]Xray остановлен[/dim]", "[dim]Xray stopped[/dim]"),
    ("[red]отчёт не сохранён: %s[/red]", "[red]report not saved: %s[/red]"),
    ("[green]отчёт сохранён:[/green] %s", "[green]report saved:[/green] %s"),
    ("[yellow]история не записана: %s[/yellow]", "[yellow]history not recorded: %s[/yellow]"),
    ("когда", "when"),
    ("режим", "mode"),
    ("норма/внимание/критично", "ok/warn/alert"),
    ("системный прокси", "system proxy"),
    ("оценка узлов", "node scoring"),
    ("отчёт JSON", "JSON report"),
    ("отчёт HTML", "HTML report"),
    ("[yellow]номер узла вне таблицы — при запуске будет ошибка[/yellow]",
     "[yellow]node number is outside the table — startup will fail[/yellow]"),
    ("[red]стенд в сборке недоступен: %s: %s[/red]", "[red]stand is unavailable in the build: %s: %s[/red]"),
    ("[bold]Enter[/bold] — закрыть, [bold]1–%s[/bold] — новый прогон",
     "[bold]Enter[/bold] — close, [bold]1–%s[/bold] — new run"),
    ("[dim]--link игнорируется: ссылки берутся из --subs-file[/dim]",
     "[dim]--link is ignored: links come from --subs-file[/dim]"),
    ("\n[bold]подписка %s/%s[/bold] [dim]%s[/dim]",
     "\n[bold]subscription %s/%s[/bold] [dim]%s[/dim]"),
    ("\n[yellow]прервано[/yellow]", "\n[yellow]interrupted[/yellow]"),
    ("[red]конфиг: --scenario используется только вместе с --config[/red]",
     "[red]config: --scenario is used only together with --config[/red]"),
    ("[red]конфиг: %s[/red]", "[red]config: %s[/red]"),
    # --- зеркало: аудит изоляции, компоненты и пробы (mirrorwaf)
    ("Аудит изоляции браузера — %s/100 (OK)", "Browser isolation audit — %s/100 (OK)"),
    ("Аудит изоляции браузера — %s/100 (БЛОК)", "Browser isolation audit — %s/100 (BLOCKED)"),
    ("[yellow]ПРЕДУПР.[/yellow]", "[yellow]WARN[/yellow]"),
    ("[bold red]ОШИБКА[/bold red]", "[bold red]ERROR[/bold red]"),
    ("БЛОК", "BLOCKED"),
    ("Компоненты MirrorWAF", "MirrorWAF components"),
    ("Компонент", "Component"),
    ("Статус", "Status"),
    ("Назначение", "Purpose"),
    ("[green]ГОТОВ[/green]", "[green]READY[/green]"),
    ("[yellow]НЕ СКАЧАН[/yellow]", "[yellow]NOT DOWNLOADED[/yellow]"),
    ("[dim]авто при стенде[/dim]", "[dim]auto with the stand[/dim]"),
    ("Туннель VLESS / SOCKS5", "VLESS / SOCKS5 tunnel"),
    ("Туннель для режима «Зеркало»", "Tunnel for the «Mirror» mode"),
    ("Изолированный антидетект-браузер (~90 МБ)", "Isolated anti-detect browser (~90 MB)"),
    ("[cyan]Устанавливаю модуль Camoufox (Python 3.12 с готовыми wheel-пакетами)...[/cyan]",
     "[cyan]Installing the Camoufox module (Python 3.12 with ready wheels)...[/cyan]"),
    ("[cyan]Скачиваю движок браузера Camoufox (~90 МБ)...[/cyan]",
     "[cyan]Downloading the Camoufox browser engine (~90 MB)...[/cyan]"),
    ("[bold red]Ошибка загрузки движка Camoufox.[/bold red]",
     "[bold red]Failed to download the Camoufox engine.[/bold red]"),
    ("[bold red]Не удалось установить пакет camoufox.[/bold red]",
     "[bold red]Failed to install the camoufox package.[/bold red]"),
    ("[bold green]Camoufox готов к работе![/bold green]", "[bold green]Camoufox is ready![/bold green]"),
    ("[green]Все компоненты уже установлены.[/green]", "[green]All components are already installed.[/green]"),
    ("Скачать недостающие компоненты автоматически сейчас?",
     "Download the missing components automatically now?"),
    ("[green]Xray Core установлен.[/green]", "[green]Xray Core installed.[/green]"),
    ("[red]Не удалось скачать Xray: %s[/red]", "[red]Failed to download Xray: %s[/red]"),
    ("SOCKS5 %s:%s подтверждён", "SOCKS5 %s:%s confirmed"),
    ("SOCKS5 %s:%s не отвечает — риск утечки реального IP",
     "SOCKS5 %s:%s does not answer — risk of real IP leak"),
    ("DNS идёт строго через SOCKS5, DoH отключён", "DNS goes strictly through SOCKS5, DoH is off"),
    ("Возможна утечка DNS мимо туннеля", "DNS may leak outside the tunnel"),
    ("WebRTC вырезан (--paranoid)", "WebRTC removed (--paranoid)"),
    ("WebRTC C++ спуфинг (LAN/host заблокированы, API живой)",
     "WebRTC C++ spoofing (LAN/host blocked, API alive)"),
    ("WebRTC открыт без защиты — возможна утечка локального/внешнего IP",
     "WebRTC is open without protection — local/public IP may leak"),
    ("Список исключений прокси пуст", "Proxy bypass list is empty"),
    ("Есть исключения no_proxies_on — часть трафика может идти напрямую",
     "no_proxies_on exceptions exist — some traffic may go direct"),
    ("Телеметрия Mozilla и captive portal отключены", "Mozilla telemetry and captive portal are off"),
    ("Фоновая телеметрия Firefox не отключена полностью", "Firefox background telemetry is not fully disabled"),
    ("Окружение очищено от прокси-переменных и реальных путей профиля хоста",
     "Environment cleaned of proxy variables and real host profile paths"),
    ("В окружении остались переменные: %s", "Environment still has variables: %s"),
    ("Включён Total Cookie Protection (dFPI — как в стоковом Firefox)",
     "Total Cookie Protection is on (dFPI — like stock Firefox)"),
    ("Total Cookie Protection не активен", "Total Cookie Protection is not active"),
    ("Параноидальный режим (--paranoid)", "Paranoid mode (--paranoid)"),
    ("Антифрод-чистота: WebRTC/Beacon/Gamepad/Geo без аномалий",
     "Anti-fraud cleanliness: WebRTC/Beacon/Gamepad/Geo without anomalies"),
    ("Несогласованные флаги приватности/антифрода", "Inconsistent privacy/anti-fraud flags"),
    ("пропущено %s из %s, блокируют: %s", "passed %s of %s, blocked by: %s"),
    ("пропущено %s из %s", "passed %s of %s"),
    ("таймаут", "timeout"),
    ("хостинг/датацентр", "hosting/datacenter"),
    ("прокси/VPN", "proxy/VPN"),
    ("абуз", "abuse"),
    ("спам-базы (%s)", "spam lists (%s)"),
    ("SOCKS5: метод авторизации отклонён", "SOCKS5: authentication method rejected"),
    ("SOCKS5: соединение закрыто до конца ответа", "SOCKS5: connection closed before the reply ended"),
    ("SOCKS5: неверная версия ответа %s", "SOCKS5: bad reply version %s"),
    ("SOCKS5: код ошибки %s", "SOCKS5: error code %s"),
    ("SOCKS5: неизвестный тип адреса %s", "SOCKS5: unknown address type %s"),
    ("SOCKS5: имя хоста длиннее 255 байт", "SOCKS5: hostname is longer than 255 bytes"),
    ("Некорректный ответ SOCKS5: %s", "Bad SOCKS5 reply: %s"),
    ("SOCKS5 отклонил метод авторизации NO_AUTH", "SOCKS5 rejected the NO_AUTH method"),
    ("SOCKS5 %s:%s активен", "SOCKS5 %s:%s is active"),
    ("SOCKS5 %s:%s недоступен: %s", "SOCKS5 %s:%s is unreachable: %s"),
    ("Небезопасное имя профиля: %s", "Unsafe profile name: %s"),
    ("Выход пути сессии за пределы base_dir: %s", "Session path escapes base_dir: %s"),
    ("Kill-Switch заблокировал запуск браузера: %s", "Kill-Switch blocked the browser launch: %s"),
    ("Неподдерживаемый протокол Xray: %s", "Unsupported Xray protocol: %s"),
    ("проба вернула не ProbeResult", "probe did not return a ProbeResult"),
    ("неизвестный статус пробы: %s", "unknown probe status: %s"),
    ("системный прокси на этой ОС недоступен: нужен macOS (networksetup) или GNOME (gsettings); запусти без --system-proxy",
     "system proxy is unavailable on this OS: macOS (networksetup) or GNOME (gsettings) is required; run without --system-proxy"),
    ("системный прокси на этой ОС недоступен: нужен macOS (networksetup) или GNOME (gsettings)",
     "system proxy is unavailable on this OS: macOS (networksetup) or GNOME (gsettings) is required"),
    ("снимок системного прокси не от этой ОС", "system proxy snapshot is from another OS"),
    ("Ключ AdsPower не найден.\n\nAdsPower -> Настройки -> API (Local API) -> скопируй ключ, затем запусти:\n"
     "  uv run python orchestrator.py --adspower-key <ключ>\n\n"
     "Ключ запоминается в .runtime/state.json и больше не понадобится.",
     "AdsPower key not found.\n\nAdsPower -> Settings -> API (Local API) -> copy the key, then run:\n"
     "  uv run python orchestrator.py --adspower-key <key>\n\n"
     "The key is stored in .runtime/state.json and will not be asked again."),
    ("[yellow]Антидетект-браузер не установлен.[/yellow]\n\n  uv sync --extra browser\n"
     "  uv run python -m camoufox fetch",
     "[yellow]The anti-detect browser is not installed.[/yellow]\n\n  uv sync --extra browser\n"
     "  uv run python -m camoufox fetch"),
)

_MARKUP_RE = re.compile(r"\[/?[a-zA-Z][^\]]*\]")


def _compile_rule(ru: str, en: str) -> tuple[re.Pattern[str], str]:
    parts = [re.escape(part) for part in ru.split("%s")]
    return re.compile("^" + "(.+?)".join(parts) + "$", re.S), en


_RULES_RAW = tuple(_compile_rule(ru, en) for ru, en in TRANSLATIONS)
_RULES_BARE = tuple(
    _compile_rule(_MARKUP_RE.sub("", ru), _MARKUP_RE.sub("", en)) for ru, en in TRANSLATIONS
)


def translate_text(text: str) -> str:
    """Переводит готовое сообщение на язык интерфейса; незнакомое оставляет как есть.

    Второй проход нужен вложенным кускам: ``зеркало: что видит браузер (узел … -> выход …)``
    переводится по частям, и подставленный кусок тоже должен стать английским.
    """
    if _LANG == "ru" or not text:
        return text
    first = _translate_once(text)
    return _translate_once(first) if first != text else first


def _translate_once(text: str) -> str:
    for rules, value in ((_RULES_RAW, text), (_RULES_BARE, _MARKUP_RE.sub("", text))):
        for pattern, english in rules:
            match = pattern.match(value)
            if match:
                groups = match.groups()
                return english % groups if groups else english
    return text


class LocalizedConsole(Console):
    """Console, которая переводит тексты на язык интерфейса в момент печати.

    Перевод на выходе, а не в сотнях вызовов: строки кода остаются русскими
    (это язык разработки), а пользователь с английской локалью видит английский.
    """

    def print(self, *objects: Any, **kwargs: Any) -> None:
        if _LANG != "ru":
            objects = tuple(_localize_object(item) for item in objects)
        super().print(*objects, **kwargs)

    def log(self, *objects: Any, **kwargs: Any) -> None:
        if _LANG != "ru":
            objects = tuple(_localize_object(item) for item in objects)
        super().log(*objects, **kwargs)

    def rule(self, title: Any = "", **kwargs: Any) -> None:
        if _LANG != "ru" and isinstance(title, str):
            title = translate_text(title)
        super().rule(title, **kwargs)


def _localize_object(item: Any) -> Any:
    """Переводит строку, Text, ячейки таблицы и заголовок панели."""
    from rich.text import Text

    if isinstance(item, str):
        return translate_text(item)
    if isinstance(item, Text):
        translated = translate_text(item.plain)
        if translated == item.plain:
            return item
        fresh = Text(translated)
        spans = {span.style for span in item.spans}
        if len(spans) == 1:
            # Один стиль на всю строку (цветная метка статуса) — сохраняем его.
            fresh.stylize(next(iter(spans)))
        return fresh
    if isinstance(item, Table):
        if item.title is not None:
            item.title = _localize_object(item.title)
        for column in item.columns:
            if column.header is not None:
                column.header = _localize_object(column.header)
            cells = getattr(column, "_cells", ())
            for index, cell in enumerate(cells):
                cells[index] = _localize_object(cell)
        return item
    if isinstance(item, Panel):
        if item.title is not None:
            item.title = _localize_object(item.title)
        item.renderable = _localize_object(item.renderable)
        return item
    if hasattr(item, "renderable"):
        item.renderable = _localize_object(item.renderable)
        return item
    return item


for _stream in (sys.stdout, sys.stderr):
    if not _stream.isatty():
        # Перенаправленный вывод на Windows кодируется cp1251/cp866, и Rich
        # падает на «≥» и других Unicode-символах. Пишем в файл/пайп как UTF-8.
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            pass

console = LocalizedConsole()

_CURRENT_XRAY: subprocess.Popen | None = None


# --------------------------------------------------------------------------
# состояние: HWID устройства и прежнее значение ProxyEnable
# --------------------------------------------------------------------------

def load_state() -> dict[str, Any]:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def harden_secret_file(path: Path) -> None:
    """Закрывает файл с секретами от других пользователей (на POSIX — режим 0600)."""
    if os.name == "nt":
        return
    try:
        path.chmod(0o600)
    except OSError:
        pass


def save_state(state: dict[str, Any]) -> None:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    harden_secret_file(STATE_FILE)


def apply_hwid(value: str) -> str:
    """Перезаписывает сохранённый X-HWID устройства.

    Нужно, когда на этой же машине стоит клиент Happ: панели с HWID-лимитом
    считают каждый новый идентификатор новым устройством, поэтому оба клиента
    должны предъявлять один и тот же HWID и занимать один слот.
    """
    hwid = value.strip()
    if not hwid:
        raise ValueError("--hwid: пустая строка")
    if len(hwid) > 128:
        raise ValueError("--hwid: строка длиннее 128 символов — это не похоже на HWID")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in hwid):
        raise ValueError("--hwid: пробелы и управляющие символы недопустимы")
    state = load_state()
    state["hwid"] = hwid
    state["hwid_source"] = "manual"
    save_state(state)
    return hwid


# Happ (FlyFrog LLC) держит настройки в реестре QSettings: организация Happ,
# группа OrganizationDefaults. Подписки — в Preferences/Subscriptions, и там же
# лежит subsAlternativeHWID: если он задан, панель видит именно его вместо
# вычисленного по железу. Другого места с HWID на диске нет.
HAPP_REG_SUBS = r"Software\Happ\OrganizationDefaults\Preferences\Subscriptions"
HAPP_HWID_VALUE = "subsAlternativeHWID"


def happ_dir() -> Path | None:
    """Каталог установленного Happ или None, если клиента на диске нет."""
    candidates: list[Path] = []
    if winreg is not None:
        for root, path in (
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        ):
            try:
                key = winreg.OpenKey(root, path)
            except OSError:
                continue
            try:
                for index in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        sub = winreg.OpenKey(key, winreg.EnumKey(key, index))
                    except OSError:
                        continue
                    try:
                        name = str(winreg.QueryValueEx(sub, "DisplayName")[0])
                        if not name.lower().startswith("happ"):
                            continue
                        location = str(winreg.QueryValueEx(sub, "InstallLocation")[0] or "")
                    except OSError:
                        continue
                    finally:
                        sub.Close()
                    if location.strip():
                        candidates.append(Path(location.strip()))
            finally:
                key.Close()
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    candidates.append(Path(program_files) / "FlyFrogLLC" / "Happ")
    for candidate in candidates:
        try:
            if candidate.is_dir():
                return candidate
        except OSError:
            continue
    return None


def happ_hwid() -> str | None:
    """HWID, который Happ предъявляет подписке, если он сохранён на диске.

    При заданном Alternative HWID панель видит его — это единственный HWID Happ,
    который можно прочитать. Иначе клиент считает идентификатор по железу при
    запуске и на диск его не пишет: такой HWID берётся только из окна Happ
    (кнопка «Copy HWID») и вставляется в меню вручную.
    """
    if winreg is None:
        return None
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, HAPP_REG_SUBS)
    except OSError:
        return None
    try:
        value = str(winreg.QueryValueEx(key, HAPP_HWID_VALUE)[0] or "").strip()
    except OSError:
        return None
    finally:
        key.Close()
    return value or None


def happ_write_hwid(value: str) -> str | None:
    """Прописывает HWID в Alternative HWID Happ, возвращает прежнее значение.

    После этого Happ отправляет в подписку наш HWID: панель видит один слот
    устройства и на клиент, и на скрипт. Прежнее значение запоминается в
    состоянии, чтобы связку можно было отменить.
    """
    if winreg is None:
        raise RuntimeError("реестр недоступен: связка с Happ работает только на Windows")
    previous = happ_hwid()
    if previous:
        state = load_state()
        state.setdefault("happ_prev_hwid", previous)
        save_state(state)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, HAPP_REG_SUBS, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, HAPP_HWID_VALUE, 0, winreg.REG_SZ, value)
    except OSError as exc:
        raise RuntimeError(
            f"реестр Happ недоступен на запись ({exc.winerror if hasattr(exc, 'winerror') else exc}): "
            "запусти MirrorWAF от того же пользователя, что и Happ, без ограничений песочницы"
        ) from exc
    return previous


def device_hwid() -> str:
    """Стабильный HWID устройства: генерируется один раз и кэшируется.

    Панели с HWID-лимитом (Remnawave и подобные) считают каждую новую пару
    «подписка + HWID» новым устройством, поэтому идентификатор нельзя менять
    при каждом запуске. Первый запуск пробует взять HWID из установленного
    Happ — тогда оба клиента сразу занимают один слот, а не два.
    """
    state = load_state()
    hwid = state.get("hwid")
    if hwid:
        return hwid
    from_happ = happ_hwid()
    if from_happ:
        state["hwid"] = from_happ
        state["hwid_source"] = "happ"
        save_state(state)
        return from_happ
    import uuid

    hwid = str(uuid.uuid4())
    state["hwid"] = hwid
    state["hwid_source"] = "generated"
    save_state(state)
    return hwid


# --------------------------------------------------------------------------
# Self-Fix Engine: журнал автоисправлений
# --------------------------------------------------------------------------

SELF_FIX_LOG = RUNTIME_DIR / "self_fix.json"
SELF_FIX_LIMIT = 40


class SelfFix:
    """Журнал автоматических исправлений среды.

    Каждое сработавшее правило попадает в консоль и в .runtime/self_fix.json:
    консоль — единственный интерфейс, файл нужен для разбора после запуска.
    Старые записи вытесняются, файл не растёт бесконечно.
    """

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        try:
            data = json.loads(SELF_FIX_LOG.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = []
        if isinstance(data, list):
            self.entries = [item for item in data if isinstance(item, dict)][-SELF_FIX_LIMIT:]

    def apply(self, code: str, title: str, detail: str) -> dict[str, Any]:
        entry = {
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "code": code,
            "title": title,
            "detail": detail,
        }
        self.entries = (self.entries + [entry])[-SELF_FIX_LIMIT:]
        try:
            RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
            SELF_FIX_LOG.write_text(
                json.dumps(self.entries, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError:
            pass
        console.print(f"[blue]self-fix[/blue] [bold]{title}[/bold] [dim]— {detail}[/dim]")
        return entry

    def report(self) -> None:
        if not self.entries:
            console.print("[dim]self-fix: автоматических исправлений не потребовалось[/dim]")
            return
        table = Table(title="Автоматически исправлено (Self-Fix Log)", show_header=True)
        table.add_column("время", style="dim", no_wrap=True)
        table.add_column("правило", style="bold")
        table.add_column("что сделано", overflow="fold")
        for entry in self.entries[-8:]:
            moment = str(entry.get("at", ""))[11:19] or "—"
            table.add_row(moment, str(entry.get("title", "?")), str(entry.get("detail", "")))
        console.print(table)
        console.print(f"[dim]весь журнал: {SELF_FIX_LOG.relative_to(ROOT)}[/dim]")


_SELF_FIX: SelfFix | None = None


def self_fix() -> SelfFix:
    global _SELF_FIX
    if _SELF_FIX is None:
        _SELF_FIX = SelfFix()
    return _SELF_FIX


def ensure_runtime() -> None:
    """Каталог .runtime без которого теряются состояние, журналы и конфиг Xray."""
    if RUNTIME_DIR.is_dir():
        return
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    self_fix().apply(
        "runtime-dir", "Создан рабочий каталог", f"{RUNTIME_DIR.relative_to(ROOT)} отсутствовал"
    )


def repair_state() -> None:
    """Битый state.json от прошлого запуска: откладываем и начинаем с чистого."""
    if not STATE_FILE.is_file():
        return
    try:
        json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        backup = STATE_FILE.with_suffix(".json.bad")
        try:
            STATE_FILE.replace(backup)
        except OSError:
            return
        self_fix().apply(
            "state-corrupt",
            "Битый state.json отложен",
            f"{type(exc).__name__}: файл сохранён как .runtime/{backup.name}",
        )
        return
    scrub_stored_link()


def recover_stale_proxy(port: int = DEFAULT_PORT) -> None:
    """Прокси Windows, оставшийся включённым после аварийного выхода.

    Скрипт пишет ProxyEnable=1 и возвращает снимок в atexit. Если процесс убили
    (закрытый терминал, перезагрузка), интернет остаётся направленным на мёртвый
    127.0.0.1:10808 — тогда снимок возвращается здесь, до любых новых правок.
    """
    backup = load_state().get("proxy_backup")
    if not isinstance(backup, dict):
        return
    if _read_proxy_enable() != 1:
        return
    if port_busy(port):
        return
    restore_system_proxy()
    self_fix().apply(
        "stale-proxy",
        "Возвращены настройки прокси Windows",
        f"ProxyEnable=1 остался от прошлого запуска, порт {port} никто не слушает — "
        f"вернул ProxyEnable={backup.get('enable')}, ProxyServer={backup.get('server') or '—'}",
    )


# --------------------------------------------------------------------------
# ядро Xray
# --------------------------------------------------------------------------

def find_xray(explicit: str | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    if os.getenv("XRAY_PATH"):
        candidates.append(Path(os.environ["XRAY_PATH"]))
    candidates += [
        BIN_DIR / "xray" / "xray.exe",
        BIN_DIR / "xray.exe",
    ]
    for path in candidates:
        if path.is_file():
            return path.resolve()
    return None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_sha256(value: str) -> str | None:
    """Достаёт 64 hex из «sha256:…», «SHA2-256= …» или «<hex>  файл»."""
    match = re.search(r"\b[0-9a-fA-F]{64}\b", value or "")
    return match.group(0).lower() if match else None


def _pinned_xray_digest() -> tuple[str, str] | None:
    """Явный хэш оператора: MIRRORWAF_XRAY_SHA256 или bin/xray.sha256."""
    expected = _normalize_sha256(os.getenv("MIRRORWAF_XRAY_SHA256", ""))
    if expected:
        return expected, "MIRRORWAF_XRAY_SHA256"
    try:
        lines = XRAY_PIN_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        expected = _normalize_sha256(line)
        if expected:
            return expected, str(XRAY_PIN_FILE)
    return None


def _release_xray_digest() -> tuple[str, str] | None:
    """Официальный хэш: digest ассета из GitHub API, иначе .dgst рядом с архивом."""
    headers = {"User-Agent": "MirrorWAF/1.0"}
    try:
        request = urllib.request.Request(XRAY_RELEASE_API, headers=headers)
        with urllib.request.urlopen(request, timeout=20) as response:
            release = json.loads(response.read().decode("utf-8"))
        for asset in release.get("assets") or []:
            if asset.get("name") != XRAY_ASSET:
                continue
            expected = _normalize_sha256(str(asset.get("digest") or ""))
            if expected:
                return expected, "GitHub API"
            dgst_url = f"{asset.get('browser_download_url') or ''}.dgst"
            try:
                with urllib.request.urlopen(urllib.request.Request(dgst_url, headers=headers), timeout=20) as dgst:
                    for line in dgst.read().decode("utf-8", "replace").splitlines():
                        if "SHA256" in line.replace("-", "").upper():
                            expected = _normalize_sha256(line)
                            if expected:
                                return expected, "release .dgst"
            except OSError:
                continue
    except (OSError, ValueError):
        return None
    return None


def verify_xray_archive(path: Path) -> None:
    """Сверяет SHA-256 архива с пином/официальным хэшем.

    Fail-closed: без хэша архив удаляется, потому что подменённое ядро получает
    весь трафик пользователя. Осознанный обход — MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1
    (для офлайн-стендов, где хэш неоткуда взять).
    """
    pinned = _pinned_xray_digest()
    expected, source = pinned or _release_xray_digest() or (None, "")
    if not expected:
        if os.getenv("MIRRORWAF_XRAY_ALLOW_UNVERIFIED") == "1":
            console.print("[red]Xray-core скачан без проверки SHA-256[/red] (MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1)")
            return
        path.unlink(missing_ok=True)
        raise RuntimeError(
            "не удалось получить SHA-256 архива Xray-core, скачивание отменено: "
            "непроверенное ядро видит весь трафик. Задай ожидаемый хэш "
            "MIRRORWAF_XRAY_SHA256=<sha256> или положи его в bin/xray.sha256; "
            "для осознанного обхода выставь MIRRORWAF_XRAY_ALLOW_UNVERIFIED=1"
        )
    actual = _sha256_file(path)
    if actual != expected:
        path.unlink(missing_ok=True)
        raise RuntimeError(
            f"SHA-256 Xray-core не совпал с {source}: ожидался {expected}, получен {actual}. "
            "Архив удалён; закрепи верный хэш в bin/xray.sha256 или MIRRORWAF_XRAY_SHA256"
        )
    console.print(f"[dim]SHA-256 Xray-core совпал с {source}[/dim]")


def download_xray() -> Path:
    """Скачивает актуальный Xray-core для Windows x64 в bin/xray."""
    if sys.platform != "win32":
        raise RuntimeError("автоскачивание ядра реализовано для Windows x64")
    target = BIN_DIR / "xray"
    target.mkdir(parents=True, exist_ok=True)
    zip_path = RUNTIME_DIR / "xray-core.zip"
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
        task = progress.add_task("скачиваю Xray-core с GitHub...", total=None)
        with urllib.request.urlopen(
            urllib.request.Request(XRAY_RELEASE, headers={"User-Agent": "MirrorWAF/1.0"}), timeout=120
        ) as response, open(zip_path, "wb") as fh:
            downloaded = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > XRAY_MAX_BYTES:
                    fh.close()
                    zip_path.unlink(missing_ok=True)
                    raise RuntimeError(
                        f"архив Xray-core превысил {XRAY_MAX_BYTES // (1024 * 1024)} МиБ — "
                        "похоже на подмену ответа"
                    )
                fh.write(chunk)
        progress.update(task, description="проверяю SHA-256...")
        verify_xray_archive(zip_path)
        progress.update(task, description="распаковываю...")
        with zipfile.ZipFile(zip_path) as archive:
            for member in archive.namelist():
                name = Path(member).name
                if name in {"xray.exe", "geoip.dat", "geosite.dat"}:
                    with archive.open(member) as src, open(target / name, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        zip_path.unlink(missing_ok=True)
    exe = target / "xray.exe"
    if not exe.is_file():
        raise RuntimeError("в архиве не найден xray.exe")
    return exe


def ensure_xray(explicit: str | None = None) -> Path:
    found = find_xray(explicit)
    if found:
        console.print(f"[dim]ядро: {found}[/dim]")
        return found
    if is_offline():
        raise RuntimeError("офлайн-режим: Xray не найден, скачать его без сети нельзя — укажи --xray")
    console.print("[yellow]ядро Xray не найдено — скачиваю релиз с GitHub[/yellow]")
    return download_xray()


# --------------------------------------------------------------------------
# узлы и парсинг ссылок (VLESS, Trojan, VMess, SS, прямые SOCKS5/HTTP)
# --------------------------------------------------------------------------

from mirrorwaf import system_proxy as nonwin_proxy
from mirrorwaf.probes import http as probe_http
from mirrorwaf.proxy_parser import (
    ProxyNode as Node,
    b64_decode_any as b64_any,
    build_xray_config_ex,
    is_direct_proxy_uri,
    node_from_outbound_dict as node_from_outbound,
    parse_proxy_uri,
    parse_vless_uri as parse_vless,
    unsupported_outbound_type,
    unsupported_protocol,
)


def nodes_from_json_config(payload: Any) -> list[Node]:
    configs = payload if isinstance(payload, list) else [payload]
    result: list[Node] = []
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        remark = (cfg.get("remarks") or cfg.get("remark") or "").strip()
        for outbound in cfg.get("outbounds") or []:
            if outbound.get("tag") not in (None, "proxy", "Proxy", "PROXY"):
                continue
            node = node_from_outbound(outbound)
            if node and node.address:
                node.remark = remark or node.remark or node.address
                result.append(node)
    return result


def parse_links_text_ex(text: str) -> tuple[list[Node], dict[str, int]]:
    """Строки подписки -> (узлы, счётчик неподдерживаемых протоколов по именам)."""
    nodes: list[Node] = []
    skipped: dict[str, int] = {}
    for line in text.splitlines():
        line = line.strip()
        node = parse_proxy_uri(line)
        if node:
            nodes.append(node)
            continue
        proto = unsupported_protocol(line)
        if proto:
            skipped[proto] = skipped.get(proto, 0) + 1
    return nodes, skipped


def parse_links_text(text: str) -> list[Node]:
    return parse_links_text_ex(text)[0]


def unsupported_in_json(payload: Any) -> dict[str, int]:
    """Сколько outbound-ов вне Xray-core (hysteria2, tuic, ...) в JSON-конфиге."""
    configs = payload if isinstance(payload, list) else [payload]
    counts: dict[str, int] = {}
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        for outbound in cfg.get("outbounds") or []:
            if not isinstance(outbound, dict):
                continue
            kind = unsupported_outbound_type(outbound)
            if kind:
                counts[kind] = counts.get(kind, 0) + 1
    return counts


def unsupported_in_body(body: bytes) -> dict[str, int]:
    """Ищет в ответе подписки (текст, JSON или base64) узлы протоколов вне Xray-core."""
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return {}
    if text[0] in "[{":
        try:
            return unsupported_in_json(json.loads(text))
        except ValueError:
            pass
    skipped = parse_links_text_ex(text)[1]
    if skipped:
        return skipped
    try:
        decoded = b64_any(text).decode("utf-8", "replace")
    except ValueError:
        return {}
    if decoded.lstrip().startswith(("[", "{")):
        try:
            return unsupported_in_json(json.loads(decoded))
        except ValueError:
            return {}
    return parse_links_text_ex(decoded)[1]


def format_unsupported(counts: dict[str, int]) -> str:
    return ", ".join(f"{name}: {count}" for name, count in sorted(counts.items()))


def parse_subscription_body(body: bytes) -> list[Node]:
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return []

    if text[0] in "[{":
        try:
            return nodes_from_json_config(json.loads(text))
        except ValueError:
            pass

    nodes = parse_links_text(text)
    if nodes:
        return nodes

    try:
        decoded = b64_any(text).decode("utf-8", "replace")
    except ValueError:
        return []
    if decoded.lstrip().startswith(("[", "{")):
        try:
            return nodes_from_json_config(json.loads(decoded))
        except ValueError:
            return []
    return parse_links_text(decoded)


# --- v2raytun://crypt/ -----------------------------------------------------
# Подписка зашифрована RSA (PKCS#1 v1.5, блок 512 байт = ключ 4096 бит).
# Приватные ключи взяты из открытого проекта Omegaplexx/hpwnr (crypt3).

def _der_len(data: bytes, offset: int) -> tuple[int, int]:
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    return length, offset


def _der_int(data: bytes, offset: int) -> tuple[int, int]:
    if data[offset] != 0x02:
        raise ValueError("ожидался DER INTEGER")
    length, offset = _der_len(data, offset + 1)
    return int.from_bytes(data[offset:offset + length], "big"), offset + length


def _rsa_from_pkcs8(b64_key: str) -> tuple[int, int]:
    """Возвращает (n, d) из PKCS#8-обёртки над PKCS#1."""
    der = base64.b64decode(b64_key)
    _, offset = _der_len(der, 1)
    _, offset = _der_int(der, offset)          # version
    if der[offset] != 0x30:                    # AlgorithmIdentifier
        raise ValueError("ожидался AlgorithmIdentifier")
    length, offset = _der_len(der, offset + 1)
    offset += length
    if der[offset] != 0x04:                    # OCTET STRING -> PKCS#1
        raise ValueError("ожидался OCTET STRING")
    length, offset = _der_len(der, offset + 1)
    inner = der[offset:offset + length]
    _, pos = _der_len(inner, 1)
    _, pos = _der_int(inner, pos)              # version
    modulus, pos = _der_int(inner, pos)
    _, pos = _der_int(inner, pos)              # e
    private, _ = _der_int(inner, pos)          # d
    return modulus, private


CRYPT_HINT = (
    "в формате v2raytun://crypt/ или обычную https:// подписку"
)


_CRYPT_KEYS_WARNED = False


def crypt_keys_file() -> Path | None:
    """Ключи: MIRRORWAF_CRYPT_KEYS или .runtime/crypt_keys.json.

    Старые пути (рядом с .exe и в бандле) поддерживаются только для совместимости:
    ключ, розданный вместе с программой, позволяет расшифровать чужую подписку,
    поэтому такой файл нужно перенести в .runtime и не передавать с дистрибутивом.
    """
    global _CRYPT_KEYS_WARNED
    candidates: list[Path] = []
    if os.getenv("MIRRORWAF_CRYPT_KEYS"):
        candidates.append(Path(os.environ["MIRRORWAF_CRYPT_KEYS"]).expanduser())
    candidates += [USER_CRYPT_KEYS, CRYPT_KEYS, BUNDLED_CRYPT_KEYS]
    for candidate in candidates:
        if not candidate.is_file():
            continue
        if candidate in (CRYPT_KEYS, BUNDLED_CRYPT_KEYS) and not _CRYPT_KEYS_WARNED:
            _CRYPT_KEYS_WARNED = True
            console.print(
                f"[yellow]crypt_keys.json лежит в дистрибутиве ({candidate})[/yellow]: "
                "передашь каталог — передашь приватный ключ и возможность читать чужие "
                f"подписки. Перенеси файл в {USER_CRYPT_KEYS}"
            )
        return candidate
    return None


def decrypt_crypt_link(link: str) -> str:
    keys_path = crypt_keys_file()
    if keys_path is not None:
        keys = json.loads(keys_path.read_text(encoding="utf-8"))
    else:
        raise RuntimeError(
            f"нет crypt_keys.json: положи свой ключ в {USER_CRYPT_KEYS} "
            "или укажи путь в MIRRORWAF_CRYPT_KEYS"
        )
    scheme = "happ" if link.lower().startswith("happ://") else "v2raytun"
    marker = re.search(r"(?:^|/)crypt3?/", link)
    payload = link[marker.end():] if marker else link
    cipher_text = b64_any(payload)
    last_error: Exception | None = None
    for name, key_b64 in keys.items():
        try:
            modulus, private = _rsa_from_pkcs8(key_b64)
            size = (modulus.bit_length() + 7) // 8
            if len(cipher_text) % size:
                continue
            plain = b""
            for start in range(0, len(cipher_text), size):
                block = pow(int.from_bytes(cipher_text[start:start + size], "big"), private, modulus)
                raw = block.to_bytes(size, "big")
                if raw[0] != 0 or raw[1] != 2:
                    raise ValueError("неверный padding")
                separator = raw.find(b"\x00", 2)
                if separator < 0:
                    raise ValueError("нет разделителя padding")
                plain += raw[separator + 1:]
            text = plain.decode("utf-8").strip()
            if not text.lower().startswith(("http://", "https://")):
                raise ValueError("расшифровка не похожа на ссылку")
            console.print(f"[dim]crypt-ссылка расшифрована ключом {name}[/dim]")
            return text
        except Exception as exc:  # пробуем следующий ключ
            last_error = exc
    if scheme == "happ":
        raise RuntimeError(
            "Это ссылка формата Happ (happ://crypt3/…), и она не открывается: Happ шифрует "
            "подписку своим ключом, который лежит внутри приложения, — закрытого ключа Happ у "
            "нас нет, а без него блок не расшифровать.\n"
            f"Что делать: в личном кабинете панели возьми ссылку другого формата — "
            f"{CRYPT_HINT} — и вставь её сюда: откроется так же, как открывалась в Happ.\n"
            "Если у тебя есть закрытый ключ Happ, положи его в crypt_keys.json под любым "
            "именем — парсер перебирает все ключи файла."
        )
    raise RuntimeError(
        "не удалось расшифровать crypt-ссылку: ни один ключ из crypt_keys.json не подошёл. "
        f"Проверь, что вставлена полная ссылка, или возьми {CRYPT_HINT}."
        if last_error is None
        else f"не удалось расшифровать crypt-ссылку: {last_error}"
    )


def verify_crypt_keys(path: Path | None = None) -> tuple[bool, str]:
    """Проверяет файл ключей расшифровки: непустой JSON {имя: RSA PKCS#8 ≥ 2048 бит}."""
    target = Path(path) if path is not None else crypt_keys_file()
    if target is None or not target.is_file():
        return False, "файл ключей не найден"
    try:
        keys = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"не читается как JSON: {type(exc).__name__}"
    if not isinstance(keys, dict) or not keys:
        return False, "ожидался непустой объект {имя: ключ}"
    problems: list[str] = []
    seen: dict[str, str] = {}
    good = 0
    for name, key_b64 in keys.items():
        if not isinstance(key_b64, str) or not key_b64.strip():
            problems.append(f"{name}: не строка")
            continue
        try:
            modulus, private = _rsa_from_pkcs8(key_b64.strip())
        except (ValueError, IndexError):  # base64/DER: любой сбой разбора = плохой ключ
            problems.append(f"{name}: не RSA-ключ в PKCS#8")
            continue
        bits = modulus.bit_length()
        if bits < 2048:
            problems.append(f"{name}: ключ {bits} бит, нужен ≥ 2048")
            continue
        if not 1 < private < modulus:
            problems.append(f"{name}: повреждён закрытый показатель")
            continue
        digest = hashlib.sha256(key_b64.strip().encode("utf-8")).hexdigest()[:12]
        if digest in seen:
            problems.append(f"{name}: дубль ключа {seen[digest]}")
            continue
        seen[digest] = str(name)
        good += 1
    if problems:
        return False, "; ".join(problems)[:300]
    return True, f"ключей: {good}, все RSA PKCS#8 ≥ 2048 бит"


# --------------------------------------------------------------------------
# загрузка подписки
# --------------------------------------------------------------------------

SUB_UA = "v2raytun/android"


def fetch_subscription(url: str, hwid: str) -> bytes:
    headers = {"User-Agent": SUB_UA, "X-HWID": hwid, "X-Device-OS": "Windows"}
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read()


def pretty_name(remark: str) -> str:
    """Флаги-эмодзи -> коды стран: ``🇳🇱 Amsterdam`` -> ``[NL] Amsterdam``.

    Региональные индикаторы (U+1F1E6–U+1F1FF) стандартная консоль Windows не
    рисует: пара слипается в две буквы, и в таблице узлов получается ``NL`` без
    скобок или мусор вида ``N``/``E``/``D``/``B``. Код страны в квадратных
    скобках читается одинаково в любой консоли и не ломает ширину таблицы.
    """
    if not remark:
        return remark
    out: list[str] = []
    i, size = 0, len(remark)
    while i < size:
        char = remark[i]
        if 0x1F1E6 <= ord(char) <= 0x1F1FF:
            letters: list[str] = []
            while i < size and 0x1F1E6 <= ord(remark[i]) <= 0x1F1FF:
                letters.append(chr(ord("A") + ord(remark[i]) - 0x1F1E6))
                i += 1
            for k in range(0, len(letters) - 1, 2):
                out.append(f"[{letters[k]}{letters[k + 1]}]")
            if len(letters) % 2:
                out.append(letters[-1])
            continue
        out.append(char)
        i += 1
    return "".join(out)


#: Адреса, по которым сервера не живёт: так панель подписки помечает баннеры.
SERVICE_ADDRESSES = {"", "0.0.0.0", "127.0.0.1", "localhost", "::", "::1"}
#: Подписи информационных строк подписки («⬇️ Обычные сервера ⬇️», «Подписка»).
#: Сравнение идёт по «плоскому» имени — без эмодзи, пунктуации и регистра.
SERVICE_LABELS = {
    "подписка", "подписки", "subscription", "subscriptions",
    "обычные сервера", "обычные серверы", "все сервера", "все серверы",
    "servers", "all servers", "информация", "information", "info",
    "обновить подписку", "купить подписку", "support", "поддержка",
}


def plain_label(remark: str) -> str:
    """Имя узла без эмодзи и разделителей: только буквы, цифры и одиночные пробелы."""
    cleaned = "".join(
        char if (char.isalnum() or char.isspace()) else " "
        for char in pretty_name(remark).lower()
    )
    return " ".join(cleaned.split())


def is_service_node(node: Node) -> bool:
    """Строка-заглушка подписки, а не сервер: баннер раздела или пустышка."""
    if node.address.strip().lower() in SERVICE_ADDRESSES:
        return True
    if not 1 < node.port <= 65535:
        return True
    label = plain_label(node.remark)
    return not label or label in SERVICE_LABELS


def clean_nodes(nodes: list[Node]) -> list[Node]:
    """Убирает баннеры подписки и приводит флаги в именах к кодам стран."""
    kept: list[Node] = []
    dropped = 0
    for node in nodes:
        if is_service_node(node):
            dropped += 1
            continue
        node.remark = pretty_name(node.remark)
        kept.append(node)
    if dropped:
        console.print(f"[dim]служебных строк подписки отброшено: {dropped}[/dim]")
    return kept


def resolve_link(raw: str) -> list[Node]:
    """Любая ссылка (vless/trojan/vmess/ss/socks5/http-прокси, https:// подписка, crypt) -> список узлов."""
    raw = raw.strip().strip('"')
    if raw.lower().startswith(("v2raytun://", "happ://")):
        raw = decrypt_crypt_link(raw)
    proto = unsupported_protocol(raw)
    if proto:
        raise RuntimeError(
            f"протокол {proto} не поддерживается: MirrorWAF работает на Xray-core, который не "
            "поднимает hysteria/hysteria2, tuic и sing-box; возьми в подписке узел vless://, "
            "trojan://, vmess:// или ss://"
        )

    # Прямая одиночная ссылка (vless://, trojan://, vmess://, ss://, socks5://, http://user:pass@host:port)
    direct = parse_proxy_uri(raw)
    if direct is not None:
        if not 1 <= direct.port <= 65535 or not direct.address.strip():
            raise RuntimeError(f"некорректный адрес или порт в ссылке: {direct.address}:{direct.port}")
        # Для прямого прокси (в т.ч. локального socks5://127.0.0.1:9050) не отбрасываем как баннер подписки
        direct.remark = pretty_name(direct.remark or direct.address)
        return [direct]

    if raw.lower().startswith(("http://", "https://")) and not is_direct_proxy_uri(raw):
        hwid = device_hwid()
        skipped: dict[str, int] = {}
        with console.status(f"запрашиваю подписку (HWID {hwid[:8]}…)"):
            for attempt in range(2):
                body = fetch_subscription(raw, hwid)
                nodes = parse_subscription_body(body)
                skipped = unsupported_in_body(body)
                if nodes:
                    break
                time.sleep(1.5 * (attempt + 1))
        if not nodes and skipped:
            raise RuntimeError(
                f"в подписке только неподдерживаемые протоколы ({format_unsupported(skipped)}): "
                "Xray-core не поднимает hysteria/hysteria2, tuic и sing-box; нужен узел vless://, "
                "trojan://, vmess:// или ss://"
            )
        if not nodes:
            raise RuntimeError(
                "в ответе нет узлов. Если это HWID-панель — проверь, что устройство "
                "зарегистрировано, и что ссылка не заблокирована по лимиту устройств"
            )
        if skipped:
            console.print(
                f"[yellow]пропущено узлов неподдерживаемых протоколов: {format_unsupported(skipped)}[/yellow]"
            )
        raw_nodes = list(nodes)
        nodes = clean_nodes(nodes)
        if not nodes:
            banners = [pretty_name(n.remark).strip() for n in raw_nodes if (n.remark or "").strip()]
            banner_text = "\n  • " + "\n  • ".join(banners) if banners else ""
            raise RuntimeError(
                "панель подписки не выдала рабочие серверы (вернулись только служебные сообщения):"
                f"{banner_text}\n"
                "Подсказка: если превышен лимит устройств (X-HWID) — открой пункт меню [hwid] "
                "и возьми HWID из Happ / задай свой, либо сбрось устройства в боте подписки."
            )
        return nodes

    raise RuntimeError(
        "неизвестный формат ссылки: ожидался vless://, trojan://, vmess://, ss://, "
        "socks5://[user:pass@]host:port, http://[user:pass@]host:port, https:// подписка или v2raytun://crypt/"
    )


def measure_latency(node: Node, timeout: float = 2.0) -> int | None:
    started = time.perf_counter()
    try:
        with socket.create_connection((node.address, node.port), timeout=timeout):
            return int((time.perf_counter() - started) * 1000)
    except OSError:
        return None


def enrich_latency(nodes: list[Node]) -> list[Node]:
    with console.status("замеряю TCP-задержку узлов..."):
        for node in nodes:
            node.latency_ms = measure_latency(node)
    nodes.sort(key=lambda n: (n.latency_ms is None, n.latency_ms or 10_000))
    return nodes


ART_FILE = BUNDLE_DIR / "static" / "art.txt"

#: Плотность символов арта: пробел — пусто, '#' — максимум яркости.
ART_DENSITY: dict[str, float] = {" ": 0.0, ".": 0.2, "-": 0.45, "+": 0.75, "#": 1.0}

#: Раскладка точек Брайля: индекс (x, y) внутри знакоместа 2x4 -> бит символа.
BRAILLE_BITS: dict[tuple[int, int], int] = {
    (0, 0): 0x01, (0, 1): 0x02, (0, 2): 0x04,
    (1, 0): 0x08, (1, 1): 0x10, (1, 2): 0x20,
    (0, 3): 0x40, (1, 3): 0x80,
}

#: Во сколько раз символ арта выше своей ширины. Арт набран как текст терминала,
#: где знакоместо 1x2, а точки Брайля на экране квадратные: один символ арта =
#: две точки по высоте. Поэтому пропорции картинки — 165x(109*2), и только 2.0
#: даёт её без искажения. Меньше 2.0 — картинку сплющивает по вертикали, и марка
#: расползается вширь.
EMBLEM_STRETCH = 2.0
#: Сколько строк отдаётся марке и сколько строк остаётся меню под ней. Портрет
#: 165x218 при 34 строках — это 51x34 знакоместа (102x136 точек): лицо и маска
#: ещё читаются, а меню остаётся на экране.
EMBLEM_MAX_ROWS = 34
EMBLEM_MENU_ROWS = 12
#: Тоновый диапазон: всё темнее 0.30 уходит в пустоту, всё светлее 0.95 — в максимум.
EMBLEM_TONE = (0.30, 0.95)
#: Показатель степени для тона: 1.0 — линейно, больше — контрастнее.
EMBLEM_GAMMA = 1.6
#: Потолок покрытия: 1.0 — свет заливается сплошным, дизеринг только в полутонах,
#: так рисунок выглядит плотной гравюрой, а не редкой сеткой из точек.
EMBLEM_CEILING = 1.0
#: Цвет самых светлых точек. Яркость знакоместа считается от тона, поэтому светлые
#: части (лицо, маска) горят почти белым, а полутона уходят в тёмно-серый.
EMBLEM_INK = (232, 233, 238)


def autolevel(grid: list[list[float]], low: float = 0.03, high: float = 0.97) -> list[list[float]]:
    """Растянуть плотность в 0..1 по перцентилям, чтобы арт использовал весь диапазон."""
    values = sorted(value for row in grid for value in row)
    if not values:
        return grid
    lo = values[int(low * (len(values) - 1))]
    hi = values[int(high * (len(values) - 1))]
    if hi - lo < 1e-6:
        return grid
    return [[min(1.0, max(0.0, (value - lo) / (hi - lo))) for value in row] for row in grid]


def floyd_steinberg(grid: list[list[float]], level: float = 0.5) -> list[list[bool]]:
    """Дизеринг на уровне точек: полутон превращается в частоту точек, а не в блок."""
    height = len(grid)
    width = len(grid[0]) if height else 0
    buffer = [row[:] for row in grid]
    on = [[False] * width for _ in range(height)]
    for y in range(height):
        row = buffer[y]
        for x in range(width):
            value = row[x]
            lit = value >= level
            on[y][x] = lit
            error = value - (1.0 if lit else 0.0)
            if x + 1 < width:
                row[x + 1] += error * 7 / 16
            if y + 1 < height:
                below = buffer[y + 1]
                if x:
                    below[x - 1] += error * 3 / 16
                below[x] += error * 5 / 16
                if x + 1 < width:
                    below[x + 1] += error * 1 / 16
    return on


def render_braille(text: str, rows_max: int, cols_max: int,
                   gamma: float = EMBLEM_GAMMA) -> list[list[tuple[str, float]]]:
    """Арт -> сетка Брайля: 2x4 точки на знакоместо, тон уходит в цвет знакоместа.

    Размер выбирается из пропорций картинки и места в окне: точки Брайля на экране
    квадратные, поэтому растр 165x109 требует вдвое больше точек по ширине, чем по
    высоте. Сжатие картинки по одной оси — то, из-за чего середина арта слипалась
    в кашу; здесь ширина и высота всегда выходят из одного и того же масштаба.

    Каждая точка — средняя плотность куска арта, попавшего в неё (бокс-фильтр с
    учётом перекрытия), после чего плотность растягивается в 0..1 и дизерится
    Флойдом—Стейнбергом: полутон читается как решётка точек. Тон знакоместа — его
    плотность, растянутая в EMBLEM_TONE и возведённая в гамму.
    """
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return []
    width = max(len(line) for line in lines)
    grid = [[ART_DENSITY.get(ch, 0.6) for ch in line.ljust(width)] for line in lines]
    src_h, src_w = len(grid), width
    aspect = src_w / (src_h * EMBLEM_STRETCH)

    rows = max(4, min(rows_max, max(4, round(cols_max / (2 * aspect)))))
    cols = max(1, min(cols_max, max(1, round(2 * rows * aspect))))
    rows, cols = max(1, rows), max(1, cols)
    dot_w, dot_h = cols * 2, rows * 4

    density_map: list[list[float]] = []
    for dy in range(dot_h):
        y0, y1 = dy * src_h / dot_h, (dy + 1) * src_h / dot_h
        row: list[float] = []
        for dx in range(dot_w):
            x0, x1 = dx * src_w / dot_w, (dx + 1) * src_w / dot_w
            total = area = 0.0
            for sy in range(int(y0), min(src_h, int(y1) + 1)):
                overlap_y = min(y1, sy + 1) - max(y0, sy)
                if overlap_y <= 0:
                    continue
                for sx in range(int(x0), min(src_w, int(x1) + 1)):
                    overlap_x = min(x1, sx + 1) - max(x0, sx)
                    if overlap_x <= 0:
                        continue
                    total += grid[sy][sx] * overlap_x * overlap_y
                    area += overlap_x * overlap_y
            row.append(total / area if area else 0.0)
        density_map.append(row)
    density_map = autolevel(density_map)
    lit = floyd_steinberg([[value * EMBLEM_CEILING for value in row] for row in density_map])

    low, high = EMBLEM_TONE
    rendered: list[list[tuple[str, float]]] = []
    for cell_y in range(rows):
        cells: list[tuple[str, float]] = []
        for cell_x in range(cols):
            bits = 0
            total = 0.0
            for (px, py), bit in BRAILLE_BITS.items():
                value = density_map[cell_y * 4 + py][cell_x * 2 + px]
                total += value
                if lit[cell_y * 4 + py][cell_x * 2 + px]:
                    bits |= bit
            tone = min(1.0, max(0.0, total / len(BRAILLE_BITS) - low) / (high - low)) ** gamma
            cells.append((chr(0x2800 + bits) if bits else " ", tone))
        rendered.append(cells)
    return rendered


_EMBLEM: tuple[tuple[int, int], list[list[tuple[str, str]]]] | None = None

ART_BIN = BUNDLE_DIR / "static" / "art.bin"
ART_MAGIC = b"TLART3"
#: Порядок Байера 4x4: тонкая линия в одну точку остаётся сплошной, диффузия
#: ошибки рвала бы её на пунктир.
ART_BAYER = ((0, 8, 2, 10), (12, 4, 14, 6), (3, 11, 1, 9), (15, 7, 13, 5))
#: Плотность точек в тени: тёмные места почти пустые, светлые — заполнены.
ART_TONE_ON = 0.0
#: Добавка плотности за светлоту: лицо набирает объём, волосы остаются тенью.
ART_TONE_SPAN = 1.0
#: Гамма тона: больше единицы — полутона уходят в тень, лицо не слипается в пятно.
#: Яркость к этому моменту уже выровнена по гистограмме в ``tone_grid``.
ART_TONE_GAMMA = 1.15
#: Надбавка по полю чернил: края, штрихи и силуэт держат контур при любом тоне.
ART_INK_BOOST = 0.0
#: Цвет точек приводится к одной светлоте: форму рисует плотность, оттенок — примета.
ART_INK_VALUE = 0.94
#: Множитель насыщенности: роза волос и синева глаз видны, но не спорят с тоном.
ART_INK_SAT = 0.85

_ART: tuple[int, int, bytes, bytes] | None = None


def load_art_photo() -> tuple[int, int, bytes, bytes] | None:
    """Запечённый портрет: (ширина, высота, RGBA, чернила) или None, если нет."""
    global _ART
    if _ART is not None:
        return _ART or None
    try:
        raw = ART_BIN.read_bytes()
    except OSError:
        _ART = (0, 0, b"", b"")
        return None
    if raw[: len(ART_MAGIC)] != ART_MAGIC:
        raise ValueError("static/art.bin старого формата: перезапеки tools/bake_art.py")
    height, width, _ = struct.unpack("<HHB", raw[len(ART_MAGIC): len(ART_MAGIC) + 5])
    data = zlib.decompress(raw[len(ART_MAGIC) + 5:])
    pixels = width * height
    if len(data) < pixels * 5:
        raise ValueError("static/art.bin обрезан: перезапеки tools/bake_art.py")
    _ART = (width, height, data[: pixels * 4], data[pixels * 4: pixels * 5])
    return _ART


def tone_grid(dot_luma: list[list[float]], dot_cover: list[list[float]],
              amount: float = 1.35) -> list[list[float]]:
    """Тон точек 0..1: выравнивание по гистограмме и локальная резкость.

    По фотографии со студийным светом яркость лежит в узкой середине, и растр
    выходит ровным «перцем»: свет и тень одинаковой плотности, лицо не читается.
    Гистограмма растягивает реальный диапазон на 0..1 (свет почти пустой, волосы
    почти сплошные), unsharp 3x3 возвращает края глаз, бровей и подбородка.
    """
    height = len(dot_luma)
    width = len(dot_luma[0]) if height else 0
    covered = [
        dot_luma[y][x]
        for y in range(height)
        for x in range(width)
        if dot_cover[y][x] > 0.15
    ]
    if not covered:
        return [[0.0] * width for _ in range(height)]
    hist = [0] * 256
    for value in covered:
        hist[min(255, max(0, int(value)))] += 1
    total = float(len(covered))
    cdf: list[float] = []
    acc = 0
    for count in hist:
        acc += count
        cdf.append(acc / total)
    flat = [[cdf[min(255, max(0, int(value)))] for value in row] for row in dot_luma]
    out = [[0.0] * width for _ in range(height)]
    for y in range(height):
        for x in range(width):
            if dot_cover[y][x] <= 0.15:
                continue
            blur_sum = 0.0
            seen = 0
            for oy in (-1, 0, 1):
                yy = y + oy
                if yy < 0 or yy >= height:
                    continue
                for ox in (-1, 0, 1):
                    xx = x + ox
                    if xx < 0 or xx >= width or dot_cover[yy][xx] <= 0.15:
                        continue
                    blur_sum += flat[yy][xx]
                    seen += 1
            blur = blur_sum / seen if seen else flat[y][x]
            out[y][x] = min(1.0, max(0.0, flat[y][x] + amount * (flat[y][x] - blur)))
    return out


def render_photo(cols_max: int, rows_max: int) -> list[list[tuple[str, str]]]:
    """Портрет -> сетка Брайля с цветом знакоместа из фотографии.

    Точки Брайля на экране квадратные, поэтому растр 2x4 на знакоместо сохраняет
    пропорции картинки без растяжения: cols = 2 * aspect * rows.

    Плотность точек задаёт тон: светлая кожа почти пустая, волосы гуще, обводка
    сплошная, а поле чернил добавляет края и силуэт поверх тона. Так на тёмном
    терминале лицо читается градацией, а не одной обводкой. Порядок Байера один
    на все точки, поэтому решётка не гуляет и тонкие линии не рвутся на пунктир.
    """
    art = load_art_photo()
    if not art:
        return []
    src_w, src_h, rgba, ink = art
    aspect = src_w / src_h
    rows = max(4, min(rows_max, round(cols_max / (2 * aspect))))
    cols = max(2, min(cols_max, round(2 * rows * aspect)))
    dot_w, dot_h = cols * 2, rows * 4

    xs = [int(dx * src_w / dot_w) for dx in range(dot_w + 1)]
    ys = [int(dy * src_h / dot_h) for dy in range(dot_h + 1)]
    dot_ink: list[list[float]] = []
    dot_cover: list[list[float]] = []
    dot_luma: list[list[float]] = []
    dot_rgb: list[list[tuple[float, float, float]]] = []
    for dy in range(dot_h):
        row_ink, row_cover, row_luma, row_rgb = [], [], [], []
        for dx in range(dot_w):
            x0, x1 = xs[dx], max(xs[dx] + 1, xs[dx + 1])
            y0, y1 = ys[dy], max(ys[dy] + 1, ys[dy + 1])
            ink_sum = cover = 0.0
            ink_peak = 0.0
            luma_sum = 0.0
            luma_low = 255.0
            r = g = b = 0.0
            for sy in range(y0, y1):
                base = sy * src_w
                for sx in range(x0, x1):
                    index = base + sx
                    alpha = rgba[index * 4 + 3]
                    if not alpha:
                        continue
                    weight = alpha / 255.0
                    cover += weight
                    ink_sum += ink[index] * weight
                    ink_peak = max(ink_peak, ink[index])
                    r += rgba[index * 4] * weight
                    g += rgba[index * 4 + 1] * weight
                    b += rgba[index * 4 + 2] * weight
                    luma = (
                        0.299 * rgba[index * 4]
                        + 0.587 * rgba[index * 4 + 1]
                        + 0.114 * rgba[index * 4 + 2]
                    )
                    luma_sum += luma * weight
                    luma_low = min(luma_low, luma)
            if cover <= 1e-6:
                row_ink.append(0.0)
                row_cover.append(0.0)
                row_luma.append(0.0)
                row_rgb.append((0.0, 0.0, 0.0))
                continue
            row_ink.append(0.5 * (ink_sum / cover) + 0.5 * ink_peak)
            row_cover.append(cover / max(1, (x1 - x0) * (y1 - y0)))
            rr, gg, bb = r / cover, g / cover, b / cover
            row_rgb.append((rr, gg, bb))
            # Тонкая обводка (глаза, брови, рот) тонет при усреднении по точке:
            # берём тёмный край блока, иначе лицо на крупной сетке остаётся плитой.
            row_luma.append(0.55 * (luma_sum / cover) + 0.45 * luma_low)
        dot_ink.append(row_ink)
        dot_cover.append(row_cover)
        dot_luma.append(row_luma)
        dot_rgb.append(row_rgb)

    tone = tone_grid(dot_luma, dot_cover)
    rendered: list[list[tuple[str, str]]] = []
    for cy in range(rows):
        line: list[tuple[str, str]] = []
        for cx in range(cols):
            bits = 0
            color = [0.0, 0.0, 0.0]
            weight = 0.0
            for (px, py), bit in BRAILLE_BITS.items():
                dy, dx = cy * 4 + py, cx * 2 + px
                if dot_cover[dy][dx] <= 0.15:
                    continue
                bayer = ART_BAYER[dy % 4][dx % 4] / 16.0
                light = tone[dy][dx] ** ART_TONE_GAMMA
                density = ART_TONE_ON + ART_TONE_SPAN * light + ART_INK_BOOST * dot_ink[dy][dx]
                if density <= bayer:
                    continue
                bits |= bit
                r, g, b = dot_rgb[dy][dx]
                # Цвет клетки берётся из зажжённых точек; плотные (тёмные) весят
                # больше, иначе обводка разбавляет розовые волосы серым.
                dot_weight = 1.0 + min(1.0, density)
                color[0] += r * dot_weight
                color[1] += g * dot_weight
                color[2] += b * dot_weight
                weight += dot_weight
            if not bits:
                line.append((" ", ""))
                continue
            if weight:
                red, green, blue = (channel / weight for channel in color)
            else:
                red = green = blue = 140.0
            # Цвет клетки приводится к одной светлоте: форму рисует плотность, а
            # оттенок (розовые волосы, синие глаза, серый воротник) остаётся приметой.
            hue, _, sat = colorsys.rgb_to_hls(red / 255.0, green / 255.0, blue / 255.0)
            rgb = tuple(
                int(round(channel * 255.0))
                for channel in colorsys.hls_to_rgb(hue, ART_INK_VALUE, sat * ART_INK_SAT)
            )
            line.append((chr(0x2800 + bits), "rgb({},{},{})".format(*rgb)))
        rendered.append(line)
    return rendered


def braille_emblem(rows_max: int, cols_max: int) -> list[list[tuple[str, str]]]:
    """Марка под текущее окно: сначала портрет из art.bin, иначе текст art.txt."""
    global _EMBLEM
    key = (rows_max, cols_max)
    if _EMBLEM is not None and _EMBLEM[0] == key:
        return _EMBLEM[1]
    rendered = render_photo(cols_max, rows_max)
    if not rendered:
        try:
            text = ART_FILE.read_text(encoding="utf-8")
        except OSError:
            rendered = []
        else:
            rendered = [
                [(char, emblem_color(tone)) for char, tone in line]
                for line in render_braille(text, rows_max, cols_max)
            ]
    _EMBLEM = (key, rendered)
    return rendered


def emblem_color(tone: float) -> str:
    """Цвет знакоместа текстового арта: тёмно-серый в полутонах, EMBLEM_INK в свету."""
    level = 0.18 + 0.82 * min(1.0, max(0.0, tone))
    return "rgb({},{},{})".format(*(int(channel * level) for channel in EMBLEM_INK))


CONTOUR_LINE = (
    f"Camoufox [dim]→[/dim] SOCKS5 127.0.0.1:{DEFAULT_PORT} [dim]→[/dim] "
    "узел Xray [dim]→[/dim] Cloudflare [dim]→[/dim] стенд"
)


def render_header() -> None:
    """Шапка: марка из арта по центру, под ней схема контура одной строкой.

    Размер марки считается от окна: высота ограничена, чтобы меню осталось на
    экране, ширина — вся (правой колонки со схемой больше нет). Если арта нет,
    остаётся правило и строка контура.
    """
    rows_max = max(6, min(EMBLEM_MAX_ROWS, console.size.height - EMBLEM_MENU_ROWS))
    cols_max = max(8, console.size.width - 4)
    emblem = braille_emblem(rows_max, cols_max)
    emblem_width = max((len(line) for line in emblem), default=0)
    if not emblem:
        console.rule("")
    else:
        from rich.text import Text

        def emblem_text(line) -> Text:
            row = Text(no_wrap=True)
            for char, color in line:
                row.append(" " if char == " " else char, style=color or None)
            return row

        left = " " * max(0, (console.width - emblem_width) // 2)
        for line in emblem:
            row = Text(no_wrap=True)
            row.append(left)
            row.append_text(emblem_text(line))
            console.print(row, highlight=False)
        console.rule("")
    from rich.align import Align

    console.print(Align(Text.from_markup(CONTOUR_LINE), "center"), highlight=False)


def render_nodes(nodes: list[Node]) -> None:
    table = Table(title="узлы подписки", show_lines=False)
    table.add_column("#", justify="right", style="cyan")
    table.add_column("узел")
    table.add_column("адрес", style="dim")
    table.add_column("протокол")
    table.add_column("задержка", justify="right")
    for index, node in enumerate(nodes, 1):
        ping = f"{node.latency_ms} ms" if node.latency_ms is not None else "—"
        table.add_row(str(index), node.remark[:46], node.internet_address()[:34],
                      f"{node.protocol}/{node.security}/{node.network}", ping)
    console.print(table)


# --------------------------------------------------------------------------
# подготовка Windows: DNS и системный прокси
# --------------------------------------------------------------------------

def flush_dns() -> None:
    if os.name != "nt":
        return
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=30, check=False)
        console.print("[green]DNS-кэш сброшен[/green]")
    except OSError as exc:
        console.print(f"[yellow]flushdns не выполнен: {exc}[/yellow]")


def _read_proxy_value(name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _read_proxy_enable() -> int | None:
    value = _read_proxy_value("ProxyEnable")
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _read_proxy_server() -> str | None:
    value = _read_proxy_value("ProxyServer")
    return str(value) if value is not None else None


def _write_proxy_value(name: str, value: Any) -> None:
    if winreg is None:
        raise OSError("реестр Windows недоступен")
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
        if isinstance(value, int):
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, value)
        else:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)


def _delete_proxy_value(name: str) -> None:
    if winreg is None:
        return
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
    except OSError:
        pass


def _backup_proxy_settings() -> dict[str, Any]:
    """Снимок ProxyEnable/ProxyServer до любых изменений (хранится в state)."""
    backup = {"enable": _read_proxy_enable(), "server": _read_proxy_server()}
    state = load_state()
    state["proxy_backup"] = backup
    save_state(state)
    return backup


def disable_system_proxy() -> int | None:
    """Изолированный контур: системный прокси выключен, прежние значения сохранены."""
    if os.name != "nt":
        if not nonwin_proxy.available():
            console.print("[dim]системный прокси: не-Windows и нет networksetup/gsettings — пропускаю[/dim]")
            return None
        state = load_state()
        if not (isinstance(state.get("proxy_backup"), dict) and "non_windows" in state["proxy_backup"]):
            try:
                state["proxy_backup"] = {"non_windows": nonwin_proxy.backup()}
                save_state(state)
            except (OSError, RuntimeError) as exc:
                console.print(f"[yellow]не удалось сохранить настройки системного прокси: {exc}[/yellow]")
                return None
        try:
            nonwin_proxy.disable()
            console.print("[green]системный прокси отключён (прежние значения сохранены)[/green]")
        except (OSError, RuntimeError) as exc:
            console.print(f"[yellow]не удалось отключить системный прокси: {exc}[/yellow]")
        return 0
    previous = _backup_proxy_settings()["enable"]
    if previous is None:
        return None
    if previous:
        try:
            _write_proxy_value("ProxyEnable", 0)
            console.print("[green]системный прокси отключён (прежние значения сохранены)[/green]")
        except OSError as exc:
            console.print(f"[yellow]не удалось отключить системный прокси: {exc}[/yellow]")
    else:
        console.print("[dim]системный прокси и так выключен[/dim]")
    return previous


def enable_system_proxy(http_port: int, socks_port: int) -> None:
    """Режим системного VPN: трафик Windows идёт через локальный Xray.

    Windows для HTTP/HTTPS ждёт HTTP-прокси, поэтому в Xray поднимается пара
    inbound-ов (socks + http), а в реестр пишутся обе схемы сразу.
    На macOS и GNOME/Linux — экспериментально: только SOCKS через networksetup
    или gsettings; если управлять прокси нечем — ошибка до запуска Xray.
    """
    if os.name != "nt":
        state = load_state()
        try:
            state["proxy_backup"] = {"non_windows": nonwin_proxy.backup()}
            save_state(state)
            nonwin_proxy.enable(http_port, socks_port)
        except (OSError, RuntimeError) as exc:
            state = load_state()
            state.pop("proxy_backup", None)
            save_state(state)
            console.print(f"[bold red]не удалось включить системный прокси:[/bold red] {exc}")
            raise
        console.print(
            f"[green]системный прокси включён[/green] "
            f"[dim]({nonwin_proxy.describe()}, экспериментально)[/dim]: 127.0.0.1:{socks_port}"
        )
        return
    _backup_proxy_settings()
    server = f"http=127.0.0.1:{http_port};https=127.0.0.1:{http_port};socks=127.0.0.1:{socks_port}"
    try:
        _write_proxy_value("ProxyServer", server)
        _write_proxy_value("ProxyEnable", 1)
        console.print(f"[green]системный прокси включён:[/green] {server}")
    except OSError as exc:
        state = load_state()
        state.pop("proxy_backup", None)
        save_state(state)
        console.print(f"[bold red]не удалось включить системный прокси:[/bold red] {exc}")
        raise


def restore_system_proxy() -> None:
    """Возвращает ProxyEnable и ProxyServer к значениям до запуска скрипта."""
    state = load_state()
    if os.name != "nt":
        backup = state.pop("proxy_backup", None)
        snapshot = backup.get("non_windows") if isinstance(backup, dict) else None
        if snapshot is None:
            return
        save_state(state)
        try:
            nonwin_proxy.restore(snapshot)
            console.print("[green]настройки прокси восстановлены[/green]")
        except (OSError, RuntimeError) as exc:
            console.print(f"[bold red]не удалось восстановить прокси:[/bold red] {exc}")
        return
    backup = state.pop("proxy_backup", None)
    if backup is None:
        return
    try:
        enable = backup.get("enable")
        if enable is None:
            _delete_proxy_value("ProxyEnable")
        elif _read_proxy_enable() != int(enable):
            _write_proxy_value("ProxyEnable", int(enable))

        server = backup.get("server")
        if server is None:
            _delete_proxy_value("ProxyServer")
        elif _read_proxy_server() != server:
            _write_proxy_value("ProxyServer", server)

        console.print(
            f"[green]настройки прокси восстановлены[/green] "
            f"(ProxyEnable={enable}, ProxyServer={server or '—'})"
        )
    except OSError as exc:
        console.print(
            f"[bold red]не удалось восстановить прокси:[/bold red] {exc}. "
            "Верни вручную: Параметры → Сеть и Интернет → Прокси"
        )
    finally:
        save_state(state)


def auto_probe(xray_exe: Path, node: Node, port: int, alive) -> bool:
    """Ставит узел в уже запущенный Xray и проверяет реальный выход."""
    console.print(f"[dim]--auto: пробую {node.remark} ({node.internet_address()})[/dim]")
    try:
        start_xray(xray_exe, node, port)
    except Exception as exc:
        console.print(f"[yellow]не запустился: {type(exc).__name__}: {exc}[/yellow]")
        return False
    return alive()


# --------------------------------------------------------------------------
# SOCKS5 и проверка выхода через Cloudflare
# --------------------------------------------------------------------------

# HTTP-пробы живут в mirrorwaf/probes/http.py; обёртки ниже передают текущий
# офлайн-флаг и оставляют прежние имена (их подменяют тесты и вызывающий код).

def socks_get(host: str, path: str, port: int = DEFAULT_PORT, timeout: float = 20.0) -> str:
    """Минимальный SOCKS5 + TLS клиент без внешних зависимостей (fallback)."""
    return probe_http.socks_get(host, path, port, timeout, offline=_OFFLINE)


def proxy_client(port: int = DEFAULT_PORT, timeout: float = 25.0):
    return probe_http.proxy_client(port, timeout, offline=_OFFLINE)


def http_get(url: str, port: int = DEFAULT_PORT, timeout: float = 25.0) -> tuple[int, str]:
    """GET через SOCKS-прокси; при отсутствии httpx[socks] — ручной SOCKS5.

    Таймаут параметром: при оценке десятков узлов один мёртвый не должен
    занимать воркер на 45 секунд (httpx + fallback).
    """
    return probe_http.http_get(url, port, timeout, offline=_OFFLINE)


@dataclass
class Trace:
    ip: str = ""
    country: str = ""
    geo_country: str = ""
    colo: str = ""
    tls: str = ""
    http_status: int = 0
    timezone: str = ""
    city: str = ""
    language: str = ""
    latitude: float | None = None
    longitude: float | None = None
    blocked: bool = False
    verdicts: list[tuple[str, str, str]] = field(default_factory=list)

    def add(self, level: str, name: str, message: str) -> None:
        self.verdicts.append((level, name, message))


def cloudflare_trace(port: int = DEFAULT_PORT, timeout: float = 25.0) -> Trace:
    trace = Trace()
    if _OFFLINE:
        trace.add("warn", "cloudflare", OFFLINE_MARK)
        return trace

    # 1. Cloudflare: HTTP-код и точка присутствия
    try:
        status, body = http_get("https://www.cloudflare.com/cdn-cgi/trace", port, timeout)
        trace.http_status = status
        values = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        trace.ip = values.get("ip", "")
        trace.country = values.get("loc", "")
        trace.colo = values.get("colo", "")
        trace.tls = values.get("tls", "")
    except Exception as exc:
        trace.add("alert", "cloudflare", f"запрос через прокси не прошёл: {type(exc).__name__}: {exc}")
        return trace

    if 200 <= trace.http_status < 300:
        trace.add("ok", "cloudflare", f"HTTP {trace.http_status}, colo={trace.colo or '?'}")
    else:
        trace.blocked = True
        trace.add("alert", "cloudflare", f"узел заблокирован Cloudflare (HTTP {trace.http_status})")

    if trace.tls:
        level = "ok" if trace.tls in ("TLSv1.3", "TLSv1.2") else "warn"
        trace.add(level, "tls", f"согласовано {trace.tls}")

    # 2. Геоданные выходного IP — тем же каналом, по конкретному адресу из Cloudflare
    geo_url = f"https://ipwho.is/{trace.ip}" if trace.ip else "https://ipwho.is/"
    try:
        status, body = http_get(geo_url, port)
        if status == 200:
            geo = json.loads(body)
            if geo.get("success", True):
                geo_ip = geo.get("ip", "")
                trace.city = geo.get("city", "") or ""
                trace.geo_country = (geo.get("country_code") or "").upper()
                trace.timezone = (geo.get("timezone") or {}).get("id", "") or ""
                if isinstance(geo.get("latitude"), (int, float)):
                    trace.latitude = float(geo["latitude"])
                if isinstance(geo.get("longitude"), (int, float)):
                    trace.longitude = float(geo["longitude"])
                trace.language = reference_language(trace)
                if trace.ip and geo_ip and geo_ip != trace.ip:
                    trace.add("alert", "ip", f"Cloudflare видит {trace.ip}, гео-сервис {geo_ip}")
                else:
                    trace.add("ok", "ip", f"выход {geo_ip or trace.ip} ({geo.get('country', '?')}, {trace.city or '?'})")
                if trace.timezone:
                    trace.add("info", "timezone", f"таймзона выхода {trace.timezone}")
                if trace.country and trace.geo_country and trace.country != trace.geo_country:
                    trace.add(
                        "warn", "geo",
                        f"Cloudflare loc={trace.country}, гео-сервис {trace.geo_country} — "
                        "разные egress-пути, ориентируйся на гео-сервис",
                    )
    except Exception as exc:
        trace.add("warn", "geo", f"геоданные не получены: {type(exc).__name__}")

    if trace.ip:
        try:
            address = ipaddress.ip_address(trace.ip)
            if address.is_private or address.is_loopback:
                trace.add("alert", "ip", "выходной IP приватный/локальный — прокси не работает")
        except ValueError:
            pass
    return trace


#: Гео-сервисы, которые дергают страницы тестов отпечатка, чтобы заполнить
#: карточки Location и Proxy. Через узел они идут тем же SOCKS5, что и браузер.
GEO_PROBE_URLS = (
    ("ipapi.is", "https://api.ipapi.is/"),
    ("ipinfo.io", "https://ipinfo.io/json"),
    ("ipify", "https://api.ipify.org?format=json"),
)


def probe_geo_services(port: int = DEFAULT_PORT, timeout: float = 5.0) -> list[tuple[str, str]]:
    """Ответил ли гео-сервис через узел: ``[(имя, «HTTP 200 за 0.4 с»)]``."""
    if _OFFLINE:
        return []
    result: list[tuple[str, str]] = []
    for name, url in GEO_PROBE_URLS:
        started = time.time()
        try:
            status, _body = http_get(url, port, timeout)
            result.append((name, f"HTTP {status or '—'} за {time.time() - started:.1f} с"))
        except Exception as exc:  # noqa: BLE001 - нужен текст любой сетевой ошибки
            result.append((name, f"{type(exc).__name__} за {time.time() - started:.1f} с"))
    return result


def print_geo_services(port: int) -> None:
    """Строка о гео-сервисах и подсказка, почему карточки Location/Proxy висят."""
    probes = probe_geo_services(port)
    if not probes:
        console.print(f"[dim]гео-сервисы через узел: {OFFLINE_MARK}[/dim]")
        return
    line = " · ".join(f"{name} {detail}" for name, detail in probes)
    if all(detail.startswith("HTTP 2") for _name, detail in probes):
        console.print(f"[dim]гео-сервисы через узел: {line}[/dim]")
        return
    console.print(f"[yellow]гео-сервисы через узел: {line}[/yellow]")
    console.print(
        "[dim]карточки Location и Proxy в тестах отпечатка ждут ответа этих сервисов: "
        "если через узел молчит хотя бы один, такая карточка останется в "
        "«Collecting Data…». Это маршрут узла, а не отпечаток браузера.[/dim]"
    )


def ip_bucket(ip: str) -> str:
    """Ключ дедупликации выходов: /24 для IPv4, /48 для IPv6, сам адрес как запас."""
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return ip
    if address.version == 4:
        return str(ipaddress.ip_network(f"{address}/24", strict=False))
    return str(ipaddress.ip_network(f"{address}/48", strict=False))


def is_routable(ip: str) -> bool:
    """Публичный ли адрес: приватные, зарезервированные и локальные — не выход."""
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return address.is_global


def same_exit_pool(observed: str, declared: str) -> bool:
    """Выход совпадает с контуром: тот же адрес или та же подсеть, и он публичный."""
    observed_ip = observed.strip()
    declared_ip = (declared or "").strip()
    if not observed_ip or not declared_ip:
        return False
    if not is_routable(observed_ip) or not is_routable(declared_ip):
        return False
    if observed_ip == declared_ip:
        return True
    return ip_bucket(observed_ip) == ip_bucket(declared_ip)


def waf_probe(
    port: int = DEFAULT_PORT, url: str | None = None, timeout: float = 12.0
) -> dict[str, Any]:
    """Матрица реальных WAF-шлюзов через SOCKS5: Cloudflare, Akamai, CloudFront, Google."""
    if _OFFLINE:
        return {"url": url or PROTECTED_PROBE_URL, "blocked": False, "status_code": 0, "error": OFFLINE_MARK}
    if httpx is None:
        return {"url": url or PROTECTED_PROBE_URL, "blocked": False, "status_code": 0, "error": "httpx недоступен"}
    from mirrorwaf.reputation_gateways import probe_waf_matrix

    return probe_waf_matrix(port, custom_url=url, timeout=timeout)


#: Серия замеров для качества связи: по ней видно потери и джиттер.
QUALITY_SAMPLES = 5
QUALITY_LATENCY_URL = "https://www.cloudflare.com/cdn-cgi/trace"
QUALITY_DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=1048576"


def probe_quality(
    port: int = DEFAULT_PORT,
    samples: int = QUALITY_SAMPLES,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Качество связи через узел: задержки, джиттер, потери и скорость загрузки.

    Один ответ trace доказывает лишь, что узел жив. Потерянный пакет и рывки
    задержки видно только на серии запросов, поэтому ``--thorough`` делает их
    несколько подряд и сверху качает мегабайт: медленный, но чистый выход без
    этого выглядит в таблице таким же, как стабильный.
    """
    if _OFFLINE:
        return {"samples": 0, "latency_ms": None, "jitter_ms": None, "loss_pct": None,
                "speed_kbps": None, "error": OFFLINE_MARK}
    attempts = max(1, samples)
    latencies: list[int] = []
    for _ in range(attempts):
        started = time.time()
        try:
            status, _body = http_get(QUALITY_LATENCY_URL, port, timeout=timeout)
        except Exception:  # noqa: BLE001 - потерянный пакет это не падение узла
            continue
        if status == 200:
            latencies.append(int((time.time() - started) * 1000))
    result: dict[str, Any] = {
        "samples": attempts,
        "latency_ms": None,
        "jitter_ms": None,
        "loss_pct": round((attempts - len(latencies)) * 100 / attempts),
        "speed_kbps": None,
        "error": "",
    }
    if not latencies:
        result["error"] = "нет ответа через узел"
        result["loss_pct"] = 100
        return result
    result["latency_ms"] = min(latencies)
    if len(latencies) > 1:
        jitter = [abs(b - a) for a, b in zip(latencies, latencies[1:])]
        result["jitter_ms"] = round(sum(jitter) / len(jitter))
    started = time.time()
    try:
        status, body = http_get(QUALITY_DOWNLOAD_URL, port, timeout=max(timeout * 2, 30.0))
    except Exception:  # noqa: BLE001 - скорость не померилась, остальное остаётся
        status, body = 0, ""
    elapsed = time.time() - started
    if status == 200 and body and elapsed > 0:
        result["speed_kbps"] = int(len(body.encode("utf-8")) * 8 / elapsed / 1000)
    return result


# --------------------------------------------------------------------------
# внешние пробы: DNS-утечка, репутация выхода, TLS/TCP-стек узла
# --------------------------------------------------------------------------

PROBES_CACHE_FILE = RUNTIME_DIR / "probes_cache.json"
DNS_CACHE_TTL = 300.0
PEET_CACHE_TTL = 300.0
REPUTATION_TTL = 3600.0
SCORE_MIN_INTERVAL = 1.2
#: Тщательная проверка (--thorough): время не жалеем, жалеем точность.
#: Один ответ «узел жив» ничего не говорит о потере пакетов и рывках задержки,
#: поэтому запросы повторяются, а репутация берётся заново, а не из часового кэша.
THOROUGH_START_SECONDS = 20.0
THOROUGH_TRACE_TIMEOUT = 15.0
THOROUGH_TRACE_ATTEMPTS = 3
THOROUGH_REPUTATION_TIMEOUT = 20.0
THOROUGH_WAF_TIMEOUT = 20.0
THOROUGH_WAF_ATTEMPTS = 3
PROBE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
_SCORE_LOCK = threading.Lock()
_CACHE_LOCK = threading.Lock()
_LAST_SCORE_CALL = 0.0


def _cache_read() -> dict[str, Any]:
    try:
        data = json.loads(PROBES_CACHE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _cache_write(cache: dict[str, Any]) -> None:
    try:
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        tmp = PROBES_CACHE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, PROBES_CACHE_FILE)
    except OSError:
        pass


def cache_get_any(key: str, max_age: float | None = None) -> tuple[Any, float | None]:
    """Значение из кэша и его возраст в секундах.

    (None, None) — записи нет или она старше max_age. --offline читает этим
    путём устаревшие записи: честное «кэш N часов назад» лучше пустоты.
    """
    with _CACHE_LOCK:
        item = _cache_read().get(key)
    if not isinstance(item, dict):
        return None, None
    try:
        age = max(0.0, time.time() - float(item.get("at") or 0))
    except (TypeError, ValueError):
        return None, None
    if max_age is not None and age > max_age:
        return None, None
    return item.get("value"), age


def cache_get(key: str, ttl: float) -> Any:
    value, _age = cache_get_any(key, ttl)
    return value


def cache_set(key: str, value: Any) -> None:
    with _CACHE_LOCK:
        cache = _cache_read()
        cache[key] = {"at": time.time(), "value": value}
        _cache_write(cache)


#: Сколько --offline принимает устаревшие записи кэша; старше — «нет данных».
OFFLINE_CACHE_MAX_AGE = 30 * 24 * 3600.0
OFFLINE_MARK = "офлайн-режим: сеть отключена (--offline)"
_OFFLINE = False


def set_offline(value: bool) -> None:
    """Включает режим без сети: пробы берут только кэш из .runtime/."""
    global _OFFLINE
    _OFFLINE = bool(value)


def is_offline() -> bool:
    return _OFFLINE


def get_json(
    url: str, port: int | None = None, timeout: float = 12.0
) -> Any:
    """JSON по HTTP, при необходимости — через SOCKS-прокси стенда.

    В --offline запросов нет вообще: None значит «нет данных», как при
    сетевой ошибке, поэтому вызывающие коды не отличают офлайн от сбоя сети.
    """
    return probe_http.get_json(url, port, timeout, offline=_OFFLINE, user_agent=PROBE_UA)


def probe_dns_leak(
    port: int = DEFAULT_PORT, exit_ip: str = "", *, fresh: bool = False
) -> dict[str, Any]:
    """Какой резолвер видят авторитетные серверы, когда запрос идёт через узел.

    `edns.ip-api.com` отвечает 302 на уникальный поддомен, и этот поддомен
    должен резолвиться уже на стороне выхода. Если в ответе локальный
    провайдер — DNS утекает мимо туннеля, сколько бы prefs ни были выставлены.
    `fresh=True` игнорирует кэш: замер после нагрузки должен быть новым.
    """
    key = f"dns:{exit_ip}:{port}"
    if _OFFLINE:
        cached, _age = cache_get_any(key, OFFLINE_CACHE_MAX_AGE)
        if isinstance(cached, dict):
            return cached
        return {"resolver_ip": "", "resolver_geo": "", "resolver_country": "", "error": OFFLINE_MARK}
    if not fresh:
        cached = cache_get(key, DNS_CACHE_TTL)
        if isinstance(cached, dict):
            return cached
    data = get_json("https://edns.ip-api.com/json", port, 12.0)
    result: dict[str, Any] = {
        "resolver_ip": "", "resolver_geo": "", "resolver_country": "", "error": "",
    }
    if isinstance(data, dict):
        dns = data.get("dns") or {}
        result["resolver_ip"] = str(dns.get("ip") or "")
        result["resolver_geo"] = str(dns.get("geo") or "")
    else:
        result["error"] = "нет ответа edns.ip-api.com"
    if result["resolver_ip"]:
        result["resolver_country"] = resolver_country(result["resolver_ip"])
        cache_set(key, result)
    return result


def resolver_country(ip: str) -> str:
    """Страна резолвера: по ней видно, резолвят ли имена выход или домашний провайдер."""
    key = f"geo:{ip}"
    if _OFFLINE:
        cached, _age = cache_get_any(key, OFFLINE_CACHE_MAX_AGE)
        return cached if isinstance(cached, str) else ""
    cached = cache_get(key, REPUTATION_TTL)
    if isinstance(cached, str):
        return cached
    code = ""
    api = get_json(f"http://ip-api.com/json/{ip}?fields=status,countryCode", None, 6.0)
    if isinstance(api, dict) and api.get("status") == "success":
        code = str(api.get("countryCode") or "").upper()
    if not code:
        # anycast-резолверы (Cloudflare, Google) ip-api часто не отдаёт — спрашиваем ipwho.is.
        who = get_json(f"https://ipwho.is/{ip}", None, 6.0)
        if isinstance(who, dict) and who.get("success", True):
            code = str(who.get("country_code") or "").upper()
    if code:
        cache_set(key, code)
    return code


def probe_fraud_score(
    ip: str, timeout: float = 12.0, port: int | None = None
) -> int | None:
    """Fraud Score 0..100 из scamalytics: ключ не нужен, но нужен разбор HTML.

    ``None`` значит «источник промолчал», и это не 0: подставлять ноль вместо
    молчания нельзя, иначе строка врёт «чисто» там, где ничего не измерено.
    """
    global _LAST_SCORE_CALL
    if _OFFLINE or httpx is None or not ip:
        return None
    # Замок держим только на паузу между запросами: сеть под ним сериализовала бы
    # всех воркеров оценки узлов и превращала параллельный замер в очередь.
    with _SCORE_LOCK:
        wait = SCORE_MIN_INTERVAL - (time.time() - _LAST_SCORE_CALL)
        if wait > 0:
            time.sleep(wait)
        _LAST_SCORE_CALL = time.time()
    url = f"https://scamalytics.com/ip/{ip}"
    text = ""
    try:
        response = httpx.get(
            url,
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": PROBE_UA},
        )
        if response.status_code == 200:
            text = response.text
    except Exception:  # noqa: BLE001
        text = ""
    if not text and port:
        status, body = http_get(url, port, timeout)
        if status == 200:
            text = body
    if not text:
        return None
    match = re.search(r"Fraud Score[^0-9]{0,140}?(\d{1,3})", text)
    if not match:
        return None
    value = int(match.group(1))
    return value if 0 <= value <= 100 else None


def probe_proxycheck(
    ip: str, timeout: float = 10.0, port: int | None = None
) -> dict[str, Any]:
    """Вердикт proxycheck.io без ключа: флаг прокси и тип узла.

    Второй независимый источник нужен потому, что ip-api и scamalytics не видят
    значительную часть серверных сетей: их «0/100 чисто» ничего не доказывает.
    Поле ``risk`` не запрашиваем: на бесплатном тарифе оно бинарное — 0 у всех,
    кроме 66 у каждого прокси/VPN, — и только повторяет флаг ``proxy``.
    """
    if not ip:
        return {}
    data = get_json(f"http://proxycheck.io/v2/{ip}?vpn=1&asn=1", port, timeout)
    if not isinstance(data, dict) or data.get("status") != "ok":
        return {}
    node = data.get(ip)
    if not isinstance(node, dict):
        return {}
    return {
        "proxy": str(node.get("proxy") or "").strip().lower() == "yes",
        "type": str(node.get("type") or ""),
        "provider": str(node.get("provider") or ""),
    }


def reputation_risk(result: dict[str, Any]) -> int:
    """Итоговый риск 0..100: сумма вкладов признаков, а не максимум с полами.

    Fraud Score — единственная внешняя оценка поведения, и он идёт в риск с
    весом: засвеченный адрес с fraud 50 сам по себе даёт ~18, а вместе с
    хостингом и прокси — почти 90. Риск proxycheck.io не учитывается: без ключа
    он отдаёт 0 или 66 всем подряд, то есть повторяет свой же флаг прокси, а не
    измеряет поведение.
    """
    risk = 0
    if result.get("hosting"):
        risk += REPUTATION_HOSTING_WEIGHT
    if result.get("proxy"):
        risk += REPUTATION_PROXY_WEIGHT
    if result.get("abuser"):
        risk += REPUTATION_ABUSER_WEIGHT
    fraud = result.get("fraud")
    if isinstance(fraud, int):
        risk += int(fraud * REPUTATION_FRAUD_WEIGHT)
    return min(risk, 100)


def probe_reputation(
    ip: str,
    timeout: float = 10.0,
    port: int | None = None,
    fresh: bool = False,
) -> dict[str, Any]:
    """Многошлюзовая параллельная репутация IP через SOCKS5 (0% нагрузки на VPS, без API-ключей):
    ipapi.is + ip-api + proxycheck.io (HTTPS) + Scamalytics + StopForumSpam + DNSBL(8 зон) + Shodan + Blackbox.
    """
    if not ip:
        return {}
    key = f"rep:v5:{ip}"
    if _OFFLINE:
        cached, age = cache_get_any(key, OFFLINE_CACHE_MAX_AGE)
        if isinstance(cached, dict) and isinstance(cached.get("risk"), int):
            age = float(age or 0.0)
            return {**cached, "cached": True, "stale": age > REPUTATION_TTL, "cache_age": int(age)}
        return {"offline": True}
    if not fresh:
        cached = cache_get(key, REPUTATION_TTL)
        if isinstance(cached, dict) and isinstance(cached.get("risk"), int):
            return cached
    from mirrorwaf.reputation_gateways import evaluate_ip_reputation

    result = evaluate_ip_reputation(ip, port=port, timeout=timeout, include_dnsbl=True)
    if result.get("sources"):
        cache_set(key, result)
    return result


def probe_peet(port: int = DEFAULT_PORT, exit_ip: str = "") -> dict[str, Any]:
    """TLS/TCP-отпечаток соединения через узел.

    JA4 здесь — отпечаток клиента стенда (httpx, Python), а не браузера:
    браузерный JA4 снимается только внутри Camoufox (`peet_from_page`).
    Зато `tcpip` честно показывает TCP-стек выходного узла: MSS, TTL, окно,
    порядок опций и строку p0f — то, что видит защищённый сайт.
    """
    key = f"peet:{exit_ip}:{port}"
    if _OFFLINE:
        cached, _age = cache_get_any(key, OFFLINE_CACHE_MAX_AGE)
        if isinstance(cached, dict):
            return cached
        return {**_empty_peet("httpx"), "error": OFFLINE_MARK}
    cached = cache_get(key, PEET_CACHE_TTL)
    if isinstance(cached, dict):
        return cached
    data = get_json("https://tls.peet.ws/api/all", port, 15.0)
    if not isinstance(data, dict):
        return {**_empty_peet("httpx"), "error": "нет ответа tls.peet.ws"}
    result = peet_fields(data, "httpx")
    cache_set(key, result)
    return result


def _empty_peet(client: str) -> dict[str, Any]:
    return {
        "ip": "", "client": client, "ja4": "", "peetprint": "", "akamai": "",
        "mss": None, "ttl": None, "window": None, "option_order": "", "p0f": "",
        "headers": [], "error": "",
    }


def peet_fields(data: dict[str, Any], client: str) -> dict[str, Any]:
    """Одинаковый разбор ответа tls.peet.ws — и для httpx-пробы, и для Camoufox."""
    tls = data.get("tls") or {}
    tcp = data.get("tcpip") or {}
    syn = tcp.get("tcp_syn") or {}
    http2 = data.get("http2") or {}
    result = _empty_peet(client)
    result.update(
        ip=str(data.get("ip") or "").split(":")[0],
        ja4=str(tls.get("ja4") or ""),
        peetprint=str(tls.get("peetprint_hash") or ""),
        akamai=str(data.get("akamai_hash") or http2.get("akamai_fingerprint") or ""),
        mss=syn.get("mss"),
        ttl=syn.get("ttl"),
        window=syn.get("window"),
        option_order=str(syn.get("option_order") or ""),
        p0f=str(tcp.get("p0f") or ""),
        headers=list((data.get("http1") or {}).get("headers") or []),
    )
    return result


def peet_from_page(page: Any, timeout: float = 25000.0) -> dict[str, Any]:
    """JA4 настоящего Camoufox: сервис открывается как обычная страница.

    CORS-заголовков tls.peet.ws не отдаёт, поэтому fetch из ``fp.js`` невозможен;
    верхнеуровневая навигация в той же сессии видит отпечаток браузера целиком.
    """
    try:
        page.goto("https://tls.peet.ws/api/all", wait_until="domcontentloaded", timeout=timeout)
        data = json.loads(page.inner_text("body"))
    except Exception as exc:  # noqa: BLE001 - любая ошибка это «нет данных»
        return {**_empty_peet("browser"), "error": f"{type(exc).__name__}: {exc}"[:160]}
    if not isinstance(data, dict):
        return {**_empty_peet("browser"), "error": "ответ не JSON"}
    return peet_fields(data, "browser")


def ja4_verdict(peet: dict[str, Any]) -> tuple[str, str, str]:
    """Строка «TLS-отпечаток»: значение, эталон, статус."""
    if not peet or peet.get("error") or not peet.get("ja4"):
        return "нет данных", "JA4 как у настоящего Firefox", "unknown"
    client = peet.get("client") or "?"
    fact = f"JA4 {peet['ja4']}"
    if peet.get("akamai"):
        fact += f", Akamai {str(peet['akamai'])[:12]}…"
    fact += f" ({client})"
    return fact, "JA4 как у настоящего Firefox", "ok" if client == "browser" else "warn"


def render_trace(trace: Trace) -> None:
    styles = {"ok": "green", "info": "cyan", "warn": "yellow", "alert": "bold red"}
    table = Table(title="проверка выхода", show_header=True)
    table.add_column("", width=2)
    table.add_column("проверка")
    table.add_column("результат")
    for level, name, message in trace.verdicts:
        table.add_row(f"[{styles.get(level, 'white')}]●[/]", name, message)
    console.print(table)


# --------------------------------------------------------------------------
# процесс Xray
# --------------------------------------------------------------------------

def build_xray_config(
    node: Node,
    port: int = DEFAULT_PORT,
    http_port: int | None = None,
    *,
    block_lan: bool = False,
) -> dict[str, Any]:
    """Полный конфиг Xray (VLESS/Trojan/VMess/SS/SOCKS5/HTTP + IPv6 и LAN Anti-Scan Kill-Switch)."""
    return build_xray_config_ex(node, port=port, http_port=http_port, block_lan=block_lan)


def port_busy(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.5):
            return True
    except OSError:
        return False


def _purge_xray_config() -> None:
    """Удаляет xray-config.json: в нём UUID/пароль узла и пароль SOCKS-входа."""
    try:
        XRAY_CONFIG.unlink(missing_ok=True)
    except OSError:
        pass


def stop_background_xray(port: int = DEFAULT_PORT) -> bool:
    """Останавливает процесс, слушающий SOCKS-порт.

    Сначала — собственный хэндл (работает всегда), затем taskkill по PID
    (пригодится для ядра, оставленного прошлым запуском `--keep`).
    Конфиг с секретами удаляется и здесь, и в atexit: секрет не должен
    пережить туннель.
    """
    _purge_xray_config()
    process = _CURRENT_XRAY
    if process is not None and process.poll() is None:
        pid = process.pid
        process.terminate()
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
        unregister_process(pid)
        _purge_xray_config()
        return True
    pid = _pid_on_port(port)
    if pid is None:
        return False
    full = image_name(pid)
    name = full.replace("/", "\\").rsplit("\\", 1)[-1]
    if name.lower() != "xray.exe":
        raise RuntimeError(
            f"порт {port} держит {name or 'неизвестный процесс'} (pid {pid}) — это не Xray, "
            "его не трогаю. Закрой приложение само или укажи другой порт: --port"
        )
    if not kill_pid(pid):
        raise RuntimeError(
            f"не удалось остановить xray (pid {pid}): нет прав. "
            "Запусти терминал от администратора или закрой процесс вручную"
        )
    unregister_process(pid)
    _purge_xray_config()
    return True


def _pid_on_port(port: int) -> int | None:
    try:
        raw = subprocess.run(["netstat", "-ano"], capture_output=True, timeout=30).stdout or b""
    except (OSError, subprocess.SubprocessError):
        return None
    output = raw.decode("cp866", "replace") if os.name == "nt" else raw.decode("utf-8", "replace")
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 5 and f":{port}" in parts[1] and parts[3].upper() == "LISTENING":
            try:
                return int(parts[4])
            except ValueError:
                continue
    return None


def image_name(pid: int) -> str:
    """Полный путь процесса по PID (пустая строка, если узнать не вышло)."""
    if pid <= 0:
        return ""
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
            if handle:
                try:
                    size = ctypes.c_ulong(2048)
                    buffer = ctypes.create_unicode_buffer(2048)
                    if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
                        return buffer.value
                finally:
                    kernel32.CloseHandle(handle)
        except (OSError, AttributeError):
            pass
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    text = (result.stdout or b"").decode("cp866", "replace")
    match = re.match(r'\s*"([^"]+)"', text)
    return match.group(1) if match else ""


def free_port(start: int = DEFAULT_PORT, stop: int | None = None) -> int | None:
    for port in range(start, (stop or start + 20) + 1):
        if not port_busy(port):
            return port
    return None


# --------------------------------------------------------------------------
# реестр собственных процессов: .runtime/pids.json
# --------------------------------------------------------------------------

PIDS_FILE = RUNTIME_DIR / "pids.json"
#: Реестр обновляют и воркеры оценки узлов, поэтому read-modify-write идёт под замком.
_PID_LOCK = threading.Lock()
STILL_ACTIVE = 259


def load_pid_registry() -> list[dict[str, Any]]:
    try:
        data = json.loads(PIDS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def save_pid_registry(items: list[dict[str, Any]]) -> None:
    try:
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(items, ensure_ascii=False, indent=2)
        # Атомарная запись: параллельные воркеры не должны прочитать половину файла.
        tmp = PIDS_FILE.with_suffix(".json.tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, PIDS_FILE)
    except OSError:
        pass


def register_process(pid: int, kind: str, path: str | Path, port: int | None = None) -> None:
    """Запоминает запущенный процесс: по нему следующая проверка сделает зачистку."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return
    with _PID_LOCK:
        items = [item for item in load_pid_registry() if int(item.get("pid") or 0) != pid]
        items.append(
            {
                "pid": pid,
                "kind": kind,
                "path": str(path),
                "port": port,
                "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        )
        save_pid_registry(items)


def unregister_process(pid: int) -> None:
    with _PID_LOCK:
        items = load_pid_registry()
        rest = [item for item in items if int(item.get("pid") or 0) != int(pid)]
        if len(rest) != len(items):
            save_pid_registry(rest)


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, int(pid)) or kernel32.OpenProcess(
                0x00100000, False, int(pid)
            )
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == STILL_ACTIVE
                return True
            finally:
                kernel32.CloseHandle(handle)
        except (OSError, AttributeError):
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_pid(pid: int) -> bool:
    """Останавливает процесс по pid: сначала TerminateProcess, затем taskkill.

    `taskkill` может быть недоступен (политика учётной записи, песочница) —
    собственный хэндл с правом PROCESS_TERMINATE работает всегда.
    """
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x0001, False, int(pid))  # PROCESS_TERMINATE
            if handle:
                try:
                    if kernel32.TerminateProcess(handle, 1):
                        return True
                finally:
                    kernel32.CloseHandle(handle)
        except (OSError, AttributeError):
            pass
    try:
        result = subprocess.run(
            ["taskkill", "/PID", str(pid), "/F"], capture_output=True, timeout=20, check=False
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def reap_registered_processes() -> list[str]:
    """Гасит процессы прошлых запусков по реестру — без ручного `taskkill`.

    Совпадать должны и pid, и путь к образу (для xray/cloudflared он лежит
    внутри проекта), а для стенда — pid, который действительно слушает свой
    порт. Поэтому чужие программы с тем же именем не страдают.
    """
    reaped: list[str] = []
    items = load_pid_registry()
    if not items:
        return reaped
    root = str(ROOT).lower()
    survivors: list[dict[str, Any]] = []
    for item in items:
        try:
            pid = int(item.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        kind = str(item.get("kind") or "process")
        path = str(item.get("path") or "")
        if not pid_alive(pid):
            continue
        actual = image_name(pid)
        if kind == "stand":
            port = item.get("port")
            ours = bool(port) and _pid_on_port(int(port)) == pid
        else:
            ours = bool(actual) and actual.lower() == path.lower() and path.lower().startswith(root)
        if not ours:
            console.print(
                f"[dim]реестр: pid {pid} ({kind}) больше не наш — оставляю как есть[/dim]"
            )
            survivors.append(item)
            continue
        if kill_pid(pid):
            reaped.append(f"{kind} pid {pid}")
            self_fix().apply(
                "reap",
                "Снят процесс прошлого запуска",
                f"{kind} pid {pid} ({Path(path).name or path})",
            )
        else:
            survivors.append(item)
    save_pid_registry(survivors)
    return reaped


def resolve_socks_port(preferred: int = DEFAULT_PORT) -> int:
    """Порт SOCKS. Свой xray освобождаем, чужой клиент не убиваем — уходим выше.

    Раньше `taskkill` бил по PID без проверки имени: у человека с v2rayN или
    Shadownet на 10808 тихо умирал рабочий клиент. Теперь убиваем только
    xray.exe, а на чужой процесс берём свободный порт и говорим об этом.
    """
    if not port_busy(preferred):
        return preferred
    pid = _pid_on_port(preferred)
    full = image_name(pid) if pid else ""
    name = full.replace("/", "\\").rsplit("\\", 1)[-1]
    owned = bool(pid and _CURRENT_XRAY and _CURRENT_XRAY.poll() is None and _CURRENT_XRAY.pid == pid)
    if name.lower() == "xray.exe" or owned:
        stop_background_xray(preferred)
        if not port_busy(preferred):
            return preferred
    alternative = free_port(preferred + 1, preferred + 20)
    if alternative is None:
        raise RuntimeError(
            f"порты {preferred}–{preferred + 20} заняты — освободи хотя бы один "
            "или укажи другой через --port"
        )
    self_fix().apply(
        "port-busy",
        "SOCKS-порт занят, взят следующий свободный",
        f"{preferred} держит {name or 'неизвестный процесс'} (pid {pid or '?'}); "
        f"Xray слушает {alternative}",
    )
    return alternative


def resolve_http_port(preferred: int | None, socks_port: int) -> int:
    """Порт HTTP-inbound для системного прокси: рядом с SOCKS, но свободный."""
    candidate = preferred or socks_port + 1
    if not port_busy(candidate):
        return candidate
    alternative = free_port(socks_port + 1, socks_port + 20)
    if alternative is None:
        raise RuntimeError(f"нет свободного HTTP-порта рядом с {socks_port}")
    self_fix().apply(
        "port-busy",
        "HTTP-порт занят, взят следующий свободный",
        f"{candidate} занят; системный прокси пойдёт через {alternative}",
    )
    return alternative


_INSTANCE_LOCK: Any = None


def acquire_instance_lock(scope: str = "") -> bool:
    """Один оркестратор на профиль: два запуска дерутся за порты и state.json.

    ``scope`` — имя профиля: разные профили работают одновременно (свои порты
    10810+), а второй запуск того же профиля не может делить папку cookies.
    Блокировка — файловая и держится ОС: после аварийного выхода она снимается
    сама, «протухших» pid-файлов не остаётся.
    """
    global _INSTANCE_LOCK
    ensure_runtime()
    lock_name = f"orchestrator.{scope}.lock" if scope else STAND_LOCK
    handle = open(RUNTIME_DIR / lock_name, "a+", encoding="utf-8")
    try:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return False
    _INSTANCE_LOCK = handle
    return True


def release_instance_lock() -> None:
    global _INSTANCE_LOCK
    handle, _INSTANCE_LOCK = _INSTANCE_LOCK, None
    if handle is None:
        return
    try:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        handle.close()


def start_xray(
    exe: Path,
    node: Node,
    port: int = DEFAULT_PORT,
    http_port: int | None = None,
    *,
    block_lan: bool = False,
) -> subprocess.Popen:
    global _CURRENT_XRAY
    for busy in (port, http_port):
        if busy and port_busy(busy):
            console.print(f"[yellow]порт {busy} занят — проверяю, чей это процесс[/yellow]")
            try:
                stop_background_xray(busy)
            except RuntimeError as exc:
                raise RuntimeError(f"{exc}. Возьми другой порт: --port/--http-port") from exc
            self_fix().apply(
                "port-busy",
                "Освобождён занятый порт",
                f"127.0.0.1:{busy} слушал прошлый xray — остановлен перед запуском нового",
            )
            time.sleep(0.8)

    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    config = build_xray_config(node, port, http_port, block_lan=block_lan)
    XRAY_CONFIG.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    #: В конфиге UUID/пароль узла и пароль SOCKS: не оставляем его читаемым всем.
    harden_secret_file(XRAY_CONFIG)
    log = open(XRAY_LOG, "w", encoding="utf-8")
    process = subprocess.Popen(
        [str(exe), "run", "-c", str(XRAY_CONFIG)],
        cwd=str(exe.parent),
        stdout=log,
        stderr=subprocess.STDOUT,
        creationflags=CREATE_NO_WINDOW,
    )

    deadline = time.time() + 20
    while time.time() < deadline:
        if process.poll() is not None:
            log.close()
            tail = XRAY_LOG.read_text(encoding="utf-8", errors="replace")[-1200:]
            raise RuntimeError(f"Xray завершился с кодом {process.returncode}:\n{tail}")
        if port_busy(port):
            state = load_state()
            state["xray_pid"] = process.pid
            save_state(state)
            _CURRENT_XRAY = process
            register_process(process.pid, "xray", exe, port)
            inbounds = f"SOCKS5 127.0.0.1:{port}"
            if http_port:
                inbounds += f", HTTP 127.0.0.1:{http_port}"
            console.print(f"[green]Xray запущен[/green] (pid {process.pid}, {inbounds})")
            return process
        time.sleep(0.3)
    process.terminate()
    raise RuntimeError(f"Xray не открыл порт {port} за 20 с")

# --------------------------------------------------------------------------
# локальный стенд (server.py + cloudflared quick tunnel)
# --------------------------------------------------------------------------

STAND_LOG = RUNTIME_DIR / "stand.log"
_STAND: dict[str, Any] = {"thread": None, "uvicorn": None, "proc": None, "port": None, "token": None}


def stand_health(port: int) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=4) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception:
        return None


def stand_token() -> str:
    """Одноразовый токен прогона: телеметрию принимаем только со своим заголовком.

    Стенд висит в публичном trycloudflare, а POST /api/telemetry был открыт:
    любой, кто узнал адрес, мог подсунуть «зелёный» срез. Токен генерируется
    на запуск, передаётся стенду через окружение и вшивается в страницу.
    """
    token = _STAND.get("token")
    if not token:
        token = secrets.token_urlsafe(18)
        _STAND["token"] = token
    return token


def _stand_env(port: int) -> dict[str, str]:
    return dict(
        os.environ,
        LAB_PORT=str(port),
        LAB_TUNNEL="on",
        LAB_LOG=str(STAND_LOG),
        **{STAND_TOKEN_ENV: stand_token()},
    )


def _silence_stand_logs() -> None:
    """uvicorn пишет в .runtime/stand.log: в консоли остаются только наш интерфейс и таблица.

    Раньше строки `INFO: 127.0.0.1 - "GET /healthz"` и журнал cloudflared шли прямо
    в stdout оркестратора и рвали вывод рентгена.
    """
    try:
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(STAND_LOG, encoding="utf-8")
    except OSError:
        return
    harden_secret_file(STAND_LOG)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers = [handler]
        logger.propagate = False
        #: access-лог содержит IP клиентов туннеля: держим его в .runtime, но не
        #: пишем строки INFO. Ошибки (WARNING+) остаются.
        logger.setLevel(logging.WARNING if name == "uvicorn.access" else logging.INFO)


def _start_stand_in_thread(port: int) -> bool:
    """Стенд тем же интерпретатором: не нужны ни `uv`, ни server.py рядом с .exe."""
    os.environ.update(_stand_env(port))
    try:
        import server as stand_server
        import uvicorn
    except Exception as exc:  # noqa: BLE001 - стенд может отсутствовать в сборке
        self_fix().apply(
            "stand-import",
            "Стенд в потоке не поднялся",
            f"{type(exc).__name__}: {exc} — пробую отдельный процесс",
        )
        return False
    _silence_stand_logs()
    config = uvicorn.Config(
        stand_server.app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        log_config=None,
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="stand", daemon=True)
    thread.start()
    _STAND.update(thread=thread, uvicorn=server, proc=None, port=port)
    return True


def _start_stand_subprocess(port: int) -> bool:
    script = ROOT / "server.py"
    if FROZEN:
        # В .exe server.py нет: второй экземпляр того же файла поднимает только стенд.
        launch = [sys.executable, "--stand-child"]
        env = dict(_stand_env(port), LAB_STAND_ONLY="1")
    elif script.is_file():
        launch = [sys.executable, str(script)]
        env = _stand_env(port)
    else:
        console.print(
            "[red]server.py не найден рядом с оркестратором — стенд поднять нечем.[/red]"
        )
        return False
    try:
        log = open(STAND_LOG, "a", encoding="utf-8")
        proc = subprocess.Popen(
            launch,
            cwd=str(ROOT),
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW,
        )
    except OSError as exc:
        self_fix().apply("stand-start", "Стенд не запустился", f"{type(exc).__name__}: {exc}")
        return False
    _STAND.update(thread=None, uvicorn=None, proc=proc, port=port)
    register_process(proc.pid, "stand", sys.executable, port)
    return True


def stop_stand() -> None:
    """Гасит стенд вместе с его cloudflared — сирот после выхода не остаётся."""
    server = _STAND.get("uvicorn")
    thread = _STAND.get("thread")
    proc = _STAND.get("proc")
    if server is not None:
        server.should_exit = True
    if thread is not None:
        thread.join(timeout=10)
    if proc is not None:
        pid = proc.pid
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
        unregister_process(pid)
    _STAND.update(thread=None, uvicorn=None, proc=None)


def ensure_stand(port: int = DEFAULT_STAND_PORT, timeout: float = 45.0) -> str | None:
    """Возвращает внешний HTTPS-адрес стенда, поднимая его при необходимости.

    Порядок запуска: uvicorn-поток в этом же процессе, и только если он не
    поднялся (нет модулей) — отдельный `sys.executable server.py`. От `uv` в
    PATH больше ничего не зависит: на чистой Windows его нет, а в .exe он
    недоступен вовсе.
    """
    health = stand_health(port)
    if health is not None:
        owner = str(health.get("stand") or "")
        if owner and owner != stand_token()[:6]:
            console.print(
                f"[yellow]на порту {port} висит прошлый стенд с другим токеном — "
                "поднимаю свой на свободном порту[/yellow]"
            )
            self_fix().apply(
                "stale-stand",
                "Найден прошлый стенд, поднят новый",
                f"порт {port} занимал стенд прошлого прогона (id {owner})",
            )
            health = None
    if health is None:
        if port_busy(port):
            chosen = free_port(port, port + 10)
            if chosen is None:
                self_fix().apply(
                    "port-busy", "Нет свободного порта для стенда", f"{port}–{port + 10} заняты"
                )
                return None
            self_fix().apply(
                "port-busy", "Порт стенда занят, взят свободный", f"{port} → {chosen}"
            )
            port = chosen
        console.print(f"[yellow]стенд не отвечает — запускаю его на порту {port}[/yellow]")
        if not (_start_stand_in_thread(port) or _start_stand_subprocess(port)):
            self_fix().apply("stand-start", "Стенд поднять не удалось", f"порт {port}")
            return None
        atexit.register(stop_stand)
    deadline = time.time() + timeout
    while time.time() < deadline:
        health = stand_health(port)
        if health:
            url = (health.get("tunnel") or {}).get("url")
            if url:
                return url
            error = (health.get("tunnel") or {}).get("error")
            if error:
                console.print(f"[yellow]туннель стенда: {error}[/yellow]")
                return None
        time.sleep(1)
    if not port_busy(port):
        console.print(
            f"[red]стенд не занял порт {port} — смотри {STAND_LOG.relative_to(ROOT)}[/red]"
        )
    return None


# --------------------------------------------------------------------------
# AdsPower Local API
# --------------------------------------------------------------------------

from mirrorwaf.geo_persona import COUNTRY_PERSONAS as _COUNTRY_PERSONAS, persona_for_country as _persona_for_country

COUNTRY_LANG = {cc: p.primary_locale for cc, p in _COUNTRY_PERSONAS.items()}


def reference_language(trace: "Trace") -> str:
    code = (trace.geo_country or trace.country or "").upper()
    return _persona_for_country(code).primary_locale


def base_language_tag(tag: str) -> str:
    """Основной язык BCP-47: «nl-NL» -> «nl», регистр и пробелы — как пришли."""
    return (tag or "").strip().split(",")[0].split("-")[0].lower()


def same_language(fact: str, expected: str) -> bool:
    """Совпадение языка по основному тегу: «nl» = «nl-NL» = «nl, nl-NL»."""
    if not fact.strip():
        return False
    fact_tag = base_language_tag(fact)
    expected_tag = base_language_tag(expected)
    return fact_tag == expected_tag


def timezone_status(fact: str, expected: str) -> str:
    """«ok» при точном совпадении, «info», если базы развели город в том же поясе.

    ip-api и ipwho.is ставят городу разные зоны (Europe/Vienna против
    Europe/Amsterdam): обе в Europe и со одинаковым смещением UTC, профиль
    ни при чём. Разные регионы или разное смещение — настоящая ошибка.
    """
    fact_zone = (fact or "").strip()
    if not fact_zone:
        return "alert"
    if fact_zone == (expected or "").strip():
        return "ok"
    try:
        fact_offset = datetime.now(zoneinfo.ZoneInfo(fact_zone)).utcoffset()
        expected_offset = datetime.now(zoneinfo.ZoneInfo(expected)).utcoffset()
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return "alert"
    if (
        fact_offset is not None
        and fact_offset == expected_offset
        and fact_zone.split("/")[0] == (expected or "").split("/")[0]
    ):
        return "info"
    return "alert"


class AdsPowerError(RuntimeError):
    pass


class AdsPower:
    def __init__(self, api_key: str, base: str = ADSPOWER_API) -> None:
        self.api_key = api_key
        self.base = base.rstrip("/")
        self._last_call = 0.0

    def _throttle(self) -> None:
        delta = time.time() - self._last_call
        if delta < 1.1:
            time.sleep(1.1 - delta)
        self._last_call = time.time()

    def call(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        self._throttle()
        request = urllib.request.Request(
            self.base + path,
            method=method,
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
            data=json.dumps(payload).encode() if payload is not None else None,
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                body = json.loads(response.read().decode("utf-8", "replace"))
        except Exception as exc:
            raise AdsPowerError(f"{path}: {type(exc).__name__}: {exc}") from exc

        if body.get("code") != 0:
            message = str(body.get("msg", "неизвестная ошибка"))
            if "Too many request" in message:
                time.sleep(2.5)
                return self.call(method, path, payload)
            if "api-key" in message.lower() or "API Key" in message:
                raise AdsPowerError(
                    "AdsPower не принял API-ключ. Открой AdsPower -> Настройки -> API "
                    "(Local API), скопируй ключ и передай его: "
                    "uv run python orchestrator.py --adspower-key <ключ>"
                )
            raise AdsPowerError(f"{path}: {message}")
        return body.get("data") or {}

    def list_profiles(self) -> list[dict[str, Any]]:
        data = self.call("GET", "/api/v1/user/list?page=1&page_size=100")
        return data.get("list") or []

    def _profile_payload(self, name: str, trace: Trace, socks_port: int, open_urls: list[str]) -> dict[str, Any]:
        language = reference_language(trace)
        return {
            "name": name,
            "group_id": "0",
            "domain_name": "",
            "open_urls": open_urls,
            "repeat_config": ["1"],
            "username": "",
            "password": "",
            "fakey": "",
            "cookie": "",
            "proxy_config": {
                "proxy_soft": "other",
                "proxy_type": "socks5",
                "proxy_host": "127.0.0.1",
                "proxy_port": str(socks_port),
                "proxy_user": "",
                "proxy_password": "",
            },
            "fingerprint_config": {
                "automatic_timezone": "0",
                "timezone": trace.timezone or "UTC",
                "language": [language],
                "webrtc": "proxy",
                "location": "allow",
                "location_switch": "1",
                "canvas": "2",
                "webgl_image": "2",
                "webgl": "3",
                "audio": "2",
                "flash": "block",
                "fonts": [],
            },
        }

    def ensure_profile(self, name: str, trace: Trace, socks_port: int, open_urls: list[str]) -> str:
        payload = self._profile_payload(name, trace, socks_port, open_urls)
        for profile in self.list_profiles():
            if profile.get("name") == name:
                user_id = str(profile.get("id") or profile.get("user_id"))
                self.call("POST", "/api/v1/user/update", {"user_id": user_id, **payload})
                console.print(f"[green]профиль AdsPower обновлён[/green] (id {user_id})")
                return user_id
        data = self.call("POST", "/api/v1/user/create", payload)
        user_id = str(data.get("id") or data.get("user_id"))
        console.print(f"[green]профиль AdsPower создан[/green] (id {user_id})")
        return user_id

    def start_browser(self, user_id: str) -> dict[str, Any]:
        return self.call("GET", f"/api/v1/browser/start?user_id={user_id}")

    def stop_browser(self, user_id: str) -> None:
        self.call("GET", f"/api/v1/browser/stop?user_id={user_id}")


def adspower_key(cli_value: str | None) -> str | None:
    if cli_value:
        return cli_value.strip()
    if os.getenv("ADSPOWER_API_KEY"):
        return os.environ["ADSPOWER_API_KEY"].strip()
    state = load_state()
    if state.get("adspower_key"):
        return state["adspower_key"]
    for candidate in (
        Path(os.environ.get("APPDATA", "")) / "adspower_global/cwd_global/source/local_api",
        ROOT / ".adspower-key",
    ):
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
    return None


def run_adspower(profile_name: str, trace: Trace, socks_port: int, stand_url: str | None, key: str | None) -> dict[str, Any] | None:
    if not key:
        console.print(
            Panel(
                "Ключ AdsPower не найден.\n\n"
                "AdsPower -> Настройки -> API (Local API) -> скопируй ключ, затем запусти:\n"
                "  uv run python orchestrator.py --adspower-key <ключ>\n\n"
                "Ключ запоминается в .runtime/state.json и больше не понадобится.",
                title="AdsPower: нужен API-ключ",
                border_style="yellow",
            )
        )
        return None

    client = AdsPower(key)
    try:
        if not stand_health(DEFAULT_STAND_PORT):
            console.print("[dim]стенд не запущен — профиль откроется на пустой странице[/dim]")
        open_urls = [stand_url] if stand_url else []
        user_id = client.ensure_profile(profile_name, trace, socks_port, open_urls)
        state = load_state()
        state["adspower_key"] = key
        state["adspower_user_id"] = user_id
        save_state(state)
        started = client.start_browser(user_id)
        ws = started.get("ws") or {}
        console.print(
            f"[green]браузер AdsPower запущен[/green] (debug_port {started.get('debug_port', '?')}, "
            f"puppeteer {'да' if ws.get('puppeteer') else '—'})"
        )
        return {"user_id": user_id, "data": started}
    except AdsPowerError as exc:
        console.print(f"[bold red]AdsPower:[/bold red] {exc}")
        return None


# --------------------------------------------------------------------------
# антидетект-браузер (опционально)
# --------------------------------------------------------------------------

#: Фиксированная геометрия окна антидетект-браузера (CSS-пиксели).
BROWSER_SCREEN = (1920, 1080)

#: Видеокарта отпечатка. Без пары Camoufox пробует GPU хоста отдельным запуском
#: браузера и на этой машине находит «Radeon HD 3200» (2008 год) при Firefox
#: 2025-го — pixelscan помечает такую связку как подмену. Arc A750 взята из
#: записанного набора Camoufox, поэтому vendor, renderer, расширения и лимиты
#: WebGL/WebGL2 согласованы между собой. Пробник хоста при этом не запускается:
#: на каждый прогон уходит на два запуска браузера меньше.
BROWSER_WEBGL = (
    "Google Inc. (Intel)",
    "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar",
)

#: ОС отпечатка, когда профиль не выбран. Случайная ОС Camoufox даёт экзотические
#: связки (Linux + «Radeon HD 3200, or similar»), и тесты отпечатка помечают их
#: как подмену; windows совпадает с реальной машиной и обычных посетителей.
DEFAULT_PLATFORM = "windows"


def build_browser_options(
    socks_port: int,
    timezone_name: str,
    locale: str,
    headless: bool = False,
    profile: "Profile | None" = None,
    exit_ip: str = "",
    *,
    country_code: str = "",
    latitude: float | None = None,
    longitude: float | None = None,
) -> dict[str, Any]:
    """Параметры Camoufox в режиме Geo-Resident (максимум сходства с реальным местным жителем).

    Ключевые гарантии антифрод-чистоты:
    - OS <-> WebGL <-> CPU согласованы из проверенной БД Camoufox 0.5.9 (детерминировано на профиль);
    - полная Geo-Persona: ``locale=[...]`` + ``headers.Accept-Language`` с весами + ``intl.accept_languages``
      + координаты города и точная таймзона (через MaxMind или безопасный fallback);
    - WebRTC живой (``block_webrtc=False`` по умолчанию), с нативным C++ IP-спуфингом на ``exit_ip``
      и запретом LAN/host кандидатов (``no_host=True``, ``proxy_only_if_behind_proxy=True``);
    - реалистичная геометрия окна под системную панель задач (``outerHeight <= availHeight``);
    - никаких палевных privacy-флагов (``beacon.enabled=True``, ``dom.gamepad.enabled=True``,
      ``canvas_noise=False``, ``donottrackheader.enabled=False``).
    """
    from camoufox.fingerprints import Screen
    from mirrorwaf.geo_persona import (
        persona_for_country,
        persona_for_locale,
        resolve_geo_coords,
        select_hardware_preset,
    )

    profile = profile or ACTIVE_PROFILE
    width, height = profile.resolution if profile is not None else BROWSER_SCREEN
    os_plat = (profile.os_platform if (profile is not None and profile.os_platform) else DEFAULT_PLATFORM)
    explicit_webgl = (
        (profile.webgl_vendor, profile.webgl_renderer)
        if (profile is not None and profile.webgl_vendor and profile.webgl_renderer)
        else None
    )
    hw = select_hardware_preset(
        os_plat,
        seed=(profile.seed if profile is not None and profile.seed else f"sterile-{os_plat}"),
        explicit_webgl=explicit_webgl,
        explicit_cores=(profile.cores if (profile is not None and profile.cores) else None),
    )
    persona = persona_for_country(country_code) if country_code else persona_for_locale(locale)
    geo = resolve_geo_coords(
        exit_ip,
        persona.country_code,
        lat=latitude,
        lon=longitude,
        timezone_name=timezone_name if (timezone_name and timezone_name != "UTC") else "",
    )
    win_w, win_h = hw.window_size((width, height))
    webrtc_mode = profile.webrtc if profile is not None else "spoof"
    hard_block_webrtc = webrtc_mode == "block"

    config: dict[str, Any] = {
        "window.devicePixelRatio": 1,
        "navigator.hardwareConcurrency": hw.cores,
        "navigator.language": persona.primary_locale,
        "headers.Accept-Language": persona.accept_language,
    }
    if not geo["maxmind_ok"]:
        config["timezone"] = geo["timezone"]
        config["geolocation:latitude"] = geo["latitude"]
        config["geolocation:longitude"] = geo["longitude"]
        config["geolocation:accuracy"] = geo["accuracy"]
        if not hard_block_webrtc and exit_ip:
            if ":" in exit_ip:
                config["webrtc:ipv6"] = exit_ip
            else:
                config["webrtc:ipv4"] = exit_ip

    options: dict[str, Any] = {
        "headless": headless,
        "proxy": {"server": f"socks5://127.0.0.1:{socks_port}"},
        "geoip": geo["geoip"],
        "locale": list(persona.locales),
        "humanize": True,
        "os": hw.os_platform,
        "webgl_config": hw.webgl_pair(),
        "canvas_noise": False,
        "block_webrtc": hard_block_webrtc,
        "screen": Screen(
            min_width=width, max_width=width, min_height=height, max_height=height
        ),
        "window": (win_w, win_h),
        "i_know_what_im_doing": True,
        "config": config,
    }
    if profile is not None:
        options.update(profile_launch_options(profile, hw=hw))

    options["firefox_user_prefs"] = {
        # Сетевой и DNS-контур: никаких утечек мимо SOCKS5
        "network.proxy.socks_remote_dns": True,
        "network.proxy.socks_version": 5,
        "network.proxy.no_proxies_on": "",
        "network.trr.mode": 5,
        "network.dns.disablePrefetch": True,
        "network.dns.disablePrefetchFromHTTPS": True,
        "network.prefetch-next": False,
        "network.predictor.enabled": False,
        "network.http.speculative-parallel-limit": 0,
        # WebRTC: API живой (кроме явного block), но без утечки LAN/host IP
        "media.peerconnection.enabled": not hard_block_webrtc,
        "media.peerconnection.ice.default_address_only": True,
        "media.peerconnection.ice.no_host": True,
        "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
        # Антифрод-чистота: стандартные веб-API живые как в стоковом Firefox
        "beacon.enabled": True,
        "dom.gamepad.enabled": True,
        "geo.enabled": True,
        "privacy.donottrackheader.enabled": False,
        "network.cookie.cookieBehavior": 5,
        # Гасим только фоновую телеметрию Mozilla (не видна сайтам)
        "toolkit.telemetry.enabled": False,
        "network.captive-portal-service.enabled": False,
        "network.connectivity-service.enabled": False,
        # Локаль и Accept-Language переживают перезапуск постоянного профиля
        "intl.accept_languages": ", ".join(persona.locales),
        "intl.locale.requested": persona.primary_locale,
    }
    return options


#: Ключи, которые ``Camoufox.__init__`` разбирает сам, до launch_options().
#: Без них профиль молча терял бы cookies и историю: фильтр их выкидывал.
PERSISTENT_KEYS = ("persistent_context", "user_data_dir")

#: Активный профиль: его папка и отпечаток попадают в каждый запуск Camoufox.
ACTIVE_PROFILE: "Profile | None" = None


def filter_launch_options(options: dict[str, Any]) -> dict[str, Any]:
    """Отбрасывает ключи, которых нет в сигнатуре launch_options().

    Всё неизвестное camoufox передаёт дальше в playwright.firefox.launch(), и
    запуск падает с TypeError вместо понятной ошибки. Фильтр превращает такой
    регресс в запись Self-Fix и рабочий запуск.
    """
    from camoufox.utils import launch_options

    allowed = set(inspect.signature(launch_options).parameters) | set(PERSISTENT_KEYS)
    dropped = sorted(key for key in options if key not in allowed)
    if dropped:
        self_fix().apply(
            "camoufox-kwargs",
            "Отброшены лишние параметры Camoufox",
            f"{', '.join(dropped)} — нет в launch_options(); Playwright упал бы TypeError",
        )
    return {key: value for key, value in options.items() if key in allowed}


# --------------------------------------------------------------------------
# профили: своя папка браузера, свой порт и свой отпечаток на каждый аккаунт
# --------------------------------------------------------------------------

PROFILES_FILE = RUNTIME_DIR / "profiles.json"
PROFILES_DIR = RUNTIME_DIR / "profiles"
PROFILE_PORT_BASE = 10810
RESOLUTION_CHOICES = ((1920, 1080), (2560, 1440), (1366, 768), (1536, 864))
PLATFORM_CHOICES = ("windows", "macos", "linux")

#: Белый список: буквы (включая кириллицу), цифры, пробел, точка, дефис и «_».
_PROFILE_NAME_RE = re.compile(r"[\w .-]{1,64}", re.UNICODE)
#: Устройства Windows: каталог с таким именем создать нельзя, а «CON.» обходил бы запрет.
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
#: Кириллица в слаге: папка «Работа» остаётся читаемой, а не «profile-…».
_PROFILE_TRANSLIT = str.maketrans(
    "абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
    "abvgdeezziyklmnoprstufhccss_y_eua",
)


def validate_profile_name(name: str) -> str:
    """Проверяет имя профиля: без путей, «..», хвостовых точек и устройств Windows.

    Имя — ключ реестра профилей и основа каталога, поэтому оно нормализуется
    (обрезаются внешние пробелы) и либо принимается целиком, либо отвергается.
    """
    clean = (name or "").strip()
    if not clean:
        raise RuntimeError("пустое имя профиля")
    if (
        not _PROFILE_NAME_RE.fullmatch(clean)
        or clean in {".", ".."}
        or clean[0] in ".-"
        or clean[-1] in ". "
    ):
        raise RuntimeError(
            f"недопустимое имя профиля {name!r}: разрешены буквы, цифры, пробел, "
            "точка, дефис и «_»; пути, «..», ведущие «.»/«-» и точка на конце запрещены"
        )
    if clean.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        raise RuntimeError(f"{clean!r} — зарезервированное имя Windows, выбери другое")
    return clean


def profile_dir_name(name: str) -> str:
    """Каталог профиля = ASCII-слаг + хэш точного имени.

    Хэш разделяет «Work» и «work», «Trailing.» и «Trailing»: иначе Windows сводит
    их в один каталог, и cookies/история разных персон смешиваются.
    """
    ascii_name = unicodedata.normalize("NFKD", name.lower().translate(_PROFILE_TRANSLIT))
    ascii_name = ascii_name.encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", ascii_name).strip("-_")[:32] or "profile"
    return f"{slug}-{hashlib.sha256(name.encode('utf-8')).hexdigest()[:10]}"


@dataclass
class Profile:
    """Профиль: постоянная папка cookies/history, порт SOCKS и Sticky-отпечаток железа."""

    name: str
    port: int = PROFILE_PORT_BASE
    #: spoof (C++ IP-спуфинг на exit_ip — живой API, ноль утечек), block (вырезать API), open
    webrtc: str = "spoof"
    #: Шум canvas по умолчанию выключен: тесты отпечатка (browserscan, pixelscan, creepjs)
    #: читают случайный шум как «Masking detected».
    noise: str = "off"
    resolution: tuple[int, int] = BROWSER_SCREEN
    os_platform: str = "windows"
    created: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))
    #: Sticky-параметры железа (сохраняются на профиль, чтобы куки + железо не менялись!)
    seed: str = field(default_factory=lambda: secrets.token_hex(8))
    webgl_vendor: str = ""
    webgl_renderer: str = ""
    cores: int = 0
    cookie_file: str = ""

    def user_data_dir(self) -> Path:
        """Папка всегда внутри PROFILES_DIR: data_dir из profiles.json не исполняется."""
        target = PROFILES_DIR / profile_dir_name(self.name)
        legacy = PROFILES_DIR / self.name
        if not target.exists() and legacy.is_dir():
            try:
                validate_profile_name(self.name)
                legacy.rename(target)
            except (OSError, RuntimeError):
                pass
        return target

    def ensure_hardware(self) -> None:
        from mirrorwaf.geo_persona import select_hardware_preset

        hw = select_hardware_preset(
            self.os_platform or DEFAULT_PLATFORM,
            seed=self.seed or self.name,
            explicit_webgl=(self.webgl_vendor, self.webgl_renderer) if (self.webgl_vendor and self.webgl_renderer) else None,
            explicit_cores=self.cores or None,
        )
        self.seed = hw.seed
        self.webgl_vendor = hw.webgl_vendor
        self.webgl_renderer = hw.webgl_renderer
        self.cores = hw.cores

    def summary(self) -> str:
        os_name = self.os_platform or "windows"
        wrtc = {"spoof": "C++ спуф", "block": "вырезан", "open": "открыт"}.get(self.webrtc, self.webrtc)
        gpu_short = self.webgl_renderer.split(",")[1].strip()[:24] if "," in self.webgl_renderer else (self.webgl_renderer[:24] or "auto GPU")
        return (
            f"{self.resolution[0]}x{self.resolution[1]}, {os_name}, {self.cores or '?'}c, "
            f"{gpu_short}, WebRTC {wrtc}"
        )


def load_profiles() -> dict[str, Profile]:
    try:
        raw = json.loads(PROFILES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    result: dict[str, Profile] = {}
    for raw_name, data in (raw.get("profiles") or {}).items():
        if not isinstance(data, dict):
            continue
        try:
            name = validate_profile_name(raw_name)
            if name in result:
                continue
            prof = Profile(
                name=name,
                port=int(data.get("port") or PROFILE_PORT_BASE),
                webrtc=str(data.get("webrtc") or "spoof"),
                noise=str(data.get("noise") or "off"),
                resolution=tuple(int(value) for value in (data.get("resolution") or BROWSER_SCREEN)),
                os_platform=str(data.get("os") or "windows"),
                created=str(data.get("created") or ""),
                seed=str(data.get("seed") or secrets.token_hex(8)),
                webgl_vendor=str(data.get("webgl_vendor") or ""),
                webgl_renderer=str(data.get("webgl_renderer") or ""),
                cores=int(data.get("cores") or 0),
                cookie_file=str(data.get("cookie_file") or ""),
            )
            prof.ensure_hardware()
            result[name] = prof
        except (RuntimeError, TypeError, ValueError):
            continue
    return result


def save_profiles(profiles: dict[str, Profile]) -> None:
    payload = {
        "version": 3,
        "profiles": {
            name: {
                "port": profile.port,
                "webrtc": profile.webrtc,
                "noise": profile.noise,
                "resolution": list(profile.resolution),
                "os": profile.os_platform,
                "created": profile.created,
                "seed": profile.seed,
                "webgl_vendor": profile.webgl_vendor,
                "webgl_renderer": profile.webgl_renderer,
                "cores": profile.cores,
                "cookie_file": profile.cookie_file,
            }
            for name, profile in profiles.items()
        },
    }
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    tmp = PROFILES_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, PROFILES_FILE)


def profile_port(profiles: dict[str, Profile], name: str) -> int:
    """Свой порт на профиль: 10810, 10811, ... — профили не отбирают порт друг у друга."""
    if name in profiles and profiles[name].port:
        return profiles[name].port
    taken = {profile.port for profile in profiles.values()}
    port = PROFILE_PORT_BASE
    while port in taken or port_busy(port):
        port += 1
        if port > PROFILE_PORT_BASE + 200:
            raise RuntimeError("свободных портов для профилей не осталось")
    return port


def ensure_profile(name: str, profiles: dict[str, Profile]) -> Profile:
    """Профиль по имени: создаёт папку cookies, фиксирует Sticky-железо и пишет profiles.json."""
    name = validate_profile_name(name)
    if name in profiles:
        profile = profiles[name]
    else:
        profile = Profile(name=name, port=profile_port(profiles, name))
        profile.ensure_hardware()
        profiles[name] = profile
    profile.user_data_dir().mkdir(parents=True, exist_ok=True)
    save_profiles(profiles)
    return profile


def _legacy_profile_claimed(name: str, profiles: dict[str, Profile]) -> bool:
    """Есть ли другой профиль, чьё имя Windows считает тем же каталогом."""
    key = name.casefold().rstrip(" .")
    return any(other.casefold().rstrip(" .") == key for other in profiles)


def delete_profile(profiles: dict[str, Profile], name: str) -> None:
    """Удаляет профиль из реестра и его папку браузера: cookies и история стираются.

    Легаси-каталог без хэш-суффикса трогаем только когда на него не претендует
    другой профиль (Windows не различает «Work» и «work»).
    """
    if name not in profiles:
        raise RuntimeError(f"профиля {name!r} нет")
    profiles.pop(name)
    save_profiles(profiles)
    targets = [PROFILES_DIR / profile_dir_name(name)]
    try:
        legacy_name = validate_profile_name(name)
    except RuntimeError:
        legacy_name = ""
    if legacy_name and not _legacy_profile_claimed(legacy_name, profiles):
        targets.append(PROFILES_DIR / legacy_name)
    removed = False
    for path in targets:
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
            removed = True
    if removed:
        console.print(f"[dim]папка профиля {name!r} удалена[/dim]")


def rename_profile(
    profiles: dict[str, Profile], profile: Profile, new_name: str
) -> Profile:
    """Переименовывает профиль и его папку: cookies и история переезжают вместе с ним."""
    new_name = validate_profile_name(new_name)
    old_name = profile.name
    if new_name == old_name:
        return profile
    if new_name in profiles:
        raise RuntimeError(f"профиль {new_name!r} уже существует")
    old_dir = PROFILES_DIR / profile_dir_name(old_name)
    new_dir = PROFILES_DIR / profile_dir_name(new_name)
    if old_dir.is_dir() and not new_dir.exists():
        try:
            old_dir.rename(new_dir)
        except OSError as exc:
            raise RuntimeError(f"не удалось переименовать папку профиля: {exc}") from exc
    profiles.pop(old_name, None)
    profile.name = new_name
    profiles[new_name] = profile
    save_profiles(profiles)
    return profile


def clone_profile(
    profiles: dict[str, Profile], source: Profile, new_name: str
) -> Profile:
    """Копия настроек профиля без cookies и истории: новая папка и новое Sticky-железо.

    Копировать cookie-файл нельзя: один файл — один аккаунт, иначе клоны
    связывают персоны между собой.
    """
    new_name = validate_profile_name(new_name)
    if new_name in profiles:
        raise RuntimeError(f"профиль {new_name!r} уже существует")
    twin = Profile(
        name=new_name,
        port=profile_port(profiles, new_name),
        webrtc=source.webrtc,
        noise=source.noise,
        resolution=source.resolution,
        os_platform=source.os_platform,
    )
    twin.ensure_hardware()
    twin.user_data_dir().mkdir(parents=True, exist_ok=True)
    profiles[new_name] = twin
    save_profiles(profiles)
    return twin


def profile_launch_options(profile: Profile, *, hw: Any | None = None) -> dict[str, Any]:
    """Параметры Camoufox из профиля: постоянная папка, Sticky-железо и подмена отпечатков."""
    from camoufox.fingerprints import Screen
    from mirrorwaf.geo_persona import select_hardware_preset

    profile.ensure_hardware()
    if hw is None:
        hw = select_hardware_preset(
            profile.os_platform or DEFAULT_PLATFORM,
            seed=profile.seed,
            explicit_webgl=(profile.webgl_vendor, profile.webgl_renderer),
            explicit_cores=profile.cores,
        )
    width, height = profile.resolution
    win_w, win_h = hw.window_size((width, height))
    options: dict[str, Any] = {
        "persistent_context": True,
        "user_data_dir": str(profile.user_data_dir()),
        "screen": Screen(
            min_width=width, max_width=width, min_height=height, max_height=height
        ),
        "window": (win_w, win_h),
        "os": hw.os_platform,
        "webgl_config": hw.webgl_pair(),
    }
    if profile.noise == "on":
        options["canvas_noise"] = 0.06
        options["humanize"] = True
    if profile.webrtc == "block":
        options["block_webrtc"] = True
    return options


def cookie_file_owner(profiles: dict[str, Profile], cookie_path: str, *, exclude: str = "") -> str | None:
    """Имя другого профиля, к которому уже привязан этот же файл cookies.

    Один файл cookies = один аккаунт: привязка его ко второй персоне связывает
    аккаунты на площадках сильнее любого отпечатка браузера.
    """
    if not cookie_path:
        return None
    try:
        target = Path(cookie_path).expanduser().resolve()
    except OSError:
        target = Path(cookie_path)
    for name, candidate in profiles.items():
        if name == exclude or not candidate.cookie_file:
            continue
        try:
            bound = Path(candidate.cookie_file).expanduser().resolve()
        except OSError:
            bound = Path(candidate.cookie_file)
        if bound == target:
            return name
    return None


def fingerprint_menu(profile: Profile, profiles: dict[str, Profile]) -> bool:
    """Настройка профиля: отпечаток, cookies, переименование, клон и удаление.

    Возвращает True, если профиль удалён: вызывающий не должен брать его в запуск.
    """
    while True:
        profile.ensure_hardware()
        wrtc_label = {"spoof": "C++ спуф на IP выхода (рекомендуется)", "block": "вырезан (--paranoid)", "open": "открыт"}.get(profile.webrtc, profile.webrtc)
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column()
        grid.add_row("1", f"WebRTC: [bold]{wrtc_label}[/bold]")
        grid.add_row("2", f"Canvas шум: [bold]{'включён' if profile.noise == 'on' else 'выключен'}[/bold]"
                          " [dim](выкл = 0 флагов Masking detected)[/dim]")
        grid.add_row("3", f"Разрешение: [bold]{profile.resolution[0]}x{profile.resolution[1]}[/bold]")
        grid.add_row("4", f"ОС платформа: [bold]{profile.os_platform or 'windows'}[/bold]")
        grid.add_row("5", f"Cookies файл: [bold]{profile.cookie_file or 'не задан'}[/bold] [dim](JSON / Netscape cookies.txt)[/dim]")
        grid.add_row("6", f"Sticky-железо: [bold]{profile.cores}c · {profile.webgl_renderer[:42]}[/bold] [dim](перегенерировать)[/dim]")
        grid.add_row("7", "переименовать профиль [dim](папка cookies переедет)[/dim]")
        grid.add_row("8", "клонировать настройки [dim](без cookies и истории)[/dim]")
        grid.add_row("9", "удалить профиль [bold red](необратимо, с cookies)[/bold red]")
        grid.add_row("", f"[dim]{profile.name}: {profile.user_data_dir()} · порт {profile.port}[/dim]")
        console.print(Panel(grid, title=f"[bold]профиль {profile.name}[/bold]", border_style="cyan", padding=(0, 1)))
        try:
            answer = Prompt.ask("1-9, Enter — готово", default="", console=console)
        except EOFError:
            return False
        word = answer.strip().lower()
        if word in ("", "0", "q"):
            save_profiles(profiles)
            return False
        if word == "1":
            cycle = ("spoof", "block", "open")
            idx = cycle.index(profile.webrtc) if profile.webrtc in cycle else 0
            profile.webrtc = cycle[(idx + 1) % len(cycle)]
        elif word == "2":
            profile.noise = "off" if profile.noise == "on" else "on"
        elif word == "3":
            current = profile.resolution
            index = RESOLUTION_CHOICES.index(current) if current in RESOLUTION_CHOICES else 0
            profile.resolution = RESOLUTION_CHOICES[(index + 1) % len(RESOLUTION_CHOICES)]
        elif word == "4":
            index = PLATFORM_CHOICES.index(profile.os_platform) if profile.os_platform in PLATFORM_CHOICES else 0
            profile.os_platform = PLATFORM_CHOICES[(index + 1) % len(PLATFORM_CHOICES)]
            # При смене ОС сразу подбираем согласованный GPU под новую ОС!
            profile.webgl_vendor = ""
            profile.webgl_renderer = ""
            profile.ensure_hardware()
        elif word == "5":
            raw_path = Prompt.ask("Путь к файлу cookies (пусто — очистить)", default="", console=console).strip().strip('"')
            if not raw_path:
                profile.cookie_file = ""
            elif Path(raw_path).is_file():
                owner = cookie_file_owner(profiles, raw_path, exclude=profile.name)
                if owner:
                    console.print(
                        f"[red]Файл cookies уже привязан к профилю {owner!r}: один файл — "
                        "один аккаунт, иначе персоны связываются. Возьми отдельный экспорт.[/red]"
                    )
                else:
                    profile.cookie_file = str(Path(raw_path).expanduser().resolve())
                    console.print(f"[green]Cookies привязаны к профилю:[/green] {profile.cookie_file}")
            else:
                console.print(f"[yellow]Файл не найден: {raw_path}[/yellow]")
        elif word == "6":
            profile.seed = secrets.token_hex(8)
            profile.webgl_vendor = ""
            profile.webgl_renderer = ""
            profile.cores = 0
            profile.ensure_hardware()
        elif word == "7":
            try:
                new_name = Prompt.ask("новое имя профиля", default="", console=console).strip()
            except EOFError:
                return False
            if not new_name:
                continue
            try:
                profile = rename_profile(profiles, profile, new_name)
            except RuntimeError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            console.print(f"[green]профиль переименован:[/green] {profile.name}")
        elif word == "8":
            try:
                new_name = Prompt.ask("имя клона", default="", console=console).strip()
            except EOFError:
                return False
            if not new_name:
                continue
            try:
                twin = clone_profile(profiles, profile, new_name)
            except RuntimeError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            console.print(
                f"[green]клон создан:[/green] {twin.name} — настройки скопированы, "
                "cookies и история пустые"
            )
            continue
        elif word == "9":
            confirmed = Prompt.ask(
                f"удалить профиль {profile.name!r} вместе с cookies? (y/N)",
                default="n",
                console=console,
            )
            if not confirmed.strip().lower().startswith("y"):
                continue
            try:
                delete_profile(profiles, profile.name)
            except RuntimeError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            console.print(f"[green]профиль удалён:[/green] {profile.name}")
            return True
        else:
            console.print("[yellow]нужна цифра 1-9 или Enter[/yellow]")
            continue
        save_profiles(profiles)


def profiles_menu(profiles: dict[str, Profile]) -> Profile | None:
    """Список профилей: цифра — выбрать, N — новый, D/R/C + номер — удалить/переименовать/клонировать."""
    while True:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column(style="bold")
        grid.add_column()
        names = sorted(profiles)
        for index, name in enumerate(names, 1):
            grid.add_row(str(index), name, profiles[name].summary())
        grid.add_row("N", "новый профиль", "своя папка cookies и свой отпечаток")
        grid.add_row("D номер", "удалить профиль", "вместе с cookies и историей")
        grid.add_row("R номер", "переименовать", "папка cookies переезжает")
        grid.add_row("C номер", "клонировать", "настройки без cookies и истории")
        grid.add_row("Enter", "без профиля", "чистый браузер, cookies не сохраняются")
        console.print(Panel(grid, title="[bold]профили[/bold]", border_style="cyan", padding=(0, 1)))
        try:
            answer = Prompt.ask("номер профиля, N или D/R/C номер", default="", console=console)
        except EOFError:
            return None
        word = answer.strip()
        if not word:
            return None
        if word.lower() in ("n", "new"):
            try:
                name = Prompt.ask("имя профиля", default="", console=console).strip()
            except EOFError:
                return None
            if not name:
                continue
            try:
                profile = ensure_profile(name, profiles)
            except RuntimeError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            if Prompt.ask("настроить отпечаток сейчас? (y/N)", default="n", console=console).lower().startswith("y"):
                if fingerprint_menu(profile, profiles):
                    continue
            return profile
        parts = word.split()
        if len(parts) == 2 and parts[0].lower() in ("d", "r", "c") and parts[1].isdigit():
            index = int(parts[1])
            if not 1 <= index <= len(names):
                console.print("[yellow]нет профиля с таким номером[/yellow]")
                continue
            target = profiles[names[index - 1]]
            action = parts[0].lower()
            if action == "d":
                confirmed = Prompt.ask(
                    f"удалить профиль {target.name!r} вместе с cookies? (y/N)",
                    default="n",
                    console=console,
                )
                if not confirmed.strip().lower().startswith("y"):
                    continue
                try:
                    delete_profile(profiles, target.name)
                except RuntimeError as exc:
                    console.print(f"[red]{exc}[/red]")
                    continue
                console.print(f"[green]профиль удалён:[/green] {target.name}")
            elif action == "r":
                try:
                    new_name = Prompt.ask("новое имя профиля", default="", console=console).strip()
                except EOFError:
                    return None
                if not new_name:
                    continue
                try:
                    renamed = rename_profile(profiles, target, new_name)
                except RuntimeError as exc:
                    console.print(f"[red]{exc}[/red]")
                    continue
                console.print(f"[green]профиль переименован:[/green] {renamed.name}")
            else:
                try:
                    new_name = Prompt.ask("имя клона", default="", console=console).strip()
                except EOFError:
                    return None
                if not new_name:
                    continue
                try:
                    twin = clone_profile(profiles, target, new_name)
                except RuntimeError as exc:
                    console.print(f"[red]{exc}[/red]")
                    continue
                console.print(
                    f"[green]клон создан:[/green] {twin.name} — настройки скопированы, "
                    "cookies и история пустые"
                )
            continue
        if word.isdigit() and 1 <= int(word) <= len(names):
            return profiles[names[int(word) - 1]]
        console.print("[yellow]нужен номер из списка, N, D/R/C номер или Enter[/yellow]")


def resolve_profile(args: argparse.Namespace) -> Profile | None:
    """Профиль на этот запуск: --profile, --profile-menu или меню при наличии профилей."""
    global ACTIVE_PROFILE
    profiles = load_profiles()
    profile: Profile | None = None
    name = getattr(args, "profile", None)
    interactive = sys.stdin.isatty() and not getattr(args, "auto", False)
    if name:
        profile = ensure_profile(name, profiles)
        if getattr(args, "profile_menu", False) and interactive:
            if fingerprint_menu(profile, profiles):
                console.print("[yellow]профиль удалён из меню: запуск продолжится без него[/yellow]")
                profile = None
    elif interactive and (getattr(args, "profile_menu", False) or profiles):
        profile = profiles_menu(profiles)
    ACTIVE_PROFILE = profile
    if profile is not None:
        console.print(f"профиль: [bold]{profile.name}[/bold] ({profile.summary()}, порт {profile.port})")
        if args.port is None:
            args.port = profile.port
    return profile


def _inject_cookies_into_page_context(page: Any, cookie_path_str: str | None) -> int:
    """Импортирует cookies в контекст уже созданной страницы (работает и для Browser, и для BrowserContext)."""
    if not cookie_path_str:
        return 0
    path = Path(cookie_path_str)
    if not path.is_file():
        return 0
    try:
        from mirrorwaf.geo_persona import parse_cookies_file

        cookies = parse_cookies_file(path)
        if not cookies:
            return 0
        ctx = getattr(page, "context", None)
        if ctx is not None and hasattr(ctx, "add_cookies"):
            ctx.add_cookies(cookies)
            return len(cookies)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[yellow]импорт cookies ({path.name}): {exc}[/yellow]")
    return 0


def launch_browser(
    target_url: str,
    socks_port: int,
    timezone_name: str,
    locale: str,
    headless: bool = False,
    block_webrtc: bool = False,
    *,
    isolated: bool = False,
    ephemeral: bool = False,
    paranoid: bool = False,
    exit_ip: str = "",
    country_code: str = "",
    latitude: float | None = None,
    longitude: float | None = None,
    cookies_path: str | None = None,
) -> bool:
    """Открывает Camoufox в одном из двух режимов:

    1. **Стерильный [Geo-Resident]** (``isolated=False``): максимум мимикрии под реального
       местного жителя (Geo-Persona 65+ стран, живой C++ WebRTC-спуфинг на exit_ip,
       OS-согласованный Sticky GPU, реалистичная панель задач, 0 антифрод-артефактов).
    2. **Изолированный [Isolated Sandbox]** (``isolated=True`` / ``ephemeral=True``): вся чистота
       Geo-Resident + SOCKS5 Kill-Switch + очистка env/TEMP + Win32 Job Object (KILL_ON_JOB_CLOSE
       с реальной привязкой дерева процессов Firefox) + мгновенное крипто-затирание SQLite БД
       при закрытии окна. Флаг ``--paranoid`` дополнительно вырезает WebRTC/Beacon/Geo.
    """
    try:
        from camoufox.fingerprints import Screen
        from camoufox.sync_api import Camoufox
    except ImportError:
        if sys.stdin.isatty():
            from mirrorwaf.bootstrap import install_camoufox_one_click
            from rich.prompt import Confirm

            console.print("[yellow]Антидетект-браузер Camoufox ещё не скачан (~90 МБ).[/yellow]")
            if Confirm.ask("Скачать и установить Camoufox автоматически в 1 клик?", default=True, console=console):
                if install_camoufox_one_click(console, ROOT):
                    from camoufox.fingerprints import Screen
                    from camoufox.sync_api import Camoufox
                else:
                    return False
            else:
                return False
        else:
            console.print(
                Panel(
                    "[yellow]Антидетект-браузер не установлен.[/yellow]\n\n"
                    "  uv sync --extra browser\n"
                    "  uv run python -m camoufox fetch",
                    title="браузер",
                    border_style="yellow",
                )
            )
            return False

    from mirrorwaf.browser_isolation import wait_until_browser_closed

    eff_cookies = cookies_path or (ACTIVE_PROFILE.cookie_file if ACTIVE_PROFILE else "")
    if eff_cookies and ACTIVE_PROFILE is not None:
        owner = cookie_file_owner(load_profiles(), eff_cookies, exclude=ACTIVE_PROFILE.name)
        if owner:
            raise RuntimeError(
                f"файл cookies {eff_cookies} уже привязан к профилю {owner!r}: один файл — "
                "один аккаунт, иначе площадки свяжут персоны. Возьми отдельный экспорт"
            )

    if isolated or ephemeral:
        from mirrorwaf.audit_render import render_isolation_audit
        from mirrorwaf.browser_isolation import IsolatedBrowserSession, TunnelKillSwitchError
        from mirrorwaf.models import IsolationMode, IsolationPolicy

        width, height = ACTIVE_PROFILE.resolution if ACTIVE_PROFILE else BROWSER_SCREEN
        os_plat = (ACTIVE_PROFILE.os_platform if ACTIVE_PROFILE and ACTIVE_PROFILE.os_platform else DEFAULT_PLATFORM)
        hard_block_wrtc = bool(paranoid or block_webrtc or (ACTIVE_PROFILE and ACTIVE_PROFILE.webrtc == "block"))
        policy = IsolationPolicy(
            mode=IsolationMode.EPHEMERAL if ephemeral else IsolationMode.PERSISTENT_HARDENED,
            socks_port=socks_port,
            block_webrtc=hard_block_wrtc,
            paranoid=paranoid,
            os_platform=os_plat,
            resolution=(width, height),
            locale=locale or "en-US",
            country_code=country_code,
            timezone_name=timezone_name or "UTC",
            exit_ip=exit_ip,
            latitude=latitude,
            longitude=longitude,
            hardware_seed=(ACTIVE_PROFILE.seed if ACTIVE_PROFILE else ""),
            webgl_vendor=(ACTIVE_PROFILE.webgl_vendor if ACTIVE_PROFILE else ""),
            webgl_renderer=(ACTIVE_PROFILE.webgl_renderer if ACTIVE_PROFILE else ""),
            cores=(ACTIVE_PROFILE.cores if ACTIVE_PROFILE and ACTIVE_PROFILE.cores else None),
        )
        profile_name = None if ephemeral else (ACTIVE_PROFILE.name if ACTIVE_PROFILE else "default-hardened")
        try:
            with IsolatedBrowserSession(
                policy,
                base_dir=RUNTIME_DIR / "isolated_sessions",
                profile_name=profile_name,
            ) as sess:
                if sess.audit:
                    render_isolation_audit(console, sess.audit)
                options = sess.build_camoufox_kwargs(headless=headless)
                options["screen"] = Screen(
                    min_width=width, max_width=width, min_height=height, max_height=height
                )
                options = filter_launch_options(options)
                mode_label = (
                    "PARANOID + EPHEMERAL"
                    if (paranoid and ephemeral)
                    else ("EPHEMERAL (затирание при выходе)" if ephemeral else "HARDENED SANDBOX")
                )
                wrtc_str = "вырезан (--paranoid)" if hard_block_wrtc else "C++ спуф на exit IP"
                console.print(
                    f"[cyan]Изолированный Camoufox [{mode_label}]:[/cyan] "
                    f"{width}x{height} ({os_plat}), гео {country_code or locale}, таймзона {policy.timezone_name}, "
                    f"WebRTC: {wrtc_str}"
                )
                saved_env = dict(os.environ)
                try:
                    os.environ.clear()
                    os.environ.update(sess.env)
                    with warnings.catch_warnings(record=True) as captured:
                        warnings.simplefilter("always")
                        with Camoufox(**options) as browser:
                            sess.job_guard.assign_new_descendants(baseline_pids=sess.baseline_pids)
                            page = browser.new_page()
                            loaded_c = _inject_cookies_into_page_context(page, eff_cookies)
                            if loaded_c:
                                console.print(f"[dim]импортировано cookies: {loaded_c}[/dim]")
                            page.goto(target_url, wait_until="domcontentloaded")
                            if not headless:
                                console.print(
                                    f"[dim]изолированный браузер открыт (Job Object: {len(sess.job_guard.assigned_pids)} PID); "
                                    "закрой окно браузера или нажми Ctrl+C[/dim]"
                                )
                                wait_until_browser_closed(
                                    browser,
                                    page=page,
                                    job_guard=sess.job_guard,
                                    baseline_pids=sess.baseline_pids,
                                )
                finally:
                    os.environ.clear()
                    os.environ.update(saved_env)
                for message in dict.fromkeys(str(item.message).splitlines()[0] for item in captured):
                    console.print(f"[dim]camoufox: {message}[/dim]")
            if ephemeral:
                console.print(
                    f"[green]Ephemeral-сессия уничтожена (затёрто чувствительных БД: {sess.wiped_files})[/green]"
                )
            return True
        except TunnelKillSwitchError as exc:
            console.print(f"[bold red]{exc}[/bold red]")
            return False
        except Exception as exc:
            console.print(f"[bold red]изолированный браузер не запустился:[/bold red] {type(exc).__name__}: {exc}")
            return False

    width, height = ACTIVE_PROFILE.resolution if ACTIVE_PROFILE else BROWSER_SCREEN
    options = build_browser_options(
        socks_port,
        timezone_name,
        locale,
        headless,
        exit_ip=exit_ip,
        country_code=country_code,
        latitude=latitude,
        longitude=longitude,
    )
    if block_webrtc:
        options["block_webrtc"] = True
        options["firefox_user_prefs"]["media.peerconnection.enabled"] = False
    options = filter_launch_options(options)
    wrtc_label = "вырезан" if options.get("block_webrtc") else "C++ спуф на IP выхода"
    console.print(
        f"[cyan]Geo-Resident Camoufox:[/cyan] экран {width}x{height} ({options.get('os', DEFAULT_PLATFORM)}), "
        f"гео {country_code or locale}, таймзона {timezone_name}, локали {options.get('locale')}, WebRTC: {wrtc_label}"
    )
    captured: list[warnings.WarningMessage] = []
    try:
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always")
            with Camoufox(**options) as browser:
                page = browser.new_page()
                loaded_c = _inject_cookies_into_page_context(page, eff_cookies)
                if loaded_c:
                    console.print(f"[dim]импортировано cookies: {loaded_c}[/dim]")
                page.goto(target_url, wait_until="domcontentloaded")
                if not headless:
                    console.print("[dim]браузер открыт — закрой окно браузера или нажми Ctrl+C[/dim]")
                    wait_until_browser_closed(browser, page=page)
        for message in dict.fromkeys(str(item.message).splitlines()[0] for item in captured):
            console.print(f"[dim]camoufox: {message}[/dim]")
        return True
    except Exception as exc:
        console.print(f"[bold red]браузер не запустился:[/bold red] {type(exc).__name__}: {exc}")
        console.print("[dim]проверь параметры без окна: uv run python smoke_camoufox.py[/dim]")
        return False


# --------------------------------------------------------------------------
# «Зеркало»: headless-прогон, таблица рентгена и кнопка «Починить»
# --------------------------------------------------------------------------

AUTOFIX_LIMIT = 4
CLEAN_BROWSER_URL = "https://pixelscan.net"
#: Строки, которые чинятся сменой выходного узла без браузерной телеметрии.
NETWORK_FIX_KEYS = ("reputation", "waf", "dns", "ip", "webrtc")
RAY_STATUS: dict[str, tuple[str, str]] = {
    "ok": ("OK", "green"),
    "warn": ("ПРЕДУПР.", "yellow"),
    "alert": ("ОШИБКА", "bold red"),
    "fixed": ("ИСПРАВЛЕНО", "bold cyan"),
    "info": ("инфо", "cyan"),
    "unknown": ("нет данных", "dim"),
}
SEVERITY_RANK = {"ok": 0, "info": 1, "warn": 2, "alert": 3}


#: Что стенд узнал от самого браузера. Всё остальное — наши пробы через узел
#: (httpx, p0f, источники репутации): они говорят о канале, не о браузере, и
#: смешивать их в одном списке значит выдавать одно за другое.
BROWSER_ROW_KEYS = frozenset(
    {
        "ip", "geo", "timezone", "language", "accept_language", "intl_geo", "screen",
        "webrtc", "media", "noise", "webgl", "fonts", "automation", "worker", "lies",
        "chain", "ja4", "antifraud_score",
    }
)


@dataclass
class RayRow:
    """Строка рентгена: что видел стенд, что должно быть и насколько это критично."""

    key: str
    name: str
    fact: str
    expected: str
    status: str = "unknown"
    #: Сырое измеренное значение: по нему проверяется, что статус «ИСПРАВЛЕНО» — не косметика.
    metric: Any = None
    #: Строку нельзя починить на клиенте (например, TCP-стек выходного узла).
    fixable: bool = True

    @property
    def scope(self) -> str:
        """Кто это видел: браузер или наша проба. Разные блоки таблицы."""
        return "browser" if self.key in BROWSER_ROW_KEYS else "contour"

    @property
    def bad(self) -> bool:
        return self.status in ("warn", "alert")


def network_problems(rows: list[RayRow]) -> list[RayRow]:
    """Проблемы, которые видны без браузера: их чинят сменой узла и пробами.

    Телеметрия Camoufox нужна не для каждой починки: грязный выход, блок WAF,
    чужой резолвер и утечка IP измеряются сетевыми пробами. Именно этот список
    показывает, что виноват узел, а не браузер.
    """
    return [row for row in rows if row.bad and row.fixable and row.key in NETWORK_FIX_KEYS]


def stand_api_json(
    path: str, port: int = DEFAULT_STAND_PORT, timeout: float = 5.0
) -> dict[str, Any] | None:
    """Запрос к локальному стенду мимо прокси — оркестратор не зависит от VPN."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception:
        return None


def telemetry_seq(port: int = DEFAULT_STAND_PORT) -> int:
    payload = stand_api_json("/api/telemetry/latest?since=0", port) or {}
    try:
        return int(payload.get("seq") or 0)
    except (TypeError, ValueError):
        return 0


def wait_telemetry(
    since: int, port: int = DEFAULT_STAND_PORT, timeout: float = 60.0
) -> dict[str, Any] | None:
    """Ждёт срез телеметрии новее since: страница стенда шлёт его сама."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        payload = stand_api_json(f"/api/telemetry/latest?since={since}", port)
        if payload and payload.get("ready"):
            return payload.get("data")
        time.sleep(1.0)
    return None


def _stand_log_offset() -> int:
    try:
        return STAND_LOG.stat().st_size
    except OSError:
        return 0


def _stand_log_since(offset: int) -> str:
    """Что стенд дописал в stand.log после offset — для разбора сбоя телеметрии."""
    try:
        with open(STAND_LOG, "r", encoding="utf-8", errors="replace") as handle:
            handle.seek(offset)
            return handle.read()[-20000:]
    except OSError:
        return ""


#: Свежий quick tunnel trycloudflare резолвится не мгновенно: 5–10 с — обычное дело,
#: и без этой проверки Camoufox стартовал в никуда и падал по DNS.
STAND_URL_ATTEMPTS = 4
STAND_URL_DELAY = 2.0
STAND_URL_TIMEOUT = 2.0


def stand_url_ready(
    url: str,
    socks_port: int = DEFAULT_PORT,
    attempts: int = STAND_URL_ATTEMPTS,
    delay: float = STAND_URL_DELAY,
    timeout: float = STAND_URL_TIMEOUT,
) -> tuple[bool, str]:
    """Доступен ли внешний адрес стенда через SOCKS5 — до запуска браузера.

    Возвращает ``(ok, detail)``: detail идёт в консоль как есть, поэтому в нём
    код ответа или класс ошибки, а не «что-то пошло не так».
    """
    detail = "нет ответа"
    for attempt in range(1, attempts + 1):
        started = time.time()
        try:
            status, _ = http_get(url, socks_port, timeout)
            detail = f"HTTP {status or '—'} за {time.time() - started:.1f} с"
            if status and status < 500:
                return True, f"{detail} (попытка {attempt})"
        except Exception as exc:  # noqa: BLE001 - нужен текст любой сетевой ошибки
            detail = f"{type(exc).__name__}: {exc}"
        if attempt < attempts:
            console.print(
                f"[dim]стенд {url} пока не отвечает через SOCKS ({detail}), "
                f"попытка {attempt}/{attempts}, жду {delay:.0f} с[/dim]"
            )
            time.sleep(delay)
    return False, detail


def _leak_load_cycles(
    page: Any,
    stand_port: int,
    cycles: int,
    socks_port: int,
    exit_ip: str,
) -> dict[str, Any]:
    """Утечки под нагрузкой: N перезагрузок стенда, ICE-адреса по циклам и один DNS в конце.

    Повторный сбор ICE показывает, не протекает ли WebRTC после нескольких
    навигаций; DNS меряется один раз и без кэша — кэш скрыл бы утечку,
    которая появилась только под нагрузкой.
    """
    asked = max(3, min(5, int(cycles or 0)))
    collected: list[list[str]] = []
    done = 0
    for _ in range(asked):
        since = telemetry_seq(stand_port)
        try:
            page.reload(wait_until="domcontentloaded", timeout=60000)
        except Exception:  # noqa: BLE001 - сбой цикла не отменяет уже собранное
            break
        slice_ = wait_telemetry(since, stand_port, timeout=20.0)
        if not slice_:
            continue
        done += 1
        ips = (slice_.get("browser") or {}).get("webrtc_ips") or []
        collected.append([str(ip) for ip in ips if ip])
    return {
        "cycles_asked": asked,
        "cycles_done": done,
        "cycle_ips": collected,
        "dns": probe_dns_leak(socks_port, exit_ip, fresh=True),
    }


def run_mirror_probe(
    stand_url: str,
    socks_port: int,
    timezone_name: str,
    locale: str,
    stand_port: int = DEFAULT_STAND_PORT,
    block_webrtc: bool = False,
    timeout: float = 60.0,
    deep: bool = False,
    browser_peet: dict[str, Any] | None = None,
    failure: dict[str, str] | None = None,
    exit_ip: str = "",
    country_code: str = "",
    latitude: float | None = None,
    longitude: float | None = None,
    load_cycles: int = 0,
) -> dict[str, Any] | None:
    """Headless-прогон «Зеркала»: Camoufox идёт в стенд по VPN-петле и шлёт телеметрию.

    Возвращает срез ``/api/telemetry`` (то, что видел стенд) или None, если
    браузер не поднялся: тогда таблица остаётся без браузерных строк.
    С ``deep=True`` вторая вкладка той же сессии открывает tls.peet.ws и кладёт
    настоящий JA4 браузера в ``browser_peet``.
    ``load_cycles`` (3–5) включает проверку утечек под нагрузкой и кладёт её
    результат в ``leak_load`` возвращаемого среза.
    ``failure`` заполняется этапом и текстом причины, чтобы «Зеркало» различило
    «браузер не дошёл» и «телеметрия не пришла» и сказало это в консоли.
    """
    if failure is None:
        failure = {}
    try:
        from camoufox.sync_api import Camoufox
    except ImportError:
        console.print(
            "[yellow]Camoufox не установлен — рентген без браузерной части "
            "(uv sync --extra browser)[/yellow]"
        )
        failure.update(stage="browser-import", detail="модуль camoufox не установлен")
        return None

    # Быстрый туннель отдаёт адрес раньше, чем DNS начинает его резолвить.
    reachable, detail = stand_url_ready(stand_url, socks_port)
    if not reachable:
        console.print(f"[red]стенд недоступен через SOCKS5: {detail}[/red]")
        console.print(
            "[yellow]новый trycloudflare-адрес иногда оживает через 5–10 с; "
            "подожди и повтори, либо подними стенд заново[/yellow]"
        )
        failure.update(stage="precheck", detail=detail)
        return None

    since = telemetry_seq(stand_port)
    log_offset = _stand_log_offset()
    options = build_browser_options(
        socks_port,
        timezone_name,
        locale,
        headless=True,
        exit_ip=exit_ip,
        country_code=country_code,
        latitude=latitude,
        longitude=longitude,
    )
    if block_webrtc:
        options["block_webrtc"] = True
        options["firefox_user_prefs"]["media.peerconnection.enabled"] = False
    options = filter_launch_options(options)
    try:
        with Camoufox(**options) as browser:
            page = browser.new_page()
            try:
                page.goto(stand_url, wait_until="domcontentloaded", timeout=60000)
            except Exception as exc:  # noqa: BLE001 - нужен текст DNS/таймаута
                detail = f"{type(exc).__name__}: {exc}"
                console.print(f"[red]Camoufox не открыл {stand_url}: {detail}[/red]")
                console.print(
                    "[dim]это DNS или таймаут туннеля: до стенда браузер не дошёл, "
                    "телеметрии не будет[/dim]"
                )
                failure.update(stage="goto", detail=detail)
                return None
            data = wait_telemetry(since, stand_port, timeout)
            if data is not None and load_cycles > 0:
                data["leak_load"] = _leak_load_cycles(
                    page, stand_port, load_cycles, socks_port, exit_ip
                )
            if deep:
                browser_page = browser.new_page()
                captured = peet_from_page(browser_page)
                if browser_peet is not None:
                    browser_peet.update(captured)
    except Exception as exc:
        console.print(f"[yellow]headless-прогон не удался: {type(exc).__name__}: {exc}[/yellow]")
        failure.update(stage="browser", detail=f"{type(exc).__name__}: {exc}")
        return None
    if data is None:
        tail = _stand_log_since(log_offset)
        if "telemetry_rejected" in tail:
            reason = "стенд отклонил POST /api/telemetry: не совпал токен прогона"
        elif '"/api/telemetry"' in tail and '"status": 200' in tail:
            reason = "стенд срез принял (200), но оркестратор его не забрал: порт или таймаут"
        else:
            reason = "POST /api/telemetry до стенда не дошёл"
        console.print(
            f"[red]стенд не прислал телеметрию за {timeout:.0f} с: {reason}[/red]"
        )
        console.print(
            "[dim]страница стенда открылась; подробности — «Стенд» и GET/POST в "
            ".runtime/stand.log[/dim]"
        )
        failure.update(stage="telemetry", detail=reason)
    return data


def _check_severity(verdicts: list[dict[str, Any]]) -> dict[str, str]:
    worst: dict[str, str] = {}
    for item in verdicts or []:
        check = str(item.get("check") or "")
        severity = str(item.get("severity") or "info")
        current = worst.get(check, "ok")
        if SEVERITY_RANK.get(severity, 1) > SEVERITY_RANK.get(current, 0):
            worst[check] = severity
        else:
            worst.setdefault(check, current)
    return worst


def _verdict_title(verdicts: list[dict[str, Any]], check: str) -> str:
    for item in verdicts or []:
        if item.get("check") == check:
            return str(item.get("title") or "")
    return ""


def _severity_status(severity: str | None, measured: bool) -> str:
    if not measured or severity is None:
        return "unknown"
    if severity == "alert":
        return "alert"
    if severity == "warn":
        return "warn"
    return "ok"


def build_ray_rows(
    trace: Trace, telemetry: dict[str, Any] | None, probes: dict[str, Any] | None = None
) -> list[RayRow]:
    """Таблица «факт / эталон / статус»: стенд видит одно, профиль обещает другое.

    ``probes`` — снятые в этом же прогоне пробы: waf, dns, reputation, peet
    (httpx через узел) и peet_browser (JA4 настоящего Camoufox). Каждая проба
    приносит и ``metric``: без него автопочинка не отличит «стало чище» от
    «строка просто позеленела».
    """
    probes = probes or {}
    waf = probes.get("waf")
    measured = telemetry is not None
    browser = (telemetry or {}).get("browser") or {}
    geo = (telemetry or {}).get("geo") or {}
    verdicts = (telemetry or {}).get("verdicts") or []
    worst = _check_severity(verdicts)
    rows: list[RayRow] = []

    # 1. IP выхода. Балансировщик узла ротирует адрес внутри своей /24:
    # считаем валидным выход из той же подсети, приватные адреса — нет.
    observed = str((telemetry or {}).get("observed_ip") or "")
    if measured:
        same_pool = same_exit_pool(observed, trace.ip)
        rows.append(
            RayRow(
                "ip", "IP выхода",
                observed or "не определён",
                trace.ip or "?",
                "ok" if same_pool else "alert",
                metric=observed or None,
            )
        )
    else:
        rows.append(RayRow("ip", "IP выхода", "браузерный прогон не выполнен", trace.ip or "?"))

    # 2. Страна и город. Две базы могут расходиться: ip-api отвечает стенду,
    # ipwho.is — нашему контуру через узел. Пока выход стоит в заявленной
    # стране узла, это свойство баз, а не ошибка профиля — строка «инфо».
    declared_cc = (trace.country or "").upper()
    contour_cc = (trace.geo_country or "").upper()
    stand_cc = str(geo.get("countryCode") or "").upper()
    fact_geo = " ".join(
        part for part in (geo.get("countryCode") or geo.get("country"), geo.get("city")) if part
    ) or ("не определена" if measured else "не измерено")
    expected_geo = " ".join(
        part for part in (trace.geo_country or trace.country, trace.city) if part
    ) or "?"
    if measured and stand_cc and contour_cc:
        if stand_cc == contour_cc:
            verdict = "ok"
        elif same_exit_pool(observed, trace.ip):
            # Выход тот же, что снял контур: страну развели базы, а не профиль.
            verdict = "info"
            expected_geo = f"{expected_geo} · ip-api у стенда: {stand_cc}, базы расходятся"
        elif declared_cc and contour_cc == declared_cc:
            verdict = "info"
            expected_geo = f"{expected_geo} · ip-api у стенда: {stand_cc}"
        else:
            verdict = "warn"
    elif measured and (stand_cc or contour_cc):
        verdict = "unknown"
    else:
        verdict = "unknown"
    if measured or stand_cc:
        rows.append(RayRow("geo", "Страна/город", fact_geo, expected_geo, verdict))
    else:
        rows.append(RayRow("geo", "Страна/город", fact_geo, expected_geo))

    # 3. Таймзона
    expected_tz = trace.timezone or geo.get("timezone") or "UTC"
    fact_tz = str(browser.get("timezone") or "")
    if measured:
        rows.append(
            RayRow(
                "timezone", "Таймзона",
                fact_tz or "не передана",
                expected_tz,
                timezone_status(fact_tz, expected_tz),
                metric=fact_tz or None,
            )
        )
    else:
        rows.append(RayRow("timezone", "Таймзона", "не измерено", expected_tz))

    # 4. Язык. navigator.language у настоящего Firefox часто отдаёт базовый тег
    # («nl»), поэтому регион не требуем: сравниваем основной язык тега.
    expected_lang = reference_language(trace)
    fact_lang = str(browser.get("language") or "")
    if measured:
        rows.append(
            RayRow(
                "language", "Язык",
                fact_lang or "не передан",
                f"{expected_lang} (или базовый {expected_lang.split('-')[0]})",
                "ok" if same_language(fact_lang, expected_lang) else "alert",
                metric=fact_lang or None,
            )
        )
    else:
        rows.append(RayRow("language", "Язык", "не измерено", expected_lang))

    # 4b. Accept-Language заголовка против navigator.languages
    headers_block = (
        (telemetry or {}).get("headers")
        or ((telemetry or {}).get("server") or {}).get("headers")
        or {}
    )
    header_lang = str((headers_block.get("values") or {}).get("accept-language") or "")
    js_langs = [str(tag) for tag in (browser.get("languages") or []) if tag]
    if measured:
        fact_accept = f"заголовок {header_lang or '—'} · navigator {', '.join(js_langs) or browser.get('language') or '—'}"
        rows.append(
            RayRow(
                "accept_language", "Accept-Language",
                fact_accept,
                "заголовок и navigator.languages — один язык",
                _severity_status(worst.get("language"), True),
                metric=header_lang or None,
            )
        )
    else:
        rows.append(RayRow("accept_language", "Accept-Language", "не измерено", "заголовок = navigator.languages"))

    # 4c. Intl-локаль и форматирование чисел/дат (проверка «реально в стране выхода»)
    if measured:
        intl_title = _verdict_title(verdicts, "intl_geo")
        rows.append(
            RayRow(
                "intl_geo", "Intl / формат локали",
                intl_title or "не передано",
                f"Intl согласован с {expected_lang}",
                _severity_status(worst.get("intl_geo"), bool(browser.get("extended"))),
            )
        )

    # 5. Экран (сравниваем с активным профилем, а не захардкоженным 1920x1080)
    expected_screen = ACTIVE_PROFILE.resolution if ACTIVE_PROFILE is not None else BROWSER_SCREEN
    width, height = expected_screen
    screen = browser.get("screen") or {}
    if screen:
        def _whole(value: Any) -> Any:
            """1920.0 → 1920: ширину экрана печатаем целыми пикселями."""
            if isinstance(value, float) and value.is_integer():
                return int(value)
            return value

        size = (_whole(screen.get("width")), _whole(screen.get("height")))
        fact_screen = f"{size[0]}x{size[1]}" + (", целые" if screen.get("uniform") else ", дробные")
        if screen.get("outer_height") and screen.get("avail_height"):
            fact_screen += f" · окно {int(screen['outer_height'])}≤{int(screen['avail_height'])}"
        screen_sev = worst.get("screen")
        if size == expected_screen and screen.get("uniform"):
            status = "warn" if screen_sev == "warn" else ("alert" if screen_sev == "alert" else "ok")
        else:
            status = "alert"
        rows.append(
            RayRow("screen", "Экран", fact_screen, f"{width}x{height}, целые, окно ≤ availHeight", status,
                   metric=tuple(size))
        )
    else:
        rows.append(RayRow("screen", "Экран", "не измерено", f"{width}x{height}, целые пиксели"))

    # 6. WebRTC. Публичный кандидат из той же /24, что и выход контура, — это
    # ротация балансировщика узла, а не утечка; приватные адреса — предупреждение.
    webrtc_ips = [str(ip) for ip in (browser.get("webrtc_ips") or []) if str(ip).strip()]
    if webrtc_ips:
        leaked = [
            ip for ip in webrtc_ips
            if is_routable(ip) and not same_exit_pool(ip, trace.ip)
        ]
        if any(not is_routable(ip) for ip in webrtc_ips):
            # Приватный адрес в кандидатах — это уже не ротация, а утечка сети.
            fact_status = "warn"
        elif not leaked:
            fact_status = "ok"
        else:
            fact_status = _severity_status(worst.get("webrtc"), measured)
    else:
        fact_status = _severity_status(worst.get("webrtc"), measured)
    fact_webrtc = ", ".join(webrtc_ips) if webrtc_ips else ("не раскрыт" if measured else "не измерено")
    rows.append(
        RayRow(
            "webrtc", "WebRTC",
            fact_webrtc,
            "скрыт, равен выходному IP или из его /24",
            fact_status,
            metric=tuple(webrtc_ips) or None,
        )
    )

    # 7. TLS канала оркестратора до Cloudflare (тот же edge, что у браузера)
    rows.append(
        RayRow(
            "tls", "TLS до Cloudflare",
            trace.tls or "не определён",
            "TLSv1.2 / TLSv1.3",
            "ok" if trace.tls in ("TLSv1.2", "TLSv1.3") else ("warn" if trace.tls else "unknown"),
        )
    )

    # 8. Canvas / Audio: политика — без искусственного шума. Стабильный отпечаток
    # (два замера совпали) это норма; красный только за шум — его читают как маскировку.
    extended = browser.get("extended") or {}
    if extended:
        fact_noise = (
            f"canvas {'шум' if extended.get('canvas_noise') else 'стабилен'}, "
            f"audio {'шум' if extended.get('audio_noise') else 'стабилен'}"
        )
        noise_status = "alert" if (extended.get("canvas_noise") or extended.get("audio_noise")) else "ok"
    else:
        fact_noise = "не передано" if measured else "не измерено"
        noise_status = _severity_status(worst.get("noise"), bool(extended))
    rows.append(
        RayRow(
            "noise", "Canvas/Audio шум",
            fact_noise,
            "отпечаток стабилен: два замера совпали, маскировки нет",
            noise_status,
        )
    )

    # 8b. WebGL: рендерер называет драйвер платформы, ядра и ОЗУ — заявленный десктоп
    renderer = str((extended or {}).get("webgl_renderer") or "")
    platform = str(browser.get("platform") or "")
    try:
        hw_cores = int((extended or {}).get("hardware_concurrency") or 0) or None
    except (TypeError, ValueError):
        hw_cores = None
    try:
        hw_memory = float((extended or {}).get("device_memory_gb") or 0) or None
    except (TypeError, ValueError):
        hw_memory = None
    profile_cores = int(ACTIVE_PROFILE.cores or 0) if ACTIVE_PROFILE is not None else 0
    # Firefox не реализует navigator.deviceMemory: «не передано» — норма, не утечка.
    if measured:
        fact_webgl = renderer[:48] + (f" · {platform}" if platform else "") if renderer else "не передан"
        if extended:
            fact_webgl += (
                f" · ядер {hw_cores or '?'}, "
                f"ОЗУ {f'{hw_memory:g} ГБ' if hw_memory else 'не передано'}"
            )
        else:
            fact_webgl += " · ядра/ОЗУ не переданы"
        expected_webgl = "рендерер соответствует заявленной ОС"
        if profile_cores:
            expected_webgl += f", ядер в профиле: {profile_cores}"
        status_webgl = _severity_status(worst.get("webgl"), bool(extended))
        core_mismatch = bool(hw_cores and profile_cores and hw_cores != profile_cores)
        memory_odd = bool(hw_memory and hw_memory < 4)
        if core_mismatch or memory_odd:
            status_webgl = "alert" if status_webgl == "alert" else "warn"
        rows.append(
            RayRow(
                "webgl", "WebGL",
                fact_webgl,
                expected_webgl,
                status_webgl,
                metric=renderer or None,
            )
        )
    else:
        rows.append(RayRow("webgl", "WebGL", "не измерено", "рендерер = заявленная ОС"))

    # 8c. Fonts: набор системных шрифтов против заявленной ОС
    fonts_title = _verdict_title(verdicts, "fonts")
    if measured:
        fonts_seen = len((extended or {}).get("fonts_detected") or [])
        rows.append(
            RayRow(
                "fonts", "Fonts",
                fonts_title or f"шрифтов: {fonts_seen}",
                "набор шрифтов соответствует заявленной ОС",
                _severity_status(worst.get("fonts"), bool(extended)),
            )
        )
    else:
        rows.append(RayRow("fonts", "Fonts", "не измерено", "набор шрифтов = заявленная ОС"))

    # 8d. Антифрод-проверки: automation (webdriver), Web Worker consistency, Native lies
    if measured and extended:
        rows.append(
            RayRow(
                "automation", "Автоматизация (webdriver)",
                _verdict_title(verdicts, "automation") or "не проверено",
                "webdriver=false, без следов Playwright/Marionette",
                _severity_status(worst.get("automation"), True),
            )
        )
        rows.append(
            RayRow(
                "worker", "Web Worker ↔ Window",
                _verdict_title(verdicts, "worker") or "не проверено",
                "UA, таймзона, язык и ядра в Worker = window",
                _severity_status(worst.get("worker"), True),
            )
        )
        rows.append(
            RayRow(
                "lies", "Нативность API / Lies",
                _verdict_title(verdicts, "lies") or "не проверено",
                "[native code], живые WebRTC и Beacon API",
                _severity_status(worst.get("lies"), True),
            )
        )
        af_score = (telemetry or {}).get("antifraud_score")
        if isinstance(af_score, int):
            af_status = "ok" if af_score >= 90 else ("warn" if af_score >= 70 else "alert")
            rows.append(
                RayRow(
                    "antifraud_score", "Antifraud Trust Score",
                    f"{af_score}/100%",
                    "≥ 90% (без расхождений по всем слоям)",
                    af_status,
                    metric=af_score,
                    fixable=False,
                )
            )

    # 9. Системный прокси — в контуре должен быть выключен
    proxy_on = _read_proxy_value("ProxyEnable") == 1
    rows.append(
        RayRow(
            "proxy", "Системный прокси",
            "включён — трафик Windows мимо контура" if proxy_on else "выключен",
            "выключен, контур изолирован",
            "alert" if proxy_on else "ok",
        )
    )

    # 10. Цепочка заголовков: утечка DNS/прокси видна по лишним маркерам (server.py пишет check="proxy")
    chain_title = _verdict_title(verdicts, "proxy") or _verdict_title(verdicts, "proxy_chain")
    chain_sev = worst.get("proxy") or worst.get("proxy_chain")
    rows.append(
        RayRow(
            "chain", "Цепочка прокси/DNS",
            chain_title or ("не проверено" if measured else "не измерено"),
            "Cloudflare edge + туннель, без локальных маркеров",
            _severity_status(chain_sev, measured),
        )
    )

    # 11. DNS: имена должен резолвить узел, а не домашний провайдер
    dns = probes.get("dns") or {}
    resolver_ip = str(dns.get("resolver_ip") or "")
    resolver_geo = str(dns.get("resolver_geo") or "")
    if resolver_ip:
        res_country = str(dns.get("resolver_country") or "").upper()
        exit_country = (trace.geo_country or str(geo.get("countryCode") or "")).upper()
        same_country = bool(res_country and exit_country and res_country == exit_country)
        fact_dns = f"резолвер {resolver_ip}" + (f" — {resolver_geo}" if resolver_geo else "")
        if res_country:
            fact_dns += f" [{res_country}]"
        # Cloudflare — anycast: резолвер 104.23.x/162.159.x отвечает из ближайшей
        # точки сети Cloudflare, и его страна ничего не говорит о выходном узле.
        # Предупреждать тут не о чем, пока резолвер принадлежит Cloudflare.
        anycast = "cloudflare" in resolver_geo.lower()
        if anycast:
            dns_status = "info"
        elif same_country:
            dns_status = "ok"
        else:
            dns_status = "warn" if (res_country and exit_country) else "unknown"
        rows.append(
            RayRow(
                "dns", "DNS через SOCKS", fact_dns,
                "резолвер принадлежит Cloudflare (anycast) или выходному узлу"
                if anycast else "резолвер выходного узла, провайдер не видит имён",
                dns_status,
                metric=(resolver_ip, res_country),
            )
        )
    elif dns.get("error"):
        rows.append(
            RayRow(
                "dns", "DNS через SOCKS", f"нет данных: {dns['error']}",
                "резолвер выходного узла, провайдер не видит имён", "unknown",
            )
        )
    else:
        rows.append(
            RayRow("dns", "DNS через SOCKS", "не проверено",
                   "резолвер выходного узла, провайдер не видит имён")
        )

    # 11b. Утечки под нагрузкой (--leak-load): несколько навигаций, свежий DNS в конце
    load = (telemetry or {}).get("leak_load") or {}
    if load:
        try:
            asked = int(load.get("cycles_asked") or 0)
            done = int(load.get("cycles_done") or 0)
        except (TypeError, ValueError):
            asked = done = 0
        seen: list[str] = []
        for ips in load.get("cycle_ips") or []:
            for ip in ips or []:
                if ip not in seen:
                    seen.append(ip)
        leaked = any(
            is_routable(ip) and not same_exit_pool(ip, trace.ip) for ip in seen
        ) or any(not is_routable(ip) for ip in seen)
        late_dns = load.get("dns") or {}
        late_ip = str(late_dns.get("resolver_ip") or "")
        late_geo = str(late_dns.get("resolver_geo") or "")
        late_country = str(late_dns.get("resolver_country") or "").upper()
        exit_country = (trace.geo_country or str(geo.get("countryCode") or "")).upper()
        anycast = "cloudflare" in late_geo.lower()
        dns_bad = bool(
            late_ip and late_country and exit_country
            and late_country != exit_country and not anycast
        )
        fact_load = f"циклов {done}/{asked}"
        fact_load += " · WebRTC: " + (", ".join(seen[:3]) if seen else "адресов нет")
        if late_ip:
            fact_load += f" · DNS {late_ip}" + (f" [{late_country}]" if late_country else "")
        elif late_dns.get("error"):
            fact_load += f" · DNS: {late_dns['error']}"
        if done == 0:
            load_status = "unknown"
        elif leaked or dns_bad:
            load_status = "warn"
        else:
            load_status = "ok"
        rows.append(
            RayRow(
                "leak_load", "Утечки под нагрузкой", fact_load,
                "после N перезагрузок ICE = IP выхода, DNS резолвит выход",
                load_status,
                fixable=False,
            )
        )

    # 12. Репутация выхода + спам-базы (DNSBL / StopForumSpam / Shodan / Blackbox / ipapi.is / Scamalytics)
    rep = probes.get("reputation") or {}
    rep_reference = "нет спам-баз/абуза, fraud < 21; для жёстких сайтов нужен residential/ISP"
    if rep.get("ip"):
        risk = rep.get("risk")
        flags = [str(flag).lower() for flag in (rep.get("flags") or [])]
        sources = [str(name) for name in (rep.get("sources") or []) if name]
        spam_hits = list(rep.get("spam_hits") or [])
        ip_type = str(rep.get("ip_type") or "")
        hosting = bool(rep.get("hosting")) or any("хостинг" in flag for flag in flags)
        proxy_like = bool(rep.get("proxy")) or bool(rep.get("abuser")) or bool(rep.get("tor")) or any(
            marker in flag for flag in flags for marker in ("прокси", "vpn", "абуз", "tor")
        )
        fraud = rep.get("fraud")
        fraud_high = isinstance(fraud, int) and fraud >= REPUTATION_ALERT_SCORE
        fact_rep = str(rep.get("asn") or rep.get("isp") or "ASN не определён")
        if ip_type and ip_type != "unknown":
            fact_rep += f" [{ip_type}]"
        if rep.get("flags"):
            fact_rep += f" ({', '.join(rep['flags'])})"
        if spam_hits:
            fact_rep += f" · СПАМ: {', '.join(spam_hits[:3])}"
        if isinstance(risk, int):
            fact_rep += f", риск {risk}/100"
            if rep.get("clean") and sources:
                fact_rep += f" по {len(sources)} шлюзам"
        fact_rep += f" · шлюзы ({len(sources)}): {', '.join(sources) or 'нет'}"
        if rep.get("cached"):
            age_h = int((rep.get("cache_age") or 0) // 3600)
            fact_rep += f" · репутация из кэша, {age_h} ч назад" + (" (устарела)" if rep.get("stale") else "")
        if not isinstance(risk, int):
            status_rep = "unknown"
        elif spam_hits or rep.get("tor") or rep.get("abuser") or any("абуз" in flag for flag in flags) or fraud_high:
            status_rep = "alert"
        elif risk >= REPUTATION_ALERT_RISK:
            status_rep = "alert"
        else:
            status_rep = "info" if (hosting or proxy_like or risk) else "ok"
        rows.append(
            RayRow(
                "reputation", "Репутация IP и спам-базы", fact_rep,
                rep_reference,
                status_rep,
                metric={"ip": rep.get("ip"), "hosting": rep.get("hosting"),
                        "proxy": rep.get("proxy"), "fraud": rep.get("fraud"),
                        "spam_hits": spam_hits, "ip_type": ip_type,
                        "risk": risk, "clean": rep.get("clean"),
                        "sources": sources},
            )
        )
    elif rep.get("offline"):
        rows.append(
            RayRow("reputation", "Репутация IP и спам-базы",
                   "офлайн-режим: в кэше .runtime/ нет репутации для этого выхода", rep_reference)
        )
    elif measured:
        rows.append(
            RayRow("reputation", "Репутация IP и спам-базы", "провайдеры репутации не ответили", rep_reference)
        )
    else:
        rows.append(
            RayRow("reputation", "Репутация IP и спам-базы", "не измерено", rep_reference)
        )

    # 13. Мульти-WAF матрица (Cloudflare, Akamai, CloudFront, Google)
    if waf:
        code = waf.get("status_code")
        passed_w = waf.get("passed") or []
        blocked_w = waf.get("blocked_by") or []
        matrix_note = ""
        if passed_w or blocked_w:
            parts_w = []
            if passed_w:
                parts_w.append(f"прошёл: {', '.join(passed_w)}")
            if blocked_w:
                parts_w.append(f"блок: {', '.join(blocked_w)}")
            matrix_note = " (" + "; ".join(parts_w) + ")"
        if waf.get("blocked"):
            rows.append(
                RayRow(
                    "waf", "WAF-матрица",
                    f"HTTP {code}, отклонён защитой{matrix_note}",
                    "Cloudflare / Akamai / CloudFront / Google пускают",
                    "alert", metric=("blocked", code),
                )
            )
        elif code or passed_w:
            rows.append(
                RayRow("waf", "WAF-матрица", f"HTTP {code or 200}, прошёл{matrix_note}",
                       "Cloudflare / Akamai / CloudFront / Google пускают",
                       "ok", metric=("pass", code or 200))
            )
        else:
            rows.append(
                RayRow(
                    "waf", "WAF-матрица",
                    f"нет ответа: {waf.get('error') or 'таймаут'}",
                    "защищённые сайты пускают",
                    "unknown", metric=("fail", 0),
                )
            )
    else:
        rows.append(RayRow("waf", "WAF-матрица", "не выполнялась", "защищённые сайты пускают"))

    # 14. TLS-отпечаток: две строки вместо одной путаницы.
    #     Браузерную снимает сам Camoufox (tls.peet.ws/api/all), httpx-подпись
    #     остаётся в блоке «контур» и честно называется подписью Python-клиента:
    #     предупреждение «JA4 как у настоящего Firefox» на httpx недостижимо в
    #     принципе и только красило таблицу.
    browser_peet = probes.get("peet_browser") or {}
    if browser_peet.get("ja4"):
        fact_ja4, expected_ja4, status_ja4 = ja4_verdict(browser_peet)
        rows.append(
            RayRow(
                "ja4", "TLS-отпечаток (JA4)", fact_ja4, expected_ja4, status_ja4,
                metric=browser_peet.get("ja4"), fixable=False,
            )
        )
    else:
        rows.append(
            RayRow(
                "ja4", "TLS-отпечаток (JA4)",
                (browser_peet.get("error") or "нет данных")[:60] if browser_peet else "не измерено",
                "JA4 настоящего Firefox",
                "unknown", fixable=False,
            )
        )
    httpx_peet = probes.get("peet") or {}
    if httpx_peet.get("ja4"):
        rows.append(
            RayRow(
                "ja4-httpx", "JA4 нашего клиента",
                f"JA4 {httpx_peet['ja4']} (httpx)",
                "к браузеру не относится: подпись Python-клиента",
                "info", metric=httpx_peet.get("ja4"), fixable=False,
            )
        )

    # 15. TCP-стек выхода (p0f): сверяем ОС сетевого стека узла с ОС браузера
    tcp = probes.get("peet") or {}
    if tcp.get("ttl") or tcp.get("p0f"):
        p0f_str = str(tcp.get("p0f") or "")
        ttl_val = tcp.get("ttl")
        fact_tcp = f"TTL {ttl_val}, MSS {tcp.get('mss')}, окно {tcp.get('window')}"
        if p0f_str:
            fact_tcp += f" · p0f {p0f_str}"
        browser_ua = str(browser.get("user_agent") or "").lower()
        browser_is_win = "windows" in browser_ua or (ACTIVE_PROFILE is None or ACTIVE_PROFILE.os_platform == "windows")
        tcp_is_linux = "linux" in p0f_str.lower() or (isinstance(ttl_val, int) and 40 <= ttl_val <= 64)
        if browser_is_win and tcp_is_linux:
            tcp_status = "warn"
            tcp_expected = "TCP-стек узла Linux (TTL≈64), а браузер Windows (TTL≈128) — для жёстких сайтов нужен residential/Windows прокси"
        else:
            tcp_status = "info"
            tcp_expected = "стек выходного узла — меняется только сменой узла"
        rows.append(
            RayRow(
                "tcp", "TCP-стек выхода (p0f)", fact_tcp,
                tcp_expected,
                tcp_status, metric=p0f_str or ttl_val, fixable=False,
            )
        )
    return rows


def render_ray_table(rows: list[RayRow], node: Node, trace: Trace, attempt: int = 0) -> None:
    """Две таблицы: что видит браузер и что видят наши пробы.

    Сайт проверки смотрит браузер, а httpx/p0f-пробы отвечают за канал. В одном
    списке зелёная строка httpx выглядела как «браузер чистый» — именно на этом
    расхождении и ловились «в приложении всё ок, а на сайте 4 из 5 красных».
    """
    head = f"узел {node.remark} -> выход {trace.ip or '?'}"
    if attempt:
        head += f" (попытка {attempt})"
    browser_rows = [row for row in rows if row.scope == "browser"]
    contour_rows = [row for row in rows if row.scope == "contour"]

    def draw(title: str, part: list[RayRow]) -> None:
        table = Table(title=title, header_style="bold", pad_edge=False)
        table.add_column("параметр", no_wrap=True)
        table.add_column("факт: что видел стенд", overflow="fold")
        table.add_column("эталон", overflow="fold")
        table.add_column("статус", no_wrap=True, justify="center")
        for row in part:
            label, style = RAY_STATUS.get(row.status, RAY_STATUS["unknown"])
            table.add_row(row.name, row.fact, row.expected, f"[{style}]{label}[/{style}]")
        console.print(table)

    draw(f"зеркало: что видит браузер ({head})", browser_rows)
    if contour_rows:
        draw("контур: наши пробы через узел (к браузеру не относится)", contour_rows)
    alerts = sum(1 for row in rows if row.status == "alert")
    warns = sum(1 for row in rows if row.status == "warn")
    if alerts or warns:
        console.print(f"[yellow]ошибок {alerts}, предупреждений {warns}[/yellow]")


MENU_ITEMS: tuple[tuple[str, str], ...] = (
    ("1", "починить: окружение и конфиг — сам, узел — выбором из таблицы"),
    ("2", "открыть браузер (Camoufox) на этом узле"),
    ("3", "повторить замер «Зеркало»"),
    ("4", "сменить узел или профиль"),
    ("5", "выход: гашу процессы и возвращаю сеть"),
)


def ask_mirror_action(problems: int) -> str:
    """Цифровое меню после таблицы рентгена: одна цифра, Enter — разумное умолчание."""
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    for key, text in MENU_ITEMS:
        if key == "1" and not problems:
            text += " [dim](чинить нечего: строки зелёные)[/dim]"
        grid.add_row(key, text)
    console.print(Panel(grid, title="[bold]что дальше[/bold]", border_style="cyan", padding=(0, 1)))
    default = "1" if problems else "5"
    if not sys.stdin.isatty():
        return default
    while True:
        try:
            answer = Prompt.ask(f"цифра 1-5 [dim](Enter — {default})[/dim]", default=default, console=console)
        except EOFError:
            return "5"
        word = answer.strip()
        if word in {"1", "2", "3", "4", "5"}:
            return word
        console.print("[yellow]нужна цифра от 1 до 5[/yellow]")


@dataclass
class MirrorState:
    """Контекст автопочинки: узел, параметры браузера и счётчик попыток."""

    args: argparse.Namespace
    xray_exe: Path
    nodes: list["Node"]
    node: "Node"
    trace: Trace
    stand_url: str
    http_port: int | None = None
    block_webrtc: bool = False
    attempts: int = 0
    tried: set[str] = field(default_factory=set)
    seen_ips: set[str] = field(default_factory=set)
    seen_networks: set[str] = field(default_factory=set)
    waf: dict[str, Any] | None = None
    probe_data: dict[str, Any] = field(default_factory=dict)
    #: Этап и причина последнего сбоя прогона «Зеркала» (precheck/goto/telemetry).
    failure: dict[str, str] = field(default_factory=dict)
    #: Метрики первого замера: «ИСПРАВЛЕНО» ставится только при реальном изменении.
    baseline: dict[str, Any] = field(default_factory=dict)
    #: Ранжирование узлов по риску: смена узла идёт от лучшего к худшему, а не по порядку.
    scores: list[NodeScore] = field(default_factory=list)

    def timezone(self) -> str:
        return self.trace.timezone or "UTC"

    def locale(self) -> str:
        return reference_language(self.trace)

    def gather(self) -> dict[str, Any]:
        """Все пробы одного прогона: WAF, JA4/TCP через узел, DNS-утечка, репутация.

        Кэш проб привязан к выходному IP: после смены узла старые значения не
        подставляются, иначе рентген хвалил бы новый узел старыми данными.
        """
        exit_ip = self.trace.ip
        with console.status("[dim]пробы: WAF, DNS, репутация, TLS-отпечаток…[/dim]"):
            waf = waf_probe(self.args.port, getattr(self.args, "waf_url", None))
            peet = probe_peet(self.args.port, exit_ip)
            dns = probe_dns_leak(self.args.port, exit_ip)
            reputation = probe_reputation(exit_ip, port=self.args.port) if exit_ip else {}
        self.probe_data = {
            "waf": waf, "peet": peet, "dns": dns, "reputation": reputation,
        }
        self.waf = waf
        return self.probe_data

    def probe(self) -> dict[str, Any] | None:
        deep = bool(getattr(self.args, "deep", False))
        browser_peet: dict[str, Any] = {}
        self.failure.clear()
        data = run_mirror_probe(
            self.stand_url,
            self.args.port,
            self.timezone(),
            self.locale(),
            self.args.stand_port,
            self.block_webrtc,
            deep=deep,
            browser_peet=browser_peet,
            failure=self.failure,
            exit_ip=self.trace.ip,
            country_code=self.trace.geo_country or self.trace.country,
            latitude=self.trace.latitude,
            longitude=self.trace.longitude,
            load_cycles=int(getattr(self.args, "leak_load", 0) or 0),
        )
        if browser_peet:
            self.probe_data["peet_browser"] = browser_peet
        return data

    def refresh_scores(self) -> list[NodeScore]:
        """Кнопка R: перемерить подписку, не дожидаясь истечения кэша."""
        thorough = bool(getattr(self.args, "thorough", False))
        console.print(
            "[dim]переоцениваю узлы: IP, репутация, WAF, пинг"
            + (", качество связи" if thorough else "")
            + "[/dim]"
        )
        self.scores = score_nodes(self.nodes, self.xray_exe, thorough=thorough)
        return self.scores

    def choose_node_for_fix(self) -> bool:
        """Узел меняется только по выбору человека из свежей таблицы.

        Слепой перебор подменял сервер за сервером и каждый раз платил полным
        стартом ядра: при проблемах самого узла (грязный IP, fraud score, блок
        WAF) человек видит все выходы подписки и сам решает, куда переехать.
        """
        if not self.scores:
            self.refresh_scores()
        if not self.scores:
            console.print("[yellow]узлы не ответили — оценить нечего[/yellow]")
            return False
        if not sys.stdin.isatty():
            console.print("[yellow]не tty: узел не подменяю, оставляю текущий[/yellow]")
            return False
        current = self.nodes.index(self.node) + 1 if self.node in self.nodes else None
        while True:
            ordered = sort_scores(self.scores)
            render_scores(ordered, chosen=current, limit=None)
            by_index = {
                score.index: self.nodes[score.index - 1]
                for score in ordered
                if 1 <= score.index <= len(self.nodes)
            }
            try:
                answer = Prompt.ask(
                    "номер узла для «Зеркала» (R — обновить замер, Enter — оставить текущий)",
                    default="",
                    console=console,
                ).strip()
            except EOFError:
                return False
            if is_refresh_word(answer):
                self.refresh_scores()
                continue
            if not answer:
                return False
            if not answer.isdigit() or int(answer) not in by_index:
                console.print("[yellow]такого узла нет в таблице[/yellow]")
                continue
            candidate = by_index[int(answer)]
            if candidate.remark == self.node.remark:
                console.print("[dim]этот узел уже стоит[/dim]")
                return False
            before = self.node.remark
            with console.status(f"переключаю на {candidate.remark}..."):
                try:
                    start_xray(self.xray_exe, candidate, self.args.port, self.http_port)
                except Exception as exc:  # noqa: BLE001 - причина важнее трейса
                    console.print(f"[yellow]Xray не поднялся на {candidate.remark}: {exc}[/yellow]")
                    continue
                probe = cloudflare_trace(self.args.port)
            if probe.blocked or not probe.ip:
                console.print(
                    f"[yellow]{candidate.remark}: выход заблокирован — выберите другой узел[/yellow]"
                )
                continue
            self.tried.add(candidate.remark)
            if self.trace.ip:
                self.seen_ips.add(self.trace.ip)
                self.seen_networks.add(ip_bucket(self.trace.ip))
            self.node, self.trace = candidate, probe
            self.seen_ips.add(probe.ip)
            self.seen_networks.add(ip_bucket(probe.ip))
            self_fix().apply(
                "autofix-node",
                "Узел выбран вручную",
                f"{before} -> {candidate.remark}: выход {probe.ip}, "
                f"{probe.geo_country or '?'}, {probe.timezone or '?'}",
            )
            console.print(
                f"[green]узел: {candidate.remark}, выход {probe.ip} "
                f"({probe.geo_country or '?'})[/green]"
            )
            self.gather()
            return True

    def open_browser(self) -> None:
        """Пункт меню 2: обычное окно Camoufox с панелью вкладок на этом узле."""
        target = self.stand_url or "https://www.cloudflare.com/cdn-cgi/trace"
        profile = ACTIVE_PROFILE
        console.print(
            f"[dim]профиль {'—' if profile is None else profile.name}, "
            f"прокси socks5://127.0.0.1:{self.args.port}, "
            f"таймзона {self.timezone()}, язык {self.locale()}[/dim]"
        )
        print_geo_services(self.args.port)
        if not launch_browser(
            target,
            self.args.port,
            self.timezone(),
            self.locale(),
            False,
            self.block_webrtc,
            exit_ip=self.trace.ip,
            country_code=self.trace.geo_country or self.trace.country,
            latitude=self.trace.latitude,
            longitude=self.trace.longitude,
            cookies_path=getattr(self.args, "cookies", None),
        ):
            console.print("[yellow]Camoufox не открылся — смотри строку ошибки выше[/yellow]")

    def remeasure(self) -> list[RayRow] | None:
        """Пункт меню 3: полный повторный замер на том же узле."""
        self.gather()
        data = self.probe()
        if data is None:
            console.print(
                f"[yellow]повторный замер не дал телеметрии "
                f"({self.failure.get('stage') or '?'}: {self.failure.get('detail') or '—'})[/yellow]"
            )
            return None
        return build_ray_rows(self.trace, data, self.probe_data)

    def reselect(self) -> bool:
        """Пункт меню 4: другой узел из таблицы или другой профиль браузера."""
        global ACTIVE_PROFILE
        while True:
            if self.scores:
                chosen = self.nodes.index(self.node) + 1 if self.node in self.nodes else None
                render_scores(sort_scores(self.scores), chosen=chosen, limit=None)
            try:
                answer = Prompt.ask(
                    "номер узла (R — обновить замер), P — профиль, Enter — остаться",
                    default="",
                    console=console,
                ).strip()
            except EOFError:
                return False
            if is_refresh_word(answer):
                self.refresh_scores()
                continue
            if not answer:
                return False
            if answer.lower() in ("p", "п"):
                profile = profiles_menu(load_profiles())
                if profile is None:
                    continue
                ACTIVE_PROFILE = profile
                self.block_webrtc = profile.webrtc == "block"
                console.print(
                    f"[green]профиль: {profile.name}[/green] — пункт 2 откроет браузер "
                    "с его папкой cookies и отпечатком"
                )
                return False
            if not answer.isdigit() or not 1 <= int(answer) <= len(self.nodes):
                console.print("[yellow]нужен номер узла подписки или P[/yellow]")
                continue
            candidate = self.nodes[int(answer) - 1]
            if candidate is self.node:
                console.print("[dim]этот узел уже выбран[/dim]")
                return False
            with console.status(f"переключаю на {candidate.remark}..."):
                try:
                    start_xray(self.xray_exe, candidate, self.args.port, self.http_port)
                except Exception as exc:  # noqa: BLE001 - причина важнее трейса
                    console.print(f"[yellow]Xray не поднялся на {candidate.remark}: {exc}[/yellow]")
                    continue
                probe = cloudflare_trace(self.args.port)
            if probe.blocked or not probe.ip:
                console.print(f"[yellow]{candidate.remark}: выход заблокирован — узел не сменён[/yellow]")
                continue
            self.tried.add(candidate.remark)
            self.node, self.trace = candidate, probe
            console.print(
                f"[green]узел: {candidate.remark}, выход {probe.ip} "
                f"({probe.geo_country or '?'})[/green]"
            )
            return True

    def fix_once(self, problems: list["RayRow"]) -> tuple[list[str], dict[str, Any] | None]:
        """Одна попытка починки клиента: прокси системы, DNS, WebRTC, браузер, повтор.

        Узел здесь не меняется: грязный выход лечится выбором другого сервера,
        а не подстановкой вслепую — этим занимается ``choose_node_for_fix``.
        """
        reasons: list[str] = []
        leaks = any(row.key in ("webrtc", "ip") for row in problems)
        if _read_proxy_value("ProxyEnable") == 1:
            disable_system_proxy()
            reasons.append("снят системный прокси Windows")
            self_fix().apply(
                "autofix-proxy",
                "Системный прокси выключен",
                "ProxyEnable=1 уводил трафик Windows мимо контура",
            )
        flush_dns()
        profile = ACTIVE_PROFILE
        if (
            profile is not None
            and profile.noise == "on"
            and any(row.key == "noise" for row in problems)
        ):
            # Стабильный отпечаток — норма, шум тесты читают как маскировку.
            profile.noise = "off"
            profiles = load_profiles()
            profiles[profile.name] = profile
            save_profiles(profiles)
            reasons.append("Canvas-шум выключен: стенд читал его как маскировку")
            self_fix().apply(
                "autofix-noise",
                "Canvas-шум выключен",
                "естественное стабильное полотно canvas выглядит как настоящий Firefox, "
                "а искусственный шум — как подмена",
            )
        if leaks and not self.block_webrtc:
            self.block_webrtc = True
            reasons.append("включена защита WebRTC (block_webrtc)")
            self_fix().apply(
                "autofix-webrtc",
                "WebRTC закрыт в Camoufox",
                "block_webrtc=True — локальные IP больше не раскрываются",
            )
        if any(row.key in ("accept_language", "webgl", "fonts", "language") for row in problems):
            reasons.append(
                "параметры браузера пересобраны: Accept-Language из locale, отпечаток из профиля"
            )
        if not reasons:
            reasons.append("параметры браузера и окружение пересобраны заново")
        data = self.probe()
        return reasons, data


def verify_fix(before: Any, row: RayRow) -> bool:
    """Починка подтверждена только контрольным замером: значение должно измениться.

    Без этого правила строка зеленеет от того, что проба не сработала, и человек
    читает «ИСПРАВЛЕНО» там, где ничего не поменялось.
    """
    if before is None or row.metric is None:
        return False
    return before != row.metric


def mirror_session(state: MirrorState, rows: list[RayRow], measured: bool = True) -> int:
    """Таблица рентгена и цифровое меню 1–5: починка, браузер, повтор, смена узла, выход."""
    auto = bool(getattr(state.args, "auto", False))
    ever_bad: set[str] = set()
    if not state.baseline:
        state.baseline = {row.key: row.metric for row in rows}

    def show() -> list[RayRow]:
        """Красит исправленное в ИСПРАВЛЕНО, печатает таблицу, отдаёт чинимые проблемы."""
        now_bad = {row.key for row in rows if row.bad and row.fixable}
        for row in rows:
            if row.key in ever_bad and row.key not in now_bad and verify_fix(
                state.baseline.get(row.key), row
            ):
                row.status = "fixed"
        ever_bad.update(now_bad)
        render_ray_table(rows, state.node, state.trace, attempt=state.attempts)
        return [row for row in rows if row.bad and row.fixable]

    problems = show()
    if not measured:
        # Телеметрии нет, но сетевые пробы уже сняты: грязный выход виден и без
        # браузера, и человек должен иметь возможность выбрать другой узел.
        network_rows = network_problems(problems)
        if not network_rows:
            reason = state.failure.get("detail") or "причина не записана"
            stage = state.failure.get("stage") or "?"
            console.print(
                f"[yellow]браузерный прогон не дал телеметрии ({stage}: {reason}): "
                "автопочинке нечего сверять. Проверь стенд, туннель и Camoufox "
                "(uv sync --extra browser).[/yellow]"
            )
            return 0
        console.print(
            f"[yellow]телеметрии нет ({state.failure.get('stage') or '?'}: "
            f"{state.failure.get('detail') or '—'}), но сетевые пробы нашли проблемы — "
            "покажу список узлов на выбор, браузерные строки останутся без данных[/yellow]"
        )
        problems = network_rows
    announced = False
    while True:
        if not problems and not announced:
            if any(row.status == "fixed" for row in rows):
                console.print("[bold green]все критические параметры зелёные — контур собран[/bold green]")
            else:
                console.print("[bold green]утечек и расхождений нет[/bold green]")
            unfixable = [row for row in rows if row.bad and not row.fixable]
            if unfixable:
                names = ", ".join(row.name for row in unfixable)
                console.print(
                    f"[yellow]из клиента не чинится: {names}. Это свойство выходного узла "
                    "(TCP-стек, ASN, отпечаток httpx-пробы) — поможет только другой узел "
                    "или residential-прокси.[/yellow]"
                )
            announced = True
        if auto:
            # в --auto вопросов не задаём: конфиг чиним до зелёного или до лимита попыток
            if not problems:
                return 0
            if state.attempts >= AUTOFIX_LIMIT:
                console.print(
                    f"[yellow]автопочинка остановлена: {state.attempts} попыток, "
                    f"проблем {len(problems)}[/yellow]"
                )
                return 0
            action = "1"
        else:
            action = ask_mirror_action(len(problems))
        if action == "1":
            if not problems:
                console.print("[dim]чинить нечего: все критические строки зелёные[/dim]")
                continue
            # Строки про узел чинятся только сменой сервера: конфиг тут ни при чём,
            # и подставлять узлы вслепую значит жечь минуты на старт ядра.
            node_rows = [row for row in problems if row.key in NETWORK_FIX_KEYS]
            config_rows = [row for row in problems if row.key not in NETWORK_FIX_KEYS]
            if config_rows:
                if state.attempts >= AUTOFIX_LIMIT:
                    console.print(
                        f"[yellow]автопочинка остановлена: {state.attempts} попыток, "
                        f"проблем {len(problems)}. Пункт 4 сменит узел, пункт 5 — выход[/yellow]"
                    )
                    continue
                state.attempts += 1
                with console.status(f"починяю контур, попытка {state.attempts}..."):
                    reasons, data = state.fix_once(config_rows)
                console.print(f"[dim]починка {state.attempts}: {'; '.join(reasons)}[/dim]")
                rows = build_ray_rows(state.trace, data, state.probe_data)
                announced = False
                problems = show()
                node_rows = [row for row in problems if row.key in NETWORK_FIX_KEYS]
            if not node_rows:
                continue
            names = ", ".join(row.name for row in node_rows)
            console.print(
                f"[yellow]красные строки про выходной узел: {names}. Конфиг и профиль "
                "здесь не помогут — нужен другой выходной IP[/yellow]"
            )
            if auto:
                console.print(
                    "[yellow]в --auto узел сам не подменяю: укажите сервер подписки "
                    "(--node N) или выберите его в интерактивном пункте 4[/yellow]"
                )
                return 0
            if state.choose_node_for_fix():
                data = state.probe()
                if data is None:
                    console.print(
                        f"[yellow]узел выбран, но телеметрии нет "
                        f"({state.failure.get('stage') or '?'}: "
                        f"{state.failure.get('detail') or '—'}) — таблица осталась прежней[/yellow]"
                    )
                else:
                    rows = build_ray_rows(state.trace, data, state.probe_data)
                    announced = False
                    problems = show()
        elif action == "2":
            state.open_browser()
        elif action == "3":
            fresh = state.remeasure()
            if fresh is not None:
                rows = fresh
                announced = False
                problems = show()
        elif action == "4":
            if state.reselect():
                fresh = state.remeasure()
                if fresh is not None:
                    rows = fresh
                announced = False
                problems = show()
        else:
            return 0


# --------------------------------------------------------------------------
# итоговая карточка
# --------------------------------------------------------------------------

def render_result_card(
    node: Node,
    trace: Trace,
    stand_url: str | None,
    port: int,
    system_proxy: bool = False,
    http_port: int | None = None,
    mode: str | None = None,
) -> None:
    proxy = f"socks5://127.0.0.1:{port}"
    timezone = trace.timezone or "UTC"
    language = reference_language(trace)
    exit_line = trace.ip or "?"
    country = trace.geo_country or trace.country
    if country:
        exit_line += f" ({country}" + (f"/{trace.city}" if trace.city else "") + ")"

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    if mode:
        grid.add_row("сценарий", f"[bold]{mode}[/bold] — {MODES[mode]['title']}: {MODES[mode]['about']}")
    grid.add_row("прокси", f"[bold]{proxy}[/bold]   UDP включён, TLS-сниффинг")
    if system_proxy:
        grid.add_row(
            "система",
            f"[bold]Windows-прокси включён[/bold]   "
            f"http/https 127.0.0.1:{http_port or port + 1}, socks 127.0.0.1:{port} — вернётся при выходе",
        )
    grid.add_row("узел", f"{node.remark} — {node.internet_address()}")
    grid.add_row("выход", f"{exit_line}, TLS {trace.tls or '?'}, colo {trace.colo or '?'}")
    grid.add_row("таймзона", f"[bold]{timezone}[/bold]")
    grid.add_row("язык", f"[bold]{language}[/bold]")
    grid.add_row("стенд", "поднят, адрес скрыт — нужен только контуру" if stand_url else "не поднят")

    console.print(Panel(grid, title="[bold green]контур готов[/bold green]", border_style="green"))

    if system_proxy:
        console.print(
            "[dim]Системный прокси включён: весь трафик Windows идёт через узел. "
            "Настройки вернутся к прежним при выходе.[/dim]"
        )
    elif mode == "browser":
        console.print("[dim]Camoufox откроется сам с таймзоной и языком выхода.[/dim]")
    else:
        console.print("[dim]Ссылки вручную не нужны: headless-прогон и рентген идут автоматически.[/dim]")


# --------------------------------------------------------------------------
# сценарий
# --------------------------------------------------------------------------

def pick_node(nodes: list[Node], requested: int | None) -> Node:
    if requested:
        if not 1 <= requested <= len(nodes):
            raise SystemExit(f"узла №{requested} нет: в подписке {len(nodes)}")
        return nodes[requested - 1]
    render_nodes(nodes)
    if not sys.stdin.isatty():
        console.print(f"[dim]неинтерактивный запуск — беру самый быстрый: {nodes[0].remark}[/dim]")
        return nodes[0]
    while True:
        try:
            answer = Prompt.ask("номер узла (Enter — самый быстрый)", default="1")
        except EOFError:
            console.print(f"[dim]нет ввода — беру самый быстрый: {nodes[0].remark}[/dim]")
            return nodes[0]
        try:
            index = int(answer)
        except ValueError:
            console.print("[yellow]нужен номер из таблицы[/yellow]")
            continue
        if 1 <= index <= len(nodes):
            return nodes[index - 1]
        console.print(f"[yellow]в списке {len(nodes)} узлов[/yellow]")


# --------------------------------------------------------------------------
# оценка узлов: параллельный замер вместо «первый живой»
# --------------------------------------------------------------------------

NODES_CACHE = RUNTIME_DIR / "nodes.json"
#: Версия схемы кэша узлов: поднимать при смене правил оценки, иначе старые записи
#: неделю выглядят свежими и подставляют прежние поля под новые колонки.
NODES_CACHE_SCHEMA = 5
#: Полчаса: заспамленный выход меняется быстрее, чем за шесть часов, и старый
#: замер успевает подставить «чисто» узлу, который уже в чёрных списках.
NODES_CACHE_TTL = 30 * 60.0
SCORE_WORKERS = 4
SCORE_PORT_BASE = 20000


@dataclass
class NodeScore:
    """Результат замера одного узла: факт из сети, а не название в подписке."""

    key: str = ""
    index: int = 0
    remark: str = ""
    ip: str = ""
    country: str = ""
    asn: str = ""
    ip_type: str = ""
    hosting: bool = False
    proxy: bool = False
    spam_hits: list[str] = field(default_factory=list)
    fraud: int | None = None
    #: Итоговый риск репутации 0..100 (сумма вкладов признаков, fraud с весом).
    #: ``None`` — источники молчали, и «чисто» тогда не ставится.
    rep_risk: int | None = None
    clean: bool = False
    waf: str = ""
    rtt_ms: int = 0
    #: Качество связи из серии замеров (--thorough). ``None`` — не мерили.
    jitter_ms: int | None = None
    loss_pct: int | None = None
    speed_kbps: int | None = None
    risk: int = 999
    error: str = ""

    def network(self) -> str:
        return ip_bucket(self.ip) if self.ip else ""


def node_key(node: Node) -> str:
    return f"{node.remark}|{node.address}:{node.port}|{node.uuid[:8]}"


def node_risk(score: NodeScore) -> int:
    """0 — чисто, 999 — не работает: чем меньше, тем безопаснее брать узел."""
    if score.error:
        return 999
    risk = 0
    if isinstance(score.rep_risk, int):
        risk += score.rep_risk
    else:
        # Старые записи кэша без risk: считаем по флагам, чтобы рейтинг не прыгал.
        if score.hosting:
            risk += REPUTATION_HOSTING_WEIGHT
        if score.proxy:
            risk += REPUTATION_PROXY_WEIGHT
        if isinstance(score.fraud, int):
            risk += int(score.fraud * REPUTATION_FRAUD_WEIGHT)
    if score.waf == "blocked":
        risk += 35
    # «нет данных» по WAF — это проблема сети до проверочной страницы, а не узла:
    # штрафовать за это нельзя, иначе все узлы получают одинаковый плюс и рейтинг
    # превращается в порядок подписки.
    if score.rtt_ms:
        risk += min(20, score.rtt_ms // 100)
    return risk


def load_nodes_cache() -> dict[str, Any]:
    try:
        data = json.loads(NODES_CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    # Версия схемы: записи прежнего замера (fraud вместо риска репутации) не должны
    # шесть часов подставлять «н/д» в новую колонку.
    if data.get("schema") != NODES_CACHE_SCHEMA:
        return {}
    if time.time() - float(data.get("ts") or 0) > NODES_CACHE_TTL:
        return {}
    return data


def nodes_cache_age() -> float | None:
    """Возраст последнего замера узлов в минутах: ``None`` — замера не было."""
    try:
        data = json.loads(NODES_CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema") != NODES_CACHE_SCHEMA:
        return None
    try:
        ts = float(data.get("ts") or 0)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    return max(0.0, (time.time() - ts) / 60.0)


def nodes_cache_note() -> str:
    """Строка о свежести замера и о том, как обновить его одной буквой."""
    age = nodes_cache_age()
    if age is None:
        return "[dim]замера узлов ещё не было — [bold]R[/bold] посчитает заново[/dim]"
    if age < 1:
        return "[dim]замер: только что · [bold]R[/bold] — обновить[/dim]"
    return (
        f"[dim]замер: {round(age)} мин назад (кэш держим "
        f"{round(NODES_CACHE_TTL / 60)} мин) · [bold]R[/bold] — обновить[/dim]"
    )


def save_nodes_cache(scores: list[NodeScore]) -> None:
    payload = {"schema": NODES_CACHE_SCHEMA, "ts": time.time(),
               "nodes": [vars(score) for score in scores]}
    try:
        NODES_CACHE.parent.mkdir(parents=True, exist_ok=True)
        tmp = NODES_CACHE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, NODES_CACHE)
    except OSError:
        pass


def score_ports(count: int, start: int = SCORE_PORT_BASE) -> list[int]:
    """Свободные порты под параллельные пробы: каждому узлу свой, иначе они дерутся."""
    ports: list[int] = []
    port = start
    while len(ports) < count and port < start + 400:
        if not port_busy(port):
            ports.append(port)
        port += 1
    return ports


def _start_scored_xray(exe: Path, node: Node, port: int) -> tuple[subprocess.Popen, Path]:
    """Отдельный Xray на временном порту: свой конфиг, запись в реестре процессов."""
    config_path = RUNTIME_DIR / f"xray-score-{port}.json"
    config_path.write_text(
        json.dumps(build_xray_config(node, port, None), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    process = subprocess.Popen(
        [str(exe), "run", "-c", str(config_path)],
        cwd=str(exe.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
    )
    register_process(process.pid, "xray", exe, port)
    return process, config_path


def _waf_verdict(waf: dict[str, Any]) -> str:
    """Вердикт по одной проверке: блок, пропуск или «нет данных».

    «Нет ответа» — это не блокировка. Живой прогон показал обратное: discord и
    x.com из некоторых сетей вообще не отвечают по TLS, и если считать это
    блоком, узел получает ярлык грязного за свойство сети.
    """
    if waf.get("blocked"):
        return "blocked"
    if waf.get("status_code"):
        return "pass"
    return ""


def _score_one(job: tuple[int, Node, Path, int, bool]) -> NodeScore:
    index, node, exe, port, thorough = job
    score = NodeScore(key=node_key(node), index=index, remark=node.remark)
    process: subprocess.Popen | None = None
    config_path: Path | None = None
    started = time.time()
    try:
        process, config_path = _start_scored_xray(exe, node, port)
        deadline = time.time() + (THOROUGH_START_SECONDS if thorough else 8)
        while time.time() < deadline:
            if process.poll() is not None:
                score.error = "xray завершился при старте"
                return score
            if port_busy(port):
                break
            time.sleep(0.15)
        else:
            score.error = "xray не открыл порт"
            return score

        trace_attempts = THOROUGH_TRACE_ATTEMPTS if thorough else 1
        trace_timeout = THOROUGH_TRACE_TIMEOUT if thorough else 8.0
        trace = None
        for _ in range(trace_attempts):
            trace_started = time.time()
            trace = cloudflare_trace(port, timeout=trace_timeout)
            if trace.ip:
                break
        if trace is None or not trace.ip:
            score.error = "нет ответа Cloudflare через узел"
            return score
        score.ip = trace.ip
        score.country = trace.geo_country or trace.country
        score.rtt_ms = int((time.time() - trace_started) * 1000)

        rep_timeout = THOROUGH_REPUTATION_TIMEOUT if thorough else 4.0
        rep = probe_reputation(trace.ip, timeout=rep_timeout, port=port, fresh=thorough)
        if thorough and len(rep.get("sources") or []) < 2:
            # Один источник мог промолчать именно сейчас: тщательная проверка
            # повторяет опрос, прежде чем записать «нет данных».
            retry = probe_reputation(trace.ip, timeout=rep_timeout, port=port, fresh=True)
            if len(retry.get("sources") or []) > len(rep.get("sources") or []):
                rep = retry
        score.asn = str(rep.get("asn") or rep.get("isp") or "")
        score.ip_type = str(rep.get("ip_type") or "")
        score.hosting = bool(rep.get("hosting"))
        score.proxy = bool(rep.get("proxy"))
        score.spam_hits = list(rep.get("spam_hits") or [])
        if isinstance(rep.get("fraud"), int):
            score.fraud = rep["fraud"]
        if isinstance(rep.get("risk"), int):
            score.rep_risk = rep["risk"]
        score.clean = bool(rep.get("clean"))

        waf_timeout = THOROUGH_WAF_TIMEOUT if thorough else 6.0
        if thorough:
            # Блок WAF — вердикт по большинству: одна случайная 403 отдаёт шум,
            # а не блокировку выхода. Молчащие попытки голоса не имеют: сайт
            # вполне может не открываться по TLS из этой сети.
            verdicts = [
                _waf_verdict(waf_probe(port, timeout=waf_timeout))
                for _ in range(THOROUGH_WAF_ATTEMPTS)
            ]
            decisive = [verdict for verdict in verdicts if verdict]
            if decisive:
                score.waf = max(("pass", "blocked"), key=decisive.count)
            else:
                score.waf = "fail"
        else:
            score.waf = _waf_verdict(waf_probe(port, timeout=waf_timeout)) or "fail"

        if thorough:
            quality = probe_quality(port, samples=QUALITY_SAMPLES, timeout=waf_timeout)
            score.jitter_ms = quality.get("jitter_ms")
            score.loss_pct = quality.get("loss_pct")
            score.speed_kbps = quality.get("speed_kbps")
        score.risk = node_risk(score)
        return score
    except Exception as exc:  # noqa: BLE001 - узел может упасть по-разному
        score.error = f"{type(exc).__name__}: {exc}"[:120]
        return score
    finally:
        if process is not None:
            kill_pid(process.pid)
            unregister_process(process.pid)
        if config_path is not None:
            try:
                config_path.unlink(missing_ok=True)
            except OSError:
                pass


def score_nodes(
    nodes: list[Node],
    exe: Path,
    workers: int = SCORE_WORKERS,
    limit: int | None = None,
    thorough: bool = False,
) -> list[NodeScore]:
    """Параллельно замеряет узлы подписки и возвращает их от лучшего к худшему.

    Смысл: у агрегаторов половина подписки ведёт на один и тот же заспамленный
    выход, поэтому «первый живой» — не выбор, а лотерея. Каждый узел здесь
    поднимается на своём временном порту и отдаёт IP, ASN, флаги hosting/proxy,
    fraud score и вердикт WAF; свежий результат кэшируется в .runtime/nodes.json.
    ``limit`` экономит время на больших подписках: оцениваются первые N узлов.
    ``thorough`` жертвует временем ради точности: кэш не читается, пробы
    повторяются, WAF решается большинством, а связь меряется серией запросов.
    """
    cached = {
        str(item.get("key")): item
        for item in (load_nodes_cache().get("nodes") or [])
        if isinstance(item, dict)
    }
    scores: list[NodeScore] = []
    jobs: list[tuple[int, Node]] = []
    for index, node in enumerate(nodes, 1):
        if limit is not None and index > limit:
            break
        hit = cached.get(node_key(node))
        if hit and not hit.get("error") and not thorough:
            known = {k: v for k, v in hit.items() if k in NodeScore.__annotations__}
            scores.append(NodeScore(**known))
            continue
        jobs.append((index, node))

    ports = score_ports(len(jobs))
    if len(ports) < len(jobs):
        console.print(f"[yellow]свободных портов меньше, чем узлов: оценю {len(ports)}[/yellow]")
    work = [
        (index, node, exe, ports[offset], thorough)
        for offset, (index, node) in enumerate(jobs)
        if offset < len(ports)
    ]
    if work:
        with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
            task = progress.add_task(f"оценка узлов: 0/{len(work)}", total=len(work))
            done = 0
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for score in pool.map(_score_one, work):
                    scores.append(score)
                    done += 1
                    progress.update(task, advance=1, description=f"оценка узлов: {done}/{len(work)}")

    scores.sort(key=lambda score: (score.risk, score.index))
    save_nodes_cache(scores)
    return scores


def sort_scores(scores: list[NodeScore]) -> list[NodeScore]:
    """Чистые выходы вперёд, потом риск и задержка: первая строка — лучший выбор."""
    return sorted(
        scores,
        key=lambda score: (0 if score.clean else 1, score.risk, score.rtt_ms or 0, score.index),
    )


def _quality_cell(score: NodeScore) -> str:
    """Потери, джиттер и скорость одной ячейкой: их читают вместе."""
    parts = []
    if isinstance(score.loss_pct, int):
        style = "red" if score.loss_pct else "green"
        parts.append(f"[{style}]{score.loss_pct}%[/{style}]")
    if isinstance(score.jitter_ms, int):
        parts.append(f"{score.jitter_ms}мс")
    if isinstance(score.speed_kbps, int):
        parts.append(f"{score.speed_kbps / 1024:.0f}Мбит")
    return " · ".join(parts) or "н/д"


def render_scores(
    scores: list[NodeScore], chosen: int | None = None, limit: int | None = None
) -> None:
    """Умная таблица: Fraud Score и репутация выхода — отдельными колонками."""
    ordered = sort_scores(scores)
    shown = ordered if limit is None else ordered[:limit]
    table = Table(title="узлы подписки: чистота выхода важнее пинга", box=None, pad_edge=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("узел", max_width=22)
    table.add_column("IP · ASN", max_width=34)
    table.add_column("риск", justify="right")
    table.add_column("репутация")
    table.add_column("WAF")
    table.add_column("мс", justify="right")
    #: Колонка связи заполняется только в --thorough: без серии замеров потерь
    #: и джиттера не существует, а пустой столбец в обычном скане — шум.
    quality = any(score.loss_pct is not None for score in scores)
    if quality:
        table.add_column("связь", justify="right")
    table.add_column("", justify="center")
    for score in shown:
        mark = "[bold green]✔[/bold green]" if score.index == chosen else ""
        if score.error:
            row = [str(score.index), score.remark, score.error[:40], "-", "-", "-", "-"]
            table.add_row(*(row + ["-"] if quality else row), mark)
            continue
        flags = []
        if score.spam_hits:
            flags.append(f"[red]СПАМ({len(score.spam_hits)})[/red]")
        if score.hosting:
            flags.append("хостинг")
        if score.proxy:
            flags.append("прокси")
        elif score.ip_type in ("residential", "mobile", "isp/residential") and not score.hosting:
            flags.append(f"[green]{score.ip_type}[/green]")
        cells = [
            str(score.index), score.remark,
            f"{score.ip or '?'}\n{score.asn[:38] or '?'}",
            f"{score.rep_risk}/100" if isinstance(score.rep_risk, int) else "н/д",
            "[green]чисто[/green]" if score.clean else (", ".join(flags) or "шум"),
            {"pass": "прошёл", "blocked": "блок", "fail": "н/д"}.get(score.waf, score.waf or "?"),
            str(score.rtt_ms) if score.rtt_ms else "-",
        ]
        if quality:
            cells.append(_quality_cell(score))
        table.add_row(*cells, mark)
    console.print(table)
    console.print(nodes_cache_note())
    clean = [score for score in scores if score.clean]
    if not clean and scores:
        console.print(
            "[yellow]в подписке нет чистых выходов: «чисто» ставится только когда риск 0 "
            "подтвердили два источника репутации. Для «серых» сайтов нужен residential-прокси.[/yellow]"
        )
        for score in sort_scores(scores)[:3]:
            console.print(
                f"[dim]top-3: {score.index}. {score.remark} — {score.ip or '?'} "
                f"{score.asn[:40] or '?'} риск {score.risk}[/dim]"
            )


SCAN_SAMPLE = 10


def subscription_scan(nodes: list[Node], exe: Path, args: argparse.Namespace) -> list[NodeScore]:
    """Оценка подписки до выбора узла: кэш, --score или вопрос про объём скана.

    Пустая подписка на 40 узлов — это 5–10 минут на четырёх потоках, поэтому
    спрашиваем один раз и только когда кэш не покрывает подписку.
    """
    thorough = bool(getattr(args, "thorough", False))
    # Тщательная проверка не имеет смысла поверх кэша: она затем и нужна, чтобы
    # увидеть текущее состояние узла, а не час назад записанное.
    if args.score or args.auto or thorough:
        return score_nodes(nodes, exe, thorough=thorough)
    cached = [item for item in (load_nodes_cache().get("nodes") or []) if isinstance(item, dict)]
    covered = {str(item.get("key")) for item in cached if not item.get("error")}
    need_question = len(nodes) > SCAN_SAMPLE and len(covered) < len(nodes) * 0.6
    if not need_question:
        if len(covered) >= len(nodes):
            known = [
                NodeScore(**{k: v for k, v in item.items() if k in NodeScore.__annotations__})
                for item in cached
                if str(item.get("key")) in covered
            ]
            age = nodes_cache_age()
            when = "только что" if age is None or age < 1 else f"{round(age)} мин назад"
            console.print(
                f"[dim]оценка узлов из кэша: {len(known)} шт., замер {when} "
                f"([bold]--score[/bold] — обновить)[/dim]"
            )
            return sort_scores(known)
        return score_nodes(nodes, exe)
    if not sys.stdin.isatty():
        return []
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    grid.add_row("1", f"просканировать все {len(nodes)} узлов (5–10 мин)")
    grid.add_row("Enter", f"первые {SCAN_SAMPLE} узлов — быстро, таблица сразу")
    grid.add_row("3", "без оценки: таблица по пингу, чистоту не проверять")
    console.print(Panel(grid, title="[bold]умная таблица узлов[/bold]", border_style="cyan", padding=(0, 1)))
    try:
        answer = Prompt.ask("объём скана", default="2", console=console).strip()
    except EOFError:
        return []
    if answer == "1":
        return score_nodes(nodes, exe)
    if answer == "3":
        return []
    return score_nodes(nodes, exe, limit=SCAN_SAMPLE)


def is_refresh_word(answer: str) -> bool:
    """``R`` (и русская ``к``/``К`` на той же клавише) значит «перемерить узлы»."""
    return answer.strip().lower() in ("r", "к")


def pick_from_scores(
    scores: list[NodeScore],
    nodes: list[Node],
    chosen: int | None = None,
    exe: Path | None = None,
) -> Node | None:
    """Таблица с Fraud Score и номер узла; Enter — лучший по чистоте и скорости."""
    while True:
        ordered = sort_scores(scores)
        render_scores(ordered, chosen=chosen, limit=len(ordered))
        by_index = {
            score.index: nodes[score.index - 1]
            for score in ordered
            if 1 <= score.index <= len(nodes)
        }
        usable = [score for score in ordered if not score.error and score.index in by_index]
        if not usable:
            return None
        if not sys.stdin.isatty():
            return by_index[usable[0].index]
        try:
            answer = Prompt.ask(
                "номер узла из таблицы (R — обновить замер)", default="", console=console
            ).strip()
        except EOFError:
            return by_index[usable[0].index]
        if is_refresh_word(answer) and exe is not None:
            console.print("[dim]переоцениваю узлы: IP, репутация, WAF, пинг[/dim]")
            scores = score_nodes(nodes, exe)
            continue
        if not answer:
            return by_index[usable[0].index]
        if answer.isdigit() and int(answer) in by_index:
            return by_index[int(answer)]
        console.print("[yellow]такого узла нет — беру лучший из таблицы[/yellow]")
        return by_index[usable[0].index]


def pick_scored(
    scores: list[NodeScore], nodes: list[Node], banned: set[str] | None = None
) -> Node | None:
    """Берёт наименее рискованный узел, не повторяя уже виденные подсети /24."""
    banned = set(banned or ())
    networks: set[str] = set()
    for score in scores:
        if score.error or not (1 <= score.index <= len(nodes)):
            continue
        network = score.network()
        if network and (network in banned or network in networks):
            continue
        if network:
            networks.add(network)
        return nodes[score.index - 1]
    for score in scores:
        if not score.error and 1 <= score.index <= len(nodes):
            return nodes[score.index - 1]
    return None


# --------------------------------------------------------------------------
# сценарии работы («Зеркало» и режимы) и память последней ссылки
# --------------------------------------------------------------------------

MODES: dict[str, dict[str, Any]] = {
    "mirror": {
        "title": "Зеркало",
        "about": "замкнутый тест + Antifraud Trust Score (Worker, Lies, DNSBL, WAF, p0f) + починка [F]",
        "flags": {"no_stand": False, "system_proxy": False, "browser": False},
    },
    "browser": {
        "title": "Стерильный браузер [Geo-Resident]",
        "about": "максимум мимикрии под местного жителя (Geo-Persona, C++ WebRTC-спуф, Sticky GPU, LAN-блок)",
        "flags": {"no_stand": True, "system_proxy": False, "browser": True},
    },
    "isolated": {
        "title": "Изолированный браузер [Isolated Sandbox]",
        "about": "Geo-Resident + Kill-Switch, LAN Anti-Scan, Win32 Job Object и ephemeral-затирание (--paranoid)",
        "flags": {"no_stand": True, "system_proxy": False, "browser": True},
    },
    "system": {
        "title": "Системный VPN",
        "about": "весь Windows через Xray (VLESS/Trojan/VMess/SS/SOCKS5/HTTP); прокси вернётся при выходе",
        "flags": {"no_stand": True, "system_proxy": True, "browser": False},
    },
}

def resolve_mode(args: argparse.Namespace) -> str:
    """--mode задаёт сценарий; флаги --system-proxy/--browser/--isolated/--ephemeral/--paranoid включают свой же."""
    if args.mode:
        return args.mode
    if getattr(args, "isolated", False) or getattr(args, "ephemeral", False) or getattr(args, "paranoid", False):
        return "isolated"
    if args.system_proxy:
        return "system"
    if args.browser:
        return "browser"
    return "mirror"


def apply_mode(args: argparse.Namespace, mode: str) -> None:
    """Выставляет флаги сценария, не теряя явно переданных --system-proxy/--browser/--no-stand."""
    explicit = {
        "system_proxy": args.system_proxy,
        "browser": args.browser,
        "no_stand": args.no_stand,
    }
    args.mode = mode
    for key, value in MODES[mode]["flags"].items():
        setattr(args, key, value)
    for key, value in explicit.items():
        setattr(args, key, bool(value) or getattr(args, key))


def hwid_menu() -> None:
    """Пункт меню «HWID»: какой идентификатор уходит в подписку и как связать с Happ."""
    while True:
        state = load_state()
        hwid = device_hwid()
        source = {
            "happ": "взят из Happ",
            "manual": "задан вручную",
            "generated": "сгенерирован при первом запуске",
        }.get(str(state.get("hwid_source") or ""), "сохранён в состоянии")
        folder = happ_dir()
        from_happ = happ_hwid()
        table = Table(show_header=False, box=None, pad_edge=False)
        table.add_column("параметр", style="cyan", no_wrap=True)
        table.add_column("значение", overflow="fold")
        table.add_row("HWID", f"[bold]{hwid}[/bold]  [dim]({source})[/dim]")
        table.add_row("Happ", str(folder) if folder else "[dim]не найден на диске[/dim]")
        table.add_row(
            "HWID в Happ",
            from_happ or "[dim]Alternative HWID не задан — Happ считает свой по железу[/dim]",
        )
        console.print(table)
        try:
            answer = Prompt.ask(
                "[bold]1[/bold] свой HWID, [bold]2[/bold] взять из Happ, "
                "[bold]3[/bold] прописать наш в Happ, Enter — назад",
                default="",
            )
        except EOFError:
            return
        answer = answer.strip()
        if not answer:
            return
        if answer == "1":
            try:
                raw = Prompt.ask("HWID (как в панели или в Happ: Copy HWID)", default="")
            except EOFError:
                return
            try:
                value = apply_hwid(raw)
            except ValueError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            console.print(f"[green]HWID сохранён:[/green] {value}")
        elif answer == "2":
            if not from_happ:
                console.print(
                    "[yellow]Happ не хранит HWID на диске: открой Happ → подписка → "
                    "Copy HWID и вставь пунктом 1[/yellow]"
                )
                continue
            console.print(f"[green]HWID взят из Happ:[/green] {apply_hwid(from_happ)}")
        elif answer == "3":
            if not folder:
                console.print("[yellow]Happ на диске не найден — прописывать некуда[/yellow]")
                continue
            try:
                previous = happ_write_hwid(hwid)
            except RuntimeError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            console.print(
                f"[green]Happ теперь отправляет наш HWID[/green] {hwid}"
                + (f" [dim](прежний: {previous})[/dim]" if previous else "")
            )
        elif answer == "4":
            previous = state.get("happ_prev_hwid")
            if not previous:
                console.print("[yellow]прежнего HWID в Happ не сохранено[/yellow]")
                continue
            try:
                happ_write_hwid(previous)
            except RuntimeError as exc:
                console.print(f"[red]{exc}[/red]")
                continue
            state = load_state()
            state.pop("happ_prev_hwid", None)
            save_state(state)
            console.print(f"[green]в Happ возвращён прежний HWID[/green] {previous}")
        else:
            console.print("[yellow]1, 2, 3, 4 или Enter[/yellow]")


def lang_menu() -> str:
    """Пункт «язык»: переключение RU/EN с сохранением выбора в state.json."""
    state = load_state()
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column("", style="cyan", no_wrap=True)
    table.add_column()
    table.add_row("1", "Русский" + ("  ← текущий" if _LANG == "ru" else ""))
    table.add_row("2", "English" + ("  ← current" if _LANG == "en" else ""))
    console.print(
        Panel(
            table,
            title="[bold]язык интерфейса / interface language[/bold]",
            border_style="cyan",
            padding=(0, 1),
        )
    )
    try:
        answer = Prompt.ask("1/2", default="1" if _LANG == "ru" else "2", console=console).strip()
    except EOFError:
        return _LANG
    code = "ru" if answer == "1" else "en"
    set_lang(code)
    state["lang"] = code
    save_state(state)
    console.print(f"[green]язык: {LANG_NAMES[code]}[/green]")
    return code


def apply_language(args: argparse.Namespace) -> str:
    """--lang важнее сохранённого выбора, сохранённый — важнее локали системы."""
    state = load_state()
    saved = state.get("lang")
    code = set_lang(getattr(args, "lang", None) or saved or detect_lang())
    if saved != code:
        state["lang"] = code
        save_state(state)
    return code


def choose_mode(args: argparse.Namespace) -> str:
    """Меню сценариев; в --auto и неинтерактивном запуске не спрашиваем."""
    if (
        args.mode
        or args.system_proxy
        or args.browser
        or args.no_stand
        or args.auto
        or getattr(args, "isolated", False)
        or getattr(args, "ephemeral", False)
        or getattr(args, "paranoid", False)
    ):
        return resolve_mode(args)
    if not sys.stdin.isatty():
        return resolve_mode(args)
    from mirrorwaf.bootstrap import ensure_components_interactive

    names = list(MODES)
    while True:
        table = Table(title="сценарий работы", show_header=True, header_style="bold")
        table.add_column("#", justify="right", style="cyan", no_wrap=True)
        table.add_column("сценарий", no_wrap=True)
        table.add_column("что делает", style="dim", overflow="fold")
        for index, name in enumerate(names, 1):
            table.add_row(str(index), MODES[name]["title"], MODES[name]["about"])
        table.add_row(
            str(len(names) + 1),
            "components — компоненты",
            "статус и докачка Xray/Camoufox в 1 клик",
        )
        table.add_row(
            str(len(names) + 2),
            "hwid — HWID для VPN-подписки",
            "идентификатор X-HWID, который уходит в VLESS-подписку / Happ",
        )
        table.add_row(
            str(len(names) + 3),
            "lang — язык интерфейса",
            "English / Русский; выбор сохраняется в .runtime/state.json",
        )
        console.print(table)
        try:
            answer = Prompt.ask("номер сценария", default="1")
        except EOFError:
            return "mirror"
        if answer.strip().isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        if answer.strip() == str(len(names) + 1):
            ensure_components_interactive(
                console,
                ROOT,
                ensure_xray_fn=lambda: ensure_xray(args.xray),
                force_show=True,
            )
            continue
        if answer.strip() == str(len(names) + 2):
            hwid_menu()
            continue
        if answer.strip() == str(len(names) + 3):
            lang_menu()
            continue
        console.print(f"[yellow]введи число от 1 до {len(names) + 3}[/yellow]")


def _mask_subscription(raw: str) -> str:
    """Маска ссылки: схема, домен и порт; UUID, путь и токен подписки вырезаны."""
    parts = urllib.parse.urlsplit(raw)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    if parts.scheme and host:
        return f"{parts.scheme}://***@{host}" if parts.username else f"{parts.scheme}://{host}/…"
    return raw[:12] + "…"


def _subscription_storage_allowed() -> bool:
    """Полную ссылку храним только по явному согласию: env или store_subscription в state."""
    if os.getenv("MIRRORWAF_STORE_SUBSCRIPTION") == "1":
        return True
    return bool(load_state().get("store_subscription"))


def scrub_stored_link() -> None:
    """Убирает из state.json полную ссылку, оставленную прошлыми версиями."""
    if _subscription_storage_allowed():
        return
    state = load_state()
    last = state.get("last_link")
    if not isinstance(last, dict) or last.get("redacted") or not last.get("value"):
        return
    state["last_link"] = {
        "value": _mask_subscription(str(last["value"])),
        "redacted": True,
        "at": last.get("at") or datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save_state(state)
    console.print("[dim]из state.json убрана полная ссылка подписки: осталась маска[/dim]")


def remember_link(raw: str) -> None:
    """Запоминает ссылку для повтора; по умолчанию — только маску без UUID и токена."""
    state = load_state()
    if _subscription_storage_allowed():
        state["last_link"] = {
            "value": raw,
            "redacted": False,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
    else:
        state["last_link"] = {
            "value": _mask_subscription(raw),
            "redacted": True,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        console.print(
            "[dim]полная ссылка не сохраняется: в state.json осталась маска без UUID/токена. "
            "Повтор без вставки — MIRRORWAF_STORE_SUBSCRIPTION=1[/dim]"
        )
    save_state(state)


def ask_link(args: argparse.Namespace) -> str:
    """Ссылка из аргумента, из Enter (последняя) или вставленная вручную."""
    if args.link:
        return args.link
    last = load_state().get("last_link")
    last_value = last.get("value") if isinstance(last, dict) else None
    if isinstance(last_value, str) and last_value and not last.get("redacted"):
        parts = urllib.parse.urlsplit(last_value)
        label = f"{parts.scheme}://{(parts.hostname or '')[:40]}" if parts.scheme else last_value[:44]
        console.print(
            f"[yellow]последняя ссылка хранится открытым текстом:[/yellow] {label} "
            f"(сохранена {last.get('at', '?')})"
        )
        try:
            answer = Prompt.ask("Ссылка [dim](Enter — взять последнюю)[/dim]", default="")
        except EOFError:
            answer = ""
        if not answer.strip():
            console.print("[dim]беру последнюю сохранённую ссылку[/dim]")
            return last_value
        return answer.strip()
    if isinstance(last_value, str) and last_value:
        console.print(
            f"[dim]последняя ссылка скрыта ({last_value}, {last.get('at', '?')}) — "
            "UUID и токен в state.json не пишутся, вставь ссылку заново[/dim]"
        )
    try:
        answer = Prompt.ask("Вставь ссылку (vless/trojan/vmess/ss/socks5/http-прокси, https:// подписка, v2raytun://crypt/...)")
    except EOFError:
        console.print(
            "[red]ссылки нет, а консоль не интерактивна.[/red] "
            "Передай её аргументом: orchestrator.py --link <ссылка>"
        )
        return ""
    return answer.strip()


def run(args: argparse.Namespace) -> int:
    set_offline(bool(getattr(args, "offline", False)))
    if getattr(args, "header", True):
        render_header()
    if is_offline():
        console.print(f"[yellow]{OFFLINE_MARK}[/yellow] — данные проб только из кэша .runtime/")
    if not load_state().get("hwid") and happ_dir():
        console.print(
            "[dim]Happ стоит на этой машине: HWID можно взять из него или прописать наш "
            f"в Happ — пункт {len(MODES) + 2} меню[/dim]"
        )

    ensure_runtime()
    repair_state()

    from mirrorwaf.bootstrap import ensure_components_interactive

    if args.stop:
        reaped = reap_registered_processes()
        stopped = stop_background_xray(args.port)
        restore_system_proxy()
        if reaped:
            console.print(f"[green]снято по реестру: {', '.join(reaped)}[/green]")
        console.print("[green]фоновый Xray остановлен[/green]" if stopped else "[dim]фоновый Xray не найден[/dim]")
        self_fix().report()
        return 0

    if sys.stdin.isatty() and not args.auto and not is_offline():
        ensure_components_interactive(
            console,
            ROOT,
            ensure_xray_fn=lambda: ensure_xray(args.xray),
            force_show=False,
        )

    if not acquire_instance_lock((getattr(args, "profile", None) or "").strip()):
        console.print(
            "[bold red]уже работает другой MirrorWAF[/bold red] — закрой его окно. "
            "Блокировка снимается сама, когда тот процесс завершится"
        )
        return EXIT_ALREADY_RUNNING
    atexit.register(release_instance_lock)

    reaped = reap_registered_processes()
    if reaped:
        console.print(f"[yellow]зачистка процессов прошлого запуска: {', '.join(reaped)}[/yellow]")

    resolve_profile(args)

    try:
        if args.port is None:
            args.port = DEFAULT_PORT
        args.port = resolve_socks_port(args.port)
    except RuntimeError as exc:
        console.print(f"[bold red]{exc}[/bold red]")
        self_fix().report()
        return EXIT_ALREADY_RUNNING

    recover_stale_proxy(args.port)

    mode = choose_mode(args)
    apply_mode(args, mode)

    if args.auto:
        args.no_wait = True

    if args.hwid:
        hwid = apply_hwid(args.hwid)
        console.print(
            f"[dim]X-HWID перезаписан: {hwid} — сохранён в {STATE_FILE.relative_to(ROOT)}[/dim]"
        )

    xray_exe = ensure_xray(args.xray)

    raw = ask_link(args)
    if not raw:
        self_fix().report()
        return EXIT_USAGE
    nodes = resolve_link(raw)
    remember_link(raw)
    console.print(f"[green]получено узлов: {len(nodes)}[/green]")
    if getattr(args, "dry_run", False):
        return dry_run_plan(args, nodes, mode)

    def stand_alive() -> bool:
        """Реальная проверка: узел вообще отвечает и пропускает трафик."""
        try:
            probe = cloudflare_trace(args.port)
            return bool(probe.ip and not probe.blocked)
        except Exception:
            return False

    scored: list[NodeScore] = []
    if (args.score or args.auto) and not args.node:
        console.print("[dim]оценка узлов: IP, ASN, флаги хостинга, fraud score и WAF[/dim]")
        scored = score_nodes(nodes, xray_exe)
        node = pick_scored(scored, nodes) if args.auto else pick_from_scores(scored, nodes, exe=xray_exe)
        if node is None:
            console.print("[bold red]ни один узел не прошёл замер (нет выхода в сеть)[/bold red]")
            stop_background_xray(args.port)
            self_fix().report()
            return 3
        if args.auto and not any(score.clean for score in scored):
            console.print("[dim]чистых выходов нет — беру с наименьшим риском[/dim]")
    elif args.auto:
        console.print("[dim]режим --auto: перебираю узлы, пока не найду живой[/dim]")
        node = next(
            (candidate for candidate in nodes if auto_probe(xray_exe, candidate, args.port, stand_alive)),
            None,
        )
        if node is None:
            console.print("[bold red]--auto: живых узлов не найдено[/bold red]")
            stop_background_xray(args.port)
            self_fix().report()
            return 3
    elif args.node:
        nodes = enrich_latency(nodes)
        node = pick_node(nodes, args.node)
    else:
        scored = subscription_scan(nodes, xray_exe, args)
        node = pick_from_scores(scored, nodes, exe=xray_exe) if scored else None
        if node is None:
            if args.no_ping:
                nodes.sort(key=lambda n: n.remark)
            else:
                nodes = enrich_latency(nodes)
            node = pick_node(nodes, args.node)
    console.print(f"выбран: [bold]{node.remark}[/bold] ({node.internet_address()})")

    flush_dns()
    try:
        http_port: int | None = None
        if args.system_proxy:
            http_port = resolve_http_port(args.http_port, args.port)
            enable_system_proxy(http_port, args.port)
            atexit.register(restore_system_proxy)
            console.print("[dim]весь трафик Windows пойдёт через Xray; настройки вернутся при выходе[/dim]")
        else:
            disable_system_proxy()

        block_lan = mode in ("browser", "isolated")
        start_xray(xray_exe, node, args.port, http_port, block_lan=block_lan)
        if not args.keep:
            atexit.register(lambda: stop_background_xray(args.port))

        trace = cloudflare_trace(args.port)
        render_trace(trace)
        if trace.blocked and not args.auto:
            tried = {node.remark}
            for spare in nodes:
                if len(tried) >= 3 or spare.remark in tried:
                    continue
                tried.add(spare.remark)
                self_fix().apply(
                    "node-blocked",
                    "Узел заблокирован — переключение",
                    f"{node.remark} отдал HTTP {trace.http_status}; пробую {spare.remark}",
                )
                try:
                    start_xray(xray_exe, spare, args.port, http_port, block_lan=block_lan)
                except Exception:
                    continue
                candidate = cloudflare_trace(args.port)
                if not candidate.blocked:
                    node, trace = spare, candidate
                    render_trace(trace)
                    break
                node, trace = spare, candidate
        if trace.blocked:
            console.print("[bold red]узел заблокирован — выбери другой[/bold red]")
            self_fix().report()
            return EXIT_USAGE

        stand_url = None
        if not args.no_stand:
            with console.status("поднимаю стенд и туннель..."):
                stand_url = ensure_stand(args.stand_port)
            if not stand_url:
                console.print("[yellow]внешний адрес стенда не получен — повторяю попытку[/yellow]")
                with console.status("повторяю туннель..."):
                    stand_url = ensure_stand(args.stand_port, timeout=45)
                if stand_url:
                    self_fix().apply(
                        "stand-retry",
                        "Туннель стенда поднят со второй попытки",
                        f"первый запуск cloudflared не дал адрес, повтор вернул {stand_url}",
                    )
            if stand_url:
                console.print("[green]стенд поднят и связан с контуром[/green]")
            else:
                console.print("[yellow]внешний адрес стенда не получен — проверь tunnel в server.py[/yellow]")
            active_port = _STAND.get("port")
            if isinstance(active_port, int):
                args.stand_port = active_port

        if args.adspower:
            run_adspower(args.profile_name, trace, args.port, stand_url, adspower_key(args.adspower_key))

        render_result_card(node, trace, stand_url, args.port, args.system_proxy, http_port, mode)
        if scored:
            # финальная таблица с выделенной строкой: видно, что выбрано и что рядом
            render_scores(
                scored,
                chosen=nodes.index(node) + 1 if node in nodes else None,
                limit=12,
            )

        report: dict[str, Any] | None = None
        if mode == "mirror":
            if stand_url:
                state = MirrorState(
                    args=args,
                    xray_exe=xray_exe,
                    nodes=nodes,
                    node=node,
                    trace=trace,
                    stand_url=stand_url,
                    http_port=http_port,
                    block_webrtc=bool(ACTIVE_PROFILE and ACTIVE_PROFILE.webrtc == "block"),
                    scores=scored,
                )
                state.tried.add(node.remark)
                with console.status("замкнутый прогон: headless-браузер через VPN-петлю..."):
                    state.gather()
                    data = state.probe()
                ray_rows = build_ray_rows(state.trace, data, state.probe_data)
                report = build_report(
                    mode=mode,
                    node=node,
                    trace=state.trace,
                    stand_url=stand_url,
                    rows=ray_rows,
                    probe_data=state.probe_data,
                    measured=data is not None,
                )
                mirror_session(state, ray_rows, measured=data is not None)
            else:
                console.print(
                    "[yellow]«Зеркало» без внешнего адреса стенда: рентген не собрать, "
                    "проверь tunnel в server.py[/yellow]"
                )
        elif mode in ("browser", "isolated"):
            want_isolated = mode == "isolated" or bool(getattr(args, "isolated", False)) or bool(getattr(args, "ephemeral", False)) or bool(getattr(args, "paranoid", False))
            want_ephemeral = mode == "isolated" or bool(getattr(args, "ephemeral", False))
            launch_browser(
                args.url or CLEAN_BROWSER_URL,
                args.port,
                trace.timezone or "UTC",
                reference_language(trace),
                headless=args.browser_headless,
                block_webrtc=bool(getattr(args, "paranoid", False) or (ACTIVE_PROFILE and ACTIVE_PROFILE.webrtc == "block")),
                isolated=want_isolated,
                ephemeral=want_ephemeral,
                paranoid=bool(getattr(args, "paranoid", False)),
                exit_ip=trace.ip or "",
                country_code=trace.geo_country or trace.country or "",
                latitude=trace.latitude,
                longitude=trace.longitude,
                cookies_path=getattr(args, "cookies", None),
            )

        if report is None:
            report = build_report(mode=mode, node=node, trace=trace, stand_url=stand_url)
        export_report(args, report)
        if getattr(args, "copy", False):
            copy_text_or_warn(report_table_text(report), "таблица отчёта")
        record_history(report)
        self_fix().report()
        if not args.no_wait:
            try:
                Prompt.ask("Enter — остановить Xray и восстановить прокси", default="")
            except EOFError:
                pass
        return 0
    finally:
        restore_system_proxy()
        stop_stand()
        if not args.keep:
            stopped = stop_background_xray(args.port)
            if stopped:
                console.print("[dim]Xray остановлен[/dim]")
        release_instance_lock()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="orchestrator.py",
        description="MirrorWAF: подписка -> Xray -> проверка Cloudflare -> один из трёх сценариев "
                    "(замкнутый тест «Зеркало», стерильный Camoufox, системный VPN)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog=SHELL_HELP + EXIT_CODES_HELP,
    )
    parser.add_argument("--link", help="vless://, https:// подписка, v2raytun://crypt/ или happ://crypt3/")
    parser.add_argument(
        "--subs-file",
        metavar="ФАЙЛ",
        help="файл со ссылками подписки (по одной в строке, # — комментарий): "
        "прогнать по очереди без меню",
    )
    parser.add_argument(
        "--mode",
        choices=list(MODES),
        help="сценарий: mirror (замкнутый тест, рентген и автопочинка), "
             "browser (стерильный Camoufox на pixelscan.net), "
             "system (весь Windows через Xray)",
    )
    parser.add_argument("--url", help=f"адрес для режима browser (по умолчанию {CLEAN_BROWSER_URL})")
    parser.add_argument("--node", type=int, help="номер узла из таблицы (по умолчанию — самый быстрый)")
    parser.add_argument("--lang", choices=list(UI_LANGS),
                        help="язык интерфейса: ru или en (по умолчанию — локаль системы)")
    parser.add_argument("--port", type=int,
                        help=f"локальный SOCKS5-порт (по умолчанию {DEFAULT_PORT} или порт профиля 10810+)")
    parser.add_argument("--stand-port", type=int, default=DEFAULT_STAND_PORT, help="порт server.py")
    parser.add_argument("--profile-name", default="MirrorWAF Lab", help="имя профиля в AdsPower")
    parser.add_argument("--profile",
                        help="профиль браузера: своя папка cookies, порт 10810+ и отпечаток "
                             "(.runtime/profiles.json); создаётся при первом запуске")
    parser.add_argument("--profile-menu", action="store_true",
                        help="открыть меню профилей и отпечатков (WebRTC, шум, разрешение, ОС)")
    parser.add_argument("--adspower-key", help="ключ AdsPower Local API")
    parser.add_argument("--xray", help="путь к xray.exe")
    parser.add_argument("--no-stand", action="store_true", help="не поднимать стенд")
    parser.add_argument("--browser", action="store_true",
                        help="короткий путь к режиму browser: Camoufox на pixelscan.net")
    parser.add_argument("--browser-headless", action="store_true", help="запуск Camoufox без окна")
    parser.add_argument("--adspower", action="store_true",
                        help="дополнительно создать профиль в AdsPower (нужен Local API ключ)")
    parser.add_argument("--no-ping", action="store_true", help="не замерять задержку узлов")
    parser.add_argument("--auto", action="store_true",
                        help="без вопросов: живой узел, все проверки и автопочинка без подтверждения")
    parser.add_argument("--no-wait", action="store_true", help="не ждать Enter в конце")
    parser.add_argument("--keep", action="store_true", help="оставить Xray работать после выхода")
    parser.add_argument("--system-proxy", action="store_true",
                        help="сделать Xray системным прокси Windows на время работы (вернётся при выходе)")
    parser.add_argument("--http-port", type=int,
                        help="порт HTTP-inbound для --system-proxy (по умолчанию SOCKS-порт + 1)")
    parser.add_argument("--hwid", metavar="СТРОКА",
                        help="перезаписать сохранённый X-HWID в .runtime/state.json "
                             "(тот же слот в панели, что и у клиента Happ)")
    parser.add_argument("--stop", action="store_true", help="остановить фоновый Xray и восстановить прокси")
    parser.add_argument("--waf-url", metavar="URL",
                        help=f"защищённая страница для проверки WAF (по умолчанию {PROTECTED_PROBE_URL})")
    parser.add_argument("--deep", action="store_true",
                        help="снять JA4 самого Camoufox (вторая вкладка tls.peet.ws) — медленнее на пару секунд")
    parser.add_argument("--leak-load", type=int, default=0, metavar="N",
                        help="проверка утечек под нагрузкой: N (3–5) перезагрузок стенда с повторным "
                             "сбором ICE и одним свежим замером DNS в конце")
    parser.add_argument("--thorough", action="store_true",
                        help="тщательная оценка узлов: без кэша, пробы с повторами, "
                             "замер потерь, джиттера и скорости (дольше в разы)")
    parser.add_argument("--score", action="store_true",
                        help="оценить узлы подписки параллельно и взять наименее рискованный (кэш .runtime/nodes.json)")
    parser.add_argument("--isolated", action="store_true",
                        help="усиленный изолированный браузер (Geo-Resident + SOCKS5 Kill-Switch, LAN Anti-Scan, Win32 Job Object)")
    parser.add_argument("--ephemeral", action="store_true",
                        help="одноразовый изолированный браузер с крипто-затиранием БД при закрытии окна")
    parser.add_argument("--paranoid", action="store_true",
                        help="параноидальный режим приватности (полностью вырезает WebRTC, sendBeacon, gamepad, geo)")
    parser.add_argument("--cookies", metavar="FILE",
                        help="импортировать cookies (JSON или Netscape cookies.txt) в сессию браузера")
    parser.add_argument("--config", metavar="ФАЙЛ",
                        help="JSON/TOML-файл со значениями по умолчанию для флагов")
    parser.add_argument("--scenario", metavar="ИМЯ",
                        help="имя сценария из секции profiles конфига --config")
    parser.add_argument("--dry-run", action="store_true",
                        help="показать узлы и план запуска без Xray, стенда и прокси")
    parser.add_argument("--export-json", metavar="ФАЙЛ",
                        help="сохранить отчёт прогона в JSON")
    parser.add_argument("--export-html", metavar="ФАЙЛ",
                        help="сохранить отчёт прогона в автономную HTML-страницу для телефона")
    parser.add_argument("--history", nargs="?", const=20, type=int, default=None, metavar="N",
                        help="показать последние N прогонов из .runtime/history.jsonl (по умолчанию 20)")
    parser.add_argument("--doctor", action="store_true",
                        help="самодиагностика: Xray, Camoufox, ключи, порт стенда, права на запись")
    parser.add_argument("--json", action="store_true",
                        help="вместе с --doctor: вывести результат одним JSON-объектом (для CI и скриптов)")
    parser.add_argument("--copy", action="store_true",
                        help="скопировать таблицу отчёта (или --history) в буфер обмена")
    parser.add_argument("--offline", action="store_true",
                        help="без сети: только кэш репутации и геоданных из .runtime/ (устаревшее помечается)")
    from mirrorwaf import __version__
    parser.add_argument("--version", action="version", version=f"MirrorWAF {__version__}")
    parser.set_defaults()
    return parser


def load_config_file(path: str | Path) -> dict[str, Any]:
    """Читает JSON или TOML-конфиг и оставляет только известные флаги парсера."""
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"конфиг не найден: {path}")
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".toml":
        import tomllib

        data = tomllib.loads(raw)
    else:
        data = json.loads(raw)
    if not isinstance(data, dict):
        raise RuntimeError("конфиг должен быть объектом: имя флага -> значение")
    known = {a.dest for a in build_parser()._actions}
    profiles = data.get("profiles")
    if profiles is not None:
        if not isinstance(profiles, dict):
            raise RuntimeError("profiles должен быть объектом: имя сценария -> параметры")
        for name, profile in profiles.items():
            if not isinstance(profile, dict):
                raise RuntimeError(f"профиль {name!r} должен быть объектом: имя флага -> значение")
            bad = sorted(set(profile) - known)
            if bad:
                raise RuntimeError(f"неизвестные параметры профиля {name!r}: " + ", ".join(bad))
    unknown = sorted(set(data) - known - {"profiles"})
    if unknown:
        raise RuntimeError("неизвестные параметры конфига: " + ", ".join(unknown))
    return data


def resolve_scenario_config(path: str | Path, scenario: str | None = None) -> dict[str, Any]:
    """Параметры по умолчанию из конфига; выбранный профиль перекрывает базовый слой."""
    data = load_config_file(path)
    profiles = data.pop("profiles", None) or {}
    if scenario:
        if scenario not in profiles:
            names = ", ".join(sorted(profiles)) or "не заданы"
            raise RuntimeError(f"профиль не найден: {scenario} (в конфиге: {names})")
        data.update(profiles[scenario])
    data.pop("config", None)
    return data


def apply_config(args: argparse.Namespace, path: str | Path, scenario: str | None = None) -> argparse.Namespace:
    for key, value in resolve_scenario_config(path, scenario).items():
        if key in {"config", "scenario"}:
            continue
        setattr(args, key, value)
    return args


# --------------------------------------------------------------------------
# отчёт, история проверок и сухой прогон
# --------------------------------------------------------------------------
REPORT_SCHEMA = "mirrorwaf.report.v1"
REPORT_STATUS_NAMES = {"ok": "норма", "warn": "внимание", "alert": "критично", "unknown": "нет данных"}


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, Path):
        return str(value)
    return str(value)


def build_report(
    *,
    mode: str,
    node: Node,
    trace: Trace,
    stand_url: str | None = None,
    rows: list[RayRow] | None = None,
    probe_data: dict[str, Any] | None = None,
    measured: bool = False,
) -> dict[str, Any]:
    """Один снимок прогона для экспорта JSON/HTML и записи в историю."""
    safe_rows = []
    for row in rows or []:
        safe_rows.append(
            {
                "key": row.key,
                "name": row.name,
                "scope": row.scope,
                "fact": row.fact,
                "expected": row.expected,
                "status": row.status,
                "fixable": row.fixable,
                "metric": _json_safe(row.metric),
            }
        )
    summary = {"ok": 0, "warn": 0, "alert": 0, "unknown": 0}
    for item in safe_rows:
        summary[item["status"]] = summary.get(item["status"], 0) + 1
    return {
        "schema": REPORT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": mode,
        "measured": measured,
        "node": {
            "remark": node.remark,
            "address": node.address,
            "port": node.port,
            "protocol": node.protocol,
        },
        "stand_url": stand_url or "",
        "trace": _json_safe(asdict(trace)),
        "summary": summary,
        "rows": safe_rows,
        "probes": _json_safe(probe_data or {}),
    }


def save_report_json(path: str | Path, report: dict[str, Any]) -> Path:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def report_html(report: dict[str, Any]) -> str:
    """Автономная страница для телефона: без внешних шрифтов и скриптов."""
    esc = html.escape
    node = report.get("node") or {}
    trace = report.get("trace") or {}
    summary = report.get("summary") or {}
    colors = {"ok": "#1f7a4d", "warn": "#a15c00", "alert": "#b3261e", "unknown": "#5f6368"}
    rows_html = []
    for row in report.get("rows") or []:
        status = str(row.get("status") or "unknown")
        color = colors.get(status, colors["unknown"])
        rows_html.append(
            "<tr>"
            f"<td><span class=\"badge\" style=\"background:{color}\">{esc(REPORT_STATUS_NAMES.get(status, status))}</span>"
            f"<div class=\"name\">{esc(str(row.get('name') or ''))}</div></td>"
            f"<td>{esc(str(row.get('fact') or ''))}</td>"
            f"<td>{esc(str(row.get('expected') or ''))}</td>"
            "</tr>"
        )
    if not rows_html:
        rows_html.append("<tr><td colspan=\"3\">Замеров браузера нет — только сетевые пробы.</td></tr>")
    verdicts_html = []
    for item in trace.get("verdicts") or []:
        if isinstance(item, (list, tuple)) and len(item) >= 3:
            level, name, message = item[0], item[1], item[2]
        else:
            level, name, message = "unknown", "", str(item)
        color = colors.get(str(level), colors["unknown"])
        verdicts_html.append(
            f"<li><span class=\"badge\" style=\"background:{color}\">{esc(str(level))}</span> "
            f"<b>{esc(str(name))}</b> {esc(str(message))}</li>"
        )
    country = trace.get("geo_country") or trace.get("country") or ""
    title = f"MirrorWAF — {report.get('mode') or 'прогон'}"
    body_rows = "\n".join(rows_html)
    body_verdicts = "\n".join(verdicts_html) or "<li>вердиктов нет</li>"
    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:16px;background:#f6f7f9;color:#1b1f24;line-height:1.4}}
h1{{font-size:1.25rem;margin:0 0 8px}} h2{{font-size:1.05rem;margin:20px 0 8px}}
.card{{background:#fff;border-radius:12px;padding:12px;margin:0 0 12px;box-shadow:0 1px 2px rgba(0,0,0,.08)}}
.kv{{display:grid;grid-template-columns:max-content 1fr;gap:4px 12px;font-size:.95rem}}
.kv dt{{color:#5f6368}} .kv dd{{margin:0;word-break:break-word}}
table{{width:100%;border-collapse:collapse;font-size:.9rem}}
th,td{{text-align:left;vertical-align:top;padding:6px 4px;border-bottom:1px solid #e5e7eb}}
.badge{{display:inline-block;color:#fff;border-radius:6px;padding:1px 6px;font-size:.78rem;margin-bottom:2px}}
.name{{font-weight:600}} ul{{padding-left:18px;margin:0}} li{{margin-bottom:4px}}
.cards{{display:flex;flex-wrap:wrap;gap:8px}} .chip{{background:#fff;border-radius:10px;padding:8px 12px;font-size:.9rem}}
</style>
</head>
<body>
<h1>{esc(title)}</h1>
<p style="color:#5f6368;font-size:.85rem">Сформировано {esc(str(report.get('generated_at') or ''))}</p>
<div class="cards">
<div class="chip">норма: <b>{int(summary.get('ok', 0))}</b></div>
<div class="chip">внимание: <b>{int(summary.get('warn', 0))}</b></div>
<div class="chip">критично: <b>{int(summary.get('alert', 0))}</b></div>
</div>
<h2>Выход</h2>
<div class="card"><dl class="kv">
<dt>Узел</dt><dd>{esc(str(node.get('remark') or ''))} ({esc(str(node.get('protocol') or ''))})</dd>
<dt>IP</dt><dd>{esc(str(trace.get('ip') or '?'))}</dd>
<dt>Страна</dt><dd>{esc(str(country or '?'))}</dd>
<dt>Город</dt><dd>{esc(str(trace.get('city') or '?'))}</dd>
<dt>Часовой пояс</dt><dd>{esc(str(trace.get('timezone') or '?'))}</dd>
<dt>Cloudflare</dt><dd>{esc(str(trace.get('colo') or '?'))}, TLS {esc(str(trace.get('tls') or '?'))}</dd>
<dt>Стенд</dt><dd>{esc(str(report.get('stand_url') or 'не поднят'))}</dd>
</dl></div>
<h2>Вердикты</h2>
<div class="card"><ul>{body_verdicts}</ul></div>
<h2>Рентген</h2>
<div class="card"><table>
<thead><tr><th>Проверка</th><th>Факт</th><th>Ожидалось</th></tr></thead>
<tbody>
{body_rows}
</tbody></table></div>
</body>
</html>
"""


def save_report_html(path: str | Path, report: dict[str, Any]) -> Path:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report_html(report), encoding="utf-8")
    return target


def export_report(
    args: argparse.Namespace,
    report: dict[str, Any],
    *,
    json_path: str | None = None,
    html_path: str | None = None,
) -> list[Path]:
    """Пишет отчёт в файлы из --export-json/--export-html и сообщает пути."""
    written: list[Path] = []
    json_target = json_path or getattr(args, "export_json", None)
    html_target = html_path or getattr(args, "export_html", None)
    try:
        if json_target:
            written.append(save_report_json(json_target, report))
        if html_target:
            written.append(save_report_html(html_target, report))
    except OSError as exc:
        console.print(f"[red]отчёт не сохранён: {exc}[/red]")
        return written
    for path in written:
        console.print(f"[green]отчёт сохранён:[/green] {path}")
    return written


def _tsv_cell(value: Any) -> str:
    return " ".join(str(value or "").split())


def report_table_text(report: dict[str, Any]) -> str:
    """Отчёт таблицей в тексте: колонки через табуляцию — вставить в чат или таблицу."""
    node = report.get("node") or {}
    trace = report.get("trace") or {}
    summary = report.get("summary") or {}
    lines = [translate_text(
        f"MirrorWAF · {report.get('mode') or '?'} · узел {_tsv_cell(node.get('remark')) or '?'}"
    )]
    exit_ip = trace.get("ip")
    if exit_ip:
        where = trace.get("geo_country") or trace.get("country") or ""
        colo = trace.get("colo")
        tail = ", ".join(str(part) for part in (where, colo) if part)
        lines.append(translate_text(
            f"выход: {exit_ip}" + (f" ({tail})" if tail else "")
        ))
    lines.append(translate_text("статус\tпроверка\tфакт\tожидание"))
    for row in report.get("rows") or []:
        status = str(row.get("status") or "unknown")
        lines.append(
            "\t".join(
                (
                    translate_text(REPORT_STATUS_NAMES.get(status, status)),
                    translate_text(_tsv_cell(row.get("name"))),
                    translate_text(_tsv_cell(row.get("fact"))),
                    translate_text(_tsv_cell(row.get("expected"))),
                )
            )
        )
    verdicts = trace.get("verdicts") or []
    if verdicts:
        lines.append(translate_text("вердикты:"))
        for item in verdicts:
            if isinstance(item, (list, tuple)) and len(item) >= 3:
                level, name, message = item[0], item[1], item[2]
            else:
                level, name, message = "info", "", str(item)
            prefix = f"[{str(level).upper()}]"
            message = translate_text(str(message))
            lines.append(f"{prefix} {name}: {message}" if name else f"{prefix} {message}")
    lines.append(translate_text(
        f"сводка: норма {summary.get('ok', 0)} · внимание {summary.get('warn', 0)} · "
        f"критично {summary.get('alert', 0)} · нет данных {summary.get('unknown', 0)}"
    ))
    return "\n".join(lines) + "\n"


def _clipboard_command() -> list[str] | None:
    """Внешняя утилита буфера обмена там, где она есть (macOS, Linux)."""
    if sys.platform == "darwin":
        return ["pbcopy"]
    if os.name == "nt":
        return None  # на Windows сначала пробуем tkinter: он кладёт текст в Unicode
    for tool, extra in (("wl-copy", []), ("xclip", ["-selection", "clipboard"]),
                        ("xsel", ["--clipboard", "--input"])):
        if shutil.which(tool):
            return [tool, *extra]
    return None


def _copy_with_tk(text: str) -> bool:
    """Запасной путь без внешних программ: буфер через tkinter (Unicode на Windows)."""
    try:
        import tkinter
    except Exception:  # noqa: BLE001 - tkinter нет в минимальной сборке Python
        return False
    try:
        root = tkinter.Tk()
        root.withdraw()
        try:
            root.clipboard_clear()
            root.clipboard_append(text)
            root.update()
        finally:
            root.destroy()
        return True
    except Exception:  # noqa: BLE001 - нет дисплея (сервер, CI) — просто не вышло
        return False


def copy_to_clipboard(text: str) -> str | None:
    """Кладёт текст в буфер обмена. Возвращает имя сработавшего способа или None."""
    if os.name == "nt" and _copy_with_tk(text):
        return "tkinter"
    cmd = _clipboard_command()
    if cmd:
        try:
            proc = subprocess.run(
                cmd,
                input=text.encode("utf-8", errors="replace"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                return cmd[0]
        except (OSError, subprocess.SubprocessError):
            pass
    if os.name != "nt" and _copy_with_tk(text):
        return "tkinter"
    return None


def copy_text_or_warn(text: str, what: str) -> bool:
    """Копирует текст и сообщает итог; False — буфер недоступен, текст не потерян."""
    used = copy_to_clipboard(text)
    if used:
        console.print(
            f"[green]скопировано в буфер обмена: {translate_text(what)}[/green] [dim]({used})[/dim]"
        )
        return True
    console.print("[yellow]буфер обмена недоступен — текст не скопирован[/yellow]")
    return False


def record_history(report: dict[str, Any]) -> Path | None:
    """Дописывает итог прогона в .runtime/history.jsonl, обрезая старые строки."""
    trace = report.get("trace") or {}
    node = report.get("node") or {}
    entry = {
        "ts": report.get("generated_at"),
        "mode": report.get("mode"),
        "node": node.get("remark"),
        "protocol": node.get("protocol"),
        "exit_ip": trace.get("ip"),
        "country": trace.get("geo_country") or trace.get("country"),
        "colo": trace.get("colo"),
        "summary": report.get("summary"),
    }
    try:
        HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        if HISTORY_FILE.is_file():
            lines = [line for line in HISTORY_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
        lines.append(json.dumps(entry, ensure_ascii=False))
        if len(lines) > HISTORY_LIMIT:
            lines = lines[-HISTORY_LIMIT:]
        HISTORY_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return HISTORY_FILE
    except OSError as exc:
        console.print(f"[yellow]история не записана: {exc}[/yellow]")
        return None


def load_history(limit: int = 20) -> list[dict[str, Any]]:
    if limit <= 0 or not HISTORY_FILE.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in HISTORY_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            entries.append(item)
    return entries[-limit:]


def history_delta(prev: dict[str, Any] | None, cur: dict[str, Any]) -> list[str]:
    """Что изменилось между соседними прогонами: пустой список — всё то же самое."""
    if not prev:
        return []
    changes: list[str] = []
    if (prev.get("exit_ip") or "") != (cur.get("exit_ip") or ""):
        changes.append(f"выход {prev.get('exit_ip') or '?'} -> {cur.get('exit_ip') or '?'}")
    if (prev.get("country") or "") != (cur.get("country") or ""):
        changes.append(f"страна {prev.get('country') or '?'} -> {cur.get('country') or '?'}")
    if (prev.get("colo") or "") != (cur.get("colo") or ""):
        changes.append(f"colo {prev.get('colo') or '?'} -> {cur.get('colo') or '?'}")
    if (prev.get("node") or "") != (cur.get("node") or ""):
        changes.append(f"узел {prev.get('node') or '?'} -> {cur.get('node') or '?'}")
    if (prev.get("mode") or "") != (cur.get("mode") or ""):
        changes.append(f"режим {prev.get('mode') or '?'} -> {cur.get('mode') or '?'}")
    old, new = prev.get("summary") or {}, cur.get("summary") or {}
    for key, label in (("ok", "норма"), ("warn", "внимание"), ("alert", "критично")):
        diff = int(new.get(key, 0) or 0) - int(old.get(key, 0) or 0)
        if diff:
            changes.append(f"{label} {'+' if diff > 0 else ''}{diff}")
    return changes


def history_overview(entries: list[dict[str, Any]]) -> str:
    """Итог по окну истории: где менялся выход и узел, как шли критические строки."""
    pairs = list(zip(entries, entries[1:]))
    exit_switches = sum(1 for a, b in pairs if (a.get("exit_ip") or "") != (b.get("exit_ip") or ""))
    node_switches = sum(1 for a, b in pairs if (a.get("node") or "") != (b.get("node") or ""))
    exits = sorted({str(e.get("exit_ip") or "?") for e in entries})
    first_alert = int((entries[0].get("summary") or {}).get("alert", 0) or 0)
    last_alert = int((entries[-1].get("summary") or {}).get("alert", 0) or 0)
    return (
        f"сравнение: выход {', '.join(exits)}; смен выхода {exit_switches}; "
        f"смен узла {node_switches}; критично {first_alert} -> {last_alert}"
    )


def history_table_text(entries: list[dict[str, Any]]) -> str:
    """Таблица истории в тексте: колонки через табуляцию, годно для чата и таблиц."""
    lines = [translate_text("когда\tрежим\tузел\tвыход\tнорма/внимание/критично\tизменения")]
    for index, item in enumerate(entries):
        summary = item.get("summary") or {}
        exit_line = str(item.get("exit_ip") or "?")
        if item.get("country"):
            exit_line += f" ({item['country']})"
        counts = f"{summary.get('ok', 0)}/{summary.get('warn', 0)}/{summary.get('alert', 0)}"
        changes = "; ".join(
            translate_text(change) for change in history_delta(entries[index - 1] if index else None, item)
        ) or "—"
        stamp = str(item.get("ts") or "").replace("T", " ")[:19]
        lines.append("\t".join((_tsv_cell(stamp), _tsv_cell(item.get("mode") or "?"),
                                _tsv_cell(item.get("node") or "?"), _tsv_cell(exit_line),
                                counts, _tsv_cell(changes))))
    lines.append(translate_text(history_overview(entries)))
    return "\n".join(lines) + "\n"


def render_history(limit: int = 20, copy: bool = False) -> int:
    entries = load_history(limit)
    if not entries:
        console.print("[dim]история пока пуста — прогонов ещё не было[/dim]")
        return EXIT_OK
    table = Table(title=f"история проверок (последние {len(entries)})", show_lines=False)
    table.add_column("когда", no_wrap=True)
    table.add_column("режим", no_wrap=True)
    table.add_column("узел")
    table.add_column("выход", no_wrap=True)
    table.add_column("норма/внимание/критично", no_wrap=True)
    for item in entries:
        summary = item.get("summary") or {}
        stamp = str(item.get("ts") or "").replace("T", " ")[:19]
        exit_line = str(item.get("exit_ip") or "?")
        country = item.get("country")
        if country:
            exit_line += f" ({country})"
        counts = f"{summary.get('ok', 0)}/{summary.get('warn', 0)}/{summary.get('alert', 0)}"
        table.add_row(stamp, str(item.get("mode") or "?"), str(item.get("node") or "?"), exit_line, counts)
    console.print(table)
    # Изменения печатаем строками, а не колонкой: на узком экране таблица
    # сжимается и шестой столбец пропадает вместе с самым важным.
    for index in range(1, len(entries)):
        changes = history_delta(entries[index - 1], entries[index])
        stamp = str(entries[index].get("ts") or "").replace("T", " ")[:19]
        if changes:
            body = "; ".join(translate_text(change) for change in changes)
            console.print(f"  [yellow]{stamp}[/yellow] — {body}")
    console.print(f"[dim]{history_overview(entries)}[/dim]")
    if copy:
        copy_text_or_warn(history_table_text(entries), "история проверок")
    return EXIT_OK


def dry_run_plan(args: argparse.Namespace, nodes: list[Node], mode: str | None = None) -> int:
    """Показывает, что произойдёт при запуске, и ничего не запускает."""
    scenario = mode or choose_mode(args)
    table = Table(title="сухой прогон — сеть и Xray не запускаются", show_lines=False)
    table.add_column("#", justify="right")
    table.add_column("узел")
    table.add_column("адрес", no_wrap=True)
    table.add_column("протокол", no_wrap=True)
    chosen = None
    if getattr(args, "node", None):
        indices = [i for i in range(1, len(nodes) + 1)]
        chosen = args.node if args.node in indices else None
    elif nodes:
        chosen = 1
    for index, node in enumerate(nodes, 1):
        marker = "→ " if index == chosen else ""
        table.add_row(str(index), f"{marker}{node.remark}", node.internet_address(), node.protocol)
    console.print(table)
    plan = Table.grid(padding=(0, 2))
    plan.add_column(style="bold cyan", no_wrap=True)
    plan.add_column()
    plan.add_row("сценарий", str(scenario))
    plan.add_row("SOCKS5", f"127.0.0.1:{args.port}")
    plan.add_row("системный прокси", f"да (HTTP {getattr(args, 'http_port', None) or 'SOCKS+1'})" if args.system_proxy else "нет")
    plan.add_row("стенд", "не поднимать" if args.no_stand else f"127.0.0.1:{args.stand_port}")
    plan.add_row("оценка узлов", "да" if (args.score or args.auto) else "нет")
    plan.add_row("отчёт JSON", str(getattr(args, "export_json", None) or "—"))
    plan.add_row("отчёт HTML", str(getattr(args, "export_html", None) or "—"))
    console.print(plan)
    if chosen is None:
        console.print("[yellow]номер узла вне таблицы — при запуске будет ошибка[/yellow]")
        return EXIT_USAGE
    return 0


DOCTOR_SCHEMA = "mirrorwaf.doctor.v1"


def collect_doctor_checks() -> list[dict[str, str]]:
    """Проверки самодиагностики: id (стабильный для скриптов), name, status, detail."""
    import importlib.util

    checks: list[dict[str, str]] = []

    def add(check_id: str, name: str, status: str, detail: str) -> None:
        checks.append({"id": check_id, "name": name, "status": status, "detail": detail})

    py_ok = sys.version_info >= (3, 11)
    add("python", "Python", "ok" if py_ok else "fail",
        f"{sys.version.split()[0]} ({sys.executable})")
    if os.name == "nt":
        add("os", "Windows", "ok", "Windows x64")
    elif nonwin_proxy.available():
        add("os", "ОС", "ok",
            f"не Windows: системный прокси экспериментально — {nonwin_proxy.describe()}")
    else:
        add("os", "ОС", "warn",
            "не Windows: системный прокси недоступен (нужен macOS networksetup или GNOME gsettings)")
    xray = find_xray(None)
    add("xray", "Xray", "ok" if xray else "warn",
        str(xray) if xray else "не найден: скачается сам или укажи --xray")
    camou_pkg = importlib.util.find_spec("camoufox") is not None
    camou_bin = any((p / "camoufox.exe").is_file() for p in (
        RUNTIME_DIR / "camoufox", ROOT / ".venv" / "Lib" / "site-packages" / "camoufox"))
    add("camoufox", "Camoufox", "ok" if camou_pkg and camou_bin else "warn",
        "пакет и бинарник на месте" if camou_pkg and camou_bin
        else ("пакет есть, бинарник не скачан (uv run python -m camoufox fetch)"
              if camou_pkg else "пакет не установлен: uv sync --extra browser"))
    keys = crypt_keys_file()
    if keys:
        keys_ok, keys_detail = verify_crypt_keys(keys)
        add("crypt_keys", "crypt_keys", "ok" if keys_ok else "fail", f"{keys} — {keys_detail}")
    else:
        add("crypt_keys", "crypt_keys", "warn", "нет ключей для v2raytun://crypt/ и happ://crypt3/")
    try:
        ensure_runtime()
        probe = RUNTIME_DIR / ".doctor.tmp"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        write_ok = True
        detail = str(RUNTIME_DIR)
    except OSError as exc:
        write_ok = False
        detail = f"{type(exc).__name__}: {exc}"
    add("runtime", "Запись в .runtime", "ok" if write_ok else "fail", detail)
    port = free_port(DEFAULT_PORT)
    add("socks_port", "Порт SOCKS5", "ok" if port is not None else "warn",
        f"{port} свободен" if port is not None else "нет свободного порта")
    add("stand", "Стенд", "ok",
        f"порт {DEFAULT_STAND_PORT}: {'свободен' if free_port(DEFAULT_STAND_PORT) is not None else 'занят'}")
    return checks


def doctor_report(
    checks: list[dict[str, str]], exit_code: int, warnings: list[str] | None = None
) -> dict[str, Any]:
    """Машиночитаемый итог --doctor: стабильная схема mirrorwaf.doctor.v1."""
    from mirrorwaf import __version__

    counts = {st: sum(1 for c in checks if c["status"] == st) for st in ("ok", "warn", "fail")}
    if _LANG != "ru":
        checks = [
            {
                **check,
                "name": translate_text(str(check.get("name", ""))),
                "detail": translate_text(str(check.get("detail", ""))),
            }
            for check in checks
        ]
    return {
        "schema": DOCTOR_SCHEMA,
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ok": exit_code == EXIT_OK,
        "exit_code": exit_code,
        "counts": counts,
        "checks": checks,
        "warnings": list(warnings or []),
    }


def emit_json(payload: Any) -> None:
    """Печатает JSON в stdout как UTF-8: так его читают CI и пайпы на любой консоли."""
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    stream = getattr(sys.stdout, "buffer", None)
    if stream is not None:
        try:
            stream.write((text + "\n").encode("utf-8"))
            stream.flush()
            return
        except (AttributeError, OSError):
            pass
    print(text)


def run_doctor(json_output: bool = False) -> int:
    """Самодиагностика окружения без сети и без запуска туннеля.

    Коды выхода: 0 — всё в порядке, 1 — есть FAIL, 3 — есть только
    предупреждения. С json_output=True в stdout идёт один JSON-объект, а всё,
    что по пути напечатали бы проверки, попадает в поле warnings.
    """
    captured = ""
    if json_output:
        with console.capture() as capture:
            checks = collect_doctor_checks()
        captured = capture.get()
    else:
        checks = collect_doctor_checks()
    has_fail = any(c["status"] == "fail" for c in checks)
    has_warn = any(c["status"] == "warn" for c in checks)
    code = EXIT_ERROR if has_fail else (EXIT_DOCTOR_WARN if has_warn else EXIT_OK)
    if json_output:
        warnings = [line.strip() for line in captured.splitlines() if line.strip()]
        emit_json(doctor_report(checks, code, warnings))
        return code
    styles = {"ok": "[green]OK[/green]", "warn": "[yellow]WARN[/yellow]", "fail": "[red]FAIL[/red]"}
    table = Table(title="Диагностика MirrorWAF", show_header=True, header_style="bold")
    table.add_column("проверка", no_wrap=True)
    table.add_column("статус", no_wrap=True)
    table.add_column("детали", overflow="fold")
    for check in checks:
        table.add_row(check["name"], styles[check["status"]], check["detail"])
    console.print(table)
    console.print(f"[dim]{EXIT_CODES_HELP}[/dim]")
    return code


def run_stand_child() -> int:
    """Отдельный процесс-стенд (запасной путь, когда поток не поднялся).

    В .exe server.py рядом нет, поэтому второй экземпляр MirrorWAF.exe запускает
    только стенд. Вывод идёт в .runtime/stand.log, а не в консоль пользователя.
    """
    try:
        import server as stand_server
        import uvicorn
    except Exception as exc:  # noqa: BLE001 - сообщение важнее трейса
        console.print(f"[red]стенд в сборке недоступен: {type(exc).__name__}: {exc}[/red]")
        return 1
    _silence_stand_logs()
    uvicorn.run(
        stand_server.app,
        host="127.0.0.1",
        port=stand_server.LAB_PORT,
        log_level="warning",
        log_config=None,
        access_log=False,
    )
    return 0


def ask_next_run() -> str | None:
    """Базовое окно после прогона: Enter — закрыть, 1–3 — новый сценарий.

    Возвращает имя сценария и ничего не печатает: шапку с меню уже показал
    вызывающий, здесь только один вопрос. Без tty вопрос не задаётся вовсе.
    """
    names = list(MODES)
    try:
        answer = Prompt.ask(f"[bold]Enter[/bold] — закрыть, [bold]1–{len(names)}[/bold] — новый прогон", default="")
    except (EOFError, KeyboardInterrupt):
        return None
    answer = answer.strip()
    if answer.isdigit() and 1 <= int(answer) <= len(names):
        return names[int(answer) - 1]
    return None


def read_subscription_file(path: str) -> list[str]:
    """Ссылки из --subs-file: по одной в строке, пустые строки и #-комментарии пропускаются."""
    source = Path(path).expanduser()
    try:
        text = source.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise RuntimeError(f"файл подписок недоступен: {exc}") from exc
    links = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not links:
        raise RuntimeError(f"в {source} нет ссылок подписки")
    return links


def run_subs_file(args: argparse.Namespace) -> int:
    """--subs-file: полный прогон по каждой ссылке по очереди, без меню и пауз.

    Прогоны идут в неинтерактивном режиме (--auto): выбор узла и починка — по
    тем же правилам, что и в пакетном запуске. Ссылки на экран не печатаются,
    только замаскированный домен. Ошибка одной ссылки не останавливает пакет.
    """
    try:
        links = read_subscription_file(args.subs_file)
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        return EXIT_USAGE
    if getattr(args, "link", None):
        console.print("[dim]--link игнорируется: ссылки берутся из --subs-file[/dim]")
    args.auto = True
    args.no_wait = True
    total = len(links)
    code = 0
    for index, link in enumerate(links, 1):
        console.print(
            f"\n[bold]подписка {index}/{total}[/bold] [dim]{_mask_subscription(link)}[/dim]"
        )
        args.link = link
        args.header = index == 1
        try:
            current = run(args)
        except KeyboardInterrupt:
            console.print("\n[yellow]прервано[/yellow]")
            return 130
        except Exception as exc:  # noqa: BLE001 - одна битая ссылка не рушит пакет
            console.print(f"[bold red]ошибка:[/bold red] {type(exc).__name__}: {exc}")
            current = 1
        code = current or code
    return code


SHELL_COMMANDS: tuple[tuple[str, str], ...] = (
    ("/help", "этот список и примеры"),
    ("/mode [имя]", "сценарий работы: mirror, browser, isolated, system"),
    ("/lang [ru|en]", "язык интерфейса"),
    ("/doctor", "самодиагностика окружения"),
    ("/history [N]", "последние N прогонов (по умолчанию 20)"),
    ("/stop", "остановить фоновый Xray и вернуть прокси"),
    ("/clear", "очистить экран"),
    ("/quit", "выход (или Ctrl+D)"),
)

LINK_PREFIXES = (
    "vless://", "vmess://", "trojan://", "ss://", "ssr://", "socks5://", "socks5h://",
    "socks://", "http://", "https://", "v2raytun://", "happ://",
)


def is_link_like(text: str) -> bool:
    """Похоже ли введённое на ссылку подписки или конфигурации."""
    raw = text.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return False
    return raw.lower().startswith(LINK_PREFIXES)


def classify_shell_input(line: str) -> tuple[str, str, str]:
    """Разбирает строку сессии: («empty»|«command»|«link»|«text», имя, аргумент)."""
    raw = line.strip()
    if not raw:
        return ("empty", "", "")
    if raw.startswith("/"):
        name, _, arg = raw[1:].partition(" ")
        return ("command", name.strip().lower(), arg.strip())
    if is_link_like(raw):
        return ("link", raw, "")
    return ("text", raw, "")


def render_shell_header(mode: str) -> None:
    """Компактная шапка сессии в духе Codex CLI: марка, сценарий, язык."""
    from mirrorwaf import __version__

    console.print()
    console.print(
        f"[bold]›_ MirrorWAF {__version__}[/bold]  [dim]·[/dim]  {mode}  "
        f"[dim]·[/dim]  {LANG_NAMES.get(lang(), lang())}"
    )
    console.print("[dim]вставь ссылку подписки или набери /help — команды и примеры[/dim]")
    console.print()


def render_shell_help(mode: str) -> None:
    table = Table(title="команды", show_header=True, header_style="bold")
    table.add_column("команда", style="cyan", no_wrap=True)
    table.add_column("что делает")
    for command, about in SHELL_COMMANDS:
        table.add_row(command, about)
    console.print(table)
    console.print(f"[dim]сейчас: сценарий {mode} · язык {lang()}[/dim]")
    console.print("[dim]ссылку можно вставить прямо в строку «›» и нажать Enter[/dim]")
    console.print("[dim]Tab дополняет команду, ↑/↓ — история ввода, Ctrl+D или /quit — выход[/dim]")


def _read_line_msvcrt(prompt: str, history: list[str]) -> str:
    """Ввод строки на Windows: стрелки истории, Tab-дополнение, Backspace."""
    import msvcrt

    buffer = ""
    cursor = 0
    position = len(history)
    drawn = len(prompt)

    def redraw() -> None:
        nonlocal drawn
        line = prompt + buffer
        tail = " " * max(0, drawn - len(line))
        sys.stdout.write("\r" + line + tail + "\r" + prompt + buffer[:cursor])
        sys.stdout.flush()
        drawn = len(line)

    sys.stdout.write(prompt)
    sys.stdout.flush()
    while True:
        key = msvcrt.getwch()
        if key in ("\r", "\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
            return buffer
        if key == "\x03":
            raise KeyboardInterrupt
        if key == "\x04":
            if not buffer:
                raise EOFError
            continue
        if key in ("\x00", "\xe0"):
            code = msvcrt.getwch()
            if code == "H" and position > 0:
                position -= 1
                buffer, cursor = history[position], len(history[position])
                redraw()
            elif code == "P" and position < len(history):
                position += 1
                buffer = "" if position == len(history) else history[position]
                cursor = len(buffer)
                redraw()
            elif code == "K" and cursor > 0:
                cursor -= 1
                redraw()
            elif code == "M" and cursor < len(buffer):
                cursor += 1
                redraw()
            elif code == "S" and cursor < len(buffer):
                buffer = buffer[:cursor] + buffer[cursor + 1:]
                redraw()
            continue
        if key == "\t":
            matches = [name for name, _ in SHELL_COMMANDS if name.startswith(buffer)]
            if len(matches) == 1:
                buffer = matches[0] + " "
                cursor = len(buffer)
                redraw()
            elif matches:
                sys.stdout.write("\r\n" + "  ".join(matches) + "\r\n")
                sys.stdout.flush()
                drawn = 0
                redraw()
            continue
        if key == "\b":
            if cursor > 0:
                buffer = buffer[:cursor - 1] + buffer[cursor:]
                cursor -= 1
                redraw()
            continue
        if ord(key) < 32:
            continue
        buffer = buffer[:cursor] + key + buffer[cursor:]
        cursor += 1
        redraw()


def _read_shell_line(prompt: str, history: list[str]) -> str:
    if os.name == "nt" and sys.stdin.isatty() and sys.stdout.isatty():
        return _read_line_msvcrt(prompt, history)
    return input(prompt)


def interactive_shell(
    *,
    initial_argv: list[str] | None = None,
    reader: Callable[[str], str] | None = None,
) -> int:
    """Сессия в стиле Codex CLI: приглашение «›», вставь ссылку или команду /."""
    base_argv = list(initial_argv or [])
    state = load_state()
    saved_mode = state.get("mode")
    mode = saved_mode if saved_mode in MODES else "mirror"
    history: list[str] = []
    ask = reader or (lambda prompt: _read_shell_line(prompt, history))
    render_shell_header(mode)

    def persist_mode(value: str) -> None:
        current = load_state()
        current["mode"] = value
        save_state(current)

    while True:
        try:
            line = ask("› ")
        except EOFError:
            console.print("[dim]выход[/dim]")
            return EXIT_OK
        except KeyboardInterrupt:
            console.print("")
            console.print("[dim]Ctrl+D или /quit — выход[/dim]")
            continue
        text = line.strip()
        if text and (not history or history[-1] != text):
            history.append(text)
        kind, name, arg = classify_shell_input(line)
        if kind == "empty":
            continue
        if kind == "text":
            console.print(
                "[yellow]это не похоже на ссылку — вставь vless://, trojan://, vmess://, ss:// "
                "или https://, либо набери /help[/yellow]"
            )
            continue
        if kind == "link":
            run_args = parse_cli(base_argv)
            apply_language(run_args)
            run_args.link = name
            run_args.mode = mode
            run_args.header = False
            run_args.no_wait = True
            try:
                run(run_args)
            except KeyboardInterrupt:
                console.print("\n[yellow]прервано[/yellow]")
            except Exception as exc:  # noqa: BLE001 - ошибка одного прогона не рушит сессию
                console.print(f"[bold red]ошибка:[/bold red] {type(exc).__name__}: {exc}")
            console.print()
            continue
        if name in ("help", "?"):
            render_shell_help(mode)
        elif name in ("quit", "exit", "q"):
            console.print("[dim]выход[/dim]")
            return EXIT_OK
        elif name == "clear":
            console.clear()
            render_shell_header(mode)
        elif name == "mode":
            if arg:
                wanted = arg.strip().lower()
                if wanted not in MODES:
                    console.print(
                        f"[yellow]сценарий не найден: {wanted} — доступны: "
                        f"{', '.join(MODES)}[/yellow]"
                    )
                    continue
                mode = wanted
            else:
                picked = choose_mode(parse_cli([]))
                if picked in MODES:
                    mode = picked
            persist_mode(mode)
            console.print(f"[green]сценарий: {mode}[/green]")
        elif name == "lang":
            if arg:
                wanted = arg.strip().lower()
                if wanted not in UI_LANGS:
                    console.print(f"[yellow]неизвестный язык: {wanted} — доступны: ru, en[/yellow]")
                    continue
                set_lang(wanted)
                current = load_state()
                current["lang"] = wanted
                save_state(current)
                console.print(f"[green]язык: {LANG_NAMES[wanted]}[/green]")
                render_shell_header(mode)
            else:
                lang_menu()
        elif name == "doctor":
            run_doctor()
        elif name == "history":
            limit = int(arg) if arg.isdigit() else 20
            render_history(max(1, limit))
        elif name == "stop":
            stop_args = parse_cli(base_argv)
            apply_language(stop_args)
            stop_args.stop = True
            stop_args.header = False
            try:
                run(stop_args)
            except Exception as exc:  # noqa: BLE001
                console.print(f"[bold red]ошибка:[/bold red] {type(exc).__name__}: {exc}")
        else:
            console.print(f"[yellow]неизвестная команда /{name} — набери /help[/yellow]")


def parse_cli(argv: list[str]) -> argparse.Namespace:
    """Разбор аргументов с учётом --config: файл задаёт значения по умолчанию для флагов."""
    parser = build_parser()
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config")
    pre.add_argument("--scenario")
    known, _ = pre.parse_known_args(argv)
    if known.scenario and not known.config:
        console.print("[red]конфиг: --scenario используется только вместе с --config[/red]")
        raise SystemExit(EXIT_USAGE)
    if known.config:
        try:
            cfg = resolve_scenario_config(known.config, known.scenario)
        except (RuntimeError, ValueError, OSError) as exc:
            console.print(f"[red]конфиг: {exc}[/red]")
            raise SystemExit(EXIT_USAGE) from exc
        parser.set_defaults(**cfg)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if os.environ.get("LAB_STAND_ONLY") == "1":
        return run_stand_child()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parse_cli(raw_argv)
    apply_language(args)
    if not raw_argv and sys.stdin.isatty() and sys.stdout.isatty():
        return interactive_shell(initial_argv=raw_argv)
    if getattr(args, "history", None) is not None:
        return render_history(int(args.history), copy=bool(getattr(args, "copy", False)))
    if getattr(args, "doctor", False):
        return run_doctor(json_output=bool(getattr(args, "json", False)))
    if getattr(args, "json", False):
        console.print("[red]--json работает только вместе с --doctor[/red]")
        return EXIT_USAGE
    if getattr(args, "subs_file", None):
        code = run_subs_file(args)
        pause_before_close(code)
        return code
    code = 0
    while True:
        try:
            code = run(args)
        except KeyboardInterrupt:
            console.print("\n[yellow]прервано[/yellow]")
            code = EXIT_INTERRUPTED
        except Exception as exc:
            console.print(f"[bold red]ошибка:[/bold red] {type(exc).__name__}: {exc}")
            code = EXIT_ERROR
        # После нормального прогона в живом окне вместо пустой консоли снова
        # показываем базовое окно: Xray уже остановлен, прокси возвращён, но
        # перезапускать .exe ради нового сценария не нужно.
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
        if code != 0 or not interactive or args.auto or args.stop or args.no_wait:
            break
        console.print("[dim]прогон завершён — Xray остановлен, настройки Windows на месте[/dim]")
        render_header()
        mode = ask_next_run()
        if mode is None:
            break
        again: list[str] = []
        if getattr(args, "config", None):
            again += ["--config", str(args.config)]
        if getattr(args, "scenario", None):
            again += ["--scenario", str(args.scenario)]
        args = parse_cli(again)
        apply_language(args)
        apply_mode(args, mode)
        args.header = False
    pause_before_close(code)
    return code


def pause_before_close(code: int) -> None:
    """Окно, открытое двойным кликом, не должно закрыться вместе с ошибкой.

    В консоли Windows stdin есть всегда, поэтому ждём Enter только при ошибке
    и только если за программой действительно стоит окно (tty). При
    перенаправленном выводе (CI, пайп) паузы нет — скрипт не зависает.
    """
    if code == 0 or os.name != "nt" or not sys.stdout.isatty():
        return
    try:
        input("\nНажми Enter, чтобы закрыть окно… ")
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    raise SystemExit(main())
