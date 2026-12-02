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
import urllib.parse
import zoneinfo
import urllib.request
import warnings
import zipfile
import zlib
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
XRAY_CONFIG = RUNTIME_DIR / "xray-config.json"
XRAY_LOG = RUNTIME_DIR / "xray.log"
CRYPT_KEYS = ROOT / "crypt_keys.json"
BUNDLED_CRYPT_KEYS = BUNDLE_DIR / "crypt_keys.json"

DEFAULT_PORT = 10808
DEFAULT_STAND_PORT = 8000
XRAY_RELEASE = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip"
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
     "[yellow]crypt_keys.json is missing[/yellow] — nothing to decrypt the subscription with"),
    ("[red]не удалось получить подписку: %s[/red]", "[red]could not fetch the subscription: %s[/red]"),
    ("[red]подписка пуста[/red]", "[red]the subscription is empty[/red]"),
    ("[red]в подписке нет ни одного рабочего узла[/red]",
     "[red]the subscription has no working node[/red]"),
    ("неизвестная ошибка", "unknown error"),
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


def save_state(state: dict[str, Any]) -> None:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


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
        return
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
        Path(r"D:\v2rayN-windows-64\bin\xray\xray.exe"),
    ]
    for path in candidates:
        if path.is_file():
            return path.resolve()
    return None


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
            shutil.copyfileobj(response, fh)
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
    console.print("[yellow]ядро Xray не найдено — скачиваю релиз с GitHub[/yellow]")
    return download_xray()


# --------------------------------------------------------------------------
# узлы и парсинг ссылок
# --------------------------------------------------------------------------

@dataclass
class Node:
    remark: str
    address: str
    port: int
    uuid: str
    protocol: str = "vless"
    flow: str = ""
    security: str = ""
    sni: str = ""
    fingerprint: str = ""
    public_key: str = ""
    short_id: str = ""
    network: str = "tcp"
    latency_ms: int | None = None

    def internet_address(self) -> str:
        return f"{self.address}:{self.port}"


def b64_any(text: str) -> bytes:
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned)


def parse_vless(uri: str) -> Node | None:
    if not uri.lower().startswith("vless://"):
        return None
    parsed = urllib.parse.urlsplit(uri)
    query = urllib.parse.parse_qs(parsed.query)
    host = parsed.hostname or ""
    remark = urllib.parse.unquote(parsed.fragment) or host
    get = lambda key: (query.get(key) or [""])[0]
    return Node(
        remark=remark,
        address=host,
        port=parsed.port or 443,
        uuid=parsed.username or "",
        flow=get("flow"),
        security=get("security") or "none",
        sni=get("sni") or get("peer") or host,
        fingerprint=get("fp"),
        public_key=get("pbk"),
        short_id=get("sid"),
        network=get("type") or "tcp",
    )


def node_from_outbound(item: dict[str, Any]) -> Node | None:
    """Узел из конфига Xray (protocol) или sing-box (type)."""
    kind = (item.get("protocol") or item.get("type") or "").lower()
    if kind != "vless":
        return None

    if "settings" in item:  # формат Xray
        vnext = (item["settings"].get("vnext") or [{}])[0]
        user = (vnext.get("users") or [{}])[0]
        stream = item.get("streamSettings") or {}
        reality = stream.get("realitySettings") or {}
        tls = stream.get("tlsSettings") or {}
        return Node(
            remark="",
            address=vnext.get("address", ""),
            port=int(vnext.get("port") or 443),
            uuid=user.get("id", ""),
            flow=user.get("flow") or "",
            security=stream.get("security") or "none",
            sni=reality.get("serverName") or tls.get("serverName") or "",
            fingerprint=reality.get("fingerprint") or (tls.get("settings") or {}).get("fingerprint", ""),
            public_key=reality.get("publicKey", ""),
            short_id=reality.get("shortId", "") or "",
            network=stream.get("network") or "tcp",
        )

    tls = item.get("tls") or {}
    reality = tls.get("reality") or {}
    utls = tls.get("utls") or {}
    return Node(  # формат sing-box
        remark="",
        address=item.get("server", ""),
        port=int(item.get("server_port") or 443),
        uuid=item.get("uuid", ""),
        flow=item.get("flow") or "",
        security="reality" if reality.get("enabled") else ("tls" if tls.get("enabled") else "none"),
        sni=tls.get("server_name") or "",
        fingerprint=utls.get("fingerprint", ""),
        public_key=reality.get("public_key", ""),
        short_id=reality.get("short_id", "") or "",
        network=(item.get("transport") or {}).get("type") or "tcp",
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
                node.remark = remark or node.address
                result.append(node)
    return result


def parse_links_text(text: str) -> list[Node]:
    nodes: list[Node] = []
    for line in text.splitlines():
        line = line.strip()
        node = parse_vless(line)
        if node:
            nodes.append(node)
    return nodes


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


def crypt_keys_file() -> Path | None:
    """Ключи ищутся рядом с .exe, затем в бандле: сборка кладёт их внутрь."""
    for candidate in (CRYPT_KEYS, BUNDLED_CRYPT_KEYS):
        if candidate.is_file():
            return candidate
    return None


def decrypt_crypt_link(link: str) -> str:
    keys_path = crypt_keys_file()
    if keys_path is not None:
        keys = json.loads(keys_path.read_text(encoding="utf-8"))
    else:
        raise RuntimeError("нет crypt_keys.json рядом с orchestrator.py")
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
    """Любая ссылка -> список узлов."""
    raw = raw.strip().strip('"')
    if raw.lower().startswith(("v2raytun://", "happ://")):
        raw = decrypt_crypt_link(raw)

    if raw.lower().startswith("vless://"):
        node = parse_vless(raw)
        if node:
            return clean_nodes([node])

    if raw.lower().startswith(("http://", "https://")):
        hwid = device_hwid()
        with console.status(f"запрашиваю подписку (HWID {hwid[:8]}…)"):
            for attempt in range(2):
                body = fetch_subscription(raw, hwid)
                nodes = parse_subscription_body(body)
                if nodes:
                    break
                time.sleep(1.5 * (attempt + 1))
        if not nodes:
            raise RuntimeError(
                "в ответе нет узлов. Если это HWID-панель — проверь, что устройство "
                "зарегистрировано, и что ссылка не заблокирована по лимиту устройств"
            )
        nodes = clean_nodes(nodes)
        if not nodes:
            raise RuntimeError(
                "в подписке остались только служебные строки-заглушки без серверов — "
                "похоже, устройство не выдало конфигурацию или подписка пуста"
            )
        return nodes

    raise RuntimeError(
        "неизвестный формат ссылки: ожидался vless://, https://, v2raytun://crypt/ или happ://crypt3/"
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
    """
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

def socks_get(host: str, path: str, port: int = DEFAULT_PORT, timeout: float = 20.0) -> str:
    """Минимальный SOCKS5 + TLS клиент без внешних зависимостей (fallback)."""
    sock = socket.create_connection(("127.0.0.1", port), timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5: метод авторизации отклонён")
        target = host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + struct.pack(">H", 443))
        reply = sock.recv(4)
        if reply[1] != 0:
            raise RuntimeError(f"SOCKS5: код ошибки {reply[1]}")
        atyp = reply[3]
        sock.recv(4 if atyp == 1 else (sock.recv(1)[0] if atyp == 3 else 16))
        sock.recv(2)
        tls = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        tls.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: MirrorWAF/1.0\r\n"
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


def proxy_client(port: int = DEFAULT_PORT, timeout: float = 25.0):
    if httpx is None:
        return None
    try:
        return httpx.Client(proxy=f"socks5://127.0.0.1:{port}", timeout=timeout, follow_redirects=True)
    except Exception:
        return None


def http_get(url: str, port: int = DEFAULT_PORT, timeout: float = 25.0) -> tuple[int, str]:
    """GET через SOCKS-прокси; при отсутствии httpx[socks] — ручной SOCKS5.

    Таймаут параметром: при оценке десятков узлов один мёртвый не должен
    занимать воркер на 45 секунд (httpx + fallback).
    """
    client = proxy_client(port, timeout)
    if client is not None:
        try:
            with client:
                response = client.get(url, headers={"User-Agent": "MirrorWAF/1.0"})
                return response.status_code, response.text
        except Exception:
            pass
    parsed = urllib.parse.urlsplit(url)
    raw = socks_get(
        parsed.hostname or "",
        parsed.path or "/" + (f"?{parsed.query}" if parsed.query else ""),
        port,
        timeout,
    )
    head, _, body = raw.partition("\r\n\r\n")
    match = re.match(r"HTTP/\d\.\d (\d{3})", head)
    return (int(match.group(1)) if match else 0), body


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
    blocked: bool = False
    verdicts: list[tuple[str, str, str]] = field(default_factory=list)

    def add(self, level: str, name: str, message: str) -> None:
        self.verdicts.append((level, name, message))


def cloudflare_trace(port: int = DEFAULT_PORT, timeout: float = 25.0) -> Trace:
    trace = Trace()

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

    if trace.http_status in (403, 429, 1020):
        trace.blocked = True
        trace.add("alert", "cloudflare", f"узел заблокирован Cloudflare (HTTP {trace.http_status})")
    elif trace.http_status == 200:
        trace.add("ok", "cloudflare", f"HTTP 200, colo={trace.colo or '?'}")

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
    port: int = DEFAULT_PORT, url: str | None = None, timeout: float = 15.0
) -> dict[str, Any]:
    """Настоящий тест WAF: пускает ли узел защищённый сайт, а не только trace.

    ``cdn-cgi/trace`` отдаёт 200 почти всегда, поэтому «чистый» узел, который
    режет нормальные сайты, проходил проверку. Цель по умолчанию — сайт под
    Cloudflare, который пускает обычный GET: тогда 403/429/503 или
    ``cf-mitigated`` означают блокировку именно по репутации выхода, а сетевой
    сбой — «нет данных», а не ложный «зелёный».
    """
    target = url or PROTECTED_PROBE_URL
    client = proxy_client(port, timeout=timeout)
    if client is None:
        return {"url": target, "blocked": False, "status_code": 0, "error": "httpx недоступен"}
    try:
        with client:
            response = client.get(target, follow_redirects=True)
    except Exception as exc:  # noqa: BLE001 - любой сетевой сбой это «нет данных»
        return {"url": target, "blocked": False, "status_code": 0,
                "error": f"{type(exc).__name__}: {exc}"[:160]}
    body = (response.text or "")[:6000].lower()
    mitigated = bool(response.headers.get("cf-mitigated"))
    challenge = "cf-chl" in body or "just a moment" in body or "attention required" in body
    blocked = mitigated or challenge or response.status_code in (403, 429, 503)
    return {
        "url": target,
        "status_code": response.status_code,
        "blocked": blocked,
        "mitigated": mitigated,
        "error": "",
    }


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
        PROBES_CACHE_FILE.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def cache_get(key: str, ttl: float) -> Any:
    item = _cache_read().get(key)
    if not isinstance(item, dict):
        return None
    try:
        age = time.time() - float(item.get("at") or 0)
    except (TypeError, ValueError):
        return None
    return item.get("value") if age <= ttl else None


def cache_set(key: str, value: Any) -> None:
    cache = _cache_read()
    cache[key] = {"at": time.time(), "value": value}
    _cache_write(cache)


def get_json(
    url: str, port: int | None = None, timeout: float = 12.0
) -> Any:
    """JSON по HTTP, при необходимости — через SOCKS-прокси стенда."""
    if httpx is None:
        return None
    try:
        if port:
            client = proxy_client(port, timeout=timeout)
            if client is None:
                return None
            with client:
                return client.get(url, headers={"User-Agent": PROBE_UA}, follow_redirects=True).json()
        with httpx.Client(timeout=timeout, follow_redirects=True,
                          headers={"User-Agent": PROBE_UA}) as client:
            return client.get(url).json()
    except Exception:  # noqa: BLE001 - любая сетевая ошибка = «нет данных»
        return None


def probe_dns_leak(port: int = DEFAULT_PORT, exit_ip: str = "") -> dict[str, Any]:
    """Какой резолвер видят авторитетные серверы, когда запрос идёт через узел.

    `edns.ip-api.com` отвечает 302 на уникальный поддомен, и этот поддомен
    должен резолвиться уже на стороне выхода. Если в ответе локальный
    провайдер — DNS утекает мимо туннеля, сколько бы prefs ни были выставлены.
    """
    key = f"dns:{exit_ip}:{port}"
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
    if httpx is None or not ip:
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
    """Репутация выхода: ip-api + proxycheck.io + Fraud Score, итог в ``risk``.

    ``port`` — SOCKS-порт узла: когда прямое соединение со стендом закрыто,
    те же источники опрашиваются через сам выход, и «нет данных» больше не
    притворяется чистым адресом. ``fresh`` — обойти часовой кэш: тщательной
    проверке нужен текущий ответ источников, а не вчерашний вердикт.
    """
    if not ip:
        return {}
    # Версия в ключе: записи прежнего алгоритма (fraud 0/100 как «чисто») не должны
    # переживать смену правил — иначе час после правки таблица показывает старую ложь.
    key = f"rep:v4:{ip}"
    if not fresh:
        cached = cache_get(key, REPUTATION_TTL)
        if isinstance(cached, dict) and isinstance(cached.get("risk"), int):
            return cached
    result: dict[str, Any] = {
        "ip": ip, "asn": "", "isp": "", "hosting": False, "proxy": False,
        "mobile": None, "fraud": None, "risk": None, "clean": False,
        "abuser": False, "flags": [], "sources": [],
        #: Установлен ли тип узла: ip-api прямо сказал hosting/нет, либо имя
        #: провайдера выдало датацентр, либо proxycheck назвал тип датацентром.
        #: Молчание источников — «неизвестно», а не «чисто».
        "flags_known": False,
    }
    api = get_json(
        f"http://ip-api.com/json/{ip}?fields=status,as,asname,isp,org,reverse,proxy,hosting,mobile",
        port,
        timeout,
    )
    if isinstance(api, dict) and api.get("status") == "success":
        result.update(
            asn=str(api.get("as") or ""),
            isp=str(api.get("isp") or api.get("org") or ""),
            hosting=bool(api.get("hosting")),
            proxy=bool(api.get("proxy")),
            mobile=api.get("mobile"),
        )
        result["sources"].append("ip-api")
        result["flags_known"] = True
    if not result["asn"]:
        who = get_json(f"https://ipwho.is/{ip}", port, timeout)
        if isinstance(who, dict) and who.get("success", True):
            conn = who.get("connection") or {}
            if conn.get("asn"):
                result["asn"] = f"AS{conn.get('asn')} {conn.get('org') or ''}".strip()
            result["isp"] = str(conn.get("isp") or result["isp"])
            result["sources"].append("ipwho.is")
        if not result["asn"]:
            # Два независимых резолвера подряд молчат редко, но тогда имя
            # провайдера берём ещё из одного: по нему ниже видно датацентр.
            info = get_json(f"https://ipinfo.io/{ip}/json", port, timeout)
            if isinstance(info, dict) and info.get("org"):
                tag, _, name = str(info["org"]).partition(" ")
                result["asn"] = f"{tag} {name}".strip()
                result["isp"] = name
                result["sources"].append("ipinfo.io")
    # Эвристика по имени провайдера: ip-api часто недоступен, а ipwho.is про
    # датацентр молчит, и тогда серверный выход проходит за жилой.
    haystack = f"{result['asn']} {result['isp']}".lower()
    if any(hint in haystack for hint in REPUTATION_HOSTING_NAME_HINTS):
        result["hosting"] = True
        result["flags_known"] = True
    proxycheck = probe_proxycheck(ip, timeout, port)
    if proxycheck:
        result["sources"].append("proxycheck.io")
        kind = proxycheck["type"].strip().lower()
        if kind:
            # Тип от proxycheck сам по себе «чистоту» не подтверждает: «Business»
            # ничего про датацентр не доказывает, а «hosting/vpn» ставит флаг.
            pass
        if kind in REPUTATION_HOSTING_TYPES:
            result["hosting"] = True
            result["flags_known"] = True
        if proxycheck["proxy"] or kind == "vpn":
            result["proxy"] = True
        if kind == "compromised server":
            result["abuser"] = True
    fraud = probe_fraud_score(ip, timeout, port)
    if fraud is not None:
        result["fraud"] = fraud
        result["sources"].append("scamalytics")
    result["flags"] = [
        name
        for name, flagged in (
            ("хостинг/датацентр", result["hosting"]),
            ("прокси/VPN", result["proxy"]),
            ("абуз", result["abuser"]),
        )
        if flagged
    ]
    result["risk"] = reputation_risk(result)
    if not result["flags_known"]:
        # Ни один источник не смог сказать про хостинг/прокси: адрес не проверен
        # по типу узла, и такой выход не должен выглядеть как проверенно чистый.
        result["risk"] = min(result["risk"] + REPUTATION_UNKNOWN_PENALTY, 100)
    # «Чисто» ставим только когда его подтвердили два источника, тип узла известен
    # и ни один флаг не поднят: молчание источников — «нет данных», а не чистота.
    result["clean"] = (
        result["risk"] == 0
        and result["flags_known"]
        and not result["hosting"]
        and not result["proxy"]
        and not result["abuser"]
        and fraud is not None
        and len(result["sources"]) >= 2
    )
    if result["sources"]:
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
    node: Node, port: int = DEFAULT_PORT, http_port: int | None = None
) -> dict[str, Any]:
    stream: dict[str, Any] = {"network": "raw" if node.network in ("tcp", "") else node.network}
    if node.security:
        stream["security"] = node.security
    if node.security == "reality":
        stream["realitySettings"] = {
            "serverName": node.sni,
            "fingerprint": node.fingerprint or "chrome",
            "publicKey": node.public_key,
            "shortId": node.short_id,
        }
    elif node.security in ("tls", "xtls"):
        stream["tlsSettings"] = {"serverName": node.sni, "fingerprint": node.fingerprint or "chrome"}
    if node.network not in ("tcp", "", "raw"):
        stream["network"] = node.network

    inbounds: list[dict[str, Any]] = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": port,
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
                "port": http_port,
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        )

    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": node.address,
                            "port": node.port,
                            "users": [{"id": node.uuid, "encryption": "none", "flow": node.flow}],
                        }
                    ]
                },
                "streamSettings": stream,
            },
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                           "::1/128", "fc00::/7"],
                    "outboundTag": "direct",
                },
                {
                    # Киль-свитч на уровне ядра: IPv6, который не ушёл в туннель,
                    # раньше утекал напрямую с реальным адресом.
                    "type": "field",
                    "ip": ["::/0"],
                    "outboundTag": "block",
                },
            ],
        },
    }


def port_busy(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.5):
            return True
    except OSError:
        return False


def stop_background_xray(port: int = DEFAULT_PORT) -> bool:
    """Останавливает процесс, слушающий SOCKS-порт.

    Сначала — собственный хэндл (работает всегда), затем taskkill по PID
    (пригодится для ядра, оставленного прошлым запуском `--keep`).
    """
    process = _CURRENT_XRAY
    if process is not None and process.poll() is None:
        pid = process.pid
        process.terminate()
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
        unregister_process(pid)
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
    exe: Path, node: Node, port: int = DEFAULT_PORT, http_port: int | None = None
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
    config = build_xray_config(node, port, http_port)
    XRAY_CONFIG.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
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
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers = [handler]
        logger.propagate = False
        logger.setLevel(logging.INFO)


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

COUNTRY_LANG = {
    "NL": "nl-NL", "DE": "de-DE", "AT": "de-AT", "ES": "es-ES", "FR": "fr-FR",
    "GB": "en-GB", "US": "en-US", "RU": "ru-RU", "EE": "et-EE", "FI": "fi-FI",
    "PL": "pl-PL", "SE": "sv-SE", "LV": "lv-LV", "LT": "lt-LT", "TR": "tr-TR",
    "CH": "de-CH", "IT": "it-IT", "CZ": "cs-CZ", "SK": "sk-SK", "BY": "be-BY",
    "KZ": "kk-KZ", "UA": "uk-UA", "CA": "en-CA", "JP": "ja-JP", "SG": "en-SG",
    "HK": "zh-HK", "AE": "ar-AE", "GE": "ka-GE", "AM": "hy-AM", "MD": "ro-MD",
    "RO": "ro-RO", "BG": "bg-BG", "HU": "hu-HU", "DK": "da-DK", "NO": "nb-NO",
}


def reference_language(trace: "Trace") -> str:
    code = (trace.geo_country or trace.country or "").upper()
    return COUNTRY_LANG.get(code, "en-US")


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
) -> dict[str, Any]:
    """Параметры Camoufox — только те ключи, что есть в launch_options().

    Проверено на camoufox 0.5.9:
    * ``proxy`` принимает ровно ``{"server": "socks5://host:port"}``;
    * ``screen`` — связанный ``camoufox.fingerprints.Screen``, а не словарь
      width/height (словарь падает на ``.as_conditions``);
    * ``window`` задаёт внешний размер окна (outerWidth/outerHeight);
    * ``config={"timezone": ...}`` кладёт таймзону в CAMOU_CONFIG — ключа
      ``timezone`` в ``launch()`` нет, он уходит в Playwright и падает TypeError.

    ``exit_ip`` важнее, чем кажется: при ``geoip=True`` Camoufox сам ищет
    внешний адрес через прокси и ходит за ним на ``ipecho.net``
    (``camoufox/ip.py:142``). Через узел этот хост не отвечает, поиск падает
    молча, геолокация не подставляется — и браузер отдаёт таймзону хозяйской
    машины (в прогоне 29.11 так и вышло: Europe/Moscow при выходе в NL).
    Поэтому адрес выхода, уже известный стенду, передаём готовым: тогда
    ``get_geolocation`` читает локальную базу MaxMind без единого запроса.

    ``navigator.language`` ставим в ``config`` явно: с постоянным профилем
    ``intl.locale.requested`` из прошлого запуска переживает перезапуск, и
    браузер рапортовал ``nl`` вместо ``nl-NL`` — регион терялся, строка рдела.

    ``viewport`` намеренно не передаётся: при подменённом window Playwright
    использует no_viewport, иначе Juggler зависает (camoufox#666). Внутренний
    размер окна следует за ``window=(1920, 1080)``.
    """
    from camoufox.fingerprints import Screen

    width, height = BROWSER_SCREEN
    # ``geoip`` принимает либо готовый адрес, либо True: во втором случае
    # Camoufox сам ищет внешний IP через прокси и падает InvalidIP, если узел
    # не пускает на ipecho.net/ipify. Поэтому булев True не передаём вообще:
    # либо адрес из базы MaxMind (без сети), либо ручная таймзона ниже.
    geoip: str | bool = False
    geo_ready = False
    if exit_ip:
        try:
            from camoufox.geolocation import get_geolocation

            get_geolocation(exit_ip)
            geoip, geo_ready = exit_ip, True
        except Exception:  # noqa: BLE001 - без базы гео браузер всё равно должен подняться
            geoip = False
    options: dict[str, Any] = {
        "headless": headless,
        "proxy": {"server": f"socks5://127.0.0.1:{socks_port}"},
        "geoip": geoip,
        "locale": [locale],
        "humanize": True,
        "os": DEFAULT_PLATFORM,
        "webgl_config": BROWSER_WEBGL,
        # Явный False, а не «как по умолчанию»: при canvas_noise=None Camoufox
        # решает, совпадают ли пиксели с заявленной личностью, и на любой
        # нестыковке подменяет чтение холста случайными данными
        # (camoufox/utils.py:plan_rendering). Стенд видит два разных хеша и
        # ставит «canvas шум» — строка красная на каждом узле, хотя шум мы не
        # просили. С False чтение холста настоящее и одинаковое: отпечаток
        # стабилен, а профиль с шумом по-прежнему перекрывает это значение.
        "canvas_noise": False,
        "screen": Screen(
            min_width=width, max_width=width, min_height=height, max_height=height
        ),
        "window": (width, height),
        # Экран и локаль задаются осознанно, поэтому предупреждения Camoufox о
        # ручной подмене тут шум: без i_know_what_im_doing он сыплет LeakWarning
        # в консоль, хотя мы как раз убираем утечку.
        "i_know_what_im_doing": True,
        # DPR 1: иначе патч экрана умножает CSS-размер на дробный масштаб и
        # страница видит ширину вида 2133,3333333333335. Ключей
        # window.phys_width/height в 0.5.9 нет — Camoufox их пропускает с
        # записью "Skipping unknown patch", поэтому не передаём.
        "config": {"window.devicePixelRatio": 1},
    }
    language, _, region = locale.partition("-")
    if language and region:
        options["config"].update(
            {
                "navigator.language": locale,
                "locale:language": language,
                "locale:region": region,
            }
        )
    if not geo_ready and timezone_name:
        # База MaxMind не знает адрес: подставляем таймзону узла вручную, чтобы
        # браузер не отдавал таймзону хозяйской машины. i_know_what_im_doing
        # выше отключает LeakWarning про ручную подмену.
        options["config"]["timezone"] = timezone_name
    # Профиль перекрывает экран/окно и добавляет постоянную папку браузера.
    # Таймзона остаётся geoip: ручной config спорил с ним и давал LeakWarning.
    profile = profile or ACTIVE_PROFILE
    if profile is not None:
        options.update(profile_launch_options(profile))
    options["firefox_user_prefs"] = {
        # Иначе Firefox резолвит имена системно и провайдер видит домены,
        # хотя трафик идёт через узел: классическая утечка DNS в SOCKS5.
        "network.proxy.socks_remote_dns": True,
        "network.proxy.socks_version": 5,
        "network.trr.mode": 5,
        "network.dns.disablePrefetch": True,
        "network.prefetch-next": False,
        "network.http.speculative-parallel-limit": 0,
    }
    if locale:
        # Заголовок Accept-Language должен идти из того же места, что и
        # navigator.languages: иначе стенд видит «en-US» при языке «ru-RU».
        options["firefox_user_prefs"]["intl.accept_languages"] = locale
        # Полный тег в prefs: launch_options ставит его через setdefault, поэтому
        # наше значение переживает и geoip, и постоянный профиль. Без этого
        # профиль отдавал «nl» вместо «nl-NL» — регион терялся при перезапуске.
        options["firefox_user_prefs"]["intl.locale.requested"] = locale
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


@dataclass
class Profile:
    """Профиль: папка cookies/history, порт SOCKS и отпечаток браузера."""

    name: str
    port: int = PROFILE_PORT_BASE
    webrtc: str = "block"
    #: Шум canvas по умолчанию выключен: тесты отпечатка (browserscan, pixelscan)
    #: читают его именно как «Masking detected» — стабильный canvas выглядит
    #: честнее, чем подмешанный шум. Включается пунктом 2 в меню отпечатка.
    noise: str = "off"
    resolution: tuple[int, int] = BROWSER_SCREEN
    #: ОС платформы по умолчанию — windows: она совпадает с реальной машиной
    #: оператора и даёт обычные ANGLE/D3D11 строки WebGL вместо старых Linux-GPU.
    os_platform: str = "windows"
    created: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))
    data_dir: str = ""

    def user_data_dir(self) -> Path:
        return Path(self.data_dir) if self.data_dir else PROFILES_DIR / self.name

    def summary(self) -> str:
        os_name = self.os_platform or "авто"
        return (
            f"{self.resolution[0]}x{self.resolution[1]}, {os_name}, "
            f"WebRTC {'закрыт' if self.webrtc == 'block' else 'открыт'}, "
            f"шум {'вкл' if self.noise == 'on' else 'выкл'}"
        )


def load_profiles() -> dict[str, Profile]:
    try:
        raw = json.loads(PROFILES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    result: dict[str, Profile] = {}
    for name, data in (raw.get("profiles") or {}).items():
        if not isinstance(data, dict):
            continue
        try:
            result[name] = Profile(
                name=name,
                port=int(data.get("port") or PROFILE_PORT_BASE),
                webrtc=str(data.get("webrtc") or "block"),
                noise=str(data.get("noise") or "off"),
                resolution=tuple(int(value) for value in (data.get("resolution") or BROWSER_SCREEN)),
                os_platform=str(data.get("os") or "windows"),
                created=str(data.get("created") or ""),
                data_dir=str(data.get("user_data_dir") or ""),
            )
        except (TypeError, ValueError):
            continue
    return result


def save_profiles(profiles: dict[str, Profile]) -> None:
    payload = {
        "version": 1,
        "profiles": {
            name: {
                "port": profile.port,
                "user_data_dir": str(profile.user_data_dir()),
                "webrtc": profile.webrtc,
                "noise": profile.noise,
                "resolution": list(profile.resolution),
                "os": profile.os_platform,
                "created": profile.created,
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
    """Профиль по имени: создаёт папку cookies и запись в profiles.json."""
    if name in profiles:
        profile = profiles[name]
    else:
        profile = Profile(name=name, port=profile_port(profiles, name))
        profiles[name] = profile
    profile.user_data_dir().mkdir(parents=True, exist_ok=True)
    save_profiles(profiles)
    return profile


def profile_launch_options(profile: Profile) -> dict[str, Any]:
    """Параметры Camoufox из профиля: постоянная папка и подмена отпечатков.

    ``persistent_context``/``user_data_dir`` разбирает сам Camoufox, поэтому они
    в белом списке фильтра: иначе папка молча игнорировалась бы.
    """
    from camoufox.fingerprints import Screen

    width, height = profile.resolution
    options: dict[str, Any] = {
        "persistent_context": True,
        "user_data_dir": str(profile.user_data_dir()),
        "screen": Screen(
            min_width=width, max_width=width, min_height=height, max_height=height
        ),
        "window": (width, height),
    }
    if profile.os_platform:
        options["os"] = profile.os_platform
    if profile.noise == "on":
        # Camoufox умеет шум canvas; audio:seed он удаляет сам («звук как в
        # стоковом Firefox»), поэтому пункт про звук в меню честно так и назван.
        options["canvas_noise"] = 0.06
        options["humanize"] = True
    if profile.webrtc == "block":
        options["block_webrtc"] = True
    return options


def fingerprint_menu(profile: Profile, profiles: dict[str, Profile]) -> None:
    """Четыре пункта отпечатка: WebRTC, шум canvas/audio, разрешение, ОС."""
    while True:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column()
        grid.add_row("1", f"WebRTC: [bold]{'закрыт' if profile.webrtc == 'block' else 'открыт'}[/bold]")
        grid.add_row("2", f"Canvas шум: [bold]{'включён' if profile.noise == 'on' else 'выключен'}[/bold]"
                          " [dim](звук — как в стоковом Firefox)[/dim]")
        grid.add_row("3", f"Разрешение: [bold]{profile.resolution[0]}x{profile.resolution[1]}[/bold]")
        grid.add_row("4", f"ОС платформа: [bold]{profile.os_platform or 'авто'}[/bold]")
        grid.add_row("", f"[dim]{profile.name}: {profile.user_data_dir()} · порт {profile.port}[/dim]")
        console.print(Panel(grid, title=f"[bold]профиль {profile.name}[/bold]", border_style="cyan", padding=(0, 1)))
        try:
            answer = Prompt.ask("1-4, Enter — готово", default="", console=console)
        except EOFError:
            return
        word = answer.strip().lower()
        if word in ("", "0", "q"):
            save_profiles(profiles)
            return
        if word == "1":
            profile.webrtc = "open" if profile.webrtc == "block" else "block"
        elif word == "2":
            profile.noise = "off" if profile.noise == "on" else "on"
        elif word == "3":
            current = profile.resolution
            index = RESOLUTION_CHOICES.index(current) if current in RESOLUTION_CHOICES else 0
            profile.resolution = RESOLUTION_CHOICES[(index + 1) % len(RESOLUTION_CHOICES)]
        elif word == "4":
            choices = ("",) + PLATFORM_CHOICES
            index = choices.index(profile.os_platform) if profile.os_platform in choices else 0
            profile.os_platform = choices[(index + 1) % len(choices)]
        else:
            console.print("[yellow]нужна цифра 1-4 или Enter[/yellow]")
            continue
        save_profiles(profiles)


def profiles_menu(profiles: dict[str, Profile]) -> Profile | None:
    """Список профилей: цифра — выбрать, N — новый, Enter — без профиля."""
    while True:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column(style="bold")
        grid.add_column()
        names = sorted(profiles)
        for index, name in enumerate(names, 1):
            grid.add_row(str(index), name, profiles[name].summary())
        grid.add_row("N", "новый профиль", "своя папка cookies и свой отпечаток")
        grid.add_row("Enter", "без профиля", "чистый браузер, cookies не сохраняются")
        console.print(Panel(grid, title="[bold]профили[/bold]", border_style="cyan", padding=(0, 1)))
        try:
            answer = Prompt.ask("номер профиля или N", default="", console=console)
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
            profile = ensure_profile(name, profiles)
            if Prompt.ask("настроить отпечаток сейчас? (y/N)", default="n", console=console).lower().startswith("y"):
                fingerprint_menu(profile, profiles)
            return profile
        if word.isdigit() and 1 <= int(word) <= len(names):
            return profiles[names[int(word) - 1]]
        console.print("[yellow]нужен номер из списка, N или Enter[/yellow]")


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
            fingerprint_menu(profile, profiles)
    elif interactive and (getattr(args, "profile_menu", False) or profiles):
        profile = profiles_menu(profiles)
    ACTIVE_PROFILE = profile
    if profile is not None:
        console.print(f"профиль: [bold]{profile.name}[/bold] ({profile.summary()}, порт {profile.port})")
        if args.port is None:
            args.port = profile.port
    return profile


def launch_browser(
    target_url: str,
    socks_port: int,
    timezone_name: str,
    locale: str,
    headless: bool = False,
    block_webrtc: bool = True,
) -> bool:
    """Открывает стерильный Camoufox на target_url через локальный Xray.

    Таймзона и язык выхода, целое разрешение 1920x1080 и закрытый WebRTC —
    всё выставляется до открытия окна: в защищённый сайт заходишь уже чистым.
    """
    try:
        from camoufox.sync_api import Camoufox
    except ImportError:
        console.print(
            Panel(
                "[yellow]Антидетект-браузер не установлен.[/yellow]\n\n"
                "  uv sync --extra browser\n"
                "  uv run python -m camoufox fetch\n\n"
                "[dim]Это скачает Camoufox (Firefox с правкой отпечатков, ~90 МБ).[/dim]",
                title="браузер",
                border_style="yellow",
            )
        )
        return False

    width, height = BROWSER_SCREEN
    options = build_browser_options(socks_port, timezone_name, locale, headless)
    if block_webrtc:
        options["block_webrtc"] = True
    options = filter_launch_options(options)
    console.print(
        f"[dim]Camoufox: окно {width}x{height}, экран {width}x{height}, "
        f"таймзона {timezone_name}, язык {locale}, WebRTC {'закрыт' if block_webrtc else 'открыт'}[/dim]"
    )
    captured: list[warnings.WarningMessage] = []
    try:
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always")
            with Camoufox(**options) as browser:
                page = browser.new_page()
                page.goto(target_url, wait_until="domcontentloaded")
                if not headless:
                    console.print("[dim]браузер открыт; Ctrl+C, чтобы закрыть[/dim]")
                    try:
                        while True:
                            time.sleep(3600)
                    except KeyboardInterrupt:
                        pass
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
        "ip", "geo", "timezone", "language", "accept_language", "screen",
        "webrtc", "media", "noise", "webgl", "fonts", "chain", "ja4",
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
) -> dict[str, Any] | None:
    """Headless-прогон «Зеркала»: Camoufox идёт в стенд по VPN-петле и шлёт телеметрию.

    Возвращает срез ``/api/telemetry`` (то, что видел стенд) или None, если
    браузер не поднялся: тогда таблица остаётся без браузерных строк.
    С ``deep=True`` вторая вкладка той же сессии открывает tls.peet.ws и кладёт
    настоящий JA4 браузера в ``browser_peet``.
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
        socks_port, timezone_name, locale, headless=True, exit_ip=exit_ip
    )
    if block_webrtc:
        options["block_webrtc"] = True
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

    # 5. Экран
    width, height = BROWSER_SCREEN
    screen = browser.get("screen") or {}
    if screen:
        def _whole(value: Any) -> Any:
            """1920.0 → 1920: ширину экрана печатаем целыми пикселями."""
            if isinstance(value, float) and value.is_integer():
                return int(value)
            return value

        size = (_whole(screen.get("width")), _whole(screen.get("height")))
        fact_screen = f"{size[0]}x{size[1]}" + (", целые" if screen.get("uniform") else ", дробные")
        status = "ok" if size == BROWSER_SCREEN and screen.get("uniform") else "alert"
        rows.append(
            RayRow("screen", "Экран", fact_screen, f"{width}x{height}, целые пиксели", status,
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

    # 8b. WebGL: рендерер называет драйвер платформы
    renderer = str((extended or {}).get("webgl_renderer") or "")
    platform = str(browser.get("platform") or "")
    if measured:
        rows.append(
            RayRow(
                "webgl", "WebGL",
                (renderer[:48] + (f" · {platform}" if platform else "")) if renderer else "не передан",
                "рендерер соответствует заявленной ОС",
                _severity_status(worst.get("webgl"), bool(extended)),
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

    # 10. Цепочка заголовков: утечка DNS/прокси видна по лишним маркерам
    chain_title = _verdict_title(verdicts, "proxy_chain")
    rows.append(
        RayRow(
            "chain", "Цепочка прокси/DNS",
            chain_title or ("не проверено" if measured else "не измерено"),
            "Cloudflare edge + туннель, без локальных маркеров",
            _severity_status(worst.get("proxy_chain"), measured),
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

    # 12. Репутация выхода: WAF смотрит на флаги прокси/VPN/абуза, а не на тип ASN
    rep = probes.get("reputation") or {}
    rep_reference = "нет абуза, fraud < 21; хостинг и пометка VPN у выхода — норма"
    if rep.get("ip"):
        risk = rep.get("risk")
        flags = [str(flag).lower() for flag in (rep.get("flags") or [])]
        sources = [str(name) for name in (rep.get("sources") or []) if name]
        hosting = bool(rep.get("hosting")) or any("хостинг" in flag for flag in flags)
        proxy_like = bool(rep.get("proxy")) or bool(rep.get("abuser")) or any(
            marker in flag for flag in flags for marker in ("прокси", "vpn", "абуз")
        )
        fraud = rep.get("fraud")
        fraud_high = isinstance(fraud, int) and fraud >= REPUTATION_ALERT_SCORE
        fact_rep = str(rep.get("asn") or rep.get("isp") or "ASN не определён")
        if rep.get("flags"):
            fact_rep += f" ({', '.join(rep['flags'])})"
        if isinstance(risk, int):
            fact_rep += f", риск {risk}/100"
            if rep.get("clean") and sources:
                fact_rep += f" по {len(sources)} источникам"
        fact_rep += f" · источники: {', '.join(sources) or 'нет'}"
        if not isinstance(risk, int):
            status_rep = "unknown"
        elif rep.get("abuser") or any("абуз" in flag for flag in flags) or fraud_high:
            status_rep = "alert"
        elif risk >= REPUTATION_ALERT_RISK:
            status_rep = "alert"
        else:
            # Хостинг и пометка «прокси/VPN» — правда про узел, а не про его
            # поведение: коммерческий VPN-выход помечают так все базы сразу.
            # Ошибкой держим только абуз, высокий fraud и риск уличённого
            # адреса — иначе «Зеркало» красное на любом узле и меняет их впустую.
            status_rep = "info" if (hosting or proxy_like or risk) else "ok"
        rows.append(
            RayRow(
                "reputation", "Репутация IP", fact_rep,
                rep_reference,
                status_rep,
                metric={"ip": rep.get("ip"), "hosting": rep.get("hosting"),
                        "proxy": rep.get("proxy"), "fraud": rep.get("fraud"),
                        "risk": risk, "clean": rep.get("clean"),
                        "sources": sources},
            )
        )
    elif measured:
        rows.append(
            RayRow("reputation", "Репутация IP", "провайдеры репутации не ответили", rep_reference)
        )
    else:
        rows.append(
            RayRow("reputation", "Репутация IP", "не измерено", rep_reference)
        )

    # 13. Настоящий WAF-тест: cdn-cgi/trace отвечает 200 даже с «грязного» IP
    if waf:
        code = waf.get("status_code")
        if waf.get("blocked"):
            rows.append(
                RayRow(
                    "waf", "WAF-проверка",
                    f"HTTP {code}, запрос отклонён защитой",
                    "защищённый сайт пускает",
                    "alert", metric=("blocked", code),
                )
            )
        elif code:
            rows.append(
                RayRow("waf", "WAF-проверка", f"HTTP {code}, прошёл", "защищённый сайт пускает",
                       "ok", metric=("pass", code))
            )
        else:
            rows.append(
                RayRow(
                    "waf", "WAF-проверка",
                    f"нет ответа: {waf.get('error') or 'таймаут'}",
                    "защищённый сайт пускает",
                    "unknown", metric=("fail", 0),
                )
            )
    else:
        rows.append(RayRow("waf", "WAF-проверка", "не выполнялась", "защищённый сайт пускает"))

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

    # 15. TCP-стек выхода: из клиента не чинится, но WAF видит именно его
    tcp = probes.get("peet") or {}
    if tcp.get("ttl") or tcp.get("p0f"):
        fact_tcp = f"TTL {tcp.get('ttl')}, MSS {tcp.get('mss')}, окно {tcp.get('window')}"
        if tcp.get("p0f"):
            fact_tcp += f" · p0f {tcp['p0f']}"
        rows.append(
            RayRow(
                "tcp", "TCP-стек выхода", fact_tcp,
                "стек выходного узла — меняется только сменой узла",
                "info", metric=tcp.get("p0f") or tcp.get("ttl"), fixable=False,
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
            target, self.args.port, self.timezone(), self.locale(), False, self.block_webrtc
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
NODES_CACHE_SCHEMA = 4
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
    hosting: bool = False
    proxy: bool = False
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
        NODES_CACHE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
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
        score.hosting = bool(rep.get("hosting"))
        score.proxy = bool(rep.get("proxy"))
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
        if score.hosting:
            flags.append("хостинг")
        if score.proxy:
            flags.append("прокси")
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
        "about": "замкнутый тест и таблица «что видел стенд / эталон» + автопочинка [F]",
        "flags": {"no_stand": False, "system_proxy": False, "browser": False},
    },
    "browser": {
        "title": "Стерильный браузер",
        "about": "чистый узел, Camoufox 1920x1080, сразу pixelscan.net — работать",
        "flags": {"no_stand": True, "system_proxy": False, "browser": True},
    },
    "system": {
        "title": "Системный VPN",
        "about": "весь Windows через Xray; настройки прокси вернутся при выходе",
        "flags": {"no_stand": True, "system_proxy": True, "browser": False},
    },
}

def resolve_mode(args: argparse.Namespace) -> str:
    """--mode задаёт сценарий; флаги --system-proxy/--browser включают свой же."""
    if args.mode:
        return args.mode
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
    if args.mode or args.system_proxy or args.browser or args.no_stand or args.auto:
        return resolve_mode(args)
    if not sys.stdin.isatty():
        return resolve_mode(args)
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
            "hwid — HWID устройства",
            "какой идентификатор уходит в подписку; взять его из Happ или прописать наш в Happ, "
            "чтобы клиенты занимали один слот",
        )
        table.add_row(
            str(len(names) + 2),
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
            hwid_menu()
            continue
        if answer.strip() == str(len(names) + 2):
            lang_menu()
            continue
        console.print(f"[yellow]введи число от 1 до {len(names) + 2}[/yellow]")


def remember_link(raw: str) -> None:
    state = load_state()
    state["last_link"] = {
        "value": raw,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save_state(state)


def ask_link(args: argparse.Namespace) -> str:
    """Ссылка из аргумента, из Enter (последняя) или вставленная вручную."""
    if args.link:
        remember_link(args.link)
        return args.link
    last = load_state().get("last_link")
    last_value = last.get("value") if isinstance(last, dict) else None
    if isinstance(last_value, str) and last_value:
        parts = urllib.parse.urlsplit(last_value)
        label = f"{parts.scheme}://{(parts.hostname or '')[:40]}" if parts.scheme else last_value[:44]
        console.print(f"[dim]последняя ссылка: {label} (сохранена {last.get('at', '?')})[/dim]")
        try:
            answer = Prompt.ask("Ссылка [dim](Enter — взять последнюю)[/dim]", default="")
        except EOFError:
            answer = ""
        if not answer.strip():
            console.print("[dim]беру последнюю сохранённую ссылку[/dim]")
            return last_value
        remember_link(answer.strip())
        return answer.strip()
    try:
        answer = Prompt.ask("Вставь ссылку (vless://, https://..., v2raytun://crypt/...)")
    except EOFError:
        console.print(
            "[red]ссылки нет, а консоль не интерактивна.[/red] "
            "Передай её аргументом: orchestrator.py --link <ссылка>"
        )
        return ""
    remember_link(answer.strip())
    return answer.strip()


def run(args: argparse.Namespace) -> int:
    if getattr(args, "header", True):
        render_header()
    if not load_state().get("hwid") and happ_dir():
        console.print(
            "[dim]Happ стоит на этой машине: HWID можно взять из него или прописать наш "
            f"в Happ — пункт {len(MODES) + 1} меню[/dim]"
        )

    ensure_runtime()
    repair_state()

    if args.stop:
        reaped = reap_registered_processes()
        stopped = stop_background_xray(args.port)
        restore_system_proxy()
        if reaped:
            console.print(f"[green]снято по реестру: {', '.join(reaped)}[/green]")
        console.print("[green]фоновый Xray остановлен[/green]" if stopped else "[dim]фоновый Xray не найден[/dim]")
        self_fix().report()
        return 0

    if not acquire_instance_lock((getattr(args, "profile", None) or "").strip()):
        console.print(
            "[bold red]уже работает другой MirrorWAF[/bold red] — закрой его окно. "
            "Блокировка снимается сама, когда тот процесс завершится"
        )
        return 4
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
        return 4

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
        return 2
    nodes = resolve_link(raw)
    console.print(f"[green]получено узлов: {len(nodes)}[/green]")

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

        start_xray(xray_exe, node, args.port, http_port)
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
                    start_xray(xray_exe, spare, args.port, http_port)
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
            return 2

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
                mirror_session(state, build_ray_rows(state.trace, data, state.probe_data),
                               measured=data is not None)
            else:
                console.print(
                    "[yellow]«Зеркало» без внешнего адреса стенда: рентген не собрать, "
                    "проверь tunnel в server.py[/yellow]"
                )
        elif mode == "browser":
            launch_browser(
                args.url or CLEAN_BROWSER_URL,
                args.port,
                trace.timezone or "UTC",
                reference_language(trace),
                headless=args.browser_headless,
            )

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
    )
    parser.add_argument("--link", help="vless://, https:// подписка, v2raytun://crypt/ или happ://crypt3/")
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
    parser.add_argument("--thorough", action="store_true",
                        help="тщательная оценка узлов: без кэша, пробы с повторами, "
                             "замер потерь, джиттера и скорости (дольше в разы)")
    parser.add_argument("--score", action="store_true",
                        help="оценить узлы подписки параллельно и взять наименее рискованный (кэш .runtime/nodes.json)")
    parser.set_defaults()
    return parser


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
        answer = Prompt.ask("[bold]Enter[/bold] — закрыть, [bold]1–3[/bold] — новый прогон", default="")
    except (EOFError, KeyboardInterrupt):
        return None
    answer = answer.strip()
    if answer.isdigit() and 1 <= int(answer) <= len(names):
        return names[int(answer) - 1]
    return None


def main(argv: list[str] | None = None) -> int:
    if os.environ.get("LAB_STAND_ONLY") == "1":
        return run_stand_child()
    args = build_parser().parse_args(argv)
    apply_language(args)
    code = 0
    while True:
        try:
            code = run(args)
        except KeyboardInterrupt:
            console.print("\n[yellow]прервано[/yellow]")
            code = 130
        except Exception as exc:
            console.print(f"[bold red]ошибка:[/bold red] {type(exc).__name__}: {exc}")
            code = 1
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
        args = build_parser().parse_args([])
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
