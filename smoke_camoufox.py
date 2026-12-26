"""Изолированная проверка параметров Camoufox — без окна и без прокси.

Ловит ровно те ошибки, на которых падал запуск:
  TypeError: Proxy.__init__() got an unexpected keyword argument 'type'
  TypeError: BrowserType.launch() got an unexpected keyword argument 'i18n'
  TypeError: BrowserType.launch() got an unexpected keyword argument 'timezone'
  AttributeError: 'dict' object has no attribute 'as_conditions'   (screen)

Запуск:
    uv run python smoke_camoufox.py          # статическая проверка + геометрия
    uv run python smoke_camoufox.py --live   # плюс реальный headless-запуск
"""

from __future__ import annotations

import argparse
import inspect
import json
import sys

#: Ключи, которых нет в launch_options(); с ними Playwright падает TypeError,
#: а screen словарём ломается на .as_conditions. Их появление — регресс.
FORBIDDEN = {"type", "viewport", "timezone", "i18n", "screen_width", "screen_height", "screenWidth"}


def load_camoufox():
    try:
        from camoufox.fingerprints import Screen
        from camoufox.utils import launch_options
    except ImportError:
        print("camoufox не установлен: uv sync --extra browser")
        raise SystemExit(2)
    return Screen, launch_options


def camou_config(built: dict) -> dict:
    """Склеивает CAMOU_CONFIG_1..N из env, который вернул launch_options.

    Пакет режет JSON на куски по 2047 символов, поэтому порядок — по номеру
    суффикса: лексикографическая сортировка даёт 1, 10, 11, 2 и рвёт JSON.
    """
    env = built.get("env") or {}
    chunks = [
        (int(str(key).rsplit("_", 1)[1]), value)
        for key, value in env.items()
        if str(key).startswith("CAMOU_CONFIG_")
    ]
    if not chunks:
        raise SystemExit("launch_options не вернул CAMOU_CONFIG — формат пакета изменился")
    return json.loads("".join(value for _, value in sorted(chunks)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="проверка параметров Camoufox")
    parser.add_argument("--live", action="store_true", help="реально запустить headless-браузер")
    args = parser.parse_args(argv)

    Screen, launch_options = load_camoufox()
    import orchestrator

    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"{'  ok   ' if ok else '  FAIL '}{name}" + (f" — {detail}" if detail else ""))
        if not ok:
            failures.append(name)

    options = orchestrator.build_browser_options(
        socks_port=10808, timezone_name="Europe/Amsterdam", locale="nl-NL"
    )
    filtered = orchestrator.filter_launch_options(options)
    allowed = set(inspect.signature(launch_options).parameters)

    print("1. набор параметров")
    unknown = sorted(set(options) - allowed)
    check("все ключи есть в launch_options", not unknown, ", ".join(unknown) or "лишних нет")
    check("фильтр ничего не выбросил", filtered == options, "иначе – регресс, а не рабочая конфигурация")
    check("нет запрещённых ключей", not (FORBIDDEN & set(options)), ", ".join(sorted(FORBIDDEN & set(options))) or "нет")
    check(
        "proxy = {server: socks5://127.0.0.1:10808}",
        options.get("proxy") == {"server": "socks5://127.0.0.1:10808"},
        repr(options.get("proxy")),
    )
    check("screen — объект Screen", isinstance(options.get("screen"), Screen), type(options.get("screen")).__name__)
    win = tuple(options.get("window") or ())
    check("window ≤ 1920x1080 (с учётом панели задач)", len(win) == 2 and win[0] == 1920 and 900 <= win[1] <= 1080, repr(win))
    check("таймзона в config", (options.get("config") or {}).get("timezone") == "Europe/Amsterdam", repr(options.get("config")))
    check("viewport не задаётся", "viewport" not in options, "у подменённого окна Playwright работает в no_viewport")

    print("2. сгенерированный отпечаток (geoip выключен, сеть не нужна)")
    offline = dict(filtered, geoip=False)
    try:
        built = launch_options(**offline)
    except Exception as exc:  # noqa: BLE001 - GPU-проба запускает браузер
        print(f"  ..   WebGL-проба недоступна ({type(exc).__name__}: {exc}) — перезапуск с block_webgl")
        built = launch_options(**dict(offline, block_webgl=True))
    config = camou_config(built)
    screen_w, screen_h = config.get("screen.width"), config.get("screen.height")
    outer_w, avail_h = config.get("window.outerWidth"), config.get("screen.availHeight")
    outer_h = config.get("window.outerHeight")
    check("screen 1920x1080", (screen_w, screen_h) == (1920, 1080), f"{screen_w}x{screen_h}")
    check("outerWidth 1920", outer_w == 1920, str(outer_w))
    check(
        "окно не больше рабочей области",
        bool(outer_h) and bool(avail_h) and outer_h <= avail_h <= 1080,
        f"outerHeight {outer_h} ≤ availHeight {avail_h} ≤ 1080 (camoufox урезает окно до панели задач)",
    )
    check("таймзона в отпечатке", config.get("timezone") == "Europe/Amsterdam", str(config.get("timezone")))
    check(
        "локаль в отпечатке",
        (config.get("locale:language"), config.get("locale:region")) == ("nl", "NL"),
        f"{config.get('locale:language')}-{config.get('locale:region')}",
    )

    if args.live:
        print("3. реальный headless-запуск")
        try:
            from camoufox.sync_api import Camoufox

            live = {key: value for key, value in filtered.items() if key not in ("proxy", "geoip")}
            live["headless"] = True
            with Camoufox(**live) as browser:
                page = browser.new_page()
                page.goto("about:blank")
                seen = page.evaluate(
                    "() => ({w: screen.width, h: screen.height, ow: outerWidth, oh: outerHeight,"
                    " tz: Intl.DateTimeFormat().resolvedOptions().timeZone})"
                )
            check("screen в браузере 1920x1080", (seen["w"], seen["h"]) == (1920, 1080), f"{seen['w']}x{seen['h']}")
            check("outerWidth 1920", seen["ow"] == 1920, str(seen["ow"]))
            check("таймзона в браузере", seen["tz"] == "Europe/Amsterdam", str(seen["tz"]))
        except Exception as exc:  # noqa: BLE001 - smoke должен показать любую причину
            check("браузер запустился", False, f"{type(exc).__name__}: {exc}")

    print()
    if failures:
        print(f"ИТОГ: провалено {len(failures)}: {', '.join(failures)}")
        return 1
    print("ИТОГ: параметры Camoufox корректны, TypeError из launch() исключён")
    return 0


if __name__ == "__main__":
    sys.exit(main())
