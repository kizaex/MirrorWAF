"""Авто-установщик компонентов «из коробки» в 1 клик (Xray + Camoufox) для MirrorWAF."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

from rich.console import Console
from rich.prompt import Confirm
from rich.table import Table


def _has_camoufox_package() -> bool:
    return importlib.util.find_spec("camoufox") is not None


def _has_camoufox_binary() -> bool:
    if not _has_camoufox_package():
        return False
    try:
        from camoufox.pkgman import installed_verstr

        return bool(installed_verstr())
    except Exception:  # noqa: BLE001
        return False


def check_components(root: Path) -> dict[str, bool]:
    """Проверяет наличие ключевых бинарников и движка антидетект-браузера."""
    xray_ok = (root / "bin" / "xray" / "xray.exe").is_file() or bool(shutil.which("xray"))
    cf_ok = (root / "bin" / "cloudflared.exe").is_file() or bool(shutil.which("cloudflared"))
    camou_pkg = _has_camoufox_package()
    camou_bin = _has_camoufox_binary() if camou_pkg else False
    return {
        "xray": xray_ok,
        "cloudflared": cf_ok,
        "camoufox_pkg": camou_pkg,
        "camoufox_bin": camou_bin,
    }


def render_components_table(console: Console, status: dict[str, bool]) -> None:
    t = Table(title="Компоненты MirrorWAF", show_header=True, header_style="bold")
    t.add_column("Компонент", no_wrap=True)
    t.add_column("Статус", no_wrap=True)
    t.add_column("Назначение")
    ok = "[green]ГОТОВ[/green]"
    miss = "[yellow]НЕ СКАЧАН[/yellow]"
    t.add_row("Xray Core", ok if status["xray"] else miss, "Туннель VLESS / SOCKS5")
    t.add_row("Cloudflared", ok if status["cloudflared"] else "[dim]авто при стенде[/dim]", "Туннель для режима «Зеркало»")
    t.add_row(
        "Camoufox Browser",
        ok if (status["camoufox_pkg"] and status["camoufox_bin"]) else miss,
        "Изолированный антидетект-браузер (~90 МБ)",
    )
    console.print(t)


def install_camoufox_one_click(console: Console, root: Path) -> bool:
    """Докачивает пакет camoufox[geoip] (если нужно) и сам браузер в один клик."""
    uv_bin = shutil.which("uv")
    if not _has_camoufox_package():
        console.print("[cyan]Устанавливаю модуль Camoufox (Python 3.12 с готовыми wheel-пакетами)...[/cyan]")
        if uv_bin and (root / "pyproject.toml").is_file():
            cmd = [uv_bin, "sync", "--python", "3.12", "--extra", "browser"]
        else:
            cmd = [sys.executable, "-m", "pip", "install", "camoufox[geoip]"]
        rc = subprocess.call(cmd, cwd=str(root))
        if rc != 0:
            console.print("[bold red]Не удалось установить пакет camoufox.[/bold red]")
            return False

    console.print("[cyan]Скачиваю движок браузера Camoufox (~90 МБ)...[/cyan]")
    if uv_bin and (root / "pyproject.toml").is_file():
        cmd = [uv_bin, "run", "--python", "3.12", "python", "-m", "camoufox", "fetch"]
    else:
        cmd = [sys.executable, "-m", "camoufox", "fetch"]
    rc = subprocess.call(cmd, cwd=str(root))
    if rc == 0:
        console.print("[bold green]Camoufox готов к работе![/bold green]")
        return True
    console.print("[bold red]Ошибка загрузки движка Camoufox.[/bold red]")
    return False


def ensure_components_interactive(
    console: Console,
    root: Path,
    *,
    ensure_xray_fn: Callable[[], Path] | None = None,
    force_show: bool = False,
) -> None:
    """Показывает статус компонентов и предлагает докачать недостающие в 1 клик."""
    status = check_components(root)
    missing_browser = not (status["camoufox_pkg"] and status["camoufox_bin"])
    missing_xray = not status["xray"]
    if not force_show and not missing_xray and not missing_browser:
        return
    render_components_table(console, status)
    if not missing_xray and not missing_browser:
        console.print("[green]Все компоненты уже установлены.[/green]")
        return
    if not sys.stdin.isatty():
        return
    try:
        go = Confirm.ask("Скачать недостающие компоненты автоматически сейчас?", default=True, console=console)
    except (EOFError, KeyboardInterrupt):
        return
    if not go:
        return
    if missing_xray and ensure_xray_fn is not None:
        try:
            ensure_xray_fn()
            console.print("[green]Xray Core установлен.[/green]")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Не удалось скачать Xray: {exc}[/red]")
    if missing_browser:
        install_camoufox_one_click(console, root)
