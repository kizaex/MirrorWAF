#!/usr/bin/env python3
"""Сборка MirrorWAF.exe: один файл, ресурсы внутри через sys._MEIPASS.

    python build.py                 собрать dist/MirrorWAF.exe
    python build.py --check         проверить ресурсы и показать команду, ничего не собирая
    python build.py --with-browser  включить в сборку Camoufox и Playwright (~250 МБ)

Внутрь бандла попадают static/ (index.html, fp.js, art.txt), crypt_keys.json и,
если есть, keys/. Рядом с .exe должны лежать bin/xray/ и bin/cloudflared.exe:
это отдельные бинарники, их нельзя держать в read-only бандле. Папку .runtime/
создаёт сам .exe при первом запуске.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENTRY = ROOT / "orchestrator.py"
APP_NAME = "MirrorWAF"
DIST_DIR = ROOT / "dist"
WORK_DIR = ROOT / "build"
STATIC_FILES = ("index.html", "fp.js", "art.txt")
#: uvicorn тянет эти модули строками, анализатор PyInstaller их не видит.
HIDDEN_IMPORTS = (
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan.on",
    "anyio._backends._asyncio",
)
EXCLUDES = (
    "tkinter",
    "matplotlib",
    "PyQt5",
    "PyQt6",
    "PySide6",
    "IPython",
    "pytest",
    "setuptools",
    "pkg_resources",
    "_distutils_hack",
)
#: Пакеты, которые читают файлы данных из своего каталога во время работы.
#: Хуков PyInstaller для них нет, поэтому в бандл попадал только код, а
#: language_tags\\data\\json\\index.json, fpgen\\data\\*.zst и territoryInfo.xml
#: терялись: .exe падал FileNotFoundError при импорте camoufox.locales (issue #1).
DATA_PACKAGES = ("camoufox", "playwright", "language_tags", "fpgen", "browserforge")


def data_arg(source: Path, target: str) -> str:
    """--add-data в формате текущей ОС: на Windows разделитель ';', на POSIX ':'."""
    return f"{source}{os.pathsep}{target}"


def check_assets() -> list[str]:
    """Обязательные ресурсы. Без них .exe соберётся, но стенд не откроет страницу."""
    missing: list[str] = []
    if not ENTRY.is_file():
        missing.append("orchestrator.py")
    if not (ROOT / "server.py").is_file():
        missing.append("server.py")
    for name in STATIC_FILES:
        if not (ROOT / "static" / name).is_file():
            missing.append(f"static/{name}")
    return missing


def add_data_args() -> list[str]:
    args: list[str] = []
    for item, target in (
        (ROOT / "static", "static"),
        (ROOT / "crypt_keys.json", "."),
        (ROOT / "keys", "keys"),
    ):
        if item.exists():
            args += ["--add-data", data_arg(item, target)]
    return args


def installed(module: str) -> bool:
    return importlib.util.find_spec(module) is not None


def browser_data_args() -> list[str]:
    """--collect-all для пакетов, читающих свои файлы данных, если они установлены.

    --collect-all добавляет и подмодули, и data-файлы; без него .exe находит
    импорт language_tags, но не находит его json. browserforge ставится не во
    всех окружениях (в camoufox 0.5.9 его заменил fpgen), поэтому список
    фильтруется по факту установки.
    """
    args: list[str] = []
    for name in DATA_PACKAGES:
        if installed(name):
            args += ["--collect-all", name]
    return args


def build_command(with_browser: bool, runtime_tmpdir: str | None = None) -> list[str]:
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--noupx",
        "--name",
        APP_NAME,
        "--distpath",
        str(DIST_DIR),
        "--workpath",
        str(WORK_DIR),
        "--specpath",
        str(WORK_DIR),
        "--paths",
        str(ROOT),
        "--collect-submodules",
        "uvicorn",
        "--collect-submodules",
        "mirrorwaf",
    ]
    for name in HIDDEN_IMPORTS:
        cmd += ["--hidden-import", name]
    for name in EXCLUDES:
        cmd += ["--exclude-module", name]
    if not with_browser:
        # import camoufox стоит внутри функции, но анализатор его видит и утянул бы
        # Playwright с браузерными бинарниками в лёгкую сборку.
        cmd += ["--exclude-module", "camoufox", "--exclude-module", "playwright"]
    cmd += add_data_args()
    if runtime_tmpdir:
        # Для машин, где %TEMP% запрещён к записи или помечен noexec: одной строкой
        # путь распаковки задаётся при сборке, а не правкой переменных окружения.
        cmd += ["--runtime-tmpdir", runtime_tmpdir]
    if with_browser:
        cmd += browser_data_args()
    cmd.append(str(ENTRY))
    return cmd


def run(cmd: list[str]) -> int:
    print(" ".join(shlex.quote(part) for part in cmd))
    print()
    return subprocess.call(cmd, cwd=str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser(description="Сборка dist/MirrorWAF.exe (PyInstaller --onefile)")
    parser.add_argument("--check", action="store_true", help="только проверить ресурсы и показать команду")
    parser.add_argument(
        "--with-browser",
        action="store_true",
        help="положить внутрь Camoufox и Playwright (сборка тяжёлая, ~250 МБ)",
    )
    parser.add_argument(
        "--runtime-tmpdir",
        default=None,
        help=r"папка распаковки onefile внутри .exe (например, D:\MirrorWAF\tmp), если %%TEMP%% запрещён",
    )
    args = parser.parse_args()

    missing = check_assets()
    if missing:
        print("не хватает ресурсов: " + ", ".join(missing), file=sys.stderr)
        return 1

    cmd = build_command(args.with_browser, args.runtime_tmpdir)
    if args.check:
        print("ресурсы на месте: " + ", ".join(
            str(item.relative_to(ROOT)) for item in (ROOT / "static", ROOT / "crypt_keys.json", ROOT / "keys")
            if item.exists()
        ))
        if not args.with_browser:
            print("браузерная часть (Camoufox) в сборку не входит: добавь --with-browser")
        else:
            print("данные пакетов: " + ", ".join(name for name in DATA_PACKAGES if installed(name)))
        print(" ".join(shlex.quote(part) for part in cmd))
        return 0

    try:
        import PyInstaller  # noqa: F401 - проверка до долгой сборки
    except ImportError:
        print(
            "PyInstaller не установлен: ./.venv/Scripts/python.exe -m pip install pyinstaller",
            file=sys.stderr,
        )
        return 1

    code = run(cmd)
    if code != 0:
        print(f"сборка не удалась, код {code}", file=sys.stderr)
        return code

    exe = DIST_DIR / f"{APP_NAME}.exe"
    if not exe.is_file():
        print(f"PyInstaller завершился без {exe}", file=sys.stderr)
        return 1
    size_mb = exe.stat().st_size / (1024 * 1024)
    print(f"\nготово: {exe} ({size_mb:.1f} МБ)")
    for folder in ("bin/xray", "bin/cloudflared.exe"):
        if not (ROOT / folder).exists():
            print(f"положи рядом с .exe: {folder} (скачается сам при первом запуске)")
    if not args.with_browser:
        print("браузерная часть недоступна из .exe: собери с --with-browser или запусти из исходников")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
