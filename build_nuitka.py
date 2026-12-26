#!/usr/bin/env python3
"""Нативная сборка MirrorWAF через Nuitka (Python -> C -> x64 .exe).

Nuitka компилирует orchestrator.py и mirrorwaf/* в нативный машинный код C/x64.

Использование:
    uv pip install nuitka ordered-set zstandard
    uv run python build_nuitka.py --check
    uv run python build_nuitka.py --standalone        # папка MirrorWAF/ (быстрый старт + меньше ложных AV)
    uv run python build_nuitka.py --onefile           # один MirrorWAF.exe
"""

from __future__ import annotations

import argparse
import importlib.util
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENTRY = ROOT / "orchestrator.py"
OUT_DIR = ROOT / "dist-nuitka"
#: Приватный ключ расшифровки подписок не должен попадать в дистрибутив:
#: иначе каждая копия приложения умеет читать чужую подписку.
SECRET_FILES = ("crypt_keys.json",)


def secret_leaks(directory: Path = OUT_DIR) -> list[Path]:
    """Файлы приватных ключей, попавшие в готовую сборку."""
    if not directory.exists():
        return []
    return [
        path
        for name in SECRET_FILES
        for path in directory.rglob(name)
        if path.is_file()
    ]


def drop_secret_leaks(directory: Path = OUT_DIR) -> list[Path]:
    """Удаляет ключи из сборки и возвращает то, что удалить не удалось."""
    left: list[Path] = []
    for path in secret_leaks(directory):
        try:
            path.unlink()
        except OSError:
            left.append(path)
    return left


def build_nuitka_cmd(*, onefile: bool = False, with_browser: bool = False) -> list[str]:
    cmd = [
        sys.executable,
        "-m",
        "nuitka",
        "--onefile" if onefile else "--standalone",
        "--assume-yes-for-downloads",
        f"--output-dir={OUT_DIR}",
        "--output-filename=MirrorWAF.exe",
        "--include-package=mirrorwaf",
        "--include-package=uvicorn",
        "--noinclude-data-files=crypt_keys.json",
        f"--include-data-dir={ROOT / 'static'}=static",
        "--nofollow-import-to=pytest",
        "--nofollow-import-to=tkinter",
        "--nofollow-import-to=matplotlib",
    ]
    if with_browser:
        for pkg in ("camoufox", "playwright", "language_tags", "fpgen"):
            if importlib.util.find_spec(pkg) is not None:
                cmd.append(f"--include-package={pkg}")
                cmd.append(f"--include-package-data={pkg}")
    else:
        cmd += ["--nofollow-import-to=camoufox", "--nofollow-import-to=playwright"]
    cmd.append(str(ENTRY))
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser(description="Нативная компиляция MirrorWAF через Nuitka (C -> x64 .exe)")
    parser.add_argument("--onefile", action="store_true", help="собрать в один .exe (иначе --standalone папка)")
    parser.add_argument("--with-browser", action="store_true", help="включить пакеты Camoufox/Playwright")
    parser.add_argument("--check", action="store_true", help="показать команду сборки без запуска")
    args = parser.parse_args()

    cmd = build_nuitka_cmd(onefile=args.onefile, with_browser=args.with_browser)
    if args.check:
        print(" ".join(shlex.quote(p) for p in cmd))
        return 0
    if importlib.util.find_spec("nuitka") is None:
        print("Nuitka не установлена: uv pip install nuitka ordered-set zstandard", file=sys.stderr)
        return 1
    code = subprocess.call(cmd, cwd=str(ROOT))
    if code != 0:
        return code
    left = drop_secret_leaks()
    if left:
        for path in left:
            print(f"В сборке остался приватный ключ: {path}", file=sys.stderr)
        print("Удали ключи из dist-nuitka вручную — такой дистрибутив передавать нельзя", file=sys.stderr)
        return 2
    if secret_leaks():
        print("Проверь сборку: crypt_keys.json всё ещё в dist-nuitka", file=sys.stderr)
        return 2
    print("Проверка дистрибутива: приватных ключей нет")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
