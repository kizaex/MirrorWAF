# Выпуск новой версии MirrorWAF

Релиз — действие сопровождающего с доступом к репозиторию: тег, GitHub Release и
сборка `.exe`. Ниже — порядок, который сверяется с CI и не требует ручной правки
чего-либо ещё.

## 1. Версия

Номер версии должен совпадать в трёх местах:

- `pyproject.toml` — `[project] version`;
- `server.py` — `FastAPI(..., version="X.Y.Z")`: это проверяет CI
  (шаг «Version in pyproject and server.py matches» в `.github/workflows/ci.yml`);
- `mirrorwaf/__init__.py` — `__version__` (CI не сверяет, держи вручную в том же виде).

## 2. Запись в CHANGELOG.md

Над разделом «Не выпущено» добавь секцию новой версии в существующем формате:

```markdown
## X.Y.Z — YYYY-MM-DD

- изменение для пользователя;
- ...
```

Пиши только о том, что реально вошло в релиз; раздел «Не выпущено» переходит в
секцию версии целиком.

## 3. Проверки перед тегом

То же, что гоняют workflow `.github/workflows/ci.yml` и `.github/workflows/codeql.yml`:

```bash
uv run pytest -q
uv run python -m compileall -q orchestrator.py server.py build.py build_nuitka.py smoke_camoufox.py mirrorwaf tools
uv run python tools/gen_api_docs.py --check
uv run ruff check orchestrator.py server.py mirrorwaf tools tests
uv run mypy
```

`gen_api_docs.py --check` падает с кодом `1`, если `docs/api.md` отстал от OpenAPI
`server.py`: перегенерируй его командой `uv run python tools/gen_api_docs.py`.

## 4. Тег и GitHub Release

Тег ставится только по решению сопровождающего:

```bash
git tag -a vX.Y.Z -m "MirrorWAF X.Y.Z"
git push origin vX.Y.Z
```

Release notes — это секция `CHANGELOG.md` этой версии. Её можно скопировать в файл
и передать `gh`:

```bash
gh release create vX.Y.Z --title "MirrorWAF X.Y.Z" --notes-file RELEASE_NOTES.md
```

Или через веб: GitHub → Releases → Draft a new release → выбрать тег `vX.Y.Z` →
вставить текст секции → Publish release. Файл `RELEASE_NOTES.md` после релиза не
нужен — не коммить его.

## 5. Сборка `.exe` (только по явной просьбе)

Бинарники собираются вне обычного релиза и только по явной просьбе:

- `uv run python build.py` — PyInstaller, результат в `dist/` (`dist/` в `.gitignore`);
- `uv run python build_nuitka.py` — Nuitka.

Готовый `.exe` прикладывается к GitHub Release вручную. Подпись `.exe` (сертификат
кода) в репозитории не настроена: без сертификата и секретов CI подпись не делается.
