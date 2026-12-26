# MirrorWAF — план развития (open-source)

Составлен по сравнению публичного репозитория `kizaex/MirrorWAF` (v1.1.0) с текущей
open-source редакцией и по разбору того, чего не хватает продукту.

Легенда: `[x]` — сделано в этой редакции, `[ ]` — запланировано, `[~]` — сделано частично.

## Этап 0. Синхронизация с публичным репозиторием и оформление

- [x] Убраны платный гейт, лицензии, админка, биллинг, сервер регистрации и `deploy/`.
- [x] Пакет переименован `mirrorwaf_pro` → `mirrorwaf`, «Pro» из кода и сборок убран.
- [x] `README.ru.md`: разделы «Что вы получите», «Кому это нужно», «Участие», «Звезда проекту»,
      актуальное меню 1–7 и описание `--isolated` / `--ephemeral` / `--paranoid` / Geo-Resident.
- [x] `README.md`: `What you get`, `Who it is for`, `How it works`, `Contents`, `Language`,
      `Contributing`, `Star the project`, бейдж CI.
- [x] `docs/emblem.md` — как устроена печать марки Брайля.
- [x] Версии приведены к `1.2.0` (`pyproject.toml`, `server.py`, `mirrorwaf/__init__.py`).
- [x] Метаданные `pyproject.toml`: keywords, classifiers, авторы, ссылки на проект.
- [x] `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `AGENTS.md`.
- [x] Шаблоны репозитория: `.github/ISSUE_TEMPLATE/`, `PULL_REQUEST_TEMPLATE.md`,
      `dependabot.yml`, CI (compile + сверка версии + pytest).
- [x] Удалён личный путь разработчика из `start_mirrorwaf.bat` и `find_xray`.

## Этап 1. Быстрые улучшения CLI (сделано)

- [x] `--version` — версия одной строкой.
- [x] `--doctor` — самодиагностика без сети и без запуска туннеля.
- [x] `--config FILE` — значения по умолчанию из JSON/TOML-файла.

## Этап 2. Тесты и качество кода (сделано, кроме прогона линтеров)

- [x] Тесты `server.py`: эндпоинты, page-token, rate-limit, `/api/telemetry/latest` (плюс ограничитель частоты `POST /api/telemetry`: `LAB_RATE_LIMIT`/`LAB_RATE_WINDOW`, ответ 429).
- [x] Тесты WAF/HTTP-проб, `--system-proxy` (через моки Win32), `--leak-load`.
- [x] Покрытие Geo-Persona по странам и парсера ссылок на битых входах (fuzz); фаззинг нашёл и закрыл падения `urlsplit`/`.port` в `mirrorwaf/proxy_parser.py`.
- [~] `ruff check` и `mypy` — в CI (job `quality`) и локально чисто; матрица Python 3.11 / 3.12 / 3.13; `ruff format` в CI пока нет.
- [x] Контрактные тесты для `tools/bake_art.py` и `static/fp.js` (синтаксис `node --check`, ключи `base.extended` = `ExtendedTelemetry`, MAGIC арта).

## Этап 3. Продуктовые функции (частично)

- [x] Экспорт отчёта «Зеркала» в JSON и HTML (`--export-json`, `--export-html`).
- [x] История замеров в `.runtime/history.jsonl` и `--history [N]`: построчное сравнение соседних прогонов (`history_delta`), итог по окну (`history_overview`).
- [x] `--dry-run`: разобрать ссылку, показать узлы и план без запуска туннеля.
- [x] Профили сценариев в конфиге: секция `profiles` и выбор `--scenario ИМЯ` (флаг `--profile` занят профилем браузера).
- [x] Локализация RU/EN: таблица `TRANSLATIONS`, `--lang`, переводы отчёта, истории,
  ошибок, `--doctor` (включая `--json`), глубокой диагностики (вердикты трассы, аудит
  изоляции браузера, компоненты, пробы) и сообщений прогона.
- [x] Интерактивная сессия в духе Codex CLI без аргументов: приглашение `›`, вставка
  ссылки, slash-команды (`/mode`, `/lang`, `/doctor`, `/history`, `/stop`, `/clear`, `/quit`).
- [x] `--doctor --json` и машинночитаемые коды выхода (`0/1/2/3/4/130`, `EXIT_CODES_HELP` в `--help`).
- [x] Копирование таблицы отчёта и истории в буфер обмена (`--copy`: clip / xclip / wl-copy / pbcopy / PowerShell / tkinter).
- [x] Кэш репутации и геоданных `.runtime/probes_cache.json` с TTL и оффлайн-режим `--offline` (устаревшие записи старше 30 дней отбрасываются).

## Этап 4. Архитектура (частично)

- [ ] Разбить `orchestrator.py` (~8500 строк) на пакеты: CLI, пробы, стенд, geo, UI.
- [x] Вынести HTTP-примитивы и WAF-пробы в `mirrorwaf/probes/` (`base.py`, `http.py`, `waf.py`) и описать их протокол.
- [ ] Плагины-провайдеры проверок и обновляемые списки репутации.
- [x] Автодокументация API стенда: `tools/gen_api_docs.py` → `docs/api.md`, режим `--check` для CI.

## Этап 5. Платформа и протоколы (частично)

- [~] Linux и macOS: обёртка системного прокси (`mirrorwaf/system_proxy.py`), остальные процессы и пути пока Win32.
- [~] Подписки hysteria2 / tuic / sing-box: распознаются и пропускаются с понятным сообщением, конвертации в Xray нет.
- [ ] Автообновление приложения и подпись `.exe` (SmartScreen).
- [~] Проверка SHA-256 Xray (пин `bin/xray.sha256` / digest релиза) и cloudflared (checksum релиза) есть; шага сборки `.exe` в CI нет.

## Этап 6. Релизный процесс (частично)

- [~] Теги и release notes из `CHANGELOG.md`: порядок описан в `docs/RELEASING.md`, автоматического скрипта выпуска нет.
- [x] Проверка целостности `crypt_keys.json` (`verify_crypt_keys`, отчёт в `--doctor`) и политика ротации ключей (`SECURITY.md`).
- [x] Регулярный Dependabot-обзор и статический анализ безопасности (CodeQL).
