# История изменений MirrorWAF

## 1.2.0 — open-source редакция

- Интерактивная сессия в духе Codex CLI: запуск без аргументов в терминале открывает
  приглашение `›` — вставь ссылку и нажми Enter; slash-команды `/mode`, `/lang`, `/doctor`,
  `/history`, `/stop`, `/clear`, `/quit`; история ввода (↑/↓) и Tab-дополнение на Windows;
  текст не-ссылка получает подсказку вместо трассировки; выбранный сценарий запоминается.
- Локализация RU/EN доведена до глубокой диагностики: `--doctor` (обычный и `--json`),
  `--history`, вердикты трассы, аудит изоляции браузера, компоненты, пробы и сообщения
  прогона. Исправлено: `--doctor` и `--history` теперь применяют `--lang`/сохранённый язык,
  правило `порт N: свободен` больше не перехватывается общим `%s свободен`.
- Тесты: интерактивная сессия (`TestInteractiveShell`), английская диагностика
  (`TestEnglishDiagnostics`).

- Сервер стенда: ограничитель частоты `POST /api/telemetry` (`LAB_RATE_LIMIT`, `LAB_RATE_WINDOW`),
  ответ `429` с `Retry-After` и контрактным телом `rate_limited`.
- Парсер ссылок (`mirrorwaf/proxy_parser.py`): битые порты, незакрытый IPv6 и не-ASCII в хосте
  больше не роняют разбор — возвращается `None` / `False`.
- CLI: `--export-json ФАЙЛ`, `--export-html ФАЙЛ` (автономная страница для телефона),
  `--history [N]` (`.runtime/history.jsonl`, до 500 записей; сравнение соседних прогонов),
  `--dry-run`, профили сценариев в `--config` (`profiles` + `--scenario ИМЯ`).
- CLI: `--doctor --json` (один JSON-объект со схемой `mirrorwaf.doctor.v1`) и машинночитаемые
  коды выхода `0/1/2/3/4/130` (описаны в `--help` и README, раздел «Коды выхода» / «Exit codes»).
- CLI: `--copy` — таблица отчёта или история проверок в буфер обмена (`clip`, `xclip`, `wl-copy`,
  `pbcopy`, PowerShell, tkinter).
- CLI: `--offline` — без сети, только кэш репутации и геоданных `.runtime/probes_cache.json`
  (TTL, записи старше 30 дней отбрасываются).
- `mirrorwaf/probes/`: HTTP-примитивы и WAF-пробы вынесены из `orchestrator.py` с протоколом
  `ProbeContext` / `ProbeResult` / `run_probe`; ответ SOCKS5 на CONNECT разбирается по RFC 1928
  (`read_socks5_reply`: IPv4 / домен / IPv6, чтение ровно нужного числа байт, ошибки прокси).
- `mirrorwaf/system_proxy.py`: системный прокси для Linux/macOS (экспериментально); подписки
  с hysteria2 / tuic / sing-box распознаются и пропускаются с понятным сообщением.
- Проверка SHA-256: Xray (пин `bin/xray.sha256` или digest из релиза) и cloudflared (checksum релиза).
- `--doctor`: проверка `crypt_keys.json` (`verify_crypt_keys` — JSON, RSA PKCS#8 ≥ 2048 бит, дубли;
  битый файл — FAIL); политика ротации ключей — в `SECURITY.md`.
- `tools/gen_api_docs.py` → `docs/api.md`: автодокументация API стенда, режим `--check` для CI;
  `docs/RELEASING.md` — порядок выпуска; `.github/workflows/codeql.yml` — CodeQL.
- Тесты: сервер (эндпоинты, page-token, rate-limit, кэш гео), пробы WAF/HTTP/Cloudflare/гео,
  `--system-proxy` на фейковом реестре, `--leak-load`, Geo-Persona по всем странам, фаззинг
  парсеров, контракты арта и `static/fp.js`, `verify_crypt_keys`, `--doctor --json`, коды выхода,
  кэш и `--offline`, `history_delta`, `mirrorwaf/probes`, `docs/api.md`.
- CI: матрица Python 3.11–3.13, синтаксис, сверка версии, `docs/api.md`, pytest, job `quality`
  (ruff + mypy).
- Вывод в пайп или файл на Windows больше не падает с `UnicodeEncodeError`: `stdout`/`stderr`
  переключаются в UTF-8, `--doctor` и `--json` работают в перенаправленном выводе.
- Сборка: `build.py` исключает из бандла `setuptools`, `pkg_resources` и `_distutils_hack`.

- Платная часть удалена: жёсткий гейт входа, лицензии Ed25519, сервер авторизации, админка,
  биллинг, email-верификация, `deploy/`. Программа запускается без входа и аккаунта.
- Пакет переименован `mirrorwaf_pro` → `mirrorwaf`; брендинг «Pro» убран из кода, сборок и скриптов.
- В одной редакции собраны функции обеих веток: `--isolated` / `--ephemeral` / `--paranoid`,
  Geo-Resident, профили с Sticky-железом, репутация узлов, компоненты из меню.
- Новое: `--version`, `--doctor` (самодиагностика), `--config FILE` (JSON/TOML).
- Удалены личный путь разработчика из `start_mirrorwaf.bat` и `find_xray`.
- Документация: README.ru (раздел «Что вы получите», «Кому это нужно», «Участие», «Звезда проекту»),
  README.md (English), `docs/emblem.md`, `docs/ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`.
- Репозиторий: CI (compile + версия + pytest), шаблоны issue/PR, Dependabot.
- Зависимости: убраны `cryptography` и `python-dotenv`; обновлён `uv.lock`.

## 1.1.0

- Публичный релиз исходной бесплатной версии (совпадает с `kizaex/MirrorWAF`).

## 1.0.0

- Первый публичный релиз: сценарии `mirror`, `browser`, `system`, стенд «Зеркало», Self-Fix Engine.
