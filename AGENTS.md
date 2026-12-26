# MirrorWAF — заметки для агентов и контрибьюторов

Открытый проект (MIT). Публичный репозиторий: https://github.com/kizaex/MirrorWAF.
Перед изменениями прочитай этот файл и README.ru.md.

## Что где лежит

- `orchestrator.py` — CLI и вся логика сценариев: `mirror` («Зеркало»), `browser`
  (Geo-Resident Camoufox), `isolated` (Изолированный Sandbox), `system` (системный VPN).
  Точка входа: `python orchestrator.py`.
- `server.py` — стенд «Зеркало» (FastAPI + статическая страница `static/index.html`).
- `mirrorwaf/` — пакет: `browser_isolation.py` (Kill-Switch, изоляция, аудит),
  `geo_persona.py` (Geo-Resident и Sticky-железо), `proxy_parser.py` (парсинг ссылок и
  конфиг Xray), `reputation_gateways.py` (репутация IP, WAF, fraud), `bootstrap.py`
  (докачка Xray/Camoufox), `hwid.py`, `models.py`, `audit_render.py`.
- `tests/test_mirrorwaf.py` — автотесты (pytest/unittest).
- `build.py` (PyInstaller) и `build_nuitka.py` (Nuitka) — сборка `MirrorWAF.exe`.
- `crypt_keys.json` — публичный ключ v2RayTun для расшифровки `v2raytun://crypt/...`
  (см. README). Свои ключи Happ клади в `.runtime/crypt_keys.json` или `MIRRORWAF_CRYPT_KEYS`.

## Команды

```bat
uv sync                 :: зависимости (Python 3.11–3.13)
uv run python orchestrator.py
uv run python server.py
uv run pytest -q        :: автотесты
```

## Правила

- Не коммить `.env`, `.runtime/`, `*.db`, `*.pem`, логи и `dist/` — они в `.gitignore`.
- Ключи и токены — только через переменные окружения или `.env`, не в коде.
- Не добавляй в код лицензионные проверки, привязку к серверу и платные гейты: проект
  бесплатный и открытый.
- Комментарии и сообщения в консоли — на русском, в стиле остального кода.
- После изменений прогоняй `uv run pytest -q` и `python -m compileall -q orchestrator.py server.py mirrorwaf`.
- UI/браузерные изменения проверяй на ширине телефона и десктопа, если есть preview.
- Внешние сборки и релизы — только по явной просьбе.
