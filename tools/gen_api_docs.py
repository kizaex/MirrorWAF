"""Генерация docs/api.md из OpenAPI-схемы server.py (FastAPI).

    python tools/gen_api_docs.py           # перезаписать docs/api.md
    python tools/gen_api_docs.py --check   # сверить; код 1, если файл устарел

Текст детерминированный: test_api_docs_match_openapi в tests/test_mirrorwaf.py
сравнивает docs/api.md с тем, что отдаёт render_api_markdown(app.openapi()).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DOC_PATH = ROOT / "docs" / "api.md"
HEADER_NOTE = "<!-- Сгенерировано tools/gen_api_docs.py из OpenAPI-схемы server.py. Не правь вручную. -->"
METHODS = ("get", "post", "put", "patch", "delete")


def _cell(value: Any) -> str:
    text = str(value if value is not None else "").replace("|", "\\|").replace("\n", " ").strip()
    return text or "—"


def _schema_type(spec: dict[str, Any]) -> str:
    if not isinstance(spec, dict):
        return "any"
    if "$ref" in spec:
        return spec["$ref"].rsplit("/", 1)[-1]
    if "anyOf" in spec:
        parts = []
        for item in spec["anyOf"]:
            if item.get("type") == "null":
                parts.append("null")
            elif "$ref" in item:
                parts.append(item["$ref"].rsplit("/", 1)[-1])
            else:
                parts.append(_schema_type(item))
        return " | ".join(parts)
    kind = spec.get("type")
    if kind == "array":
        return f"list[{_schema_type(spec.get('items') or {})}]"
    if kind == "object" and isinstance(spec.get("additionalProperties"), dict):
        return f"map[str, {_schema_type(spec['additionalProperties'])}]"
    if "enum" in spec:
        return "enum(" + " | ".join(str(v) for v in spec["enum"]) + ")"
    fmt = spec.get("format")
    base = kind or ("object" if "properties" in spec else "any")
    return f"{base}({fmt})" if fmt else base


def render_api_markdown(schema: dict[str, Any]) -> str:
    """OpenAPI-схема -> Markdown-страница docs/api.md (без меток времени и случайного порядка)."""
    info = schema.get("info") or {}
    lines: list[str] = [HEADER_NOTE, "", f"# API стенда MirrorWAF (OpenAPI {schema.get('openapi', '?')})", ""]
    lines.append(str(info.get("description") or info.get("title") or "").strip())
    lines.append("")
    lines.append(f"Версия сервера: `{info.get('version', '?')}`.")
    lines.append("")
    lines += [
        "## Как пользоваться",
        "",
        "- Base URL локально: `http://127.0.0.1:8000` (порт задаёт `server.py`).",
        "- Авторизация `/api/*`: заголовок `X-Stand-Token` со значением `STAND_TOKEN` сервера. "
        "Прямой loopback-вызов оркестратора проходит без токена. `POST /api/telemetry` "
        "дополнительно принимает одноразовый page-token со страницы `/`.",
        "- Ошибки: `{\"error\": {\"code\", \"message\", \"details\"}}`; `422` — `validation_error`, "
        "`403` — `bad_token`, `429` — `rate_limited` с `Retry-After`, `500` — `internal_error`.",
        "- Заголовки ответа: `x-request-id` у всех запросов; `Cache-Control: no-store` на `/api/*`; "
        "CSP и `X-Frame-Options: DENY` на всех ответах.",
        "",
        "## Эндпоинты",
        "",
        "| Метод | Путь | Назначение |",
        "|---|---|---|",
    ]
    paths = schema.get("paths") or {}
    for path in sorted(paths):
        for method in METHODS:
            op = paths[path].get(method)
            if not op:
                continue
            summary = (op.get("summary") or (op.get("description") or "").split("\n")[0]).strip()
            lines.append(f"| `{method.upper()}` | `{path}` | {_cell(summary)} |")
    lines.append("")
    for path in sorted(paths):
        for method in METHODS:
            op = paths[path].get(method)
            if not op:
                continue
            lines.append(f"### `{method.upper()} {path}`")
            lines.append("")
            desc = (op.get("description") or op.get("summary") or "").strip()
            if desc:
                lines.append(desc)
                lines.append("")
            params = op.get("parameters") or []
            if params:
                lines += ["| Параметр | Где | Тип | Обязателен | По умолчанию |", "|---|---|---|---|---|"]
                for param in params:
                    spec = param.get("schema") or {}
                    default = spec.get("default", "—")
                    lines.append(
                        f"| `{param.get('name')}` | {param.get('in')} | {_cell(_schema_type(spec))} | "
                        f"{'да' if param.get('required') else 'нет'} | {_cell(default)} |"
                    )
                lines.append("")
            body = (op.get("requestBody") or {}).get("content") or {}
            for media, spec in body.items():
                body_schema = spec.get("schema") or {}
                ref = body_schema.get("$ref", "")
                model = ref.rsplit("/", 1)[-1] if ref else _schema_type(body_schema)
                lines.append(f"Тело запроса: `{media}` — модель **{model}** (см. «Модели»).")
                lines.append("")
            responses = op.get("responses") or {}
            lines += ["| Код | Описание | Схема ответа |", "|---|---|---|"]
            for code in sorted(responses, key=lambda c: (c == "default", c)):
                response = responses[code]
                content = response.get("content") or {}
                out = "—"
                if content:
                    spec = next(iter(content.values()))
                    resp_schema = spec.get("schema") or {}
                    if "$ref" in resp_schema:
                        out = resp_schema["$ref"].rsplit("/", 1)[-1]
                    elif resp_schema:
                        out = _schema_type(resp_schema)
                lines.append(f"| {code} | {_cell(response.get('description'))} | {_cell(out)} |")
            lines.append("")
    schemas = (schema.get("components") or {}).get("schemas") or {}
    if schemas:
        lines += ["## Модели", ""]
        for name in sorted(schemas):
            model = schemas[name]
            lines.append(f"### {name}")
            lines.append("")
            if model.get("description"):
                lines.append(str(model["description"]).strip())
                lines.append("")
            props = model.get("properties") or {}
            required = set(model.get("required") or [])
            if not props:
                lines.append("Без полей.")
                lines.append("")
                continue
            lines += ["| Поле | Тип | Обязательно | По умолчанию | Описание |", "|---|---|---|---|---|"]
            for field_name, prop in props.items():
                default = prop.get("default", "—")
                if isinstance(default, (list, dict)):
                    default = json.dumps(default, ensure_ascii=False)
                lines.append(
                    f"| `{field_name}` | {_cell(_schema_type(prop))} | "
                    f"{'да' if field_name in required else 'нет'} | {_cell(default)} | "
                    f"{_cell(prop.get('description') or prop.get('title') or '')} |"
                )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def load_openapi() -> dict[str, Any]:
    """OpenAPI-схема приложения server.py (туннель не поднимается)."""
    os.environ.setdefault("LAB_TUNNEL", "off")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import server

    return server.app.openapi()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="docs/api.md из OpenAPI-схемы server.py")
    parser.add_argument("--check", action="store_true", help="только проверить актуальность файла")
    args = parser.parse_args(argv)
    text = render_api_markdown(load_openapi())
    if args.check:
        current = DOC_PATH.read_text(encoding="utf-8") if DOC_PATH.is_file() else ""
        if current != text:
            print("docs/api.md устарел: запусти python tools/gen_api_docs.py")
            return 1
        print("docs/api.md актуален")
        return 0
    DOC_PATH.parent.mkdir(parents=True, exist_ok=True)
    DOC_PATH.write_text(text, encoding="utf-8")
    print(f"записано: {DOC_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
