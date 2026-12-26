"""Протокол проб MirrorWAF: контекст, результат и интерфейс Probe.

Проба — объект с именем и методом ``__call__(ctx) -> ProbeResult``:

* :class:`ProbeContext` — что проба знает о стенде: локальный SOCKS5-порт,
  таймаут и признак офлайн-режима;
* :class:`ProbeResult` — статус (``ok``/``warn``/``alert``/``unknown``),
  значение для отчёта и короткая заметка;
* :class:`Probe` — структурный тип для ``isinstance(..., Probe)`` и подсказок.

Новая проба: отдельный модуль или функция в этом пакете, тест в
``tests/test_mirrorwaf.py`` и вызов через :func:`run_probe`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

#: Статусы результата пробы — те же, что у строк «Рентгена».
STATUSES: tuple[str, ...] = ("ok", "warn", "alert", "unknown")

#: Общая метка офлайн-режима (--offline): её же печатают строки отчёта.
OFFLINE_MARK = "офлайн-режим: сеть отключена (--offline)"

#: Порт локального SOCKS5-входа Xray по умолчанию.
DEFAULT_RU_PORT = 10808


@dataclass
class ProbeContext:
    """Что проба знает о стенде."""

    port: int = DEFAULT_RU_PORT
    timeout: float = 12.0
    offline: bool = False


@dataclass
class ProbeResult:
    """Итог одной пробы: статус, значение для таблицы и короткая заметка."""

    name: str
    status: str = "unknown"
    value: Any = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"неизвестный статус пробы: {self.status!r}")


@runtime_checkable
class Probe(Protocol):
    """Интерфейс пробы: имя и вызов ``(ctx) -> ProbeResult``."""

    name: str

    def __call__(self, ctx: ProbeContext) -> ProbeResult: ...


def run_probe(probe: Probe, ctx: ProbeContext) -> ProbeResult:
    """Выполняет пробу; любое исключение превращается в статус ``unknown``."""
    try:
        result = probe(ctx)
    except Exception as exc:  # noqa: BLE001 - сбой пробы не роняет весь отчёт
        return ProbeResult(probe.name, "unknown", None, f"{type(exc).__name__}: {exc}")
    if not isinstance(result, ProbeResult):
        return ProbeResult(probe.name, "unknown", result, "проба вернула не ProbeResult")
    return result
