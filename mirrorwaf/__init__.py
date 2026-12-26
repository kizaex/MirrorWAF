"""MirrorWAF — изоляция антидетект-браузера, Geo-Persona, оценка узлов и парсинг подписок."""

from .models import (
    IsolationAuditReport,
    IsolationMode,
    IsolationPolicy,
)

__version__ = "1.2.0"

__all__ = [
    "IsolationAuditReport",
    "IsolationMode",
    "IsolationPolicy",
    "__version__",
]
