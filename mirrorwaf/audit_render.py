"""Отрисовка отчёта аудита изоляции браузера в консоли."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from .models import IsolationAuditReport


def render_isolation_audit(console: Console, report: IsolationAuditReport) -> None:
    table = Table(
        title=f"Аудит изоляции браузера — {report.score}/100 ({'OK' if report.passed else 'БЛОК'})",
        show_header=True,
        header_style="bold",
    )
    table.add_column("проверка", no_wrap=True)
    table.add_column("статус", no_wrap=True)
    table.add_column("детали", overflow="fold")
    styles = {"ok": "[green]OK[/green]", "warn": "[yellow]ПРЕДУПР.[/yellow]", "fail": "[bold red]ОШИБКА[/bold red]"}
    for item in report.checks:
        table.add_row(item.name, styles.get(item.status, item.status), item.detail)
    console.print(table)
