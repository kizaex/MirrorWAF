"""WAF-проба: матрица реальных WAF-шлюзов через SOCKS5 и проба по протоколу."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .base import DEFAULT_RU_PORT, OFFLINE_MARK, ProbeContext, ProbeResult

#: Матрица реальных WAF/антибот-шлюзов для проверки пропуска узла.
WAF_TARGETS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "https://discord.com/"),
    ("akamai", "https://www.akamai.com/"),
    ("cloudfront", "https://aws.amazon.com/robots.txt"),
    ("google", "https://www.google.com/recaptcha/api.js"),
)

#: URL, который проверяется, если свой не передан.
DEFAULT_PROBE_URL = "https://discord.com/"


def _make_waf_client(port: int, timeout: float):
    # _make_client живёт в reputation_gateways: смотрим его в момент вызова,
    # чтобы тесты и вызывающий код могли подменить клиент в одном месте.
    from mirrorwaf import reputation_gateways

    return reputation_gateways._make_client(port, timeout)


def _probe_single_waf(name: str, url: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        with _make_waf_client(port, timeout) as client:
            resp = client.get(url)
    except Exception as exc:  # noqa: BLE001
        return {
            "name": name,
            "url": url,
            "status_code": 0,
            "verdict": "timeout",
            "blocked": False,
            "error": f"{type(exc).__name__}: {exc}"[:120],
        }
    body = (resp.text or "")[:6000].lower()
    cf_mitigated = bool(resp.headers.get("cf-mitigated"))
    is_challenge = (
        cf_mitigated
        or "cf-chl" in body
        or "just a moment" in body
        or "attention required" in body
        or "captcha-delivery" in body
        or "datadome" in body
        or "access denied" in body and resp.status_code == 403
    )
    if resp.status_code in (403, 429, 503) or is_challenge:
        verdict = "challenge" if is_challenge and resp.status_code != 403 else "blocked"
        return {
            "name": name,
            "url": url,
            "status_code": resp.status_code,
            "verdict": verdict,
            "blocked": True,
            "mitigated": cf_mitigated,
            "error": "",
        }
    return {
        "name": name,
        "url": url,
        "status_code": resp.status_code,
        "verdict": "pass",
        "blocked": False,
        "mitigated": False,
        "error": "",
    }


def probe_waf_matrix(
    port: int,
    *,
    custom_url: str | None = None,
    timeout: float = 10.0,
    offline: bool = False,
) -> dict[str, Any]:
    """Параллельная проверка узла по матрице реальных WAF (Cloudflare, Akamai, CloudFront, Google).

    В офлайн-режиме запросов нет: возвращается «нет данных» с error=OFFLINE_MARK.
    """
    if offline:
        return {"url": custom_url or DEFAULT_PROBE_URL, "blocked": False, "status_code": 0,
                "error": OFFLINE_MARK}
    targets = list(WAF_TARGETS)
    if custom_url:
        targets = [("custom", custom_url)] + targets

    per_site: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=len(targets)) as pool:
        futs = {pool.submit(_probe_single_waf, name, url, port, timeout): name for name, url in targets}
        for fut in as_completed(futs):
            item = fut.result()
            per_site[item["name"]] = item

    passed = [k for k, v in per_site.items() if v["verdict"] == "pass"]
    blocked_list = [k for k, v in per_site.items() if v["blocked"]]
    primary = per_site.get("custom") or per_site.get("cloudflare") or next(iter(per_site.values()))

    # Блокировка считается подтверждённой, если заблокирован основной WAF или >=2 независимых.
    overall_blocked = bool(primary.get("blocked")) or len(blocked_list) >= 2
    return {
        "url": primary.get("url", ""),
        "status_code": primary.get("status_code", 0),
        "blocked": overall_blocked,
        "mitigated": bool(primary.get("mitigated")),
        "error": "" if (passed or blocked_list) else str(primary.get("error") or "таймаут"),
        "passed": sorted(passed),
        "blocked_by": sorted(blocked_list),
        "matrix": per_site,
    }


class WafProbe:
    """Матрица WAF как проба по протоколу из ``base.py``.

    Статус: ``ok`` — все шлюзы пропустили, ``alert`` — узел заблокирован WAF,
    ``warn`` — часть шлюзов заблокирована или часть не ответила, ``unknown`` —
    нет данных (таймаут или офлайн-режим).
    """

    name = "waf"

    def __call__(self, ctx: ProbeContext) -> ProbeResult:
        matrix = probe_waf_matrix(ctx.port, timeout=ctx.timeout, offline=ctx.offline)
        if matrix.get("error"):
            return ProbeResult(self.name, "unknown", matrix, str(matrix["error"]))
        passed = matrix.get("passed") or []
        blocked = matrix.get("blocked_by") or []
        total = len(passed) + len(blocked)
        if matrix.get("blocked"):
            status = "alert"
        elif blocked:
            status = "warn"
        elif total and len(passed) == total:
            status = "ok"
        else:
            status = "unknown"
        detail = f"пропущено {len(passed)} из {total}" + (f", блокируют: {', '.join(blocked)}" if blocked else "")
        return ProbeResult(self.name, status, matrix, detail)


WAF_PROBE = WafProbe()

__all__ = ["WAF_TARGETS", "DEFAULT_PROBE_URL", "probe_waf_matrix", "waf_probe", "WafProbe", "WAF_PROBE"]


def waf_probe(
    port: int = DEFAULT_RU_PORT,
    url: str | None = None,
    timeout: float = 12.0,
    *,
    offline: bool = False,
) -> dict[str, Any]:
    """Матрица WAF через SOCKS5 с готовым ответом «нет данных» для офлайна и без httpx."""
    if offline:
        return {"url": url or DEFAULT_PROBE_URL, "blocked": False, "status_code": 0, "error": OFFLINE_MARK}
    from . import http

    if http.httpx is None:
        return {"url": url or DEFAULT_PROBE_URL, "blocked": False, "status_code": 0, "error": "httpx недоступен"}
    return probe_waf_matrix(port, custom_url=url, timeout=timeout)
