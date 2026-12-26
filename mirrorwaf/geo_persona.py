"""Движок Geo-Resident («реально местный житель») и согласованных пресетов железа для MirrorWAF.

Решает главные причины детекта антифродами (Cloudflare, DataDome, Akamai, Pixelscan, CreepJS):
1. Полная гео-консистентность по стране/городу выхода (65+ стран):
   - родной BCP-47 тег + реалистичная цепочка ``Accept-Language`` с весами (например для AR:
     ``es-AR,es;q=0.9,en-US;q=0.8,en;q=0.7``);
   - ``locale=[...]`` -> Camoufox выставляет ``navigator.language``, ``navigator.languages``,
     ``Intl.NumberFormat``, ``Intl.DateTimeFormat``, ``intl.locale.requested`` и голоса SpeechSynthesis;
   - точная ``TimeZone`` + координаты города (из MaxMind, либо из наших гео-шлюзов, либо столица страны).
2. Согласованный пул реального железа (OS <-> WebGL <-> CPU <-> Taskbar):
   - только реально записанные в БД Camoufox 0.5.9 пары ``(unmaskedVendor, unmaskedRenderer)`` под каждую ОС;
   - детерминированный выбор по ``seed`` (Sticky Fingerprint на профиль: куки + железо не скачут).
3. Импорт и экспорт cookies (JSON Playwright/EditThisCookie + Netscape ``cookies.txt``).
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CountryPersona:
    country_code: str
    primary_locale: str
    locales: tuple[str, ...]
    accept_language: str
    default_timezone: str
    default_city: str
    default_lat: float
    default_lon: float
    decimal_sep: str = "."


def _p(
    cc: str,
    primary: str,
    locales: tuple[str, ...],
    tz: str,
    city: str,
    lat: float,
    lon: float,
    dec: str = ".",
) -> CountryPersona:
    parts: list[str] = []
    q = 1.0
    for idx, tag in enumerate(locales):
        if idx == 0:
            parts.append(tag)
        else:
            q = max(0.5, round(1.0 - idx * 0.1, 1))
            parts.append(f"{tag};q={q:.1f}")
    return CountryPersona(
        country_code=cc,
        primary_locale=primary,
        locales=locales,
        accept_language=",".join(parts),
        default_timezone=tz,
        default_city=city,
        default_lat=lat,
        default_lon=lon,
        decimal_sep=dec,
    )


#: Полный справочник Geo-Persona (65+ стран).
COUNTRY_PERSONAS: dict[str, CountryPersona] = {
    # Латинская Америка
    "AR": _p("AR", "es-AR", ("es-AR", "es", "en-US", "en"), "America/Argentina/Buenos_Aires", "Buenos Aires", -34.6037, -58.3816, ","),
    "BR": _p("BR", "pt-BR", ("pt-BR", "pt", "en-US", "en"), "America/Sao_Paulo", "Sao Paulo", -23.5505, -46.6333, ","),
    "MX": _p("MX", "es-MX", ("es-MX", "es", "en-US", "en"), "America/Mexico_City", "Mexico City", 19.4326, -99.1332, "."),
    "CO": _p("CO", "es-CO", ("es-CO", "es", "en-US", "en"), "America/Bogota", "Bogota", 4.7110, -74.0721, ","),
    "CL": _p("CL", "es-CL", ("es-CL", "es", "en-US", "en"), "America/Santiago", "Santiago", -33.4489, -70.6693, ","),
    "PE": _p("PE", "es-PE", ("es-PE", "es", "en-US", "en"), "America/Lima", "Lima", -12.0464, -77.0428, "."),
    "UY": _p("UY", "es-UY", ("es-UY", "es", "en-US", "en"), "America/Montevideo", "Montevideo", -34.9011, -56.1645, ","),
    "EC": _p("EC", "es-EC", ("es-EC", "es", "en-US", "en"), "America/Guayaquil", "Quito", -0.1807, -78.4678, ","),
    "PY": _p("PY", "es-PY", ("es-PY", "es", "en-US", "en"), "America/Asuncion", "Asuncion", -25.2637, -57.5759, ","),
    "PA": _p("PA", "es-PA", ("es-PA", "es", "en-US", "en"), "America/Panama", "Panama City", 8.9824, -79.5199, "."),
    "CR": _p("CR", "es-CR", ("es-CR", "es", "en-US", "en"), "America/Costa_Rica", "San Jose", 9.9281, -84.0907, ","),
    # Северная Америка
    "US": _p("US", "en-US", ("en-US", "en"), "America/New_York", "New York", 40.7128, -74.0060, "."),
    "CA": _p("CA", "en-CA", ("en-CA", "en-US", "en", "fr-CA"), "America/Toronto", "Toronto", 43.6532, -79.3832, "."),
    # Западная и Северная Европа
    "GB": _p("GB", "en-GB", ("en-GB", "en-US", "en"), "Europe/London", "London", 51.5072, -0.1276, "."),
    "IE": _p("IE", "en-IE", ("en-IE", "en-GB", "en"), "Europe/Dublin", "Dublin", 53.3498, -6.2603, "."),
    "DE": _p("DE", "de-DE", ("de-DE", "de", "en-US", "en"), "Europe/Berlin", "Berlin", 52.5200, 13.4050, ","),
    "NL": _p("NL", "nl-NL", ("nl-NL", "nl", "en-US", "en"), "Europe/Amsterdam", "Amsterdam", 52.3676, 4.9041, ","),
    "FR": _p("FR", "fr-FR", ("fr-FR", "fr", "en-US", "en"), "Europe/Paris", "Paris", 48.8566, 2.3522, ","),
    "ES": _p("ES", "es-ES", ("es-ES", "es", "en-US", "en"), "Europe/Madrid", "Madrid", 40.4168, -3.7038, ","),
    "IT": _p("IT", "it-IT", ("it-IT", "it", "en-US", "en"), "Europe/Rome", "Rome", 41.9028, 12.4964, ","),
    "PT": _p("PT", "pt-PT", ("pt-PT", "pt", "en-US", "en"), "Europe/Lisbon", "Lisbon", 38.7223, -9.1393, ","),
    "AT": _p("AT", "de-AT", ("de-AT", "de", "en-US", "en"), "Europe/Vienna", "Vienna", 48.2082, 16.3738, ","),
    "CH": _p("CH", "de-CH", ("de-CH", "de", "fr-CH", "en"), "Europe/Zurich", "Zurich", 47.3769, 8.5417, "."),
    "BE": _p("BE", "nl-BE", ("nl-BE", "nl", "fr-BE", "en"), "Europe/Brussels", "Brussels", 50.8503, 4.3517, ","),
    "LU": _p("LU", "fr-LU", ("fr-LU", "de-LU", "en"), "Europe/Luxembourg", "Luxembourg", 49.6116, 6.1319, ","),
    "SE": _p("SE", "sv-SE", ("sv-SE", "sv", "en-US", "en"), "Europe/Stockholm", "Stockholm", 59.3293, 18.0686, ","),
    "NO": _p("NO", "nb-NO", ("nb-NO", "nb", "no", "en"), "Europe/Oslo", "Oslo", 59.9139, 10.7522, ","),
    "FI": _p("FI", "fi-FI", ("fi-FI", "fi", "en-US", "en"), "Europe/Helsinki", "Helsinki", 60.1699, 24.9384, ","),
    "DK": _p("DK", "da-DK", ("da-DK", "da", "en-US", "en"), "Europe/Copenhagen", "Copenhagen", 55.6761, 12.5683, ","),
    "IS": _p("IS", "is-IS", ("is-IS", "is", "en"), "Atlantic/Reykjavik", "Reykjavik", 64.1466, -21.9426, ","),
    # Восточная и Центральная Европа + СНГ
    "PL": _p("PL", "pl-PL", ("pl-PL", "pl", "en-US", "en"), "Europe/Warsaw", "Warsaw", 52.2297, 21.0122, ","),
    "CZ": _p("CZ", "cs-CZ", ("cs-CZ", "cs", "en-US", "en"), "Europe/Prague", "Prague", 50.0755, 14.4378, ","),
    "SK": _p("SK", "sk-SK", ("sk-SK", "sk", "cs", "en"), "Europe/Bratislava", "Bratislava", 48.1486, 17.1077, ","),
    "HU": _p("HU", "hu-HU", ("hu-HU", "hu", "en-US", "en"), "Europe/Budapest", "Budapest", 47.4979, 19.0402, ","),
    "RO": _p("RO", "ro-RO", ("ro-RO", "ro", "en-US", "en"), "Europe/Bucharest", "Bucharest", 44.4268, 26.1025, ","),
    "BG": _p("BG", "bg-BG", ("bg-BG", "bg", "en-US", "en"), "Europe/Sofia", "Sofia", 42.6977, 23.3219, ","),
    "GR": _p("GR", "el-GR", ("el-GR", "el", "en-US", "en"), "Europe/Athens", "Athens", 37.9838, 23.7275, ","),
    "HR": _p("HR", "hr-HR", ("hr-HR", "hr", "en-US", "en"), "Europe/Zagreb", "Zagreb", 45.8150, 15.9819, ","),
    "RS": _p("RS", "sr-RS", ("sr-RS", "sr", "en-US", "en"), "Europe/Belgrade", "Belgrade", 44.7866, 20.4489, ","),
    "SI": _p("SI", "sl-SI", ("sl-SI", "sl", "en-US", "en"), "Europe/Ljubljana", "Ljubljana", 46.0569, 14.5058, ","),
    "EE": _p("EE", "et-EE", ("et-EE", "et", "en-US", "en"), "Europe/Tallinn", "Tallinn", 59.4370, 24.7536, ","),
    "LV": _p("LV", "lv-LV", ("lv-LV", "lv", "en-US", "en"), "Europe/Riga", "Riga", 56.9496, 24.1052, ","),
    "LT": _p("LT", "lt-LT", ("lt-LT", "lt", "en-US", "en"), "Europe/Vilnius", "Vilnius", 54.6872, 25.2797, ","),
    "UA": _p("UA", "uk-UA", ("uk-UA", "uk", "ru", "en"), "Europe/Kyiv", "Kyiv", 50.4501, 30.5234, ","),
    "RU": _p("RU", "ru-RU", ("ru-RU", "ru", "en-US", "en"), "Europe/Moscow", "Moscow", 55.7558, 37.6173, ","),
    "BY": _p("BY", "ru-BY", ("ru-BY", "be-BY", "ru", "en"), "Europe/Minsk", "Minsk", 53.9006, 27.5590, ","),
    "KZ": _p("KZ", "ru-KZ", ("ru-KZ", "kk-KZ", "ru", "en"), "Asia/Almaty", "Almaty", 43.2220, 76.8512, ","),
    "MD": _p("MD", "ro-MD", ("ro-MD", "ro", "ru", "en"), "Europe/Chisinau", "Chisinau", 47.0105, 28.8638, ","),
    "GE": _p("GE", "ka-GE", ("ka-GE", "ka", "en-US", "en"), "Asia/Tbilisi", "Tbilisi", 41.7151, 44.8271, ","),
    "AM": _p("AM", "hy-AM", ("hy-AM", "hy", "ru", "en"), "Asia/Yerevan", "Yerevan", 40.1792, 44.4991, ","),
    "AZ": _p("AZ", "az-AZ", ("az-AZ", "az", "ru", "en"), "Asia/Baku", "Baku", 40.4093, 49.8671, ","),
    "CY": _p("CY", "el-CY", ("el-CY", "en-GB", "en"), "Asia/Nicosia", "Nicosia", 35.1856, 33.3823, ","),
    # Ближний Восток и Африка
    "TR": _p("TR", "tr-TR", ("tr-TR", "tr", "en-US", "en"), "Europe/Istanbul", "Istanbul", 41.0082, 28.9784, ","),
    "IL": _p("IL", "he-IL", ("he-IL", "he", "en-US", "en"), "Asia/Jerusalem", "Tel Aviv", 32.0853, 34.7818, "."),
    "AE": _p("AE", "ar-AE", ("ar-AE", "ar", "en-US", "en"), "Asia/Dubai", "Dubai", 25.2048, 55.2708, "."),
    "SA": _p("SA", "ar-SA", ("ar-SA", "ar", "en-US", "en"), "Asia/Riyadh", "Riyadh", 24.7136, 46.6753, "."),
    "EG": _p("EG", "ar-EG", ("ar-EG", "ar", "en-US", "en"), "Africa/Cairo", "Cairo", 30.0444, 31.2357, "."),
    "ZA": _p("ZA", "en-ZA", ("en-ZA", "en-GB", "en"), "Africa/Johannesburg", "Johannesburg", -26.2041, 28.0473, "."),
    "NG": _p("NG", "en-NG", ("en-NG", "en-GB", "en"), "Africa/Lagos", "Lagos", 6.5244, 3.3792, "."),
    # Азия и Океания
    "IN": _p("IN", "en-IN", ("en-IN", "hi-IN", "en-US", "en"), "Asia/Kolkata", "Mumbai", 19.0760, 72.8777, "."),
    "JP": _p("JP", "ja-JP", ("ja-JP", "ja", "en-US", "en"), "Asia/Tokyo", "Tokyo", 35.6762, 139.6503, "."),
    "KR": _p("KR", "ko-KR", ("ko-KR", "ko", "en-US", "en"), "Asia/Seoul", "Seoul", 37.5665, 126.9780, "."),
    "SG": _p("SG", "en-SG", ("en-SG", "en-GB", "en"), "Asia/Singapore", "Singapore", 1.3521, 103.8198, "."),
    "HK": _p("HK", "zh-HK", ("zh-HK", "zh-TW", "en-US", "en"), "Asia/Hong_Kong", "Hong Kong", 22.3193, 114.1694, "."),
    "TW": _p("TW", "zh-TW", ("zh-TW", "zh", "en-US", "en"), "Asia/Taipei", "Taipei", 25.0330, 121.5654, "."),
    "TH": _p("TH", "th-TH", ("th-TH", "th", "en-US", "en"), "Asia/Bangkok", "Bangkok", 13.7563, 100.5018, "."),
    "VN": _p("VN", "vi-VN", ("vi-VN", "vi", "en-US", "en"), "Asia/Ho_Chi_Minh", "Ho Chi Minh City", 10.8231, 106.6297, ","),
    "ID": _p("ID", "id-ID", ("id-ID", "id", "en-US", "en"), "Asia/Jakarta", "Jakarta", -6.2088, 106.8456, ","),
    "MY": _p("MY", "ms-MY", ("ms-MY", "en-MY", "en"), "Asia/Kuala_Lumpur", "Kuala Lumpur", 3.1390, 101.6869, "."),
    "PH": _p("PH", "en-PH", ("en-PH", "en-US", "en"), "Asia/Manila", "Manila", 14.5995, 120.9842, "."),
    "AU": _p("AU", "en-AU", ("en-AU", "en-GB", "en"), "Australia/Sydney", "Sydney", -33.8688, 151.2093, "."),
    "NZ": _p("NZ", "en-NZ", ("en-NZ", "en-AU", "en"), "Pacific/Auckland", "Auckland", -36.8509, 174.7645, "."),
}

DEFAULT_PERSONA = COUNTRY_PERSONAS["US"]


def persona_for_country(country_code: str | None) -> CountryPersona:
    code = str(country_code or "").strip().upper()
    return COUNTRY_PERSONAS.get(code, DEFAULT_PERSONA)


def persona_for_locale(locale: str | None) -> CountryPersona:
    """Подбирает Geo-Persona по BCP-47 локали (например ``es-AR`` -> Аргентина)."""
    raw = str(locale or "").strip().replace("_", "-")
    if "-" in raw:
        region = raw.split("-", 1)[1].upper()
        if region in COUNTRY_PERSONAS:
            return COUNTRY_PERSONAS[region]
    low = raw.lower()
    for p in COUNTRY_PERSONAS.values():
        if p.primary_locale.lower() == low:
            return p
    return DEFAULT_PERSONA


# ---------------------------------------------------------------------------
# Согласованные аппаратные пресеты из БД Camoufox 0.5.9 (OS <-> WebGL <-> CPU)
# ---------------------------------------------------------------------------

#: Только проверенные пары (unmaskedVendor, unmaskedRenderer), присутствующие в camoufox.webgl.firefox_gpus().
OS_VERIFIED_GPUS: dict[str, tuple[tuple[str, str], ...]] = {
    "windows": (
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar"),
        ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar"),
        ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar"),
        ("Google Inc. (AMD)", "ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar"),
    ),
    "macos": (
        ("Apple", "Apple M1, or similar"),
        ("Intel Inc.", "Intel(R) HD Graphics, or similar"),
    ),
    "linux": (
        ("Intel", "Intel(R) HD Graphics, or similar"),
        ("AMD", "Radeon R9 200 Series, or similar"),
        ("NVIDIA Corporation", "NVIDIA GeForce GTX 480, or similar"),
    ),
}

#: Типичное число логических ядер современного десктопа (чётные, >=4).
OS_CORES_POOL: dict[str, tuple[int, ...]] = {
    "windows": (8, 12, 16, 8, 12),
    "macos": (8, 10, 12),
    "linux": (8, 12, 16),
}

#: Высота системной панели задач / меню: берём консервативный отступ (Win11=48px),
#: чтобы гарантированно выполнялось ``window.outerHeight <= screen.availHeight``.
OS_TASKBAR_HEIGHT: dict[str, tuple[int, ...]] = {
    "windows": (48,),
    "macos": (80,),
    "linux": (48,),
}


@dataclass(frozen=True)
class HardwarePreset:
    os_platform: str
    webgl_vendor: str
    webgl_renderer: str
    cores: int
    taskbar_height: int
    seed: str

    def webgl_pair(self) -> tuple[str, str]:
        return (self.webgl_vendor, self.webgl_renderer)

    def window_size(self, screen_res: tuple[int, int]) -> tuple[int, int]:
        """Реалистичный размер развёрнутого окна (не вылезает за панель задач)."""
        w, h = screen_res
        avail_h = max(600, h - self.taskbar_height)
        return (w, avail_h)


def select_hardware_preset(
    os_platform: str = "windows",
    *,
    seed: str | None = None,
    explicit_webgl: tuple[str, str] | None = None,
    explicit_cores: int | None = None,
) -> HardwarePreset:
    """Выбирает OS-согласованный аппаратный пресет из проверенной БД Camoufox 0.5.9."""
    plat = (os_platform or "windows").strip().lower()
    if plat not in OS_VERIFIED_GPUS:
        plat = "windows"
    seed_str = seed or hashlib.sha256(f"{plat}:{random.random()}".encode()).hexdigest()[:16]
    rng = random.Random(int(hashlib.sha256(seed_str.encode()).hexdigest()[:12], 16))
    gpus = OS_VERIFIED_GPUS[plat]
    vendor, renderer = explicit_webgl if explicit_webgl else rng.choice(gpus)
    # Если передан GPU от чужой ОС — принудительно меняем на корректный для текущей ОС!
    if (vendor, renderer) not in gpus:
        vendor, renderer = rng.choice(gpus)
    cores = explicit_cores if (explicit_cores and explicit_cores >= 4) else rng.choice(OS_CORES_POOL[plat])
    taskbar = rng.choice(OS_TASKBAR_HEIGHT[plat])
    return HardwarePreset(
        os_platform=plat,
        webgl_vendor=vendor,
        webgl_renderer=renderer,
        cores=cores,
        taskbar_height=taskbar,
        seed=seed_str,
    )


def resolve_geo_coords(
    exit_ip: str,
    country_code: str = "",
    *,
    lat: float | None = None,
    lon: float | None = None,
    timezone_name: str = "",
) -> dict[str, Any]:
    """Проверяет наличие IP в MaxMind базе Camoufox; иначе готовит согласованный fallback."""
    persona = persona_for_country(country_code)
    maxmind_ok = False
    if exit_ip:
        try:
            from camoufox.geolocation import get_geolocation

            geo = get_geolocation(exit_ip)
            maxmind_ok = True
            return {
                "maxmind_ok": True,
                "geoip": exit_ip,
                "latitude": geo.latitude,
                "longitude": geo.longitude,
                "timezone": timezone_name or geo.timezone,
                "accuracy": geo.accuracy or 42.0,
                "persona": persona,
            }
        except Exception:  # noqa: BLE001
            maxmind_ok = False

    # Fallback: координаты из ipapi.is / ip-api / ipwho.is, либо центр столицы страны с лёгким джиттером (~1-2 км)
    rng = random.Random(hashlib.sha256((exit_ip or persona.country_code).encode()).hexdigest())
    use_lat = float(lat) if isinstance(lat, (int, float)) else (persona.default_lat + rng.uniform(-0.015, 0.015))
    use_lon = float(lon) if isinstance(lon, (int, float)) else (persona.default_lon + rng.uniform(-0.015, 0.015))
    return {
        "maxmind_ok": maxmind_ok,
        "geoip": False,
        "latitude": round(use_lat, 5),
        "longitude": round(use_lon, 5),
        "timezone": timezone_name or persona.default_timezone,
        "accuracy": round(rng.uniform(28.0, 85.0), 1),
        "persona": persona,
    }


# ---------------------------------------------------------------------------
# Импорт / экспорт Cookies (JSON Playwright/EditThisCookie + Netscape cookies.txt)
# ---------------------------------------------------------------------------


def parse_cookies_file(path: Path) -> list[dict[str, Any]]:
    """Читает cookies из JSON (Playwright / EditThisCookie) или Netscape cookies.txt в формат Playwright."""
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []

    if text.startswith(("[", "{")):
        raw = json.loads(text)
        items = raw.get("cookies", []) if isinstance(raw, dict) else raw
        out: list[dict[str, Any]] = []
        for c in items:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "").strip()
            domain = str(c.get("domain") or "").strip()
            if not name or not domain:
                continue
            same_site_raw = str(c.get("sameSite") or "Lax").strip().lower()
            same_site = {"strict": "Strict", "lax": "Lax", "none": "None", "no_restriction": "None"}.get(
                same_site_raw, "Lax"
            )
            cookie: dict[str, Any] = {
                "name": name,
                "value": str(c.get("value") or ""),
                "domain": domain,
                "path": str(c.get("path") or "/"),
                "httpOnly": bool(c.get("httpOnly", False)),
                "secure": bool(c.get("secure", same_site == "None")),
                "sameSite": same_site,
            }
            exp = c.get("expires", c.get("expirationDate"))
            if isinstance(exp, (int, float)) and exp > 0:
                cookie["expires"] = float(exp)
            out.append(cookie)
        return out

    # Netscape cookies.txt
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or (line.startswith("#") and not line.startswith("#HttpOnly_")):
            continue
        http_only = line.startswith("#HttpOnly_")
        if http_only:
            line = line[len("#HttpOnly_"):]
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        domain, _flag, cpath, secure_s, exp_s, name, value = parts[:7]
        try:
            exp_val = float(exp_s)
        except ValueError:
            exp_val = -1.0
        cookie = {
            "name": name,
            "value": value,
            "domain": domain,
            "path": cpath or "/",
            "httpOnly": http_only,
            "secure": secure_s.upper() == "TRUE",
            "sameSite": "Lax",
        }
        if exp_val > 0:
            cookie["expires"] = exp_val
        out.append(cookie)
    return out


def export_cookies_json(cookies: list[dict[str, Any]], dest: Path) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(cookies, ensure_ascii=False, indent=2), encoding="utf-8")
    return len(cookies)
