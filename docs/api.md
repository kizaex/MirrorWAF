<!-- Сгенерировано tools/gen_api_docs.py из OpenAPI-схемы server.py. Не правь вручную. -->

# API стенда MirrorWAF (OpenAPI 3.1.0)

Локальный стенд аудита утечек метаданных: сервер-анализатор MirrorWAF.

Версия сервера: `1.2.0`.

## Как пользоваться

- Base URL локально: `http://127.0.0.1:8000` (порт задаёт `server.py`).
- Авторизация `/api/*`: заголовок `X-Stand-Token` со значением `STAND_TOKEN` сервера. Прямой loopback-вызов оркестратора проходит без токена. `POST /api/telemetry` дополнительно принимает одноразовый page-token со страницы `/`.
- Ошибки: `{"error": {"code", "message", "details"}}`; `422` — `validation_error`, `403` — `bad_token`, `429` — `rate_limited` с `Retry-After`, `500` — `internal_error`.
- Заголовки ответа: `x-request-id` у всех запросов; `Cache-Control: no-store` на `/api/*`; CSP и `X-Frame-Options: DENY` на всех ответах.

## Эндпоинты

| Метод | Путь | Назначение |
|---|---|---|
| `GET` | `/` | Страница-зонд с одноразовым page-token |
| `GET` | `/api/inspect` | Снимок запроса: IP, заголовки, гео и признаки прокси |
| `GET` | `/api/self-fix` | Журнал автоисправлений оркестратора |
| `POST` | `/api/telemetry` | Телеметрия браузера → вердикты и оценка |
| `GET` | `/api/telemetry/latest` | Последний срез телеметрии |
| `GET` | `/healthz` | Проверка живости стенда |
| `GET` | `/static/art.txt` | Логотип стенда (текст) |
| `GET` | `/static/fp.js` | Сбор отпечатка браузера (JS) |

### `GET /`

Отдаёт страницу-зонд с одноразовым токеном страницы.

Стенд живёт за публичным trycloudflare, поэтому в HTML кладётся не сам
STAND_TOKEN, а HMAC-производная, привязанная к IP клиента и окну времени:
её хватает на POST /api/telemetry и нельзя использовать для чтения среза,
/api/inspect или /api/self-fix.

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | — |

### `GET /api/inspect`

Снимок запроса: IP, заголовки, гео и признаки прокси

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | object |

### `GET /api/self-fix`

Журнал автоисправлений оркестратора из .runtime/self_fix.json.

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | object |

### `POST /api/telemetry`

Телеметрия браузера → вердикты и оценка

Тело запроса: `application/json` — модель **BrowserTelemetry** (см. «Модели»).

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | object |
| 422 | Validation Error | HTTPValidationError |

### `GET /api/telemetry/latest`

Последний срез телеметрии для оркестратора (режим «Зеркало»).

``since`` — значение ``seq`` до прогона: оркестратор ждёт, пока придёт
строго новый срез, а не ответ от прошлого запуска.

| Параметр | Где | Тип | Обязателен | По умолчанию |
|---|---|---|---|---|
| `since` | query | integer | нет | 0 |

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | object |
| 422 | Validation Error | HTTPValidationError |

### `GET /healthz`

Проверка живости стенда

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | object |

### `GET /static/art.txt`

Логотип стенда (текст)

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | — |

### `GET /static/fp.js`

Сбор отпечатка браузера (JS)

| Код | Описание | Схема ответа |
|---|---|---|
| 200 | Successful Response | — |

## Модели

### BrowserTelemetry

| Поле | Тип | Обязательно | По умолчанию | Описание |
|---|---|---|---|---|
| `user_agent` | string | да | — | User Agent |
| `platform` | string \| null | нет | — | Platform |
| `ua_data` | UADataInfo \| null | нет | — | — |
| `language` | string \| null | нет | — | Language |
| `languages` | list[string] \| null | нет | — | Languages |
| `timezone` | string \| null | нет | — | Timezone |
| `timezone_offset_min` | integer \| null | нет | — | Timezone Offset Min |
| `screen` | ScreenInfo \| null | нет | — | — |
| `webrtc_ips` | list[string] | нет | — | Webrtc Ips |
| `session_hint` | string \| null | нет | — | Session Hint |
| `extended` | ExtendedTelemetry \| null | нет | — | — |

### ExtendedTelemetry

Расширенные клиентские метрики: отпечатки и устройства.

Хэши canvas_*_first/second и audio_*_first/second — два независимых
замера одной процедуры: несовпадение пары означает нестабильный
случайный шум (антидетект-защита) вместо детерминированного отпечатка.

| Поле | Тип | Обязательно | По умолчанию | Описание |
|---|---|---|---|---|
| `canvas_hash_first` | string \| null | нет | — | Canvas Hash First |
| `canvas_hash_second` | string \| null | нет | — | Canvas Hash Second |
| `canvas_noise` | boolean \| null | нет | — | Canvas Noise |
| `audio_hash_first` | string \| null | нет | — | Audio Hash First |
| `audio_hash_second` | string \| null | нет | — | Audio Hash Second |
| `audio_noise` | boolean \| null | нет | — | Audio Noise |
| `webgl_vendor` | string \| null | нет | — | Webgl Vendor |
| `webgl_renderer` | string \| null | нет | — | Webgl Renderer |
| `webgl_image_hash` | string \| null | нет | — | Webgl Image Hash |
| `webgl_params_hash` | string \| null | нет | — | Webgl Params Hash |
| `fonts_detected` | list[string] | нет | — | Fonts Detected |
| `client_rects_hash` | string \| null | нет | — | Client Rects Hash |
| `client_rects_sample` | list[number] | нет | — | Client Rects Sample |
| `media_devices` | map[str, integer] | нет | — | Media Devices |
| `media_device_labels_exposed` | boolean \| null | нет | — | Media Device Labels Exposed |
| `speech_voices` | list[string] | нет | — | Speech Voices |
| `voice_locales` | list[string] | нет | — | Voice Locales |
| `hardware_concurrency` | integer \| null | нет | — | Hardware Concurrency |
| `device_memory_gb` | number \| null | нет | — | Device Memory Gb |
| `color_depth` | integer \| null | нет | — | Color Depth |
| `do_not_track` | string \| null | нет | — | Do Not Track |
| `webdriver` | boolean \| null | нет | — | Webdriver |
| `automation_markers` | list[string] | нет | — | Automation Markers |
| `native_lies` | list[string] | нет | — | Native Lies |
| `worker_mismatches` | list[string] | нет | — | Worker Mismatches |
| `worker_timezone` | string \| null | нет | — | Worker Timezone |
| `worker_language` | string \| null | нет | — | Worker Language |
| `webrtc_api_present` | boolean \| null | нет | — | Webrtc Api Present |
| `beacon_api_present` | boolean \| null | нет | — | Beacon Api Present |
| `intl_locale` | string \| null | нет | — | Intl Locale |
| `intl_number_sample` | string \| null | нет | — | Intl Number Sample |
| `intl_date_sample` | string \| null | нет | — | Intl Date Sample |
| `permissions_geo` | string \| null | нет | — | Permissions Geo |
| `history_length` | integer \| null | нет | — | History Length |

### HTTPValidationError

| Поле | Тип | Обязательно | По умолчанию | Описание |
|---|---|---|---|---|
| `detail` | list[ValidationError] | нет | — | Detail |

### ScreenInfo

| Поле | Тип | Обязательно | По умолчанию | Описание |
|---|---|---|---|---|
| `width` | number \| null | нет | — | Width |
| `height` | number \| null | нет | — | Height |
| `avail_width` | number \| null | нет | — | Avail Width |
| `avail_height` | number \| null | нет | — | Avail Height |
| `outer_width` | number \| null | нет | — | Outer Width |
| `outer_height` | number \| null | нет | — | Outer Height |
| `inner_width` | number \| null | нет | — | Inner Width |
| `inner_height` | number \| null | нет | — | Inner Height |
| `uniform` | boolean \| null | нет | — | Uniform |
| `pixel_ratio` | number \| null | нет | — | Pixel Ratio |

### UADataInfo

| Поле | Тип | Обязательно | По умолчанию | Описание |
|---|---|---|---|---|
| `platform` | string \| null | нет | — | Platform |
| `mobile` | boolean \| null | нет | — | Mobile |
| `brands` | list[string] | нет | — | Brands |

### ValidationError

| Поле | Тип | Обязательно | По умолчанию | Описание |
|---|---|---|---|---|
| `loc` | list[string \| integer] | да | — | Location |
| `msg` | string | да | — | Message |
| `type` | string | да | — | Error Type |
| `input` | any | нет | — | Input |
| `ctx` | object | нет | — | Context |
