# AppPrism

[![CI](https://github.com/Basil-AS/AppPrism/actions/workflows/ci.yml/badge.svg)](https://github.com/Basil-AS/AppPrism/actions/workflows/ci.yml)
[![Docs](https://github.com/Basil-AS/AppPrism/actions/workflows/docs.yml/badge.svg)](https://github.com/Basil-AS/AppPrism/actions/workflows/docs.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](#быстрый-старт)

**English documentation:** [`docs/README.en.md`](docs/README.en.md)

**AppPrism** — локальное рабочее пространство для статического исследования Android-приложений (`.apk`, `.apks`, `.xapk`, `.apkm`) с контентно-адресуемым хранилищем, изолированным воркером анализа, версионированной базой знаний и проверяемыми координатами доказательств (`E0` / `E1`).

> **Граница достоверности:** статический анализ AppPrism формирует **кандидатные доказательства** уровней `E0` (флаги манифеста, строковые литералы, домены) и `E1` (ссылки на API/классы/поля/нативные символы в DEX/ELF). Находка не доказывает факт выполнения кода или передачу данных в рантайме.

## Возможности v0.2.0

| Область | Реализация |
| --- | --- |
| Бинарный движок `appprism-static 2.0.0` | Чисто Python-парсер без тяжёлой зависимости от JVM: AXML-манифест, Network Security Config, потоковый разбор всех `classes*.dex` (DEX 035–041) с внутрипроцедурным распространением констант, ELF32/ELF64 (PIE/NX/RELRO, JNI-экспорты, фреймворки), `resources.arsc` URL и проверка подписей v1/v2/v3 (`apksigner` при наличии). |
| Модульная база знаний KB v2 | `229` типизированных правил в `12` категориях и `24` `data_categories` (`src/appprism/knowledge/packs/`) с O(1) индексацией и строгой нормализацией доменов. |
| Кроссплатформенная изоляция | Автовыбор бэкенда: **Docker / Podman** (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--ipc=none`, `--memory`, `--pids-limit`, non-root `1000:1000`) → **Linux `bwrap`** → локальный **`process_sandbox`** (явно помечается в отчёте и отключается флагом `--require-container`). |
| Хранение и история | SQLite в режиме `WAL` + `foreign_keys = ON`: неизменяемые `analysis_runs`, сжатые `gzip`-снимки `analysis_observations`, мгновенная переоценка по новой базе знаний без повторного разбора APK и синхронизация с `BuildStore`. |
| Асинхронная очередь | Фоновый `JobRunner` с `idempotency_key`, отменой активных задач и автоматическим восстановлением прерванных задач после перезапуска. |
| Сравнение и экспорт | Семантический `diff` двух прогонов (с предупреждениями `scope_changed` и `toolchain_changed`) и безопасный офлайн-экспорт в **JSON**, **SARIF 2.1.0**, **Markdown** и **HTML** (полное экранирование, без внешних шрифтов и скриптов). |
| Локальный Web UI и CLI | Перезагружаемая сессия (`HttpOnly; SameSite=Strict` cookie + `X-AppPrism-CSRF`), строгая CSP (`default-src 'self'`), светлая и тёмная темы, 5 вкладок отчёта, интеграция с F-Droid с проверкой подписи индекса через `openssl cms -verify`. |

## Архитектура

```mermaid
flowchart LR
    A["CLI / Web UI (127.0.0.1)"] --> B["FastAPI + Cookie/CSRF + CSP"]
    B --> C["Catalog (SHA-256 blobs)"]
    B --> D["JobRunner (SQLite Queue)"]
    D --> E["Worker Supervisor (Docker / Podman / bwrap / Process)"]
    E --> F["appprism-static 2.0.0 (AXML / DEX / ELF / Sig)"]
    F --> G["KB v2 Evaluator (229 rules)"]
    G --> H["RunsStore (WAL) + BuildStore"]
    H --> I["Diff / Export (JSON, SARIF, MD, HTML)"]
```

## Быстрый старт

### Требования

- **Python** `3.13+` и [`uv`](https://docs.astral.sh/uv/)
- **Node.js** `22+` (для сборки Web UI из исходников)
- **OpenSSL** (для проверки подписей F-Droid и X.509 сертификатов)
- **Docker** или **Podman** (рекомендуется для контейнерной изоляции воркера)
- _Опционально:_ Android SDK Build Tools (`apksigner`) для криптографической проверки подписей APK v1/v2/v3

### Linux

```bash
git clone https://github.com/Basil-AS/AppPrism.git
cd AppPrism

uv sync --locked --python 3.13
npm --prefix web ci
npm --prefix web run build

# Сборка изолированного контейнерного воркера (Docker или Podman)
uv run --locked appprism setup-worker

# Проверка готовности окружения
uv run --locked appprism doctor

# Запуск локального веб-интерфейса (127.0.0.1)
uv run --locked appprism open
```

### macOS

```bash
brew install uv node openssl
git clone https://github.com/Basil-AS/AppPrism.git
cd AppPrism

uv sync --locked --python 3.13
npm --prefix web ci
npm --prefix web run build

# При установленном Docker Desktop / Colima / Podman:
uv run --locked appprism setup-worker

uv run --locked appprism doctor
uv run --locked appprism open
```

## Использование CLI

| Команда | Назначение |
| --- | --- |
| `appprism open [--port N] [--data-dir PATH] [--no-browser]` | Запустить локальный сервер с одноразовым bootstrap-секретом и открыть браузер. |
| `appprism serve [--host 127.0.0.1] [--port 8765]` | Запустить сервер на loopback-адресе без открытия браузера. |
| `appprism analyze <file> [--format summary\|json\|sarif\|markdown\|html] [--output PATH] [--require-container]` | Импортировать APK/бандл, выполнить изолированный анализ и вывести отчёт. |
| `appprism import <files...> [--source LABEL] [--reference REF]` | Импортировать файлы в контентно-адресуемый каталог. |
| `appprism list [--json]` | Показать импортированные артефакты и сводку последних прогонов. |
| `appprism diff <base_run_id> <target_run_id> [--format summary\|json]` | Сравнить два сохранённых прогона анализа. |
| `appprism export <run_id> --format json\|sarif\|markdown\|html [--output PATH]` | Экспортировать отчёт в нужном формате. |
| `appprism gc [--data-dir PATH]` | Удалить неиспользуемые бинарные объекты (orphan blobs). |
| `appprism setup-worker [--backend docker\|podman]` | Собрать и проверить образ `appprism/worker:v2`. |
| `appprism doctor [--json]` | Проверить Web UI, Python, OpenSSL, `apksigner`, воркер и KB v2. |

Пример анализа в контейнере с выгрузкой SARIF:

```bash
uv run --locked appprism analyze /path/to/sample.apk \
  --require-container \
  --format sarif \
  --output /path/to/report.sarif.json
```

## Переменные окружения

| Переменная | Значение по умолчанию | Описание |
| --- | --- | --- |
| `APPPRISM_DATA_DIR` | XDG / Application Support | Каталог SQLite-базы и хранилища артефактов. |
| `APPPRISM_WORKER_BACKEND` | `auto` | Принудительный выбор бэкенда: `auto`, `docker`, `podman`, `bwrap`, `process`. |
| `APPPRISM_REQUIRE_CONTAINER` | `0` | Значение `1` запрещает fallback на `bwrap` / `process_sandbox`. |
| `APPPRISM_WORKER_IMAGE` | `appprism/worker:v2` | Тег контейнерного образа воркера. |

## Устранение типовых проблем

| Симптом | Причина | Решение |
| --- | --- | --- |
| `doctor`: `analysis_worker` не в режиме контейнера | Docker/Podman недоступен или образ `appprism/worker:v2` не собран. | Запустите Docker/Podman и выполните `appprism setup-worker`. |
| `analysis failed: Container isolation is required` | Включён `--require-container` при отсутствии контейнерного раннера. | Установите Docker/Podman или уберите флаг для локального `process_sandbox`. |
| `Session unavailable` после открытия ссылки | Сессионный cookie истёк или ссылка открыта без `#secret`. | Перезапустите `appprism open`, чтобы получить новую ссылку с bootstrap-токеном. |
| `F-Droid index unavailable` | Нет доступа к сети или не установлен `openssl`. | Проверьте сеть и наличие `openssl` в `PATH` (`appprism doctor`). |
| Подпись APK имеет статус `unavailable` | Не найден `apksigner` из Android SDK Build Tools. | Установите `build-tools` (или запустите анализ с установленным `apksigner` в `PATH`). |
| Порт занят при запуске `serve` | Другой процесс слушает указанный порт. | Используйте `--port 0` для автоматического выбора свободного порта. |

## Разработка и тесты

```bash
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pytest -q
npm --prefix web test
npm --prefix web run build
uv run --locked python scripts/check_markdown_links.py
```

См. также: [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CHANGELOG.md`](CHANGELOG.md), [`docs/architecture/overview.md`](docs/architecture/overview.md).

## Лицензия

Проект распространяется под лицензией **GPL-3.0-or-later** ([`LICENSE`](LICENSE)). Сторонние компоненты Web UI перечислены в `THIRD-PARTY-NOTICES.txt`, генерируемом при сборке `npm --prefix web run build`.
