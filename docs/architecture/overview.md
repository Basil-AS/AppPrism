# AppPrism: архитектура и концепция интерфейса

**Статус:** целевая архитектура для реализации; согласованные продуктовые ограничения и независимые spikes внесены. Конкретный первый вертикальный релиз разбит в [`../superpowers/plans/2026-12-01-appprism-local-analysis.md`](../superpowers/plans/2026-12-01-appprism-local-analysis.md).

## Цель продукта

AppPrism — локально ориентированная платформа для исследования APK и версий Android-приложений. Она объединяет поиск и архивирование артефактов, статический анализ, доказательства, объяснения для человека и сравнение версий. Dynamic runner откладывается после MVP. Итоговый экран обязан отделять найденные компоненты и потенциальные возможности от статически выведенного пути, наблюдавшегося вызова, передачи данных и фактического поведения.

Публичный отчёт должен отвечать на четыре вопроса: **что именно обнаружено; на каком артефакте/версии; каким методом и в каком сценарии; какую часть вывода можно воспроизвести?**

## Границы и цели MVP

### Цели

- Локальный рабочий каталог приложений/версий с поиском по имени и package name.
- Неизменяемое хранение оригинальных APK и split-наборов, dedup по SHA-256 и запись источника/подписи.
- Быстрый воспроизводимый статический triage: package identity, manifest, permissions/components, DEX/SDK/domain/native признаки, версии инструментов.
- Сравнение нескольких исторических версий одного приложения и нормализованных findings разных приложений; показать, изменился ли APK, knowledge pack или analyzer.
- Профили Quick, Standard и Deep, пакетная постановка/отмена задач и повторный анализ старых APK после обновления KB.
- Модель доказательств с уровнями утверждения и переходом от finding к файлу, offset/callsite, трассе или сетевому событию.
- Базовый пользовательский экспорт отчёта, исключающий APK, секреты и персональные/приватные трассы по умолчанию.
- Локальная работа без обязательных платных API; внешние источники включаются отдельно и прозрачно.
- Первая целевая ОС — macOS 15+ arm64; Linux рассматривается следующим после проверки изоляции workers и упаковки. Браузерный UI доступен только локальной службе и не требует внешних шрифтов/CDN/телеметрии.

### Не входит в MVP

- Универсальная гарантия доступности/легальности всех каталогов APK.
- Полное динамическое покрытие произвольного приложения или доказательство отсутствия поведения.
- Облачный многопользовательский сервис, автоматическая загрузка массового APK-корпуса и публичная раздача архивов.
- Формальная юридическая оценка GDPR/152-ФЗ/политик магазинов либо сертификация MASVS.
- Автоматический окончательный verdict о «шпионаже», блокировке, злонамеренности или нарушении закона.
- Необратимые операции с оригиналом, включая переподписание/перепаковку split APK.

### Антицели

- Выдавать совпадение SDK fingerprint за доказанную передачу данных.
- Публиковать сторонние APK, пользовательские секреты, сырые приватные трассы или локальные исследовательские материалы.
- Запускать недоверенные APK в основном пользовательском Android-устройстве или анализаторе с широким доступом к host.
- Делать сбор данных из магазина без соблюдения условий источника и правообладателя.
- Включать в публичную knowledge base внешние наборы с неизвестной/несовместимой лицензией.

## Рассмотренные варианты размещения

| Подход | Преимущества | Цена/ограничения | Решение |
|---|---|---|---|
| **Local-first desktop + bounded worker processes** | Работает с локальным архивом, без обязательной регистрации/API, удобно использовать локальные инструменты. | macOS/Linux isolation and packaging differ; later dynamic emulator requires substantial resources. | **Выбранная продуктовая основа**, следует из требований local-first. |
| **Браузерный UI локальной службы** | Естественный API между UI и анализаторами; проще пакетная обработка, integration с MobSF/CLI и позднее self-host. SQLite и localhost подходят для одной машины; SQLite WAL допускает параллельных читателей и writer, но не несколько хостов и только одного writer ([SQLite WAL](https://www.sqlite.org/wal.html)). | Требует безопасного launcher, origin/CSRF controls и ясного локального сетевого boundary. | **Выбранный MVP UI**; слушать только loopback и требовать локальную аутентификацию для изменяющих операций. |
| **Cloud service + local agent** | Совместные проекты, централизованный архив/вычисления и масштабирование. | Постоянные расходы; более сложная multi-tenant изоляция APK, secrets and traces; конфликт с local-first/offline. | Не брать для MVP. Возможный отдельный этап после спроса и модели доверия. |

## Предложение по техническому стеку

Без benchmark нельзя честно заявить конкретные latency/resource wins. Ниже — проверяемая гипотеза, опирающаяся на реальные integration points исследованных инструментов.

| Вариант | Что упрощает | Основная цена | Оценка |
|---|---|---|---|
| **React + TypeScript local web UI; Python API/orchestrator; отдельные CLI/JVM workers** | MobSF и Androguard имеют Python/API-интеграцию; удобно строить evidence tables, diff и graph views. UI в локальном browser; анализ локальный. | Несколько runtime; process supervision, worker isolation and localhost API security требуют проектирования. | **Выбранная основа MVP**: browser UI на local service. |
| **Tauri + web UI; Rust host + Python sidecar** | Упакованное desktop UX с веб-интерфейсом. | Rust/sidecar/update boundaries; cross-platform packaging of JVM/Python/SDK remains complex. | Запасной вариант, если local browser UI не проходит UX-проверку. |
| **Python + Qt/PySide UI и Python core** | Меньше межпроцессных языковых границ с Androguard/собственными модулями; один основной runtime. | Сложнее быстро получить web-like большие таблицы/диаграммы; следует отдельно проверить Qt license obligations и UX/доступность на целевых ОС. | Альтернатива при приоритете полностью native/offline app. |

### Предлагаемый выбор зависимостей

- **Core/orchestration:** Python, API и job contract. Не завязывать модель данных на формат MobSF report; адаптеры нормализуют результат.
- **Основной APK parsing:** сначала benchmark Androguard как библиотечный parser и MobSF как reference/full report; JADX остаётся optional analyst/decompile tool. Не тащить все анализаторы в первый запуск.
- **Taint:** отдельный FlowDroid adapter после golden tests и замеров CPU/RAM/time. Не синхронно блокировать UI тяжёлым callgraph.
- **Runtime:** не включать в MVP. Frida/эмулятор может быть рассмотрен позже после отдельного решения и безопасного runner.
- **Native:** LIEF только для format/metadata extraction; более глубокий native semantic analysis — отдельное решение.
- **Metadata DB:** SQLite для single-user local catalog + FTS, WAL, migrations; immutable binary/report blobs в content-addressed directory store. DuckDB/Parquet рассматривается для больших batch analytics, а PostgreSQL — только если появится remote multi-user service. DuckDB может читать и фильтровать Parquet с projection/filter pushdown ([docs](https://duckdb.org/docs/stable/data/parquet/overview)); PostgreSQL имеет native full text search и row-level policies ([FTS](https://www.postgresql.org/docs/current/textsearch.html), [RLS](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)). Эти свойства — rationale, не benchmark AppPrism.
- **Очередь/параллелизм:** bounded local worker pool, по одному process/container per job; не вводить внешний broker для single-host MVP. Один writer сериализует metadata updates, анализаторы возвращают immutable outputs.
- **Knowledge base:** Git versioned source files + generated local SQLite index. Не хранить массив внешних бинарей в Git.

## Границы компонентов

```mermaid
flowchart LR
  UI[Local UI] --> API[Local API / Job service]
  API --> CATALOG[Catalog adapters]
  API --> STORE[SQLite metadata + content store]
  API --> QUEUE[Bounded job scheduler]
  QUEUE --> STATIC[Isolated static workers]
  QUEUE --> DYNAMIC[Optional emulator workers]
  STATIC --> MOBSF[MobSF adapter]
  STATIC --> ANDRO[Androguard / JADX / FlowDroid adapters]
  STATIC --> KB[Versioned knowledge base]
  DYNAMIC --> FRIDA[Frida instrumentation]
  DYNAMIC --> PERF[Perfetto traces]
  STATIC --> EVID[Normalized evidence]
  DYNAMIC --> EVID
  EVID --> STORE
  STORE --> REPORT[Report and version diff]
```

Процесс сам по себе не является sandbox. Все APK parsers и анализаторы считаются attack surface; static-only MVP тоже обязан запускать их в unprivileged worker identity с read-only input, отдельной job-only writable directory, без home/secrets/SSH/Git/Docker sockets, deny-by-default egress, CPU/RAM/file-count/expanded-size/time limits, controlled subprocess tree, timeout kill и cleanup. Сначала проверить доступную на macOS sandbox/container boundary и её ограничения; Linux profile — следующий этап. Worker image/tool builds pinned and patched. Local API binds only to `127.0.0.1`, validates Host allowlist and same-origin Origin, uses one-time local token bootstrap, CSRF defenses and restrictive CSP, and never fetches caller-provided arbitrary URLs/ports. No wildcard CORS and no user-controlled shell strings. If supported containment cannot be demonstrated on the target OS, analysis of untrusted APKs stays disabled.

Dynamic runner исключён из MVP. При добавлении нужен отдельный emulator worker и explicit opt-in network; он не должен запускать APK на пользовательском телефоне по умолчанию.

### Локальная приватность и хранение

- Служба не отправляет telemetry, APK или reports наружу по умолчанию; сеть используется только для запроса выбранного каталога или обновления KB с явным источником.
- Secrets для downloader adapters — только в OS credential store; never in source, environment dump, analysis logs, CI artifacts or report exports.
- Data directory — user-only permissions; at-rest encryption опирается на FileVault/OS disk encryption в MVP. Не обещать отдельное шифрование AppPrism store до отдельного решения и теста восстановления ключей.
- Retention/deletion распространяются на SQLite, WAL/journal, content store, temp, cache, logs, backups и exports; delete workflow проверяет все копии и сообщает, если backup остаётся.
- Source query может раскрывать интересы внешнему магазину; UI показывает destination и не включает лишние идентификаторы.
- Export allowlist: метаданные findings и выбранные evidence references; APK, secrets, account tokens, personal/device identifiers, raw packet payloads и private research source files исключены по умолчанию. Пользователь видит preview/redaction summary; приватные данные можно экспортировать только через явный выбор.

## Предварительная модель данных

Минимальные сущности и ключи описаны отдельно в [`evidence-and-knowledge-base.md`](evidence-and-knowledge-base.md) и [`acquisition-and-analysis.md`](acquisition-and-analysis.md). Здесь ключевые границы:

- **AppIdentity** — separate package identifier, signer certificate digest(s), verified signing lineage, source listing/account and artifact hash; display name is not an identity. Same package/certificate is not proof of official publisher. Signer mismatch alone is not a maliciousness verdict.
- **Release/BuildArtifact** — versionName/versionCode, source, ABI, SDK targets, base/split member hashes, signature status and bundle completeness/resolution state.
- **AnalysisRun** — неизменяемый запуск: tool versions/config/ruleset, host/Android image version, timestamps, scenario, input hashes, limits, exit status.
- **Claim/Finding** — типизированный вывод с точным evidence level; «unknown/not observed» отдельное состояние от false.
- **Evidence** — artifact byte range/callsite, static path, distinct runtime API/argument event, network connection/DNS/TLS event, payload evidence and any data-flow linkage; each blob bound to hashes and redaction policy.
- **KnowledgeEntry** — SDK/tracker/domain/API/rule with upstream provenance and license decision.
- **VersionDelta** — diff между двумя неизменяемыми run/artifact records, а не переиспользованный текущий отчёт.

## UI-концепция и сценарии

### Информационная архитектура

1. **Библиотека:** карточки приложений, источник, доступные версии/сборки, здоровье подписи, статус локального архива.
2. **Добавить приложение:** поиск по имени/package name и вкладки источников; сравнение метаданных до скачивания; выбор версии, bundle и splits.
3. **Overview:** краткая сводка с крупными статусами «обнаружено», «возможность», «статический путь», «наблюдалось»; ниже метод, confidence, пробелы покрытия и ссылка на доказательство.
4. **Доказательства:** дерево package → SDK/component → source/sink → endpoint → runtime scenario; raw data по умолчанию свёрнуты и редактируются перед экспортом.
5. **Сравнение:** timeline исторических версий и cross-app diff по permissions/components/SDKs/domains/callpaths; отдельные метки для изменений APK, KB, analyzer и несопоставимых runs.
6. **Сценарии и очередь:** Quick/Standard/Deep, пакетный запуск/отмена, resource limits и статус каждого элемента; dynamic scenario/device UI появится после отдельного этапа.
7. **Источники:** лицензии, происхождение, freshness и ошибки каталогов/KB.

### Ключевые пользовательские пути

- **Первое исследование:** создать workspace → искать пакет в параллельных каталогах → выбрать источник/версию → сохранить оригинал и verify signature/hash → запустить static profile → открыть finding с конкретным evidence.
- **Анализ privacy claim:** посмотреть SDK presence → открыть статический вызов или путь → при желании запустить runtime scenario → увидеть, какие аргументы/данные/получатель наблюдались и что не покрыто.
- **Сравнение версий:** выбрать две сборки → найти изменения артефактов → связать новую сигнатуру или path с SDK/domain → показать, подтвердилось ли поведение в одинаковом сценарии.
- **Проверка VPN/Proxy:** раздельно исследовать app-side VPN detection (какой API/class/call/event обнаружен) и censorship/network reachability (повторяемое сравнение сетей/контрольных endpoints). Не выводить ТСПУ/ISP cause из app API или одиночной сетевой ошибки.
- **Экспорт:** выбрать markdown/JSON/PDF → preview приватных полей → исключить бинарники, cookies/tokens, личные IP/ID и device data → записать manifest используемых источников и версий инструментов.

### UX правила

- Никакого единственного красно-зелёного privacy score без раскрываемой методики и отдельных dimensions.
- У каждого finding видны evidence level, provenance, метод, timestamp, tool/rule version, severity basis, confidence и limitations.
- Потенциальная способность и наблюдённое действие визуально различаются текстом и иконками, не только цветом.
- Не считать «tracker найден» синонимом «данные отправлены»; для data transfer показать поле/источник, destination, контекст сценария и evidence.
- Ошибка downloader отделяется от «приложение не найдено»; недоступный analyzer отделяется от «чисто».
- Большие результаты progressive-load; тяжёлый анализ асинхронный с cancel/resume и явным resource budget.

## Качество и решения, требующие подтверждения

Перед выбором stack провести benchmark на разрешённом локальном golden set: import time; parse/decompile time; peak RSS; disk use; queue throughput; UI latency для list/detail/diff; false-positive/negative по размеченным fixtures; воспроизводимость повторного run. Сравнить Androguard vs MobSF static output, optional FlowDroid, JADX inspection, SQLite vs analytics extension только на реальном объёме. Точные targets задаются после выбора support matrix; публичные numbers заранее не выдумывать.

Зафиксированные product scope decisions: macOS-first MVP; Linux — следующий target; browser UI локальной службы; static-only MVP; допустимы нужные GPL/AGPL dependencies при исполнении лицензий и атрибуции. Публичный репозиторий не хранит сторонние APK, secrets или private research inputs. По каждому APK source разрешены только действия, соответствующие опубликованным условиям и пользовательским правам; unreviewed download/cache/archive/refresh/redistribution disabled, anti-bot/login/rate-limit bypass is never allowed. MVP хранит полученные пользователем артефакты только локально; автоматический refresh и redistribution отложены до отдельной проверки. Report export использует allowlist и исключает APK, secrets, personal/device identifiers, raw sensitive payloads и private research source files по умолчанию; экспорт приватных данных требует явного выбора и preview.
