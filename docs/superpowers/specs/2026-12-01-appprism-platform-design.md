# AppPrism platform: исследование и архитектурный дизайн

**Статус:** draft for approval. Product implementation is explicitly out of scope until this design and its later implementation plan are approved.

## Намерение

Создать быструю и удобную open-source платформу, помогающую исследователям и инженерам изучать Android apps от поиска и целостного архивирования APK/splits до статических/runtime evidence и изменений между версиями. Главная ценность — воспроизводимые, аккуратно сформулированные выводы, а не непрозрачный рейтинг или обвинение.

## Цели и не-цели

Цели, MVP boundary, anti-goals и пользовательские сценарии зафиксированы в [`docs/architecture/overview.md`](../../architecture/overview.md). Ключевые constraints: local-first, без обязательных платных API; APK и прочие input считаются недоверенными; оригинальные байты сохраняются; права на APK/данные проверяются отдельно от лицензий инструментов; все findings имеют provenance и evidence level; пользовательские секреты и private research inputs не публикуются.

Внешний каталог с инструментами и базами знаний находится в [`docs/research/landscape.md`](../../research/landscape.md). Knowledge/evidence contract — [`docs/architecture/evidence-and-knowledge-base.md`](../../architecture/evidence-and-knowledge-base.md). Acquisition/archive/diff contract — [`docs/architecture/acquisition-and-analysis.md`](../../architecture/acquisition-and-analysis.md).

## Рассмотренные варианты

1. **Local-first desktop + bounded worker processes — рекомендуемый продуктовый режим.** Подходит локальному архиву, offline use и приватности; цена — сложнее device/emulator, packaging и cross-platform sandbox.
2. **Local web service с браузерным UI — рекомендуемый MVP delivery shape.** Упрощает API/tool integration и позже self-host; интерфейс менее native, требуется безопасный launcher/localhost boundary. Предварительный стек: React/TypeScript + Python API/orchestrator + isolated CLI/JVM workers + SQLite/content-addressed storage.
3. **Cloud service + local agent.** Лучше для команды/масштабирования, но несёт значительную operational/security/legal стоимость и противоречит local-first. Не рекомендуется до доказанного спроса.

GUI варианты: Tauri + Python sidecar, браузерный UI локальной службы, Python + Qt/PySide. Выбран browser UI локальной службы для MVP; Tauri/Qt остаются альтернативами только если usability/installer spike не пройдёт.

## Архитектурное предложение

Локальная служба принимает UI requests, управляет каталогом и bounded job scheduler. MVP поддерживает macOS и static-only analysis; Linux и dynamic execution — отдельные последующие этапы. Catalog adapters изолируют различия магазинов; ArtifactResolver понимает APK и container/split форматы; verifier сохраняет hash/signature results. Static workers получают immutable input hashes, pinned tools/config и resource/network policy. Нормализованные Evidence records остаются неизменяемыми и связаны с raw tool output hashes. SQLite хранит метаданные/поиск; бинарные артефакты и большие отчёты лежат в content-addressed local store; knowledge source files versioned in Git and compiled into local index.

Предлагаемые основные integrations: Androguard/MobSF для static parsing/triage, JADX для analyst inspection, FlowDroid как optional taint worker, LIEF для native metadata. Frida/Perfetto dynamic/runtime feature не входят в MVP. Ни один инструмент не становится единственным источником истины; upstream license/coverage caveats вынесены в landscape doc. Пользователь разрешил использовать нужные проекты независимо от license family при выполнении условий лицензии/атрибуции; фактический способ linkage/distribution определяется отдельным compliance review.

## Evidence и пользовательские формулировки

Применяется предложенная градация E0 presence/declaration, E1 static callsite, E2 inferred static path, E3 конкретное наблюдённое событие. Повторяемость хранится отдельно от evidence tier и не доказывает causal data flow. Это внутренняя модель, не стандартная метрика. Runtime observations ограничены coverage; static paths не означают исполнение. Network connection не доказывает content; transfer claims требуют отдельной корреляции. Findings хранят confidence, severity rationale, source, tool/ruleset versions, artifact hashes, location, scenario, limitations and redaction state.

Пользователь может начать с поиска → выбрать версию/source → проверить original bytes/signature → запустить static profile → открыть доказательство → сравнить версии → при наличии runner повторить конкретный scenario → экспортировать sanitized report. Ошибки источника/analyzer, stale KB и неуспешный run не показываются как «чисто».

## Knowledge base

Это независимая versioned dataset с stable IDs, aliases, Android package/class/native signatures, domains/CNAME patterns, data categories, modalities, region and temporal validity; происхождение фиксируется на каждое upstream source/revision/hash/fetch/license/attribution. Обновление создаёт diff/PR; schema/regex/domain/golden/license regression CI; неизвестная лицензия блокирует включение. Browser lists, app SDK indices, APK datasets и tracker signatures остаются разными типизированными слоями.

## Constraints и решения

- Product surface: local-first, browser UI локальной службы, macOS-first; Linux later.
- MVP analysis: static-only; dynamic runner позже, после threat model и containment review.
- GPL/AGPL и другие tool licenses допустимы по решению пользователя, но без нарушения их obligations, attribution or source license terms.
- APK/source access: поддерживать только операции, разрешённые source terms/rights review. Store/source API changes, login, CAPTCHA, anti-bot or rate-limit bypass are not allowed. User-provided/authorized APKs may be stored locally; third-party APKs are never committed to public repository or public CI.
- Local privacy: telemetry off; credentials in OS key store; local artifacts default private; delete/retention covers SQLite WAL, cache, temp, logs and backups; report export excludes binaries/secrets/identifiers/private research inputs by default and previews redactions.
- A worker process alone is not isolation. Static parser containment must be demonstrated on macOS before enabling untrusted APK analysis; if no accepted sandbox profile exists, parsing stays disabled.

## Осталось исполнителю после approval

- Проверить статический worker containment, installer/security boundary и browser local-service threat model на macOS.
- Провести permissioned golden corpus spike и сравнить tool alternatives до фиксирования performance claims.
- После согласования этого дизайна перейти к отдельному подробному implementation plan; не добавлять product code/scaffolding/dependencies до утверждения плана.
- План CI/CD обязан включить PR checks, license/SBOM review, isolated fixtures, tagged release workflow и signed release artifacts; публичные CI не получают private APKs или user secrets.

## Утверждение

Это документ для архитектурного согласования. После утверждения следующий workflow шаг — подробный implementation plan с ветками, зависимостями, задачами, CI checks и acceptance criteria. Код продукта, project scaffolding и установка зависимостей до approval implementation plan не начинаются.
