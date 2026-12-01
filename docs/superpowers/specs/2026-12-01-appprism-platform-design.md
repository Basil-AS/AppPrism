# AppPrism platform: исследование и архитектурный дизайн

**Статус:** архитектурное решение для поэтапной реализации. Обновлено по фактическим tool/source spikes и user steering от 1 декабря 2026 г.; новый код ведётся по маленьким Gitflow PR с review и CI.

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

Фактические spikes отражены в [`docs/research/tool-spikes.md`](../../research/tool-spikes.md): ApkSleuth 0.1.0 оказался быстрым metadata candidate (1.20 s / 82 MiB), MobSF 4.6.9 дал наиболее широкий JSON (31.05 s / 434 MiB) при сетевом обновлении threat DB, Quark 26.11.1 дал rules/sequences с неоднозначным high-risk label, JADX 1.5.7 выдал manifest/code navigation при 184 decompile errors, ApkHound 0.3.0 graph path потребил >1.2–2.0 GiB, Androguard 5.0.0 имел parser/install friction. Это один APK smoke, не accuracy comparison. Решение: ограниченный Quick parser; MobSF как explicit pinned/isolated opt-in Standard/Deep worker после offline and containment controls; Quark/JADX — отдельные Deep capabilities; ApkHound graph не common path; accuracy assertions запрещены до benchmark corpus. Dynamic Frida/Perfetto/FlowDroid остаются более поздними этапами.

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
- План CI/CD включает PR checks, license/SBOM review, isolated fixtures, tagged release workflow, SHA-256 checksums и GitHub build attestations; Apple package signing/notarization применяется при наличии проверенных credentials. Публичные CI не получают private APKs или user secrets.

## Утверждение

Пользователь подтвердил общую архитектуру (macOS-first, local-first, browser UI, static-only MVP) и поручил продолжать автономно до стабильного продукта. Конкретный первый implementation plan с независимыми задачами, тестами и acceptance gates находится в [`../plans/2026-12-01-appprism-local-analysis.md`](../plans/2026-12-01-appprism-local-analysis.md). Первый статический релиз не считается финальной целью: дальше планируются KB/сравнение/разрешённые adapters, dynamic runner и полный release/security review. Политика агента и личный Gitflow workflow остаются локальными; в публичном repo находятся только CI/CD конфигурация проекта.
