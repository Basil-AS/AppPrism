# Evidence model и versioned knowledge base

**Статус:** активная архитектура v0.2.0; модульная база знаний `src/appprism/knowledge/packs/` (KB v2.0.0) содержит **229** правил в 12 категориях и 24 `data_categories` (legacy `core-v1` сохранён для обратной совместимости тестов). Расширение основано на [исследовании корпуса](../research/privacy-corpus-static.md) и [analysis pipeline](analysis-pipeline.md). Записи публикуются только при проверенных provenance и license decision.

## Два независимых слоя

1. **Knowledge layer** описывает внешнее знание: SDK signatures, publisher/developer, domains, aliases, Android APIs, data categories, behavioral patterns, policies, rule provenance и reuse license.
2. **Observation layer** описывает конкретный build/run/member: извлечённый факт с точной координатой, включая инструкции, разрешённые аргументы, декларации, конфигурацию, события и покрытие. Relation связывает наблюдения с явным методом и неопределённостью; Finding — интерпретация по версионированному правилу, EvidenceRef — ссылка на проверяемое наблюдение/отношение. Хранить факты отдельно от интерпретации, связывать их с неизменяемым набором split members.

Knowledge entry сама по себе не доказывает поведение приложения. Нельзя превратить внешний список доменов или SDK в app finding без зафиксированного совпадения и границы метода.

## Содержание и матрица покрытия v1

База знаний состоит из компактных, типизированных packs; она не копирует внешние APK, полные закрытые корпусы или лицензионно неподтверждённые списки.

| Pack / область | Конкретные данные v1 | Статическая проверка MVP | Минимальные регрессии и граница вывода |
|---|---|---|---|
| RKS Global method | Канонический PDF фиксирует 68 статических checks в 12 группах: inventory пакетов (6), VPN/Proxy/Tor (7), идентификаторы/fingerprinting (7), геолокация (5), network monitoring/telemetry (5), контакты/SMS/files (6), behavioral analytics (6), audio/video (4), скрытая передача (6), anti-analysis/root/Frida/emulator (5), правовой контекст РФ (4), persistence (7). Сумма 68. Обновление от 16 апреля описывает повторный анализ и динамический ретест, при этом рейтинг остаётся /68. | API, манифест, package queries, системные properties/interfaces, lifecycle components, SDK/domain markers и статические source/sink paths. Правовые пункты — контекст отчёта, не бинарная сигнатура. Динамические выводы RKS не являются сигналами статического MVP. В `core-v1.json` для каждой группы задано тематическое пересечение с текущими AppPrism rule IDs либо `unmapped`; это не соответствие отдельным RKS checks. | Для каждого **индивидуального check с подтверждённым определением и разрешением на reuse** нужны положительный и отрицательный fixture; все индивидуальные checks пока unmapped (`named_check_count=0`). PDF лицензирован CC BY-SA 4.0, но AppPrism хранит только атрибутированную библиографическую ссылку, hash и собственную категориальную метаинформацию. Использовать [официальную страницу исследования](https://rks.global/ru/research/vpn-detection/) и [канонический PDF](https://rks.global/files/research/russian_apps_search_for_vpn_ru.pdf); не использовать устаревший индексируемый URL `files.rks.global` как текущую редакцию. |
| Минцифры / VPN-Proxy | Отдельный pack с provenance `secondary/unverified`, пока не найден первичный официальный документ. Из публичных пересказов извлекать только классы: GeoIP/IP reputation, Android VPN/interface state, proxy settings, DNS/route/MTU/network comparisons. | APK-side detector отделён от серверной проверки и сетевого измерения. API/package/interface access даёт E0/E1; динамическая сеть вне MVP. | Контрольные сети/географии, повторения и benign proxy/VPN negative cases; один failed request или API call не устанавливает блокировку, обход или причину. |
| Реклама и attribution | Семейства ad-serving, mediation, attribution/install-referrer, consent, ad ID APIs; SDK package/class/component signatures и version ranges; domain ownership confidence с датой. | Точное SDK fingerprint + callsite; Android advertising ID / install-referrer call; отдельно endpoint-string match. | Fixtures для встроенного, shaded, relocated, удалённого и неактивного SDK; shared CDN — только низкая уверенность по домену. Домен или SDK не доказывает показ рекламы/передачу идентификатора. |
| Tracker / analytics / telemetry | Типизированные tracker, product analytics, crash/diagnostic telemetry, session replay, push/measurement SDKs; purpose labels раздельны, а не сводятся к «трекер». Источники: Exodus, WhoTracks.me, Tracker Radar, Disconnect, EasyPrivacy, AdGuard, TrackerControl — запись с отдельными data license и attribution. | Match библиотеки и доменов; API/callsite для ID, events, location и network sink; source-to-sink только когда конкретная модель вывела путь. | Positive/negative SDK fixtures, first-party/shared host, stale domain, domain reassignment и отсутствующий sink. Tracker Radar dataset — CC BY-NC-SA 4.0, поэтому в публичный pack по умолчанию не включать; лицензия кода и лицензия данных Exodus/прочих проектов учитываются отдельно. |
| Антифрод / integrity / anti-analysis | Root/emulator/debugger/instrumentation checks, Play Integrity/SafetyNet lineage, device/app integrity, risk SDKs, tamper/obfuscation signals. Каждое правило имеет `intent=unknown` до подтверждения. | API, package inventory/query, filesystem/property/native symbol references и callsites; JADX только как навигационный артефакт с исходной DEX координатой. | Эмулятор/root/Frida positive and normal-device negatives; generic integrity API нельзя трактовать как antifraud или user tracking без purpose evidence. |
| Fingerprinting / чувствительные системные API | API families: advertising/app-set/device identifiers; Build/device properties; telephony; location; sensors; package inventory; network/VPN/proxy; contacts/calendar/SMS; camera/mic/media/files; clipboard/input; accessibility; boot/jobs/background execution; native/JNI/reflection. Справочник фиксирует API level, permission/runtime guard и data category. | Manifest declarations, call references, reachable candidate paths where available, serializers/sinks and endpoint strings. API usage catalog maps versioned Android symbols to data category; it is not itself a finding. | По каждой семье test call + non-call; API-level boundaries, permission absent/denied, wrappers/reflection/native gaps. `READ_PHONE_STATE`/permission alone ≠ IMEI read; method reference ≠ executed call. |
| LocalMess / cross-context | Исторические test vectors: localhost HTTP(S), WebSocket, WebRTC/STUN/TURN, mDNS/`.local`, IPv6 candidate discovery, web-to-app identifier bridges and app-side localhost listeners. | Static string/API/callsite discovery, listener/port constants, embedded browser and WebRTC/native library signatures. Обычно E0/E1; невозможно подтвердить web-context execution только статикой. | Negative fixtures for ordinary localhost developer service and current browser mitigations; dynamic browser/app scenario deferred. Peer-reviewed USENIX Security 2026 study reports Meta/Yandex ended the measured technique after disclosure in June 2025; treat as historical risk/repro case, not current prevalence ([paper](https://www.usenix.org/conference/usenixsecurity26/presentation/vlummens)). Artifact code/data license must be checked before reuse. |
| International research and test cases | OWASP MASVS/MASWE/MASTG taxonomy; AOSP API/permission sources; AppCensus/ReCon study methods; OONI/Censored Planet measurement interpretations; DroidBench/TaintBench/AndroZoo metadata only after license/access review. | Map rule IDs to external control/method references; distinguish test case from corpus artifact. API contract sourced from versioned AOSP/Android docs. | Golden tests require owned/synthetic/redistributable fixtures. Never download restricted corpora into CI or bundle data without rights review. OONI anomaly ≠ confirmed block; TSPU attribution requires independently controlled observations. |
| SDK catalog / Google Play SDK Index | SDK Index risk declarations, developer/publisher aliases and published versions when accessible; it is not a universal SDK inventory or an open bulk signature feed. | User-visible SDK identity match only from checked signatures; index risk metadata displayed as a separately attributed external declaration. | Test unknown/new versions and aliases; no match ≠ safe, index omission ≠ no SDK. |

### Матрица уровней и готовности

| Раздел | KB source status | MVP output ceiling | Автотесты до включения | После MVP |
|---|---|---|---|---|
| RKS method | Проверенный публичный методический источник; 12 групп/counts известны, определения individual checks требуют source audit | E0–E2 только по подтверждённым и testable rules | Category IDs зафиксированы; отдельные check IDs остаются unmapped, пока их определения, reuse rights и fixtures не проверены | Сопоставимые runtime scenarios — только с разрешённым корпусом |
| Минцифры | Непроверенные вторичные материалы | E0–E1 для APK signals; network behavior — unavailable | Source-status test, false-positive/control fixtures | Динамический сетевой probe после отдельного решения |
| Ads, tracker, analytics, telemetry | Несколько источников с несовпадающими data/code licenses | E0–E2; purpose confidence отдельно | SDK variants, domain wildcard/CNAME/shared-host negatives | Runtime event and payload correlation |
| Antifraud, fingerprinting, system API | Первичные Android/AOSP docs + curated signatures | E0–E2; intent unknown without evidence | API levels, wrappers, dead-code, permission-negative | Controlled runtime capture |
| LocalMess | Peer-reviewed historical case + artifact repo without confirmed reuse license | E0–E1 | Protocol/string positives and benign localhost negatives | Reproduction only with exact app/browser/scenario versions |
| International studies / corpora | Methods are references; corpus license varies | Method mapping, not copied corpus | License/access gate + synthetic golden fixtures | Opt-in external corpora after review |

В CI каждая проверка получает стабильный ID и статус `covered`, `partial`, `unsupported` или `blocked_by_data_license`. Матрица тестов указывает expected tier и ожидаемый negative behavior. Версия matrix и KB manifest записываются в каждый report; новый pack может инициировать повторный анализ только тех этапов, чьи normalized evidence зависит от этого pack.

## Приоритеты расширения по результатам исследования

| Pack / capability | Предлагаемое покрытие | Контроль ложных срабатываний |
|---|---|---|
| android.network.vpn | hasTransport / hasCapability с resolved argument, legacy network type, network callbacks, VpnService query и interface state | Не VPN transport, unknown constant, VPN creation, обычная классификация сети |
| android.network.proxy | ProxyInfo host/port, LinkProperties, system properties / settings, ProxySelector | Null/default, reflection Proxy, строка без передачи в API |
| android.network.topology | Link addresses, routes, DNS, MTU, network selection, socket/client binding, native imports | Local address ≠ public IP; routing capability ≠ bypass; normal WebRTC |
| privacy.identity | Android ID через getString с аргументом, ad/App Set/installation IDs, telephony overloads, device properties, scoped/resettable IDs, profile/session IDs | API restrictions, permission denied, null, local random ID, disabled consent |
| privacy.device | Installed apps/queries, input methods/accessibility, sensors, location, media, contacts/files, hardware, lifecycle/background | Manifest declaration ≠ granted access; generic system usage |
| telemetry.schema | Map/Pair/JSON, serializer field/getter relations, DTO/protobuf attributes, event names, SDK wrappers, source-to-field links | Unpopulated field, local-only map, unrelated literal, unknown recipient |
| telemetry.lifecycle | Activation/defaults, consent flags, event triggers, queue/batch/flush/retry, crash/performance/logging/metrics | Disabled SDK/config, mere scheduler, no observed frequency |
| sdk.identity | First/third-party attribution, aliases/versions, advertising/attribution, analytics, diagnostics, identity, transport, security/antifraud, push | Referenced vs defined vs active; relocated code; no match ≠ absent |
| native.asset | ELF, ABI, JNI, Flutter/Dart AOT, JS/WebView, assets/configs | Import/string only; missing base and opaque assets; no execution claim |

Current exact-match rules remain a compatibility layer. Extend with typed rule predicates for resolved arguments, method overloads, relations and composition, not arbitrary executable code. Compile/index exact signatures and candidate predicates; evaluate unknown separately from false. Each rule has stable ID, semantics, provenance, required observation types, minimum coverage, modality, tier ceiling, positive and negative fixtures, and version/config applicability. Do not claim a VPN-specific check from hasTransport alone or a successful Android ID read from a static call.

The [second corpus](../research/privacy-corpus-static-batch2.md) additionally requires typed header construction, generated Kotlin serializer field descriptors, Protobuf metadata, first-party analytics wrapper calls, performance/trace attributes, and local UI policy/configuration relations. Distinguish field declaration from populated value, serialization, request, recipient and observed transfer. A named backend event is not server-side evidence. Add coverage classes for manifest entrypoint resolution, native library loading, protected/opaque assets and unsupported code; an integrity check is not tracking. Test unknown/disabled policy, ordinary transport and local-only telemetry.

Add independent evidence dimensions: argument_resolution, local_flow, interprocedural_flow, reachability, execution_observed, payload_observed, destination_attribution, identity_linkage, consent_state and per-member coverage. Local relation evidence may support an E1 finding without asserting a complete E2 path. Model field presence, population, actual serialization, recipient and observed transfer separately. Measure precision/recall only on labeled fixtures; aggregate private corpus matches are not accuracy. Keep RKS thematic crosswalk and individual-check coverage distinct (68 published checks, zero individually mapped in the measured core pack). No hardcoded proprietary application logic or private corpus strings in distributed rules.

## Градация evidence

Предложенная внутренняя шкала — это продуктовая модель, не метрика какого-либо внешнего стандарта.

| Уровень | Название | Допустимая формулировка | Не утверждает |
|---|---|---|---|
| E0 | Наличие / декларация | В APK обнаружен класс, SDK fingerprint, permission, endpoint string, manifest component, native library или декларация разработчика. | Что код выполняется, данные читаются или передаются. |
| E1 | Статический callsite | Bytecode/native reference содержит вызов/доступ к API с file, method, offset и вызванным символом. | Что путь достижим или вызван на устройстве. |
| E2 | Выведенный путь | Статический анализ вывел source → transformation/intermediate → sink/endpoint по указанным models. | Что поток случился в конкретном пользовательском запуске; полноту framework/obfuscation/native coverage. |
| E3 | Наблюдённое событие | В конкретном запуске зафиксирован один явно названный тип события: API call/arguments/return; DNS/TCP/TLS/HTTP connection metadata; payload bytes/content if visible; OS/performance trace. У события есть capture point, event ID, timestamp precision, artifact/device/scenario/tool hashes. | Эти типы событий не эквивалентны; hostname/connection не доказывают payload content, и аргументы API не доказывают сетевую передачу. Не покрывает необработанные hooks и другие сценарии. |
Воспроизводимость хранится отдельным полем reproducibility_status, а не новым уровнем E4. Повторяемость не доказывает causal data flow.

Связь `source → data → sink/destination` — отдельное проверяемое утверждение `DataFlowLink`. Для него указываются обе стороны, correlation mechanism (taint path, runtime object/trace correlation, decrypted payload match, controlled token, other), evidence IDs и ограничения. Нельзя создавать link только из совпадающего времени или из статического пути плюс соседнего сетевого соединения.

Evidence может быть **unknown**, **not observed**, **unavailable** или **not reproduced in this test**; эти состояния не сводить к false. Confidence/severity — отдельные поля с объяснимыми основаниями, не подмена evidence level.

## Версионируемая schema для knowledge

Предложенная source-of-truth — небольшие JSON/YAML/JSONL-файлы в Git с фиксированной schema. Сборка выпуска превращает их в локальный индекс. Каждая запись, поле-происхождение и файл-источник версионируются; raw upstream snapshots при необходимости хранить отдельно по лицензии/правам.

Минимальные поля:

```yaml
schema_version: 1
id: sdk.example.vendor.product
kind: sdk | tracker | domain | api | data_category | behavior_rule | policy_claim
canonical_name: Example SDK
aliases: []
android_signatures:
  - type: package_prefix | class_exact | class_regex | manifest_component | native_symbol
    pattern: com.example.sdk.
    versions: { min: "1.0", max_exclusive: "3.0" }
domains:
  - pattern: api.example.invalid
    match: exact | subdomain | wildcard | cname_chain
purposes: [analytics]
data_categories: []
evidence_modality: static_signature | vendor_declared | observed_dns | observed_connection | runtime_api | taint_path
sources:
  - publisher: upstream name
    url: https://example.invalid
    upstream_revision: immutable commit or release
    fetched_at: 2026-01-01T00:00:00Z
    content_sha256: hex
    license_spdx: CC-BY-4.0 | LicenseRef-Unknown
    license_url: https://example.invalid/LICENSE
    covered_material: code | data | text | rule | artwork | binary
    allowed_actions: [fetch, internal_use, cache, modify, redistribute, commercial_use]
    jurisdiction_or_scope: documented scope or unknown
    review_date: YYYY-MM-DD
    review_evidence: URL, commit/file path, or legal approval reference
    redistribution_decision: allowed | attribution_required | restricted | manual_review
    attribution: required text or null
  field_sources:
    canonical_name: [source-id]
    domains: [source-id]
    purposes: [source-id]
  derivation:
    type: copied | normalized | inferred | appprism_original
    transformation_version: parser/reviewer method ID
    parent_record_ids: []
validity: { first_seen: null, last_seen: null, region: null }
review: { status: proposed | reviewed | rejected, reviewer: null }
```

Это схема для обсуждения: versions, regex semantics, geo-scope, aliases, orphan domains and license changes require validation. Provenance is per field/claim, not only per entry. Software license, data/database license, text/data-content license, binaries and rules are separate materials. `allowed` is not proof by itself: reviewer must reference the actual upstream LICENSE/terms and exact commit/file/source scope. Unknown/`NOASSERTION` means no bulk import/cache/redistribution until reviewed. Keep datasets in separate packs when license terms are incompatible; do not generate a merged distributable index without legal review.

### Пакеты данных и лицензии

- **Core**: AppPrism-original rules and data with source-linked facts; mark original observations distinctly from imported facts/derived rules/user contribution.
- **Optional packs/adapters**: external data in separate pack when actual license scope allows use/cache/redistribution; retain upstream revision, field provenance, hash, and attribution.
- **Reference-only**: Google Play SDK Index, Disconnect and other sources without confirmed bulk redistribution — links and analyst notes, not copied datasets.
- **Restricted/non-commercial**: не включать в core packaged KB до разрешения. DDG Tracker Radar — CC BY-NC-SA 4.0 на checked repo snapshot, что требует отдельного решения по продуктовой модели.
- **APK corpora**: не хранить в Git или публичном CI; тесты используют синтетические/собственные fixtures и закрытые samples, если terms разрешают.

## Observation schema и воспроизводимость

Минимальная сущность **AnalysisRun**: artifact hash set, analyzer binary/container digest, analyzer version, config, Android framework/platform models, knowledge base release/hash, host OS/arch, Android image/build, locale/region, network profile, script/scenario commit, start/end timestamps, timeout/resource limits, exit status and warnings.

**Evidence record**: claim ID, E0–E3 evidence tier, separate reproducibility status, event kind, artifact member/hash, class/method/signature/byte offset or runtime event ID/timestamp precision/thread/stack, capture point, data category/source/sink, destination/domain, payload visibility/content-verification status, raw evidence blob hash, redaction flags, scenario coverage, producer, and confidence rationale. **DataFlowLink** records relation/correlation method and evidence IDs. Большие logs/traces — content-addressed sidecar blobs, не rows внутри основной БД.

**Policy statement** хранится как source URL/период/цитируемое положение/локализация/version, отдельно от наблюдений. **Policy gap** — явно описанное несоответствие заявлению и evidence, с уровнем проверки и reviewer notes. Это не юридический verdict.

**VersionDelta** связывает две неизменяемые AnalysisRun и отдельно объясняет: изменился binary hash; изменились manifest/permissions/component; добавлена или убрана signature; static path изменился; observed trace изменился в сравнимом scenario; изменение не сравнимо из-за разных tool/model/device/scenario. Не сравнивать результаты разных методов как точный regression без предупреждения.

## Обновление и regression pipeline

1. По расписанию updater читает pin/официальный release/feed, фиксирует fetch time, revision, response hash и license metadata; сеть не запускается из analyzers.
2. Парсер строит новый candidate snapshot в временной директории, проверяет schema и checksum, создаёт human-readable diff.
3. CI проверяет duplicate IDs, malformed regex/host patterns, version ranges, SPDX/LicenseRef, required attribution, broken source URL metadata и deterministic normalized output.
4. Golden tests гоняют signature fixtures: positive/negative, obfuscated/relocated, shaded classes, version boundaries, exact vs subdomain vs wildcard/CNAME, IDNA/IP literals.
5. Regression checks сравнивают counts и diff по upstream; неожиданные массовые удаления, license change, stale data и неизвестные правила требуют ручного review.
6. Merge создаёт immutable KB release/version manifest; локальная база может обновить index только атомарно и откатить previous release.

Обновление источника не пересчитывает исторические app reports автоматически: старые результаты сохраняют KB hash, а пользователь видит «доступна повторная оценка».

## Ложные срабатывания и контроль качества

- Проверка regex/database на реалистичных negative fixtures; список SDK-строк и доменов тестировать отдельно.
- Для fingerprints хранить scope (package/class/method), версии и известные aliases; не обобщать точечное совпадение до всего SDK без данных.
- Обнаруженная библиотека может быть мёртвым кодом, транзитивной зависимостью или package relocation.
- Сетевой домен может быть CDN/shared hosting/first-party backend; attribution с domain-level evidence имеет меньшую конкретность, чем certificate/ownership mapping.
- Taint analysis зависит от framework models и source/sink definitions; каждый path хранит модельную версию.
- Для VPN/Proxy use one claim family for **app-side detection** and another for **network interference/reachability**. The first captures Android API/interface/route/DNS probes visible in the APK. The second requires repeated network evidence with timestamps, operator/ASN/region (when available), resolver/VPN state, DNS/TCP/TLS/HTTP result, control endpoints/network, baseline and source. Neither API detection nor a failed request identifies TSPU/ISP cause. Repeatability supports reproducibility, not attribution by itself.
- Ручные аналитические overrides не изменяют raw evidence; они хранят автора, время, причину и issue reference.

## Критерии готовности KB MVP

- Каждый shipped entry имеет stable ID, provenance, checked license decision, version/revision, source timestamp и defined evidence modality.
- Нельзя создать `observed` claim из одного static signature match.
- Сборка одного KB commit даёт byte-identical normalized snapshot.
- CI блокирует неверную/unknown license decision и malformed rules.
- Golden fixtures покрывают positive/negative/version boundaries и точность domain matching.
- Reports остаются воспроизводимо связаны с исторической KB release; update diff доступен reviewer.

## Пределы лицензирования и trust

License gate stores separate decisions for discovery, internal use, local caching, derived signatures, redistribution and commercial use. Source/API terms and APK publisher rights are independent of analyzer licenses. Downloader adapters must never bypass authentication, CAPTCHA, anti-bot controls or rate limits; unsupported action is refused with a typed status. Cryptographic APK signature validation records verifier tool/version, exact member hashes, signer certificate fingerprints, verified proof-of-rotation if available, bundle consistency/completeness and trust source for any expected signer. A cryptographically valid signature or same package/certificate alone does not establish that the source is the official publisher.
