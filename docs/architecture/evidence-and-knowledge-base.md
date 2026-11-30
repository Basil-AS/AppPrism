# Evidence model и versioned knowledge base

**Статус:** архитектурное предложение к review. Не утверждённый код/формат.

## Два независимых слоя

1. **Knowledge layer** описывает внешнее знание: SDK signatures, publisher/developer, domains, aliases, Android APIs, data categories, behavioral patterns, policies, rule provenance и reuse license.
2. **Observation layer** описывает конкретный APK/build/run: что данный анализатор нашёл в этом artifact или что произошло в воспроизводимом сценарии.

Knowledge entry сама по себе не доказывает поведение приложения. Нельзя превратить внешний список доменов или SDK в app finding без зафиксированного совпадения и границы метода.

## Градация evidence

Предложенная внутренняя шкала — это продуктовая модель, не метрика какого-либо внешнего стандарта.

| Уровень | Название | Допустимая формулировка | Не утверждает |
|---|---|---|---|
| E0 | Наличие / декларация | В APK обнаружен класс, SDK fingerprint, permission, endpoint string, manifest component, native library или декларация разработчика. | Что код выполняется, данные читаются или передаются. |
| E1 | Статический callsite | Bytecode/native reference содержит вызов/доступ к API с file, method, offset и вызванным символом. | Что путь достижим или вызван на устройстве. |
| E2 | Выведенный путь | Статический анализ вывел source → transformation/intermediate → sink/endpoint по указанным models. | Что поток случился в конкретном пользовательском запуске; полноту framework/obfuscation/native coverage. |
| E3 | Наблюдённое событие | В конкретном запуске зафиксирован один явно названный тип события: API call/arguments/return; DNS/TCP/TLS/HTTP connection metadata; payload bytes/content if visible; OS/performance trace. У события есть capture point, event ID, timestamp precision, artifact/device/scenario/tool hashes. | Эти типы событий не эквивалентны; hostname/connection не доказывают payload content, и аргументы API не доказывают сетевую передачу. Не покрывает необработанные hooks и другие сценарии. |
| E4 | Воспроизводимость, ортогональная шкала | Тот же event повторён на той же зафиксированной комбинации artifact/device/scenario/tool/network profile. Хранится отдельным `reproducibility_status`, а не как «более высокий уровень правды». | Повторяемость не доказывает, что конкретный static path вызвал сетевой event или что в соединении передано конкретное поле. |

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
