# Поиск, архив, анализ и сравнение версий

**Статус:** предложенный pipeline для архитектурного review. Подробный source catalog и ограничения — [`docs/research/landscape.md`](../research/landscape.md).

## Единый каталог и поиск

Пользователь вводит display name или package name. AppPrism запускает ограниченный параллельный search по включённым `CatalogAdapter`, показывает источник, регион, найденное имя, package name, версии, тип выдаваемого артефакта, последнее успешное обновление и статус адаптера. Результат каждого магазина остаётся отдельной записью с ссылкой на upstream; AppPrism не сливает разные приложения только по похожему имени.

Не объединять идентичность в одну строку. Сохранять отдельные измерения: package identifier; signer certificate digest каждого APK member; verified signing lineage/proof-of-rotation и verifier/version; source listing/account; artifact hash; versionCode/versionName; ABI/min/target SDK. Одинаковый package+certificate не доказывает официальный publisher/source. Несовпадение signer — сигнал для сравнения, не самостоятельный malicious verdict.

Каталог объединяет актуальные версии и архивные версии, когда источник их предоставляет. «Архив не найден» и «источник недоступен/лимит/CAPTCHA/login required» — разные состояния. Исторический список хранится локально по факту предыдущих обнаружений и не выдаётся за полный upstream archive.

## Adapter contract

```text
CatalogAdapter.search(query, kind) -> SearchResult[]
CatalogAdapter.list_versions(source_app_id) -> VersionCandidate[]
CatalogAdapter.resolve(version_id, device_profile?) -> ArtifactDescriptor
ArtifactResolver.fetch(descriptor) -> DownloadedArtifactSet
ArtifactVerifier.verify(artifact_set) -> VerificationRecord
Archive.put(verified_or_unverified_artifact_set) -> ContentAddressedRecord
AnalysisScheduler.enqueue(artifact_hashes, profile, scenario?) -> AnalysisRun
```

Adapter capability declaration: source name and official/unofficial status; search by name/package; current/historical version support; APK/APKS/XAPK/APKM support; auth mode; URL expiry; regions/device profiles; API class (`documented official`, `documented partner`, `reverse-engineered`, `HTML scraper`, `manual only`); last health check; known request limits; terms/license review status. Per-adapter policy gate separately records permission for metadata discovery, resolve, binary download, local cache/archive, automated refresh, derived metadata and redistribution; terms URL/scope/review date; rate limit; auth handling and retention. Unreviewed actions are disabled. Adapter failures use typed states, not empty results.

Use the adapter library where appropriate, do not rewrite downloaders before verifying that each required path is missing. F-Droid gets a signed-index adapter. `apkget`, `rustore-downloader`, and `google-play-downloader` are code candidates; MIT on their code does not establish source permission. Non-official endpoints need an affirmative terms/action review before enablement. Do not bypass login, CAPTCHA, anti-bot controls or request limits. 4PDA and APK20 stay manual/reference-only until rights/API coverage are established. Credentials remain user-controlled in OS credential storage and are not submitted to AppPrism telemetry.

## APK, split bundles, verification, archive

1. Download into temporary quarantine, stream SHA-256 and size, enforce max file count/size and zip-bomb/path traversal protections.
2. Preserve bytes as received. Never re-sign, align, rebuild or replace original package. A split set is an ordered group with `base` plus named configuration/feature splits and its own per-member hash/signature result.
3. Validate container structure; reject path traversal, duplicate unsafe names, symlink entries and decompression ratios beyond limits. Parse in isolated workers.
4. Extract package/version/manifest/SDK/ABI and certificate per member. Verify with a pinned Android `apksigner` version (`apksigner verify --print-certs`; [official docs](https://developer.android.com/tools/apksigner)); record command/version, exact file hash, schemes and outcome. Verify proof-of-rotation against current signer where available. For bundles, require base/split package and version consistency, record required/available splits and device-profile resolution; an incomplete set stays `incomplete`, not silently installable. A valid signature verifies integrity under a signer, not that the source/signer is official; any expected signer must identify its trust source and date.
5. Store each file content-addressed by SHA-256 with metadata pointer to source acquisition. Duplicates reuse blob while each provenance event/source/time remains separate. Never dedup solely by package/version/name.
6. Compare signer lineage and metadata with previous versions/source claims. Surface mismatch, unsigned artifact, invalid signature and missing split as explicit statuses; do not silently repair.
7. Default archive is local and private. User-selected report exports do not include APK binaries. Backup/export of APK is a separate explicit action with source/rights reminder.

Package formats: APK is a single installable package; APKS/XAPK/APKM may represent split packages or store-specific containers and require format-aware manifest/resolution. Preserve original container and extracted members. Do not promise universal installation when dependencies/device config are missing.

## Static analysis pipeline

1. Input manifest: file hashes, split relationships, package/version, signature status, source provenance.
2. Bounded safe unpack and parser validation.
3. Manifest/components/permissions/exported surfaces; DEX/Java/native metadata and endpoint strings.
4. SDK signature matching with KB release and exact match location.
5. Cross-reference API callsites and candidate source/sink; optional FlowDroid path with framework models.
6. Optional tool adapters (MobSF, Androguard, JADX, Quark, LIEF); normalize warnings/results without converting upstream labels into AppPrism facts.
7. Persist each tool's raw output hash + normalized evidence. Report parser crashes/timeouts as incomplete scan.

All jobs use pinned tool profiles. A retry or analyzer update creates a new run, never overwrites an earlier result.

## Dynamic analysis and reproducibility

Dynamic execution is not in MVP. A later runner must be optional and isolated from the user's daily phone. It captures exact APK set, Android build/API/ABI, locale, scenario script/hash, test account state category (never credentials), Frida hooks/version, network profile, timestamps, screen/interaction steps, event IDs and cleanup status.

Possible data sources:

- Frida: observed method/argument/return/stack for configured hooks.
- Android logs/system service state and per-app network event where OS permissions allow.
- Proxy/DNS/TLS capture where test setup permits; record whether payload was decrypted/visible or only host/connection metadata.
- Perfetto: CPU/memory/scheduling and system trace under a named workload.

Controls: repeat same scenario, compare clean/no-VPN/VPN profiles where relevant, include idle/background period, record failed hooks and instrumentation detection, reset emulator snapshot, and mark coverage gaps. A missing event remains “not observed in tested scenario”.

## Version comparison

Compare exact artifacts/runs and show structural changes before privacy interpretation:

- binary package/split SHA-256 and signer lineage;
- package/version/SDK/manifest/permission/exported component delta;
- added/removed SDK fingerprint and match locations;
- callsite and static taint path delta with analyzer/models versions;
- endpoint strings and domain KB ownership/confidence delta;
- runtime events only when test scenarios are comparable; show incomparable dimensions;
- performance/resource trace delta only under same Android image/workload/device profile.

The UI must distinguish **new in artifact**, **newly detected after KB update**, **newly observed in scenario**, **removed**, **unchanged**, **not comparable**. Re-run historical APK on newer KB as an optional action and label the result as new analysis, not a change to the APK.

## Throughput and cache

- Deduplicate by artifact/member hashes; cache immutable results on `(artifact_hashes, analyzer_digest, config_hash, framework_model_hash, KB_hash, scenario_hash, runtime_image_hash)`.
- Bound parallelism by CPU/memory/disk budget and analyzer-specific slots; emulator slots separately limited.
- Support cancellation, timeouts, max archive expansion, max extracted file count, log truncation, per-run disk quota and cache eviction. User selects retention policy.
- Search results have short TTL and source health metadata; downloaded artifacts and analysis runs have explicit persistent retention.
- On source outage preserve cached metadata but display staleness; do not represent stale cache as current catalog answer.

## Smoke-test plan before enabling each source

Use only a test package/artifact the operator has permission to fetch; first discovery tests can avoid downloading. Required cases: valid result; no match; ambiguous duplicate; timeout; 403/429; CAPTCHA/login; changed HTML/schema; expired URL; network interruption; partial split; corrupted container; valid and invalid signatures; same binary from two sources; same package/version with changed signature; old versions unavailable. Record health dates and expected source status. No run results are claimed yet.
