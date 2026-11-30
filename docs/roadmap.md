# AppPrism: поэтапный roadmap

**Статус:** исследовательский roadmap к согласованию, не команда на реализацию. Каждая фаза требует своей оценки риска, license review и acceptance criteria. Основные design trade-offs: [`architecture/overview.md`](architecture/overview.md).

| Этап | Результат | Зависимости | Проверки и критерии завершения |
|---|---|---|---|
| 0. Основание и согласование | Подтвердить scope: macOS-first, browser local UI, static-only, любое семейство лицензий при compliance; определить минимальную версию macOS/архитектуру, source action gates, evidence vocabulary, приватность и разрешённые benchmark fixtures. | Утверждение design doc. | Все план-блокирующие решения зафиксированы; до этого analyzer implementation не начинается. |
| 1. Risk/technology spikes | Проверить browser local UI + Python worker на macOS; containment prototype для static parser; compare Androguard/MobSF parsing; пример evidence record; оценка installer. | Этап 0, разрешённые fixtures. | Не запускать APK parser, пока macOS sandbox profile не пройдёт containment review. Проверить OS-level sandbox/container boundary (unprivileged identity alone недостаточен), read-only input, isolated job dir, no home/secrets/sockets, deny egress, resource/time/file limits, subprocess kill/cleanup, API loopback binding, Origin/CSRF/auth and per-run token. Измерить median/p95 time, peak RSS/disk и parse success; результат привязан к tool/image hashes; no APK uploaded. |
| 2. Local catalog and archive MVP | Локальный app/version catalog, hash-addressed APK/splits, metadata extraction, signature verification, local file import first, source search and approved adapters. | Schema and UI prototype; archive/privacy model; per-source terms/action review. | Exact bytes preserved; dedup без потери source provenance; invalid/missing signature is visible; no automatic re-sign; source error != no result. Binary download/cache disabled for any adapter until the exact actions and terms are reviewed; no auth/anti-bot bypass. |
| 3. Static analysis MVP | Manifest/components/permissions, basic DEX/SDK/domain/native metadata, first report, content cache and history. | Isolated worker execution, KB v1, golden fixtures. | Static workers pass the same containment gate as dynamic workers; findings show tool/config/hash/location and E0/E1; parser crash/timeout is incomplete, not clean; regression corpus has positive and negative cases; analyzer limits enforced. |
| 4. Version diff and evidence UX | Timeline and comparable artifact/run diff, evidence navigation and redacted export. | Stable run and evidence schema. | Diff categories correctly separate new artifact changes, KB changes, scenario changes and incomparable runs; export excludes APK/raw sensitive traces by default. |
| 5. Knowledge-base pipeline | Versioned signatures/domains/rules with provenance and license gate; updater creates reviewable PR; reproducible generated index. | KB schema, license policy, CI workflow. | Deterministic output; schema/regex/duplicate/version/license tests; unknown license blocks import; history retains prior release; freshness/outage states visible. |
| 6. Dynamic analysis pilot | Optional isolated emulator worker with explicit scenarios, Frida runtime hooks, network context and traces. | Security model, supported OS/Android images, test fixtures/device budget. | Snapshot reset, no host home mount, network deny-by-default, per-job CPU/RAM/time/disk cap, repeatable scenario manifest; actual event and non-observation clearly distinguished; manual review of threat model. |
| 7. Privacy/policy comparison | Import privacy policy versions and manually curated claims; compare claim with specific evidence and explain scope. | Provenance, policy parser, review UX and localization. | Every mismatch links to quoted claim/version/date and evidence; no legal compliance/verdict language; human override audited. |
| 8. Advanced analysis and scale | FlowDroid profiles, native analysis, Perfetto workloads, scheduler parallelism, optional remote/self-hosted worker. | Benchmarks prove benefit; license/legal/security review; user demand. | Each adapter passes benchmark and golden suite; remote worker protocol has authenticated signed jobs and strict tenancy boundary; no platform component included without license decision. |
| 9. Release and maintenance | Signed releases, update channel, SBOM, migration/backup and incident process. | Stable supported OS matrix and distribution model. | CI on PR and release tags; reproducible build metadata; vulnerability/dependency/license scan; release notes/migrations; restore-from-backup exercise; rollback documented. |

## Cross-cutting CI/CD and release policy

- `develop` integrates approved feature PRs; `main` contains release-ready history; feature/release/hotfix branches remain short-lived.
- Feature PRs target `develop`; merge only after review and all required CI checks pass. Release PRs target `main`; hotfix PRs target `main` and are back-merged to `develop` through PR after checks. No direct feature work on `main`/`develop`.
- PR pipeline: format/lint, unit/schema/golden tests, static checks, dependency/license/SBOM policy, docs/link checks, build/package smoke tests where deterministic.
- CI fixtures are synthetic or permitted owned samples; external APK databases are not fetched in public CI.
- Release PR from `develop` into `main`, versioned tag, generated changelog/SBOM, signed artifacts and provenance, release workflow, staged rollout/rollback per deployment target. Hotfix follows branch → PR to `main` → release tag → PR back to `develop`.
- If a step cannot run in public CI (private corpus, emulator cost, secret), mark it explicitly; never log auth or store private APKs in public artifacts.
- No production deployment until the hosting and release target are selected. Desktop packaging/release and remote service CD are different workflows.

## Validation and benchmark method

Before committing to stack or performance targets, define a fixed, permissioned corpus split into tiny fixtures, normal apps, obfuscated/native cases and version pairs; store only hashes/metadata or obtain permission for private binaries. Freeze tool/OS/device/KB versions and test scenarios. Report per phase: import/parse/decompile/taint time, peak RSS, disk expansion, queue throughput, failure/timeout rate, false-positive review rate, static/runtime coverage and repeatability. Do not compare vendor headline scores or report sample numbers without reproducible local runs.

Compare:

- Androguard parser/extractor vs MobSF report integration for the same artifact set;
- optional FlowDroid time/coverage vs simpler callsite matching;
- Python local server + browser UI vs Tauri wrapper vs Qt UI on startup, packaging, memory and accessibility;
- SQLite metadata path at expected one-user volume vs DuckDB/Parquet for analysis batches; PostgreSQL only if multi-user service is chosen;
- worker process vs container runtime on each supported OS.

## Stop conditions

- License/provenance of required knowledge or binary cannot be established.
- Worker can access user secrets or write outside its job root.
- A privacy claim is shown without a retrievable evidence record.
- APK signature/status is overwritten or a split set is silently transformed.
- Public CI requires private APKs, user credentials or uncensored raw network traces.
- Performance targets are claimed without a pinned benchmark corpus and environment.
