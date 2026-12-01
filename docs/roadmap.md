# AppPrism: поэтапный roadmap

**Статус:** исполняемый roadmap. Текущий план вертикального статического релиза: [`2026-12-01-appprism-local-analysis.md`](superpowers/plans/2026-12-01-appprism-local-analysis.md). Технические факты: [`research/tool-spikes.md`](research/tool-spikes.md), [`research/tool-benchmark-large-apks.md`](research/tool-benchmark-large-apks.md), [`research/source-capability-matrix.md`](research/source-capability-matrix.md) и [`research/qemu-no-nic-arm64-spike.md`](research/qemu-no-nic-arm64-spike.md). Завершённые spikes не считаются feature implementation.

| Этап | Результат | Зависимости | Проверки и критерии завершения |
|---|---|---|---|
| 0. Scope / design | macOS-first, local-first browser UI, static MVP, later dynamic analysis, evidence semantics and license/source constraints. | User approved direction and latest autonomous completion request. | Done. Architecture updated with spike facts; user-level workflow policy remains outside repo. |
| 1. Spikes / source gate | Six analyzer spikes on six large APKs; nine source capability checks; four downloader repo checks; QEMU ARM64 parser trial under macOS deny-default Seatbelt. | Permissioned F-Droid samples; no APK redistribution. | Performance and structural coverage measured; no precision/recall claims without ground truth. MobSF covered one of six cases. QEMU parsed a real APK under host file/network probes on macOS 27, but host resource limits, adversarial path coverage, signed guest supply chain and macOS 15 isolation CI remain unresolved. |
| 2. Local catalog and safe import | Private local content-addressed catalog, SHA-256 dedup, APK/split-container inventory, authenticated API, browser library, per-file batch import and F-Droid search/version download UI. | Product PRs #8–#9; source PRs #6, #11 and current source UI branch. | Original container bytes/provenance preserved, 2 GiB upload cap and partial batch outcomes tested. Signed-index F-Droid search, version listing and actual APK download/import passed live end-to-end. Package identity, APK signer state and split completeness are not yet extracted. |
| 3. Static analysis / evidence | Quick, Standard, Deep; curated RKS-68 and Android API taxonomy; MobSF/Quark/JADX optional workers. | Tasks 3–5; offline, resource-bounded worker config. | Not implemented yet. Analysis remains disabled pending a proven parser boundary; require E0–E2 evidence semantics, resource failure state, positive/negative fixtures and reviewed false-positive checks. |
| 4. Browser UX / version comparison | Library, import, reports/evidence, batch queue, historical and cross-app comparison, sanitized export. | Tasks 5, 6, 8. | Library/import shipped; reports, analysis queue, comparisons and export remain open. Distinguish artifact change from KB/analyzer change; keep responsive UI offline and local-only. |
| 5. Source/KB refresh pipeline | F-Droid signed index and source UI; other sources manual-only/disabled until rights; provenance/license-gated KB updates and selective reanalysis. | Tasks 4, 6, 7. | F-Droid signed-index adapter, authenticated API, search/version/download UI and versioned 44-rule core pack are implemented across merged PRs. RKS has 68 static checks in 12 categories in the canonical April 2026 PDF; its individual check definitions remain unmapped. The April 16 dynamic retest stays separate from static findings. Policy/source layers, eight other source actions and selective reanalysis remain open. |
| 6. Static stable macOS release | Installed-use package, migrations/backups, CI/release automation, SBOM and security guidance. | Task 9, independent code review and release PR. | Fresh profile installs, imports owned/test APK, Quick/Standard, compare, export, backup/restore; CI passes; tagged public release. |
| 7. Knowledge quality and additional sources | Larger permissioned benchmark, tracker/SDK taxonomy expansion, privacy policy claim layer, allowed APIs/adapters. | Stable local core; source-specific terms and data-license decision. | Per-field provenance/license; precision/recall on labeled corpus; no copying unknown-license datasets. |
| 8. Dynamic analysis | Optional isolated emulator worker, scenario runner, Frida hooks, network/performance traces. | Separate design plan, device/image budget and threat-model review. | E3 only for explicit scenario/capture point; reset, network policy, CPU/RAM/time/disk limits; non-observation clearly bounded. |
| 9. Advanced coverage / platform parity | FlowDroid/native/dataflow; Linux worker; Perfetto/performance analysis; privacy-policy comparison and automation. | Demonstrated user value, repeatable benchmark and legal/security review per module. | Each module ships independently behind PR/review/CI and preserves local-first default. |

## Cross-cutting CI/CD and release policy

- `develop` integrates approved feature PRs; `main` contains release-ready history; feature/release/hotfix branches remain short-lived.
- Feature PRs target `develop`; merge only after review and all required CI checks pass. Release PRs target `main`; hotfix PRs target `main` and are back-merged to `develop` through PR after checks. No direct feature work on `main`/`develop`.
- PR pipeline: format/lint, unit/schema/golden tests, static checks, dependency/license/SBOM policy, docs/link checks, build/package smoke tests where deterministic. Current draft PR #1 has no CI yet; Task 1 installs project workflows before product feature PRs.
- CI fixtures are synthetic or permitted owned samples; external APK databases are not fetched in public CI.
- Release PR from `develop` into `main`, versioned tag, generated changelog/SBOM, SHA-256 checksums and GitHub artifact attestations/provenance are required. Apple codesign/notarization is enabled only with verified Apple signing credentials; an unsigned macOS archive must be clearly labeled and accompanied by its attestation/checksum. Hotfix follows branch → PR to `main` → release tag → PR back to `develop`.
- If a step cannot run in public CI (private corpus, emulator cost, secret), mark it explicitly; never log auth or store private APKs in public artifacts.
- No remote deployment target is planned. Desktop packaging/release is the public CD target; dynamic images/source KB are versioned, checksummed releases with review gates.

## Validation and benchmark method

Before committing to stack or performance targets, define a fixed, permissioned corpus split into tiny fixtures, normal apps, obfuscated/native cases and version pairs; store only hashes/metadata or obtain permission for private binaries. Freeze tool/OS/device/KB versions and test scenarios. Report per phase: import/parse/decompile/taint time, peak RSS, disk expansion, queue throughput, failure/timeout rate, false-positive review rate, static/runtime coverage and repeatability. Do not compare vendor headline scores or report sample numbers without reproducible local runs.

Current large-APK measurements are in [`research/tool-benchmark-large-apks.md`](research/tool-benchmark-large-apks.md). They compare observed runtime/memory/completeness, not detection truth. Owned positive/negative APK fixtures are still required before measuring precision/recall.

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
