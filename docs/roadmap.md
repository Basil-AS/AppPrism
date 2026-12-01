# AppPrism roadmap

**Status:** analyzer-first target roadmap, replacing the initial broad integration plan. [Architecture](architecture/overview.md), [implementation plan](implementation-plan.md) and [research evidence](research/privacy-corpus-static.md) define the work. Exploratory experiments and unpublished work are not shipped features.

| Priority | Deliverable | Exit gate |
|---|---|---|
| P0 Reconcile | Inventory current code, pending changes, experiments and dependencies; preserve working acquisition/catalog/KB | Baseline tests and explicit implementation gaps; no duplicate implementation or private data in Git |
| P1 Build identity + vertical slice | Standalone split batch grouping, signature/member consistency, missing/variant scope; one validated worker, background jobs and end-to-end static result | Authorized synthetic/owned base and split fixture: import, resolve, analyze available members, persist and inspect exact evidence; isolation tests pass on supported hardware |
| P2 Scalable static and argument-aware detection | Streamed multidex extraction, observation index, local CFG/constants, VPN/proxy/identity/package rules | Labeled positive/negative fixtures, large corpus measurements and explicit member/stage coverage; no silent global call cutoff |
| P3 Telemetry and privacy semantics | DTO/serializer/event field relations, SDK attribution, config/consent, lifecycle/queue, native and asset inventory, targeted dataflow | Reproducible local relations and controls; schema does not imply transfer, native import does not imply execution |
| P4 Usable static release | Build-centric UI, batch, corpus search, version/cross-app comparisons, KB-only evaluation, sanitized exports, deletion/backup | Real installation on validated macOS arm64, end-to-end run, partial sets and failures correctly reported, migrations and restore verified |
| P5 Advanced and dynamic research | Targeted interprocedural/ELF/JNI/AOT/JS, isolated Android scenarios, API/route/network/payload/performance events | Independently validated stage and scenario evidence, synthetic identities, controlled networks, no ungrounded transfer or deanonymization claims |
| P6 Expansion | More licensed source adapters, KB update pipeline, Linux worker, wider validated corpus and optional automation | Demonstrated value and independent correctness, security and license checks |

## Current baseline

Shipped to develop: local authenticated browser service, private SHA-256 catalog/import and container inventory, F-Droid signed-index search/version/download, core-v1 1.0.7 (49 rules). Still missing production worker, APK signature verification and package/split identity, static analysis/jobs/evidence, comparisons and reports. The research corpora include incomplete multi-APK builds, later arrival of three matching base candidates, first-party telemetry and protected/opaque code; see [first summary](research/privacy-corpus-static.md) and [follow-up](research/privacy-corpus-static-batch2.md). RKS 68 checks/12 categories are a thematic reference, not 68 implemented checks.

## Validation and release policy

Feature PRs target develop; release PRs target main. Review and required CI before merge, signed/versioned release artifacts where available, checksums, license notices/SBOM, build provenance, and explicit unsigned macOS status if notarization is unavailable. Ordinary unit/schema/fixture, lint, docs, UI/build and release checks must not depend on unavailable host virtualization. Separate hardware-dependent worker gates and clean installation validation; fail closed in product when containment is not validated. No private APKs/credentials/traces in Git or public CI.

Measure exact pinned tools, versions, input scopes, stage time/RSS/disk/throughput and failure/partial rate. Independent reference parsing and original positive/negative fixtures establish field accuracy. Private authorized corpus measurements are internal unless reviewed for publication; aggregate summary is not a ground-truth benchmark. Retain historical [tool experiments](research/tool-spikes.md), [large-APK measurements](research/tool-benchmark-large-apks.md), [source experiments](research/source-runtime-spikes.md) and [isolation results](research/parser-isolation-spike.md).

Stop enabling a capability if a worker exposes host data, resource/cleanup boundaries fail, a result lacks evidence/coverage, an APK is silently transformed, incompatible splits are merged, rights are unclear, or private input would be published. Partial/unavailable is a valid explicit state, never "clean".
