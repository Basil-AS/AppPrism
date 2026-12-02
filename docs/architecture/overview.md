# AppPrism: product and architecture

## Product direction

AppPrism is a local-first, open-source research workspace for Android applications and their evolution. The primary value is reproducible analysis of code, libraries, permissions, data collection, identity/fingerprinting, VPN/proxy and network environment, antifraud, tracking, advertising, diagnostics, metrics and telemetry. APK acquisition and archive management are supporting capabilities, not the analytical core. Static analysis is the first usable release; independently validated runtime analysis follows.

The product answers what was found, in which exact build/member and code location, by which method, with what coverage and limitations, and how the result changes across versions. It does not infer malicious intent, actual personal-data transfer or deanonymization from an SDK name, permission, API reference, endpoint string or generic risk score.

## Current development state

The development branch contains the local FastAPI service, React/TypeScript browser UI, SQLite metadata/content-addressed storage, bounded import/container inventory, F-Droid acquisition, core knowledge pack 1.0.7 (49 rules), and static APK analysis through a pinned Colima/VZ worker. The API returns results to the current browser session; durable runs, background jobs, identity/signature extraction, integrated standalone split grouping, version comparison and exports remain unfinished. BuildStore/resolver and typed evidence contracts exist but are not yet wired into that runtime path. The current capability matrix and execution order are maintained in the [roadmap](../roadmap.md) and [implementation plan](../implementation-plan.md). The [static corpus research](../research/privacy-corpus-static.md) and [tool benchmarks](../research/tool-benchmark-large-apks.md) remain exploratory evidence, not shipped capabilities.

## Target architecture

- **Research workspace:** one local service owns catalog, immutable build snapshots, runs, jobs, comparison and reports. The local browser and CLI share the API. Python/FastAPI, React/TypeScript and SQLite remain the default stack; no distributed broker or database is required for a single-user workspace.
- **Acquisition and artifact storage:** independent source adapters, manual multi-file/container import, SHA-256 deduplication and exact provenance; app identity, build variants and split members are separate entities.
- **Worker boundary:** a capability-checked, validated backend runs untrusted parsers with read-only inputs, bounded output, no analyzer egress, no host secrets, resource limits and cleanup. The worker does not write the workspace DB.
- **Static engine:** structured manifest, signature, multidex, resource and native inventory; streamed API/field/literal observations; targeted local control/data-flow and schema/event analysis; optional deeper tools.
- **Observation index and detection engine:** reusable versioned extraction outputs, indexed typed observations and relations, independent modular knowledge snapshots, evidence-backed findings. Re-evaluation is separate from re-extraction.
- **Runtime engine:** later optional isolated Android worker, explicit scenarios, synthetic identities, controlled network profiles, and separate API, routing, connection and payload observations.
- **Presentation:** application/build library, coverage-aware findings, exact evidence navigation, cross-app/cross-version search and comparison, private sanitized reports.

```mermaid
flowchart TD
  UI[Local UI / CLI] --> API[Local service and jobs]
  API --> STORE[Build catalog and immutable artifacts]
  API --> ACQ[Source adapters]
  ACQ --> STORE
  STORE --> WORK[Validated worker backend]
  WORK --> STATIC[Static extraction]
  WORK -. later .-> RUNTIME[Isolated Android runtime]
  STATIC --> OBS[Observation and relation index]
  RUNTIME --> OBS
  OBS --> DET[Detection engine]
  KB[Versioned knowledge packs] --> DET
  DET --> OUT[Evidence, reports, comparisons]
  OUT --> UI
```

## First release scope and non-goals

The first usable static release must import individual APKs, batches of related standalone splits and supported containers; resolve identity, signer state and available-member scope; analyze all available relevant code/resources/native inventory; persist exact evidence; support bounded batch operations, search, comparisons, KB-only re-evaluation and sanitized export. An incomplete build is analyzable within its available scope and is never represented as a complete or clean application. Support is macOS arm64 first on validated host configurations; an OS version alone does not guarantee virtualization. Linux parity is separate. No silent truncation, mandatory heavyweight full decompilation, opaque aggregate privacy score, cloud processing, paid API, mass APK collection or public corpus redistribution.

The alpha uses Androguard 4.1.4; keep it while fixing demonstrated correctness and scale problems. Android apksigner is planned for signature verification but is not integrated yet. JADX, Quark, MobSF, FlowDroid and deeper native tools remain possible later capabilities with independently demonstrated value. Profiles are presets of dependent stages, not risk levels.

## Local security and privacy

Keep the loopback API's same-origin/token/Host protections, restrictive CSP, no telemetry or CDN, and correct session lifecycle. Fix reload/session recovery and blocking import I/O. Use bounded background jobs with cancellation and restart recovery. Analyze untrusted content only after validated containment; fail closed when unavailable. Review ZIP/container decoding and signature parsing in the worker boundary. No secrets, private APKs, personal research, local paths or agent-specific workflow material in public Git/CI. Source access and data reuse require separate rights/license review. Data deletion, backup, temp files, SQLite WAL, cache, logs and sanitized exports must have explicit retention and privacy semantics. Preserve original bytes; never re-sign or silently repair.

## Normative design and plan

- [Acquisition, builds and split resolution](acquisition-and-analysis.md)
- [Static and runtime analysis pipeline](analysis-pipeline.md)
- [Evidence and knowledge base](evidence-and-knowledge-base.md)
- [Research observations](../research/privacy-corpus-static.md)
- [Roadmap](../roadmap.md) and [implementation plan](../implementation-plan.md)
