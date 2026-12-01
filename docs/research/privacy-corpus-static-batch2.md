# Static privacy research: second corpus

This is exploratory static research, not a released AppPrism analysis or independently validated benchmark. The public summary contains only aggregate measurements and generalized engineering requirements. Private APKs, hosts, identifiers, proprietary code locations and raw output are not distributed.

## Scope

Nine additional base APKs supplied 136 DEX and 426 ELF entries. Three bases match earlier split-only groups by package, version code and extracted certificate digests. Two bases declare both ABI and density required split types, one declares ABI. Cryptographic APK signature verification and full installability/completeness checks remain outstanding. Together both corpora contain 29 files, 14 package/version groups (14 base and 15 split APKs), 208 DEX and 643 native library entries.

## Measurements

The custom AXML/DEX/ELF parser completed 136 available DEX files without recorded class parsing errors. It was not independently validated; no APK execution, traffic capture, full CFG/SSA or native disassembly occurred. Targeted review inspected 25 methods plus two protected entrypoint/integrity methods.

| Second corpus measurement | Count |
|---|---:|
| Class definitions | 1,640,197 |
| Code items | 5,951,482 |
| Instruction/payload records | 120,100,991 |
| Invoke instructions | 27,384,853 |
| Field accesses | 19,729,794 |
| Selected calls, fields and literals | 68,383 |
| ELF entries / selected symbol records | 426 / 1,901 |
| App/URL-host candidates | 1,189 |
| NetworkCapabilities.hasTransport calls | 341 |
| Adjacent register-argument candidates for VPN transport / NOT_VPN capability | 60 / 16 |
| Settings.Secure.getString with adjacent android_id argument | 70 |

Counts are syntactic observations, not executions. Adjacent register constants are restricted hints, not sound dataflow across branches. Selected-observation counts depend on extraction filters. Offline matching against pinned core-v1 1.0.7 (49 rules) produced 1,103 matches across 32 rules; this is not detection accuracy. Field-only VPN and Android ID rules again matched zero despite adjacent argument candidates. Broad hasTransport matches do not establish VPN checks.

## Generalized mechanism observations

- A network-state boolean was converted to a string, inserted into an HTTP request header and passed to a request chain. Static request construction does not establish execution, destination or delivery.
- First-party analytics received network-state attributes and structured numeric/JSON values. Performance labels, trace/span attributes, warning/UI events and client/backend-named analytics events also contained VPN-related fields. Event names do not prove a server-side decision.
- Generated Kotlin serialization descriptors included device-risk, device-profile and network-quality schemas with network state, external-IP candidates, location, session/device identifiers, proxy, integrity and connection quality. Protobuf metadata included telephony/network attributes and a VPN-state field. Schema existence does not establish population or transmission.
- A VPN-related policy subsystem had multiple network-state signal categories and local classification logic. Local detection, feature/config state, UI policy, potential remote decision and actual enforcement must be modeled independently.
- One APK contained four small DEX entries (about 1.1 MB total, 2,069 class definitions), 38 ABI-specific ELF entries, opaque assets and a manifest entrypoint with integrity checking and native loading. Ordinary Java API matching is inadequate here. Mark native/protected/opaque coverage explicitly, not clean; do not infer contents of opaque files or prescribe protection bypass.

VPN state collection, request preparation, observed route, actual IP disclosure, identity linkage, payload content and recipient attribution are different evidence questions. Static results do not prove actual VPN bypass, deanonymization, telemetry frequency or personal-data transfer.

## Implementation and fixtures

Reconcile late base arrival using independently verified identity, full version code, requiredSplitTypes/splitTypes, dependencies and variant scope. Produce a new immutable build snapshot without rewriting prior runs; coverage gain is not a behavior change.

Add protected/opaque/unsupported coverage dimensions, manifest entrypoint resolution, native load/JNI boundary and asset-format inventory. Use benign fixtures for native-only or small managed-code applications, missing entrypoint definitions and ordinary integrity checks.

Prioritize argument relations, header construction, first-party analytics APIs, Kotlin serialization descriptors, generated Protobuf metadata, trace/span labels, feature configuration and separate policy/telemetry semantics. Use original synthetic positive/negative fixtures: schema-only vs populated, local map vs request builder, unknown/disabled flags, non-VPN network values, native import without known call, disabled telemetry and incomplete member sets.

Maintain bounded per-member/per-DEX checkpoints, explicit omission and failure reasons, independent validation and measured throughput/disk/RSS. No arbitrary silent global callsite cutoff. Later runtime work uses authorized isolated environments, synthetic identities, controlled comparable network profiles, and separate API/routing/connection/payload/frequency events.

See [first corpus](privacy-corpus-static.md), [build contract](../architecture/acquisition-and-analysis.md), [analysis pipeline](../architecture/analysis-pipeline.md) and [implementation plan](../implementation-plan.md).
