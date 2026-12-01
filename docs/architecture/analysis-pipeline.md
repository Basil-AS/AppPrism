# Analysis pipeline and worker contract

**Status:** target design; no production analyzer is enabled yet. Decisions are based on [static corpus research](../research/privacy-corpus-static.md), [large APK benchmarks](../research/tool-benchmark-large-apks.md) and [worker experiments](../research/parser-isolation-spike.md).

## Worker and stage contract

The local service owns immutable input manifests, job admission, cancellation, progress, result validation, persistence and cleanup. One validated WorkerBackend receives a job ID, exact build/member hashes, pinned extractor/config/image, read-only inputs, private output directory and explicit resource budgets. No user-controlled shell commands, network egress, home/secrets/sockets or broad host mounts. Enforce CPU/RAM/PID/time/disk/output limits and terminate the complete job tree; validate schema/size/path/hash of outputs as untrusted. Do not expose the workspace DB to workers. Keep ordinary CI and synthetic protocol tests independent of hardware-dependent isolation checks. Capability detection and actual supported-host tests are required before enabling untrusted APK parsing. Colima/VZ is the initial candidate where available; QEMU/Seatbelt remains an unvalidated alternative. No unsafe process fallback.

## Stages

| Stage | Output / requirements |
|---|---|
| Identity and manifest | Member metadata, verified signer state, dependency/variant/split coverage; permissions, effective components, intent filters, queries, metadata, network config, API-level conditions |
| Structural extraction | All available multidex members, class/method definitions/references, invoke/field instructions, selected constants, resources, assets and ELF ABI/import inventory with original coordinates |
| Local semantics | Targeted CFG/register constant propagation, moves/clobber, branch joins, exception edges, wide args/range invokes, field reads/writes; explicit unresolved values |
| Schema/event extraction | Map/Pair/JSONObject, serializers and DTOs (Moshi/Gson/Kotlinx/Jackson/Protobuf), getter-to-field relations, event keys/attributes, wrapper calls, consent/default configuration, triggers/queue/flush/retry candidates |
| Detection | Indexed exact/typed argument and relation rules, SDK attribution and data categories; known/unknown guards, evidence and coverage |
| Targeted deeper analysis | Optional bounded callgraph and interprocedural paths, JADX navigation, FlowDroid, JNI/native disassembly and AOT/JS/WebView analysis; independent stage status |
| Presentation | Immutable findings, search, evidence locations, build/version comparison, exports with redaction |

Preserve separate observation and interpretation. DEX coordinates include exact member and DEX digest, method descriptor and offset unit (DEX code units vs file byte offsets); native coordinates include ABI, ELF digest, symbol/section/offset. Store raw target, normalized signature, stage/tool/schema versions and reason for uncertainty. Class definition, method reference, invoke instruction, field reference, literal, resolved argument and relation are distinct. Never treat a literal or method reference as execution. Native imports or Flutter/JS markers are inventory, not native dataflow.

## Scaling and reusable results

The exploratory corpus has over 15 million invokes and 11 million field accesses in five base APKs. A fixed global 250,000-call cutoff is not a suitable default. Process member/DEX/method segments sequentially or with bounded concurrency, emit batches, intern descriptors, store compact indexed observations/relations in SQLite or content-addressed segmented outputs, and benchmark disk/index cost before committing the physical schema. Avoid retaining all instructions, objects or whole callgraphs in RAM. Measure parser internal memory separately from result storage. Keep seen/processed/matched/omitted counters, segment boundaries, stage reasons and failure details; a limit produces explicit partial results, not success. Checkpoint completed segments atomically; resume or retry without double-counting, never overwrite a previous immutable run.

Cache extraction by member hashes, extractor/config/schema/model versions and scope; evaluation additionally keys by KB/rule snapshot. Re-evaluate stored observations without re-parsing when required inputs exist; invalidate only dependent stages. Adding/removing a split changes build scope. Queue budgets are per stage and host, not arbitrary fixed product claims. Profiles are configurable presets of capabilities, not mandatory chains of MobSF/Quark/JADX. Androguard 4.1.4 is a primary extractor candidate; independently validate field-level correctness and memory on fixtures before fixing it. Use Android apksigner for cryptographic signature verification; alternative parsers or native tools require measured value. Full decompilation is on demand, not ground truth.

## Runtime research (after static release)

Optional isolated Android environment with exact APK set, compatible device profile, synthetic test identities/accounts, documented user authorization and controlled network profiles. Reset environment between comparable scenarios. Record API call/arguments/return, route/network observation, DNS/TCP/TLS/HTTP metadata, actual visible payload and performance events as different event types. Keep timing precision, capture point, correlation method, tool/image/scenario hashes and coverage. Use data minimization, redaction and private traces. VPN state, observed routing, identifier collection, actual recipient/payload and identity linkage are independent research questions. A suspected VPN bypass or deanonymization requires actual controlled evidence; no operational deanonymization of real users, stealth interception, automatic execution on a daily phone or assertion of server-side behavior from APK code. Missing observations remain unknown/not observed in tested scope.

See [knowledge and evidence model](evidence-and-knowledge-base.md), [split build contract](acquisition-and-analysis.md) and [implementation plan](../implementation-plan.md).
