# Static privacy research: corpus observations and engineering implications

**Status:** exploratory static research, not a released AppPrism analysis or a ground-truth benchmark. This public summary contains aggregate measurements and generalized mechanisms. The research inputs, app-specific coordinates, identifiers, private outputs and APK bytes are not distributed.

## Scope and method

A private corpus contained 20 APK files across eight package/version groups: five base APKs with code and fifteen split APKs. Three groups had no base APK. ABI, language, density and feature splits must not be interpreted as standalone applications. Matching extracted certificate sets were recorded within the groups, but APK signatures were not cryptographically verified; completeness and publisher authenticity were not established.

The exploratory scanner read binary manifests, APK hashes, signing-block certificate material, DEX tables and method instructions, selected literals, ELF dynamic symbol tables and selected assets. It did not use the shipped AppPrism parser (none is enabled), independently validated decompilation, full CFG/SSA or native disassembly. There were no recorded DEX parsing errors in the 72 available DEX files; this does not establish semantic completeness or scanner correctness. No APK was installed or executed. No traffic, server behavior, actual event frequency or transmitted personal data was observed.

| Measurement | Count |
|---|---:|
| APK files / package-version groups | 20 / 8 |
| Base APKs / split APKs | 5 / 15 |
| DEX files | 72 |
| Class definitions | 770,576 |
| Methods with code items | 3,257,452 |
| Instruction/payload records | 66,085,429 |
| Invoke instructions | 15,077,181 |
| Field accesses | 11,134,065 |
| Selected API/field observations | 90,705 |
| ELF libraries / selected symbol records | 217 / 763 |
| App/URL-host candidate pairs from DEX | 588 |

These are measurements from a limited, non-public corpus, not reproducible public fixtures, performance promises, or counts of harmful actions. Independent, redistributable fixtures are required for accuracy and performance validation.

## Existing knowledge coverage

Against [core-v1 1.0.7 at the measured revision](https://github.com/Basil-AS/AppPrism/blob/d0dd8c2bb92e5f17c094df8d599998bbfaaf223a/src/appprism/knowledge/core-v1.json), an offline match over extracted descriptors and host candidates produced 716 matches across 29 of 49 rules. This did not execute AppPrism and is not precision, recall or the percentage of tracking detected.

- 246 calls to NetworkCapabilities.hasTransport were found; 48 had an adjacent constant consistent with TRANSPORT_VPN (4). Six hasCapability calls had an adjacent NET_CAPABILITY_NOT_VPN (15). A nearby constant is a candidate until register flow is validated; other transport values do not imply VPN.
- 41 Settings.Secure.getString calls had an adjacent android_id literal; the field-only ANDROID_ID rule matched zero. Inlined constants, overloads, register moves and branch joins require argument-aware detection.
- 33 selected AdvertisingIdInfo calls were recorded. API calls do not establish successful identifier retrieval, permission grant, consent, or transmission.
- Manifest queries included VPN service intent queries and broad package visibility. Query declarations are distinct from enumeration, identifying a particular app, and establishing a VPN.
- Native libraries imported interface and network-related symbols and contained WebRTC, network-client, diagnostic and AOT markers. Imports and strings alone do not prove execution or a data leak.

## Generalized mechanism observations

Manually inspected local bytecode sequences established examples of (1) a VPN state boolean converted into a map attribute, (2) a VPN-related value serialized by a device-risk DTO, (3) VPN state included in launch/reporting event construction, and (4) VPN network classification passed to an internal handler. These are local static relations, not complete source-to-network paths. A device-status serializer contained 53 getter/field observations spanning network state, identifiers, telephony, installed apps, input methods, accessibility, device characteristics and sensors. A schema alone does not establish that every field is populated or sent.

SDK namespace candidates covered advertising, mediation, attribution, analytics, crash/performance, identity, network transport, security and push libraries. Class definition, library reference, SDK version, activation, enabled configuration, event construction, delivery and destination ownership must be modeled separately. First-party telemetry requires the same examination as third-party SDKs. Library names and domains are not sufficient to classify a mechanism as tracking.

| Research question | Missing capability | Required negative control |
|---|---|---|
| VPN/proxy state | Resolve actual API arguments, legacy network type, link/proxy properties, state callbacks and package queries | Ordinary Wi-Fi/cellular classification; VPN creation; absent proxy; unknown register |
| Possible privacy impact of network routing | Record network selection, socket/client configuration, interface/address/DNS/route candidates and native imports separately from observed routing | Legitimate network selection, VPN lockdown, normal WebRTC connectivity |
| Persistent identity and fingerprinting | Identify scoped/resettable identifiers, device/telephony/settings/sensor/property APIs and local schema links; API level and access conditions | Permission denied, null identifier, local random ID, disabled collection |
| Telemetry and metrics | Extract event names, Map/Pair/JSON and DTO/protobuf field bindings, triggers, lifecycle, queue/flush/retry, consent and configuration | Model-only field, inert SDK, disabled option, local-only event |
| Data collection and recipient | Track source/value/transformation/serializer/sink relations; distinguish endpoint literals, configured destinations, observed connections and payload | Shared host, dead code, unrelated string, connection without payload evidence |
| Native/AOT/resource coverage | Inventory all members; ELF imports/ABI, JNI, assets, Flutter/Dart, JS/WebView; separate deeper analysis | Import-only symbol, unused assets, short substring collisions |
| Anti-analysis and antifraud | Contextual integrity/root/emulator/debugger indicators, risk signals and structured fields | Crash handler, generic reflection, normal development tools |

VPN detection does not prove VPN bypass, IP disclosure or identity linkage. A static path or a network connection alone is not proof of data transfer. Any runtime evaluation must use authorized, isolated scenarios, synthetic identifiers and controlled networks, record the capture point and scope, and keep server-side attribution unknown unless supported. Absence of an observation is not proof of absence.

## Engineering decisions

1. Build-oriented import and per-member provenance/coverage are mandatory before reports can represent an application.
2. Stream and index observations, rather than imposing a silent global invocation-count cutoff or building a full callgraph for every APK.
3. Prioritize argument-aware rules, local value relations, telemetry schemas, SDK attribution and explicit coverage. Add deeper interprocedural/native/runtime analysis as independently validated capabilities.
4. Preserve E0/E1/E2/E3 semantics; record argument resolution, local relation, reachability, observed payload/destination, consent and completeness independently.
5. Turn each generalized mechanism into original synthetic positive/negative fixtures with independently sourced API semantics. Do not copy proprietary implementations or commit corpus data.

See [build and acquisition contract](../architecture/acquisition-and-analysis.md), [analysis pipeline](../architecture/analysis-pipeline.md), [knowledge model](../architecture/evidence-and-knowledge-base.md) and [implementation plan](../implementation-plan.md).

## References

- [Android NetworkCapabilities](https://developer.android.com/reference/android/net/NetworkCapabilities)
- [Android ConnectivityManager](https://developer.android.com/reference/android/net/ConnectivityManager)
- [Android LinkProperties](https://developer.android.com/reference/android/net/LinkProperties)
- [Package visibility](https://developer.android.com/training/package-visibility/declaring)
- [Best practices for unique identifiers](https://developer.android.com/identity/user-data-ids)
- [Android App Bundle format](https://developer.android.com/guide/app-bundle)
- [Existing large-APK tool measurements](tool-benchmark-large-apks.md)

## Follow-up corpus

See [second corpus and coverage gaps](privacy-corpus-static-batch2.md) for additional measurements, late base/split reconciliation, first-party telemetry and protected/opaque coverage. This original summary remains scoped to its 20 inputs.
