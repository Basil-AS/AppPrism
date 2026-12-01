# Acquisition, immutable builds and split APK resolution

## Source independence

The analyzer accepts locally imported bytes independently of where they were obtained. Keep the existing F-Droid signed-index adapter and local import. Additional catalog adapters are optional and independently validate discovery, version listing, download, cache/archive, refresh, attribution and redistribution rights; no authentication/CAPTCHA/anti-bot/rate-limit bypass. Unavailable, login required, rate-limited, no match and policy-blocked are distinct. Source listings and display names are hints, not identity. Preserve source, version listing, exact bytes and acquisition provenance even when identical bytes are deduplicated.

CatalogAdapter exposes search, list_versions and resolve; acquisition fetches only approved descriptors/endpoints. Do not pass arbitrary remote URLs to the local API. The signed F-Droid index verifies expected hash/size, not Android APK signature validity. See [source matrix](../research/source-capability-matrix.md).

## Formats and immutable bytes

Support standalone APK, multiple standalone APKs selected together or imported over time, bundletool/SAI APKS, XAPK and APKM as distinct dialects. Preserve the exact outer archive, each APK member and opaque sidecars by SHA-256. Do not reassemble, zipalign, re-sign or transform original APKs. Container metadata/file names are hints; bundletool TOC may describe several mutually exclusive variants. See [format research](../research/bundle-formats.md). Quarantine and stream hashes/size before bounded parsing; enforce entry count/size/expanded-size/path/symlink/duplicate limits, checked extraction and job quotas. Move untrusted content parsing into the validated worker boundary.

## Identity and build model

| Entity | Meaning |
|---|---|
| Artifact | Exact immutable file, SHA-256, size and format |
| ProvenanceEvent | Source, acquisition/import event and outer-member origin |
| APKMember | Artifact reference, parsed package, full longVersionCode/versionName, split name, base/feature/config role, dependencies, ABI/density/locale/SDK metadata and signature verification |
| Application | Package identifier with separate signing identities/lineage and listing aliases; display name is not a key |
| Build snapshot | Immutable selected member set; identity, compatibility and completeness may be unknown or partial |
| Resolution | Versioned selection context, device/profile constraints, verified TOC relationship, signer and dependency decisions for a snapshot |
| AnalysisRun | Exact snapshot and resolution, stage outputs, tool/config/model/KB versions and coverage |

Use a versioned canonical sorted member-hash manifest to derive a stable content snapshot ID. Store the versioned resolution context separately: the same member set may have different device profiles or unresolved choices. A snapshot ID alone does not assert compatibility, verified identity or installability. Keep member origin and split role with the snapshot, not only a concatenated file hash. Identical artifacts reuse bytes without losing provenance. Adding a newly found split creates a new snapshot; historical runs retain their original snapshot and resolution. Never group different versions simply because their package names agree.

## Grouping and compatibility

1. Import batch files into the archive and inspect each binary manifest/signature independently in the worker. Obtain exact package and full version code, declared split name, feature/config relationship, dependencies (including uses-split), requiredSplitTypes/splitTypes, supported configuration and signature verification. Unknown metadata stays unknown. File name, outer archive name and installer metadata cannot establish compatibility.
2. Identify base by verified manifest semantics, not filename. Standalone APKs with no split role are base candidates; ABI/language/density configs may have no DEX and must not be treated as failed code scans. Feature splits may contain code, components, resources, native libraries and further config splits.
3. Form candidates by package + full version code + verified signer compatibility and compatible variant/dependency context. Check current signer sets for each member using pinned apksigner; record signing schemes, errors, certificate digests and verified rotation lineage. Extracted certificates alone are not verified; rotation history does not authorize mixing incompatible current signer sets within one install set. A valid signature does not establish official publisher identity.
4. Deduplicate identical member hashes. Detect multiple different base candidates, duplicate split names with different bytes, incompatible ABI/variant, missing dependencies, mismatched package/version/signer, unknown metadata and malformed members. Do not automatically select one conflicting candidate or combine mutually exclusive variants. Present grouping preview, unresolved items and explicit selection/review; allow independent partial groups without claiming verified compatibility.
5. Resolve device-specific requirements when TOC/profile/manifest evidence permits. Keep **member consistency**, **base presence**, **required dependencies**, **device-profile completeness**, **signature status** and **installability** separate. Optional language/density/ABI alternatives are not all mandatory. Without a trusted expected set/profile, completeness is unknown even with a base. Never install an unverified or unresolved set automatically.
6. Reconcile imports across sessions and containers order-independently, including a split-only group receiving its base later. The [second corpus](../research/privacy-corpus-static-batch2.md) demonstrated three candidate groups. Never promote extracted certificate matches to cryptographic signature verification; record coverage gains separately from behavior changes. The user can add a missing member, review candidates and analyze a new snapshot. Never mutate old run inputs or infer that one APK is one app.

Suggested status dimensions: base present/missing/unknown; identity consistent/conflicting/unknown; signatures valid/invalid/unsigned/unavailable; required dependency satisfied/missing/unknown; variant selected/ambiguous; expected member set complete/partial/unknown. Keep import success separate from identity, completeness and analysis status.

## Analysis of multi-APK builds

The [analysis engine](analysis-pipeline.md) receives the exact immutable member manifest. Inspect every available member independently: manifest, all DEX, resources, assets, native libraries and ABI. Merge app-level findings only through proven build membership and retain every origin (member SHA-256, split name, DEX or ELF hash and exact location). Cross-member class resolution and local dependency/resource lookups must preserve missing/ambiguous edges. Deduplicate display results without dropping distinct observations; alternative ABI code or duplicate libraries may be grouped, not silently discarded.

Report per-stage and per-member coverage: available, processed, no applicable content, failed, omitted by limits, missing dependency, unavailable, protected/opaque, unsupported. Distinguish native or asset content from visible DEX and identify unresolved manifest entrypoints; no DEX finding does not imply absence of behavior. A base-only scan is base-only; a native-only split scan is native-only. Missing base or feature members must prevent complete-app and negative coverage claims, not prevent useful inventory or evidence from the available bytes.

## Compare and lifecycle

Compare version/build snapshots, member sets, verified signing identity and structural observations before interpreted findings. Distinguish changed artifact, newly added split, changed scope, changed extractor/model, changed KB, newly observed result and incomparable runs. Re-evaluate only affected stages; a new KB snapshot is not a changed APK. Deletion and backup maintain referential integrity across shared blobs, provenance, immutable runs, temp/cache/logs, exports and WAL.

## Acceptance fixtures

Synthetic signed, redistributable fixtures cover a monolithic APK, base with ABI/locale/density and code-bearing feature splits, feature dependency chains, missing base, unknown expected set, multiple variants in one APKS, out-of-order and incremental uploads, duplicate identical files, same split name with different bytes, multiple base candidates, same package/different longVersionCode, mismatched signers, valid rotation lineage, invalid signature, malformed APK/container and interrupted imports. Require member-level evidence and coverage, stable snapshot identity across import order, no ambiguous automatic merge, old runs unchanged after added split, and no APK transformation.
