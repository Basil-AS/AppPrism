# Large APK tool benchmark

> Historical experiment. Profile recommendations in this record describe the original experiment; current component choices and release order are defined by the [analysis pipeline](../architecture/analysis-pipeline.md) and [implementation plan](../implementation-plan.md). Measured results are retained.

**Run:** 1 December 2026 · **Purpose:** practical coverage, runtime and memory comparison for static-analysis planning. This is not an accuracy benchmark.

## Method

Six publicly available F-Droid APKs from 51 to 321 MiB were staged outside the repository. Their hashes and sizes matched records in F-Droid's signed v1 index. Analysis ran in Apple Container on macOS ARM with networking disabled, read-only root and input mounts, bounded CPU/memory/process count, per-job output, and explicit cleanup. APKs were not installed or executed. APK signer verification was not part of this run.

Metrics below are observed ranges from one run per case (except one retry), with cold image setup excluded. RSS collection differs by tool, and limits were not identical; use the results for order-of-magnitude planning, not fine-grained ranking. APK names, hashes, raw reports, source dumps, and app-specific findings are intentionally excluded.

A separate exploratory Androguard 4.1.4 adapter retained the full DEX model in memory. An uncapped pass exceeded a 2 GiB limit; six bounded large-input passes all returned partial at configured observation caps. These timings do not establish full coverage or detector accuracy. The prototype's offset units and exact configured field limit require independent verification before reuse; use segment-level processing and explicit coverage rather than adopting its global caps as defaults.

## Results

| Tool and mode | Completed | Wall time | Peak memory | Observed coverage and limitations |
|---|---:|---:|---:|---|
| ApkSleuth 0.1.0 | 6/6 | 1.16–5.15 s | 146–403 MiB | Reports produced; manifest metadata agreed with independent parsing. SDK detection was empty in 5/6 and packer results empty in all 6. Findings are heuristics. |
| Androguard 5.0.0 | 6/6 | 1.12–3.38 s | 382–971 MiB | Manifests produced; some resource-ID warnings. Package and SDK metadata agreed with independent manifest decoding. |
| ApkHound 0.3.0 manifest | 6/6 | 0.78–1.31 s | 115–321 MiB | Fastest tested manifest path; omitted one `uses-permission-sdk-*` declaration. |
| ApkHound graph stats | 6/6 | 1.21–6.86 s | 348 MiB–4.85 GiB | Graph output produced, but memory is workload dependent and close to a 6 GiB cap. One run emitted annotation conversion warnings. |
| Quark 26.11.1, 281 rules | 6/6 after retry | 2.66–181.21 s | 330 MiB–1.87 GiB | One case exited 137 at a 3 GiB cap and passed at 6 GiB. Long tail makes it unsuitable for Quick. Its risk label and score contradicted each other; preserve as tool output, not ground truth. |
| JADX 1.5.7 full decompile | 6/6 output trees | 16.14–66.30 s | 1.30–4.40 GiB | Every run exited 3 and produced partial output, with 6–476 decompilation errors. Capture exit code/error count as completeness metadata. |
| MobSF 4.6.9 full static scan | 1/6 | 55.02 s scan | 5.69 GiB | One 321 MiB APK completed offline near the 6 GiB limit. Needed staged JADX 1.5.6 and database migrations. The other five cases remain untested. |

## Tool pins and invocations

| Tool | Pin used | Invocation shape |
|---|---|---|
| ApkSleuth | 0.1.0, `08ea55d` | `python -m apksleuth scan <APK> --format json --output result.json` |
| Androguard | 5.0.0, `581f7a3` | `androguard -i <APK> --getmanifest -o manifest.xml` |
| ApkHound | 0.3.0, `8a789cc` | `apkhound manifest <APK> json` and `apkhound stats <APK> --graph --format json` |
| Quark | 26.11.1, `4426a00`; rules `8ecc988` (281 rules) | `quark -a <APK> -r /opt/quark-rules -o report.json --multi-process 1` |
| JADX | 1.5.7 official release | `jadx -j 1 -d decompiled <APK>` with `-Xmx4g` |
| MobSF | 4.6.9 arm64 image, digest `8dc06bd14b5032a7ea36338ab65ae537ff5d61bfd416bb8b97aed5f40a3f2c88` | Offline staged image; database migrations, then local API scan inside the same network-disabled worker. |

## Cross-checks and accuracy limits

- ApkSleuth, Androguard and ApkHound agreed on package and min/target SDK across the six cases. ApkHound missed one SDK-suffixed permission declaration.
- The signed index's permission metadata differed from the APK manifest in three of the six cases. Treat index permissions as source metadata; derive APK manifest facts from the APK bytes and retain both provenance records.
- There was no source-reviewed ground truth or owned positive/negative fixture suite. Precision, recall, false-positive and false-negative rates are unknown. SDK/domain strings and scanner labels are candidate evidence only; none establishes a call, data flow, or runtime behavior by itself.
- MobSF used the pinned image's local rule database without network updates. Any production result needs the rule/database version and provenance.

## Product implications

1. Quick should parse the manifest with an implementation that preserves all permission tag variants. ApkHound's speed is useful only after its missed SDK-suffixed declaration is fixed or independently covered.
2. Keep ApkHound graph and Quark in bounded Deep jobs. Record per-job timeout, peak memory, tool/rule versions, and partial status; do not launch them with unbounded parallelism.
3. Use JADX on demand for navigation, and retain partial output with error metadata instead of treating exit 3 as a clean decompile.
4. Keep MobSF as an optional reference worker until its memory and rule-database lifecycle are reduced and repeatable.
5. Add owned positive/negative APK fixtures for manifest, SDK call, tracker and network-sink claims before reporting detection accuracy. Separate component presence, potential capability, invocation, data flow and observed behavior.

All per-sample binaries, hashes, logs, raw tool output and database files remain outside the repository. The aggregate figures above contain no APK-specific findings.
