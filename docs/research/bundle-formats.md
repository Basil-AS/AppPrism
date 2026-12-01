# Android package container formats

**Checked:** 2026-12-01. These source reviews establish inventory conventions, not the validity of any downloaded APK or the completeness of a split set.

| Container | Verified inventory markers | AppPrism handling |
|---|---|---|
| Bundletool `.apks` | ZIP with one top-level `toc.pb` or `toc.json`; its TOC can describe multiple variants. | Keep every `.apk` candidate and exact path. Do not require one base across the whole archive or interpret a split ID before parsing its APK manifest. [bundletool 1.18.3 proto](https://github.com/google/bundletool/blob/1.18.3/src/main/proto/commands.proto) |
| SAI `.apks` | Separate ZIP dialect marked by `meta.sai_v1.json` or `meta.sai_v2.json`. | Recognize separately from bundletool; parse its bounded JSON marker only to distinguish the container, not as app identity. [SAI metadata format](https://github.com/Aefyr/SAI/blob/55505d231b1390e824d1cc0c8f4fa35fd4677105/META-FORMAT.md) |
| XAPK | ZIP with a root `manifest.json`; v1 commonly contains one APK plus optional OBB. The checked v2 generator emits `xapk_version: 2` and `split_apks` entries shaped as `{file, id}`, including one entry with `id: "base"`. | Require candidate paths in the v2 list to match the archive inventory. Treat the listed `id` and `package_name` as unverified container metadata; only an isolated binary manifest parser can establish APK identity. OBB is opaque. [xapk-tool source at `33b9b9a`](https://github.com/knightfall-cs/xapk-tool/blob/33b9b9a2ea64bf3c01e96efb3eb45b508e6ed6af/xapktool.py), [OWASP XAPK guide](https://github.com/OWASP/owasp-mastg/blob/master/techniques/android/MASTG-TECH-0145.md) |
| APKM | APKMirror bundle layout has `base.apk` plus split APKs; observed parser code also handles `info.json`, OBB, and `.idsig` sidecars. | Require a root `base.apk` as a format/layout marker; retain APK candidates and opaque sidecars as separate hashes. Do not equate any container-level metadata/signature with verification of each app APK. [App Manager APKM parser](https://github.com/MuntashirAkon/AppManager/blob/dc4154f4c04399602895f31f9390bb66b25ea8a0/app/src/main/java/io/github/muntashirakon/AppManager/apk/ApkFile.java) |

The import tests generate small ZIPs with opaque synthetic bytes for APK members. They exercise path safety, member bounds, exact-byte hashing, and layout recognition only. They are not valid signed Android packages. Package name, full version code, signer set, required/optional splits, and device-profile completeness remain unresolved until the macOS containment gate and real binary parser/verifier are implemented and tested.

## Standalone split sets

Related APKs may arrive as individual files, not a container, including across imports. Treat container inventory as only one source of candidates. Group using parsed manifest, full version code, verified current signer compatibility and variant/dependency information; resolve ambiguity explicitly. A missing base or unknown expected set is partial/unknown, and ABI/language/density members without DEX can still be valid. See the normative [build and split contract](../architecture/acquisition-and-analysis.md).
