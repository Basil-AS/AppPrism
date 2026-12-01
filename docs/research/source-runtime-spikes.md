# Runtime checks for external source loaders

**Checked:** 2026-12-01. These are bounded technical observations, not permission to redistribute APKs or reuse catalog data. No APK from RuStore or Google Play was downloaded, and no credentials, device IDs, CAPTCHA, anti-bot controls, or access restrictions were bypassed.

## RuStore loader

Repository: [Basil-AS/rustore-downloader](https://github.com/Basil-AS/rustore-downloader), HEAD a93f3fb3b404de8f57b0a222c1944365a22b7af5, MIT.

The loader's install and build succeeded with Node 22.23.5 / npm 10.9.9. It has no npm test script; the three mocked Node checks from its GitHub workflow passed when run directly. These tests cover Worker transport behavior, not a real source catalog.

Unauthenticated direct requests on 2026-12-01 returned:

| Action | Observed result | Boundary |
|---|---|---|
| Old showcase suggest route | HTTP 404 HTML response. | The loader's public suggest endpoint is no longer available at that path. |
| Version header refresh at /rustore-info/new-version, with ruStoreVerCode: 110802 | HTTP 400, JSON error deviceId is null. | No device ID was guessed or supplied. |
| Public application search at /applicationData/apps?pageNumber=0&pageSize=5&query=Telegram | HTTP 200; first result was Telegram package org.telegram.messenger.web, app ID 2063507966, code 73719. | This proves that this catalog path responded in this run; it does not prove that the path is an authorized or stable public API. |
| App details at /applicationData/overallInfo/org.telegram.messenger.web | HTTP 200; version 13.4.0, code 73719, update timestamp 2026-11-30T15:00:25Z, reported size 93,322,526 bytes. | Metadata response only. |
| History at /applicationData/allAppVersionWhatsNew/2063507966 | HTTP 200; 100 records returned. Latest listed 13.4.0 / 73719 as active; 13.3.1 / 73469 previous active; 13.3.0 / 73419 archived. | The endpoint exposed a bounded history page, not proof of complete history. |
| POST to /applicationData/v2/download-link using the request body built into the loader | HTTP 200; response contained one APK URL, 95,223,850 bytes, a 16-hex hash, and a 64-hex signature. | The APK URL was not followed. The source does not define either field's algorithm or meaning. The size differs from overallInfo; cause was not established. No payload hash, APK signer, split completeness, or provenance was verified. |

The current RuStore user agreement grants access to the service and developer products for limited purposes, and the published RuStore API documentation describes authenticated developer-console keys for publisher operations. Those documents do not establish that the internal catalog/download-link endpoints above may be used by a third-party downloader or that downloaded products may be archived for analysis. This is a product integration gate, not a legal conclusion. References: [RuStore Terms of Use](https://www.rustore.ru/help/legal/terms-of-use), [RuStore API authorization](https://www.rustore.ru/help/en/work-with-rustore-api/api-authorization-process).

## Google Play loader

Repository: [Basil-AS/google-play-downloader](https://github.com/Basil-AS/google-play-downloader), HEAD f85b865992c3e61257d2c21dab8ba29f7a3352ed, MIT.

npm install, npm run build, and the repository's tests succeeded: npm test passed 21/21. Those are local mock/fixture tests. The only live request was its public /api/health, which returned HTTP 200 and authMode: direct-google.

Source inspection shows that search/version retrieval continues through Google Play FDFE after an /api/auth step. That step requires an Android device profile plus server-configured Google account credentials (GOOGLE_ACCOUNT_EMAIL and GOOGLE_AAS_TOKEN); subsequent requests use a bearer token and GSF device ID. The spike stopped before auth or catalog search. It did not use an account, choose or alter a device profile, fetch version history, resolve a delivery, or download an APK. Consequently, the live catalog and file-signing path remain unverified.

## 4PDA repository

Leshugan/4PDApps at HEAD a48616091343b674ecac9bf9e7efad6176d8110a contains a JSON catalog and an archived Capacitor application, not a documented downloader library or CLI. The repository has no declared license file/terms. An unreviewed signing artifact was present in the archive; it was not opened or used. No build or network request was performed. The repo should not be treated as an APK source adapter without further provenance, license, and security work.

## Integration result

RuStore's loader and Google Play's loader have distinguishable technical paths, but neither establishes a permitted, end-to-end AppPrism download with verified payload integrity. RuStore metadata calls worked and returned an unverified download URL; Google Play stops at a credential/device-state boundary. Keep both out of AppPrism's enabled source list until rights, API stability, signer/hash semantics, and a complete authorized payload test are established. The signed F-Droid adapter remains the only source with a verified signed-index-to-import flow.
