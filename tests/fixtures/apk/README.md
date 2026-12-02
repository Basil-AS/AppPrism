# APK test fixtures

No APK binaries are committed. Importer tests build small ZIP containers in a
temporary directory and use opaque synthetic bytes for member names ending in
`.apk`. These fixtures validate only container inventory, byte preservation,
and storage behavior. They are not valid Android packages and do not test
manifest semantics, signatures, split completeness, or runtime behavior.

Authentic APK parser and signature fixtures belong to the post-containment
analyzer tests. They must be generated from project-owned test sources with
disposable test keys and must not contain third-party APKs, credentials, or
private research data.
