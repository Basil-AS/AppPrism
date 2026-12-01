# Security

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/Basil-AS/AppPrism/security/advisories/new) when enabled. Include the affected commit or release and the minimum information needed to understand the issue. Keep APKs, credentials, and private research out of public issues.

AppPrism is in active development. Its browser service listens only on `127.0.0.1` and validates the exact loopback Host and port. `appprism open` places a random one-time bootstrap secret in the URL fragment; the browser removes the fragment before exchanging it with the local service. The service stores only token digests in process memory, requires a bearer token for `/api` requests, checks exact Origin values, and sends a restrictive CSP and `Referrer-Policy: no-referrer`. It does not enable CORS.

This browser boundary does not protect against another process running as the same user, a malicious browser extension, or a compromised browser. It is not parser isolation. APK-aware tools remain unavailable until a worker boundary passes the separate tests in the [roadmap](docs/roadmap.md); AppPrism does not currently claim that APK parsing is sandboxed.
