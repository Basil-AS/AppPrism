const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

type SessionResponse = {
  access_token: unknown;
  csrf_token?: unknown;
  token_type: unknown;
  version?: unknown;
};

export type ApiClient = ReturnType<typeof createApiClient>;

export async function readErrorDetail(
  response: Response,
  fallback: string,
): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body?.detail === "string" && body.detail.trim()) {
      return body.detail;
    }
  } catch {
    // Response may be plain text or empty.
  }
  return `${fallback} (HTTP ${response.status})`;
}

export function createApiClient(origin: string, fetcher: typeof fetch = fetch) {
  const expectedOrigin = new URL(origin).origin;
  if (expectedOrigin !== origin) {
    throw new TypeError("AppPrism API origin must be a canonical origin");
  }

  let accessToken: string | undefined;
  let csrfToken: string | undefined;
  let appVersion: string | undefined;

  function applySessionPayload(session: SessionResponse) {
    if (
      session.token_type !== "bearer" ||
      typeof session.access_token !== "string" ||
      !TOKEN_PATTERN.test(session.access_token)
    ) {
      throw new Error("AppPrism returned an invalid local session");
    }
    accessToken = session.access_token;
    csrfToken =
      typeof session.csrf_token === "string" && session.csrf_token.length > 0
        ? session.csrf_token
        : undefined;
    appVersion =
      typeof session.version === "string" && session.version.trim()
        ? session.version
        : undefined;
  }

  return {
    getVersion(): string | undefined {
      return appVersion;
    },

    async bootstrap(currentUrl: string, replaceUrl: (url: string) => void) {
      const page = new URL(currentUrl);
      if (page.origin !== expectedOrigin) {
        throw new Error("Bootstrap URL has the wrong origin");
      }

      const secret = page.hash.slice(1);
      if (!TOKEN_PATTERN.test(secret)) {
        throw new Error("AppPrism bootstrap secret is missing or malformed");
      }

      // Remove the one-time secret from the current history entry before any request.
      replaceUrl(`${page.pathname}${page.search}`);

      const response = await fetcher("/api/session", {
        method: "POST",
        headers: { "X-AppPrism-Bootstrap": secret },
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
      if (!response.ok) {
        throw new Error("AppPrism local session could not be established");
      }

      applySessionPayload((await response.json()) as SessionResponse);
    },

    async resume(): Promise<boolean> {
      const response = await fetcher("/api/session", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
      if (!response.ok) {
        return false;
      }
      applySessionPayload((await response.json()) as SessionResponse);
      return true;
    },

    async init(currentUrl: string, replaceUrl: (url: string) => void) {
      const page = new URL(currentUrl);
      if (page.origin !== expectedOrigin) {
        throw new Error("Bootstrap URL has the wrong origin");
      }
      if (page.hash.slice(1).length > 0) {
        await this.bootstrap(currentUrl, replaceUrl);
        return;
      }
      const resumed = await this.resume();
      if (!resumed) {
        throw new Error(
          "Session unavailable. Reopen this workspace using `appprism open`.",
        );
      }
    },

    async request(path: string, init: RequestInit = {}) {
      if (path.startsWith("//")) {
        throw new TypeError("AppPrism requests must stay on the same origin");
      }
      const destination = new URL(path, expectedOrigin);
      if (destination.origin !== expectedOrigin) {
        throw new TypeError("AppPrism requests must stay on the same origin");
      }
      if (!destination.pathname.startsWith("/api/")) {
        throw new TypeError("AppPrism requests must use an API path");
      }
      if (!accessToken) {
        throw new Error("AppPrism local session is not established");
      }

      const method = (init.method ?? "GET").toUpperCase();
      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${accessToken}`);
      if (MUTATING_METHODS.has(method) && csrfToken) {
        headers.set("X-AppPrism-CSRF", csrfToken);
      }
      return fetcher(`${destination.pathname}${destination.search}`, {
        ...init,
        method,
        headers,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    },
  };
}
