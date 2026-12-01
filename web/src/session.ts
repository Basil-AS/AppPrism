const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

type SessionResponse = {
  access_token: unknown;
  token_type: unknown;
};

export type ApiClient = ReturnType<typeof createApiClient>;

export function createApiClient(origin: string, fetcher: typeof fetch = fetch) {
  const expectedOrigin = new URL(origin).origin;
  if (expectedOrigin !== origin) {
    throw new TypeError("AppPrism API origin must be a canonical origin");
  }

  let accessToken: string | undefined;

  return {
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

      const session = (await response.json()) as SessionResponse;
      if (
        session.token_type !== "bearer" ||
        typeof session.access_token !== "string" ||
        !TOKEN_PATTERN.test(session.access_token)
      ) {
        throw new Error("AppPrism returned an invalid local session");
      }
      accessToken = session.access_token;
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

      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${accessToken}`);
      return fetcher(`${destination.pathname}${destination.search}`, {
        ...init,
        headers,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    },
  };
}
