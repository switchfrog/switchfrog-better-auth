// The server plugin needs just POST /v2/identify. Keep its credentials and transport server-side.
type IdentityResult =
  | { status: "verified" | "mismatch"; sessionId: string }
  | Readonly<{ status: "missing"; retryWithNewToken?: true }>
  | { status: "rate_limited"; retryAfterSeconds?: number }
  | {
      status: "rejected";
      reason:
        | "invalid"
        | "unauthorized"
        | "forbidden"
        | "site_inactive"
        | "bad_request"
        | "invalid_response";
    }
  | { status: "unavailable" };

// TypeID encoding of a UUIDv7, including its version and RFC variant bits.
const sessionIdPattern =
  /^s_[0-7][0-9a-hjkmnp-tv-z]{9}[ef][0-9a-hjkmnp-tv-z]{2}[89abrstv][0-9a-hjkmnp-tv-z]{12}$/;

function identifyUrl(apiUrl: string): URL {
  const base = typeof apiUrl === "string" ? apiUrl.trim() : "";
  let url: URL | undefined;
  if (/^https?:\/\/[^/@]+(?:\/|$)/i.test(base) && !/[?#\\\s\u0000-\u001f\u007f]/u.test(base)) {
    try {
      url = new URL(base);
    } catch {
      // The supplied URL may contain credentials. Only name the invalid option.
    }
  }
  if (
    !url ||
    (url.protocol === "http:" &&
      url.hostname !== "localhost" &&
      url.hostname !== "[::1]" &&
      !/^127(?:\.\d+){3}$/.test(url.hostname))
  ) {
    throw new TypeError(
      "Switchfrog apiUrl must be an HTTPS base URL or HTTP on loopback, without credentials, query or fragment.",
    );
  }
  url.pathname = url.pathname.replace(/\/+$/, "") + "/v2/identify";
  return url;
}

function cacheOptions(): Pick<RequestInit, "cache"> {
  // Some server runtimes reject RequestInit.cache.
  try {
    if (new Request("http://127.0.0.1/", { cache: "no-store" }).cache === "no-store")
      return { cache: "no-store" };
  } catch {
    // Omit cache when the runtime does not implement Fetch cache modes.
  }
  return {};
}
const cache = cacheOptions();

function decodeIdentity(status: number, body: unknown): IdentityResult {
  if (status >= 500 && status < 600) return { status: "unavailable" };
  if (body !== null && typeof body === "object" && !Array.isArray(body)) {
    const data = body as Record<string, unknown>;
    if (
      status === 200 &&
      (data.status === "verified" || data.status === "mismatch") &&
      typeof data.sessionId === "string" &&
      data.sessionId.length === 28 &&
      sessionIdPattern.test(data.sessionId)
    )
      return { status: data.status, sessionId: data.sessionId };
    const error = data.error;
    if (status === 404 && error === "session_not_found") return { status: "missing" };
    if (status === 409 && error === "session_reinit_required")
      return { status: "missing", retryWithNewToken: true };
    if (status === 410 && error === "session_ended" && Object.keys(data).length === 1)
      return { status: "missing" };
    if (status === 401 && error === "unauthorized")
      return {
        status: "rejected",
        reason: data.code === "invalid_session_token" ? "invalid" : error,
      };
    if (
      (status === 403 && (error === "forbidden" || error === "site_inactive")) ||
      (status === 400 && error === "bad_request")
    )
      return { status: "rejected", reason: error };
  }
  return { status: "rejected", reason: "invalid_response" };
}

export function createIdentityVerifier({
  secretKey,
  apiUrl = "https://api.switchfrog.com",
}: Readonly<{ secretKey: string; apiUrl?: string }>) {
  const key = typeof secretKey === "string" ? secretKey.trim() : "";
  if (
    !key.startsWith("sf_sk_") ||
    key.length === "sf_sk_".length ||
    /[^\x21-\x2B\x2D-\x7E]/.test(key)
  )
    throw new TypeError("Switchfrog secretKey must be a valid Site secret key.");
  const url = identifyUrl(apiUrl);
  return async (
    token: string,
    userId: string,
    accountId: string | null,
  ): Promise<IdentityResult> => {
    // The endpoint has already trimmed and length-checked this opaque bearer.
    if (/[^\x09\x20-\x2B\x2D-\x7E\x80-\xFF]/.test(token))
      return { status: "rejected", reason: "invalid" };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5_000);
    let response: Response | undefined;
    try {
      const init = {
        method: "POST",
        headers: {
          Authorization: `Bearer ${key}`,
          "Switchfrog-Session-Token": token,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ userId, accountId: accountId ?? undefined }),
        credentials: "omit",
        redirect: "manual",
        signal: controller.signal,
        ...cache,
      } as const;
      response = await fetch(url, init);
      if (controller.signal.aborted) return { status: "unavailable" };
      if (response.status >= 300 && response.status < 400)
        return { status: "rejected", reason: "invalid_response" };
      if (response.status === 429) {
        const header = response.headers.get("Retry-After");
        const seconds = header !== null && /^\d+$/.test(header) ? Number(header) : NaN;
        return Number.isSafeInteger(seconds * 1000)
          ? { status: "rate_limited", retryAfterSeconds: seconds }
          : { status: "rate_limited" };
      }
      const text = await response.text();
      if (controller.signal.aborted) return { status: "unavailable" };
      try {
        return decodeIdentity(response.status, JSON.parse(text));
      } catch {
        return { status: "rejected", reason: "invalid_response" };
      }
    } catch {
      return { status: "unavailable" };
    } finally {
      clearTimeout(timer);
      if (response && !response.bodyUsed) void response.body?.cancel().catch(() => {});
    }
  };
}
