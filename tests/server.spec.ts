import { admin, organization, testUtils } from "better-auth/plugins";
import { convertSetCookieToCookie, getTestInstance } from "better-auth/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { computeIdentityDigest } from "../src/identity-digest";
import { switchfrog } from "../src/index";

const baseURL = "http://localhost:3000/api/auth";
const sessionId = "s_01h455vb4pex5vsknk084sn02q";
const upstreamFetch = vi.fn<typeof fetch>();

beforeEach(() => {
  upstreamFetch.mockReset();
  upstreamFetch.mockResolvedValue(Response.json({ sessionId, status: "verified" }));
  vi.stubGlobal("fetch", upstreamFetch);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

// The plugin accepts an opaque token. Switchfrog alone interprets and verifies it.
const sessionToken = "opaque-session-token";
describe("computeIdentityDigest", () => {
  it("hashes the canonical JSON identity tuple", async () => {
    await expect(computeIdentityDigest("usr_123", "usr_123", null)).resolves.toBe(
      "192eb83cb7e450d04bbe390dbcab26808681cc6706050174f52c0c2736ca388c",
    );
    await expect(computeIdentityDigest("usr_123", "usr_123", "acct_456")).resolves.not.toBe(
      await computeIdentityDigest("acct_456", "usr_123", null),
    );
    await expect(computeIdentityDigest("usr_123", "usr_123", "")).resolves.not.toBe(
      await computeIdentityDigest("usr_123", "usr_123", null),
    );
  });
});

describe("switchfrog setup", () => {
  it.each([
    "http://api.switchfrog.dev",
    "http://localhost.example",
    String.raw`https://api.switchfrog.dev\@example.test`,
    "https://user:secret@api.switchfrog.dev",
    "https://@api.switchfrog.dev",
    "https://api.switchfrog.dev?key=private",
    "https://api.switchfrog.dev#private",
    "not-a-url",
  ])("rejects an invalid apiUrl without exposing it: %s", (apiUrl) => {
    expect(() => switchfrog({ secretKey: "sf_sk_test", apiUrl })).toThrow(
      "apiUrl must be an HTTPS base URL or HTTP on loopback",
    );
    expect(upstreamFetch).not.toHaveBeenCalled();
  });

  it.each(["", "   ", "sf_pk_test", "secret", "sf_sk_", "sf_sk_a,b", "sf_sk_a\nb"])(
    "rejects an invalid Site secret key %#",
    (secretKey) => {
      expect(() => switchfrog({ secretKey })).toThrow(TypeError);
    },
  );

  it("accepts a Site secret key without storing it in plugin metadata", () => {
    const plugin = switchfrog({ secretKey: "sf_sk_test" });
    expect(Object.keys(plugin.endpoints)).toEqual(["identifySession"]);
    expect(JSON.stringify(plugin)).not.toContain("sf_sk_test");
  });
});

// Real Better Auth router, guards, database and signed cookies; only Switchfrog is stubbed.
describe("v2 identity confirmation", () => {
  async function setup(apiUrl?: string) {
    const instance = await getTestInstance({
      advanced: { disableOriginCheck: false, disableCSRFCheck: false },
      logger: { disabled: true },
      session: { cookieCache: { enabled: true, maxAge: 300 } },
      plugins: [
        admin(),
        organization(),
        testUtils(),
        switchfrog({ secretKey: "sf_sk_test", apiUrl }),
      ],
    });
    const context = await instance.auth.$context;
    const user = await context.test.saveUser(context.test.createUser());
    const login = await context.test.login({ userId: user.id });
    const headers = new Headers(login.headers);
    headers.set("content-type", "application/json");
    headers.set("origin", "http://localhost:3000");
    const body = {
      sessionToken,
      expectedIdentityDigest: await computeIdentityDigest(user.id, user.id, null),
    };
    const post = (requestBody: unknown = body, requestHeaders = headers) =>
      instance.auth.handler(
        new Request(`${baseURL}/switchfrog/identify`, {
          method: "POST",
          headers: requestHeaders,
          body: JSON.stringify(requestBody),
        }),
      );
    const useOrganization = async () => {
      const org = await instance.auth.api.createOrganization({
        headers,
        body: { name: "Active workspace", slug: "active-workspace" },
      });
      await instance.auth.api.setActiveOrganization({
        headers,
        body: { organizationId: org.id },
      });
      body.expectedIdentityDigest = await computeIdentityDigest(user.id, user.id, org.id);
      return org;
    };
    return {
      instance,
      context,
      user,
      login,
      headers,
      body,
      post,
      useOrganization,
    };
  }

  it.each(["verified", "mismatch"] as const)(
    "returns the checked Session and %s with one whole-pair request",
    async (status) => {
      const s = await setup();
      const org = await s.useOrganization();
      upstreamFetch.mockResolvedValueOnce(
        Response.json({ sessionId, status, identity: { userId: s.user.id } }),
      );
      const response = await s.post();
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ sessionId, status });
      expect(upstreamFetch).toHaveBeenCalledOnce();
      const [url, init] = upstreamFetch.mock.calls[0]!;
      expect(String(url)).toBe("https://api.switchfrog.com/v2/identify");
      expect(JSON.parse(String(init?.body))).toEqual({
        userId: s.user.id,
        accountId: org.id,
      });
      const headers = new Headers(init?.headers);
      expect(headers.get("authorization")).toBe("Bearer sf_sk_test");
      expect(headers.get("Switchfrog-Session-Token")).toBe(s.body.sessionToken);
      expect(headers.get("cookie")).toBeNull();
      expect(init?.credentials).toBe("omit");
    },
  );

  it.each(["signed-out matching Session", "anonymous Session"])(
    "forwards confirmation of a %s without a browser identity envelope",
    async () => {
      // The upstream owns Session state. Both cases have the same verified wire answer.
      const s = await setup();
      const response = await s.post();
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ sessionId, status: "verified" });
      expect(upstreamFetch).toHaveBeenCalledOnce();
      const init = upstreamFetch.mock.calls[0]?.[1];
      expect(new Headers(init?.headers).get("Switchfrog-Session-Token")).toBe(s.body.sessionToken);
      expect(JSON.parse(String(init?.body))).toEqual({
        userId: s.user.id,
      });
    },
  );

  it.each([
    { sessionId, status: "accepted" },
    { sessionId, status: "wrong" },
    { sessionId },
    { status: "verified" },
    { sessionId: "", status: "mismatch" },
    { sessionId: 123, status: "verified" },
    { sessionId: sessionId.replace("pe", "pa"), status: "verified" }, // Invalid UUID version bits.
    { sessionId: sessionId + "\n", status: "mismatch" },
    { error: "private-error" },
    ["verified"],
    null,
  ])("rejects a malformed v2 answer: %j", async (body) => {
    const s = await setup();
    upstreamFetch.mockResolvedValueOnce(Response.json(body));
    const response = await s.post();
    expect(response.status).toBe(502);
    expect(await response.json()).toEqual({
      code: "SWITCHFROG_IDENTITY_CHECK_REJECTED",
      message: "Switchfrog identity association failed",
    });
    expect(upstreamFetch).toHaveBeenCalledOnce();
  });

  it.each([
    [409, "session_reinit_required", { status: "missing", retryWithNewToken: true }],
    [404, "session_not_found", { status: "missing" }],
    [410, "session_ended", { status: "missing" }],
  ] as const)("returns %i %s as a quiet missing result", async (status, error, expected) => {
    const s = await setup();
    const warn = vi.spyOn(s.context.logger, "warn");
    upstreamFetch.mockResolvedValueOnce(Response.json({ error }, { status }));
    const response = await s.post();
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(expected);
    expect(warn).not.toHaveBeenCalled();
    expect(upstreamFetch).toHaveBeenCalledOnce();
  });

  it.each([
    [400, "bad_request", "bad_request"],
    [401, "unauthorized", "unauthorized"],
    [403, "site_inactive", "site_inactive"],
    [403, "private-upstream-value", "invalid_response"],
    [201, "verified", "invalid_response"],
  ] as const)("sanitizes an upstream %i %s rejection", async (status, error, reason) => {
    const s = await setup();
    const warn = vi.spyOn(s.context.logger, "warn");
    upstreamFetch.mockResolvedValueOnce(Response.json({ error, sessionToken }, { status }));
    const response = await s.post();
    expect(response.status).toBe(502);
    expect(await response.json()).toEqual({
      code: "SWITCHFROG_IDENTITY_CHECK_REJECTED",
      message: "Switchfrog identity association failed",
    });
    expect(warn).toHaveBeenCalledExactlyOnceWith("Switchfrog identity check rejected", { reason });
    expect(upstreamFetch).toHaveBeenCalledOnce();
    expect(upstreamFetch.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal);
  });

  it.each(["https://proxy.example/sf", "http://127.0.0.1:8787/sf"])(
    "uses the application-configured apiUrl %s",
    async (apiUrl) => {
      const s = await setup(`${apiUrl}/`);
      const response = await s.post({
        ...s.body,
        sessionToken:
          "header." + btoa(JSON.stringify({ apiUrl: "https://other.example" })) + ".signature",
      });
      expect(response.status).toBe(200);
      expect(String(upstreamFetch.mock.calls[0]?.[0])).toBe(`${apiUrl}/v2/identify`);
    },
  );

  it("rejects an upstream Location without reading the redirect body or following it", async () => {
    const s = await setup();
    const redirected = new Response("redirect body", {
      status: 307,
      headers: { Location: "https://different.example/identity" },
    });
    const readBody = vi.spyOn(redirected, "text");
    upstreamFetch.mockResolvedValueOnce(redirected);
    const response = await s.post();
    expect(response.status).toBe(502);
    expect(readBody).not.toHaveBeenCalled();
    expect(upstreamFetch).toHaveBeenCalledOnce();
    const [url, init] = upstreamFetch.mock.calls[0]!;
    expect(new Request(url, init).redirect).toBe("manual");
  });

  it.each([
    ["60", "60"],
    ["120", "120"],
    ["0", "0"],
    ["9007199254740991", null],
    ["private-value", null],
    [null, null],
  ])("forwards upstream rate limiting with Retry-After %j", async (retryAfter, expected) => {
    const s = await setup();
    upstreamFetch.mockResolvedValueOnce(
      Response.json(
        { error: "rate_limited", sessionToken: s.body.sessionToken },
        { status: 429, headers: retryAfter === null ? {} : { "Retry-After": retryAfter } },
      ),
    );
    const response = await s.post();
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).toBe(expected);
    expect(await response.json()).toEqual({
      code: "SWITCHFROG_IDENTITY_RATE_LIMITED",
      message: "Too many Switchfrog identity checks",
    });
    expect(upstreamFetch).toHaveBeenCalledOnce();
  });

  it.each(["a,b", "a\r\nb", "a\u0100b"])(
    "rejects an ambiguous bearer before contacting Switchfrog",
    async (invalidToken) => {
      const s = await setup();
      const warn = vi.spyOn(s.context.logger, "warn");
      const response = await s.post({ ...s.body, sessionToken: invalidToken });
      expect(response.status).toBe(502);
      expect(warn).toHaveBeenCalledExactlyOnceWith("Switchfrog identity check rejected", {
        reason: "invalid",
      });
      expect(upstreamFetch).not.toHaveBeenCalled();
    },
  );

  it.each([
    [401, { error: "unauthorized", code: "invalid_session_token" }, "invalid"],
    [410, { error: "session_ended", end: { cause: "cut" } }, "invalid_response"],
    [404, { error: "session_reinit_required" }, "invalid_response"],
  ] as const)(
    "distinguishes identity API status and error pairs %i %j",
    async (status, body, reason) => {
      const s = await setup();
      const warn = vi.spyOn(s.context.logger, "warn");
      upstreamFetch.mockResolvedValueOnce(Response.json(body, { status }));
      const response = await s.post();
      expect(response.status).toBe(502);
      expect(warn).toHaveBeenCalledExactlyOnceWith("Switchfrog identity check rejected", {
        reason,
      });
      expect(upstreamFetch).toHaveBeenCalledOnce();
    },
  );

  it.each(["headers", "body"] as const)(
    "aborts after five seconds while waiting for %s",
    async (phase) => {
      const s = await setup();
      let observeSignal!: (signal: AbortSignal) => void;
      const started = new Promise<AbortSignal>((resolve) => {
        observeSignal = resolve;
      });
      upstreamFetch.mockImplementationOnce(async (_url, init) => {
        const signal = init!.signal!;
        observeSignal(signal);
        if (phase === "headers") {
          return new Promise<Response>((_, reject) => {
            signal.addEventListener("abort", () => reject(signal.reason), { once: true });
          });
        }
        return new Response(
          new ReadableStream({
            start(controller) {
              signal.addEventListener("abort", () => controller.error(signal.reason), {
                once: true,
              });
            },
          }),
        );
      });
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      try {
        const pending = s.post();
        const signal = await started;
        await vi.advanceTimersByTimeAsync(4_999);
        expect(signal.aborted).toBe(false);
        await vi.advanceTimersByTimeAsync(1);
        expect(signal.aborted).toBe(true);
        const response = await pending;
        expect(response.status).toBe(502);
        expect(await response.json()).toEqual({
          message: "Switchfrog identity association failed",
        });
        expect(upstreamFetch).toHaveBeenCalledOnce();
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it.each(["network", "interrupted body", "invalid JSON"] as const)(
    "bounds and sanitizes %s failure",
    async (failure) => {
      const s = await setup();
      if (failure === "network") {
        upstreamFetch.mockRejectedValueOnce(new Error(s.body.sessionToken));
      } else if (failure === "interrupted body") {
        upstreamFetch.mockResolvedValueOnce(
          new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new TextEncoder().encode('{"sessionId":'));
              },
              pull(controller) {
                controller.error(new TypeError(s.body.sessionToken));
              },
            }),
          ),
        );
      } else {
        upstreamFetch.mockResolvedValueOnce(new Response("sf_sk_test private-user"));
      }
      const response = await s.post();
      expect(response.status).toBe(502);
      expect(await response.json()).toEqual({
        ...(failure === "invalid JSON" ? { code: "SWITCHFROG_IDENTITY_CHECK_REJECTED" } : {}),
        message: "Switchfrog identity association failed",
      });
      expect(upstreamFetch).toHaveBeenCalledOnce();
    },
  );

  it.each(["userId", "accountId", "identity", "actorId", "impersonatedBy", "contextId"])(
    "rejects browser-controlled %s",
    async (field) => {
      const s = await setup();
      const response = await s.post({ ...s.body, [field]: "browser-controlled" });
      expect(response.status).toBe(400);
      expect(upstreamFetch).not.toHaveBeenCalled();
    },
  );

  it.each([
    "cross-site",
    "invalid origin",
    "missing origin",
    "null origin",
    "unauthenticated",
    "auth read failure",
  ])("runs actual route guards: %s", async (scenario) => {
    const s = await setup();
    if (scenario === "cross-site") {
      s.headers.set("origin", "https://evil.example");
      s.headers.set("sec-fetch-site", "cross-site");
      s.headers.set("sec-fetch-mode", "navigate");
      s.headers.set("sec-fetch-dest", "document");
    }
    if (scenario === "invalid origin") s.headers.set("origin", "not-an-origin");
    if (scenario === "missing origin") s.headers.delete("origin");
    if (scenario === "null origin") s.headers.set("origin", "null");
    if (scenario === "unauthenticated") s.headers.delete("cookie");
    if (scenario === "auth read failure") {
      vi.spyOn(s.context.internalAdapter, "findSession").mockRejectedValue(
        new Error("private auth failure"),
      );
    }
    const response = await s.post();
    expect(response.status).toBe(
      scenario === "unauthenticated" || scenario === "auth read failure" ? 401 : 403,
    );
    expect(upstreamFetch).not.toHaveBeenCalled();
  });

  it("does not trust a cached auth cookie after the authoritative session changes", async () => {
    const s = await setup();
    const cached = await s.instance.auth.handler(
      new Request(`${baseURL}/get-session`, { headers: s.headers }),
    );
    const cookieHeaders = convertSetCookieToCookie(cached.headers);
    expect(cookieHeaders.get("cookie")).toContain("session_data");
    cookieHeaders.set("cookie", `${s.headers.get("cookie")}; ${cookieHeaders.get("cookie")}`);
    cookieHeaders.set("origin", "http://localhost:3000");
    cookieHeaders.set("content-type", "application/json");
    await s.useOrganization();
    s.body.expectedIdentityDigest = await computeIdentityDigest(s.user.id, s.user.id, null);
    const response = await s.post(s.body, cookieHeaders);
    expect(response.status).toBe(412);
    expect(await response.json()).toMatchObject({ code: "SWITCHFROG_IDENTITY_CHANGED" });
    expect(upstreamFetch).not.toHaveBeenCalled();
  });

  it.each(["missing", "read failure"])(
    "requires current organization membership: %s",
    async (scenario) => {
      const s = await setup();
      const org = await s.useOrganization();
      if (scenario === "missing") {
        await s.instance.db.delete({
          model: "member",
          where: [{ field: "organizationId", value: org.id }],
        });
      } else {
        const original = s.context.adapter.findOne.bind(s.context.adapter);
        vi.spyOn(s.context.adapter, "findOne").mockImplementation(async (query) => {
          if (query.model === "member") throw new Error("private membership failure");
          return original(query);
        });
      }
      expect((await s.post()).status).toBe(403);
      expect(upstreamFetch).not.toHaveBeenCalled();
    },
  );

  it("uses the actor for identity, the effective user for membership, and all three IDs for the digest", async () => {
    const s = await setup();
    const org = await s.useOrganization();
    const actor = await s.context.test.saveUser(s.context.test.createUser());
    await s.instance.db.update({
      model: "session",
      where: [{ field: "id", value: s.login.session.id }],
      update: { impersonatedBy: actor.id },
    });
    s.body.expectedIdentityDigest = await computeIdentityDigest(actor.id, actor.id, org.id);
    expect((await s.post()).status).toBe(412);
    expect(upstreamFetch).not.toHaveBeenCalled();
    s.body.expectedIdentityDigest = await computeIdentityDigest(actor.id, s.user.id, org.id);
    expect((await s.post()).status).toBe(200);
    expect(upstreamFetch).toHaveBeenCalledOnce();
    const init = upstreamFetch.mock.calls[0]?.[1];
    expect(new Headers(init?.headers).get("Switchfrog-Session-Token")).toBe(s.body.sessionToken);
    expect(JSON.parse(String(init?.body))).toEqual({
      userId: actor.id,
      accountId: org.id,
    });
  });

  it("adds no server sign-out hook", async () => {
    const s = await setup();
    await s.instance.auth.api.signOut({ headers: s.headers });
    expect(upstreamFetch).not.toHaveBeenCalled();
    expect(Object.keys(switchfrog({ secretKey: "sf_sk_test" }))).toEqual(["id", "endpoints"]);
  });
});
