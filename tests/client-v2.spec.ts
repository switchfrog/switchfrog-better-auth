import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { setImmediate } from "node:timers/promises";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { switchfrogClient, type SwitchfrogBrowser } from "../src/client";

const signedIn = (
  user = "a",
  workspace: string | null = null,
  actor?: string,
  loginId?: string,
) => ({
  data: {
    user: { id: user },
    session: { id: loginId, activeOrganizationId: workspace, impersonatedBy: actor },
  },
  error: null,
  isPending: false,
  isRefetching: false,
});
const signedOut = () => ({ data: null, error: null, isPending: false, isRefetching: false });
const verified = {
  data: { sessionId: "session-a", status: "verified", extra: true },
  error: null,
};
const cleanup: Array<() => void> = [];
const digest = (user = "a", workspace: string | null = null, actor = user) =>
  createHash("sha256")
    .update(JSON.stringify([actor, user, workspace]))
    .digest("hex");
const deferred = <T>() => {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
};
// Settles queued work. A positive expectation right after it uses vi.waitFor: identity
// digests run on WebCrypto's thread pool and can finish later on a loaded runner.
async function flush() {
  for (let index = 0; index < 30; index++) await setImmediate();
}

function harness(
  options: {
    initial?: unknown;
    resetSessionOnSignOut?: boolean;
    version?: string;
  } = {},
) {
  let auth: unknown = options.initial ?? signedIn();
  type Session = Readonly<{ id: string; startedAt: number }>;
  let session: Session | null = { id: "session-a", startedAt: 1000 };
  let token: string | null = "token-a";
  const setSession = (next: { id: string; token: string; startedAt?: number } | null) => {
    session = next ? { id: next.id, startedAt: next.startedAt ?? 1000 } : null;
    token = next?.token ?? null;
  };
  let bound: string | undefined;
  const authListeners = new Set<(value: unknown) => void>();
  const sessionListeners = new Set<(value: Session | null, previous: Session | null) => void>();
  const forbidden = vi.fn(() => {
    throw new Error("v2 must not load, initialize or access storage");
  });
  vi.stubGlobal("window", {
    get localStorage() {
      return forbidden();
    },
  });
  vi.stubGlobal("document", { createElement: forbidden });
  const client = {
    version: options.version ?? "2.0.0",
    init: forbidden,
    start: forbidden,
    reset: forbidden,
    optIn: forbidden,
    optOut: forbidden,
    setIdentity: vi.fn(async ({ userId }: { userId?: string; accountId?: string | null }) => {
      if (bound && bound !== userId)
        setSession({ id: `session-${userId}`, token: `token-${userId}` });
      bound = userId;
    }),
    resetIdentity: vi.fn(async () => {}),
    resetSession: vi.fn(async () => {
      setSession({ id: "anonymous-new", token: "anonymous-token" });
      bound = undefined;
    }),
    get session() {
      return session;
    },
    getSessionToken: vi.fn(async (_options?: { forceRefresh?: boolean }) => token),
    on: vi.fn(
      (_event: "session", listener: (value: Session | null, previous: Session | null) => void) => {
        // The SDK calls a new listener with the last notified value before on() returns.
        listener(session, null);
        sessionListeners.add(listener);
        return () => {
          sessionListeners.delete(listener);
        };
      },
    ),
  };
  const atom = {
    get: vi.fn(() => auth),
    subscribe: vi.fn((listener: (value: unknown) => void) => {
      authListeners.add(listener);
      listener(auth);
      return () => {
        authListeners.delete(listener);
      };
    }),
  };
  const store = { atoms: { session: atom }, notify: vi.fn() };
  const fetch = vi.fn(
    async (
      _path: string,
      _request: {
        body: { sessionToken: string; expectedIdentityDigest: string };
        signal: AbortSignal;
        plugins: Array<{ hooks: { onRequest: (request: Record<string, unknown>) => unknown } }>;
      },
    ): Promise<{ data: unknown; error: null | { status: number; code?: string } }> => ({
      data: { ...verified.data, sessionId: session?.id },
      error: null,
    }),
  );
  const plugin = switchfrogClient({
    resetSessionOnSignOut: options.resetSessionOnSignOut,
  });
  const actions = plugin.getActions(fetch as never, store as never, {}).switchfrog;
  let dispose: (() => void) | undefined;
  return {
    client,
    atom,
    store,
    fetch,
    forbidden,
    actions,
    authListeners,
    sessionListeners,
    attach: () => {
      dispose = actions.attach(client as SwitchfrogBrowser);
      cleanup.push(dispose);
      return dispose;
    },
    detach: () => dispose?.(),
    retire: () => {
      setSession(null);
    },
    emitAuth: (next: unknown) => {
      auth = next;
      for (const listener of [...authListeners]) listener(next);
    },
    setAuth: (next: unknown) => {
      auth = next;
    },
    setSession,
    event: (snapshot = session, previous: Session | null = null) => {
      for (const listener of [...sessionListeners]) listener(snapshot, previous);
    },
  };
}

beforeEach(() => {
  // WebCrypto digests finish on the thread pool, so on a loaded runner they can land after
  // flush(). The same SHA-256, computed synchronously, keeps the hand-off order deterministic.
  vi.spyOn(crypto.subtle, "digest").mockImplementation(async (algorithm, data) => {
    expect(algorithm).toBe("SHA-256");
    const bytes = ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(data);
    return Uint8Array.from(createHash("sha256").update(bytes).digest()).buffer;
  });
});

afterEach(() => {
  for (const stop of cleanup.splice(0)) stop();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("v2 explicit attachment", () => {
  it("keeps a newer attachment when an older cleanup runs", async () => {
    const h = harness();
    const oldDetach = h.attach();
    const latestDetach = h.attach();
    oldDetach();
    expect(h.authListeners.size + h.sessionListeners.size).toBe(2);
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    latestDetach();
    latestDetach();
    expect(h.authListeners.size + h.sessionListeners.size).toBe(0);
  });

  it("does nothing before consent/attach, reads fresh auth, subscribes once and sends no Context", async () => {
    const h = harness({ initial: signedOut() });
    await flush();
    expect(h.atom.subscribe).not.toHaveBeenCalled();
    expect(h.client.on).not.toHaveBeenCalled();
    h.setAuth(signedIn("b", "org"));
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    expect(h.client.setIdentity).toHaveBeenCalledExactlyOnceWith({ userId: "b", accountId: "org" });
    expect(h.client.on).toHaveBeenCalledOnce();
    expect(h.atom.subscribe).toHaveBeenCalledOnce();
    expect(h.fetch.mock.calls[0]?.[1].body).toEqual({
      sessionToken: "token-a",
      expectedIdentityDigest: digest("b", "org"),
    });
    expect(h.forbidden).not.toHaveBeenCalled();
  });

  it("detaches without reset, aborts a post and reattaches from fresh auth", async () => {
    const h = harness();
    const pending = deferred<typeof verified>();
    h.fetch.mockImplementationOnce(() => pending.promise);
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    const signal = h.fetch.mock.calls[0]![1].signal;
    h.detach();
    expect(signal.aborted).toBe(true);
    expect(h.authListeners.size + h.sessionListeners.size).toBe(0);
    h.setAuth(signedIn("b"));
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    pending.resolve(verified);
    await flush();
    expect(h.client.setIdentity.mock.calls.map(([value]) => value.userId)).toEqual(["a", "b"]);
    expect(h.client.resetIdentity).not.toHaveBeenCalled();
    expect(h.client.resetSession).not.toHaveBeenCalled();
    expect(h.forbidden).not.toHaveBeenCalled();
  });

  it("replacing attachment removes the old subscriptions before using its replacement", async () => {
    const h = harness();
    h.attach();
    await flush();
    const next = { ...h.client, setIdentity: vi.fn(async () => {}) };
    cleanup.push(h.actions.attach(next as SwitchfrogBrowser));
    await flush();
    expect(h.authListeners.size).toBe(1);
    expect(h.sessionListeners.size).toBe(1);
    expect(next.setIdentity).toHaveBeenCalledOnce();
  });

  it.each([undefined, "", "3.0.0", "1.9.0", "banana"])(
    "refuses unsupported/missing facade major %s without init",
    async (version) => {
      const h = harness();
      Object.assign(h.client, { version });
      h.attach();
      await flush();
      expect(h.client.setIdentity).not.toHaveBeenCalled();
      expect(h.fetch).not.toHaveBeenCalled();
      expect(h.forbidden).not.toHaveBeenCalled();
    },
  );

  it("accepts major 2 prerelease/build versions", async () => {
    const h = harness({ version: "2.0.0-beta.1+build.2" });
    h.attach();
    await flush();
    await vi.waitFor(() => expect(h.client.setIdentity).toHaveBeenCalledOnce());
  });

  it("does not initialize another SDK when a current facade lacks v2 capabilities", async () => {
    const h = harness();
    Object.assign(h.client, { setIdentity: undefined });
    h.attach();
    await flush();
    expect(h.fetch).not.toHaveBeenCalled();
    expect(h.forbidden).not.toHaveBeenCalled();
    expect(h.authListeners.size + h.sessionListeners.size).toBe(0);
  });
});

describe("v2 resolved identity", () => {
  it.each([
    { ...signedOut(), isPending: true },
    { ...signedIn(), isRefetching: true },
    { ...signedOut(), error: { status: 401 } },
    { ...signedOut(), error: { status: 503 } },
    { data: { user: { id: "a" } }, error: null },
    { data: {}, error: null },
    undefined,
    { data: { user: { id: "b" }, session: { impersonatedBy: 4 } }, error: null },
  ])("does nothing with unresolved/failed/incomplete auth %j", async (value) => {
    const h = harness();
    h.setAuth(value);
    h.attach();
    await flush();
    h.event();
    await flush();
    expect(h.client.setIdentity).not.toHaveBeenCalled();
    expect(h.client.resetIdentity).not.toHaveBeenCalled();
    expect(h.client.resetSession).not.toHaveBeenCalled();
    expect(h.fetch).not.toHaveBeenCalled();
  });

  it("handles an unreadable auth store without declaring or handing off", async () => {
    const h = harness();
    h.atom.get.mockImplementation(() => {
      throw new Error("unreadable");
    });
    h.attach();
    await flush();
    expect(h.client.setIdentity).not.toHaveBeenCalled();
    expect(h.fetch).not.toHaveBeenCalled();
  });

  it("uses resetIdentity once on initial anonymous shared-device loads; cuts only after resolved sign-out", async () => {
    const h = harness({ initial: signedOut(), resetSessionOnSignOut: true });
    h.attach();
    await flush();
    h.emitAuth(signedOut());
    await flush();
    await vi.waitFor(() => expect(h.client.resetIdentity).toHaveBeenCalledOnce());
    expect(h.client.resetSession).not.toHaveBeenCalled();
    h.emitAuth(signedIn());
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.emitAuth({ ...signedOut(), isPending: true });
    await flush();
    expect(h.client.resetSession).not.toHaveBeenCalled();
    h.emitAuth(signedOut());
    await flush();
    h.emitAuth(signedOut());
    await flush();
    await vi.waitFor(() => expect(h.client.resetSession).toHaveBeenCalledOnce());
    expect(h.fetch).toHaveBeenCalledOnce();
  });

  it("same-user sign-in/out/in and workspace switch stay one Session; different user cuts only through setIdentity", async () => {
    const h = harness();
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.emitAuth(signedOut());
    await flush();
    h.emitAuth(signedIn());
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    h.emitAuth(signedIn("a", "org"));
    await flush();
    h.emitAuth(signedIn("a", null));
    await flush();
    expect(h.client.setIdentity.mock.calls.map(([identity]) => identity)).toEqual([
      { userId: "a", accountId: null },
      { userId: "a", accountId: null },
      { userId: "a", accountId: "org" },
      { userId: "a", accountId: null },
    ]);
    expect(h.client.session?.id).toBe("session-a");
    h.emitAuth(signedIn("b"));
    await flush();
    expect(h.client.session?.id).toBe("session-b");
    expect(h.client.resetIdentity).toHaveBeenCalledOnce();
    expect(h.client.resetSession).not.toHaveBeenCalled();
  });

  it("declares the impersonating actor and sends the same complete tuple digest as the route", async () => {
    const h = harness({ initial: signedIn("effective", "org", "admin") });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    expect(h.client.setIdentity).toHaveBeenCalledWith({ userId: "admin", accountId: "org" });
    expect(h.fetch.mock.calls[0]![1].body.expectedIdentityDigest).toBe(
      digest("effective", "org", "admin"),
    );
  });
});

describe("v2 ordered hand-offs", () => {
  it.each(["a", "b"])(
    "associates the fresh Session while staying attached, resuming as %s",
    async (user) => {
      const h = harness();
      let declaration: { sessionId: string; userId: string | undefined } | undefined;
      const browserDeclarationsAtHandoff: Array<string | undefined> = [];
      h.client.setIdentity.mockImplementation(async ({ userId }) => {
        if (h.client.session) declaration = { sessionId: h.client.session.id, userId };
      });
      h.fetch.mockImplementation(async (_path, { body }) => {
        const sessionId = h.client.session?.id;
        const declaredUser = declaration?.sessionId === sessionId ? declaration?.userId : undefined;
        browserDeclarationsAtHandoff.push(declaredUser);
        // Server verification accepts an anonymous Session or one with the matching identity.
        const matches = !declaredUser || body.expectedIdentityDigest === digest(declaredUser);
        return { data: { sessionId, status: matches ? "verified" : "mismatch" }, error: null };
      });

      h.setSession(null);
      h.attach();
      await flush();
      expect(h.fetch).not.toHaveBeenCalled();

      h.setSession({ id: "first-start", token: "first-token" });
      h.event();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());

      const first = h.client.session;
      h.setSession(null);
      h.event(null, first);
      expect(h.fetch.mock.calls[0]![1].signal.aborted).toBe(true);
      if (user === "b") h.setAuth(signedIn(user));
      await flush();
      expect(h.fetch).toHaveBeenCalledOnce();

      h.setSession({ id: "fresh-start", token: "fresh-token" });
      h.event();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
      expect(h.fetch.mock.calls.map(([, { body }]) => body)).toEqual([
        { sessionToken: "first-token", expectedIdentityDigest: digest() },
        { sessionToken: "fresh-token", expectedIdentityDigest: digest(user) },
      ]);
      expect(browserDeclarationsAtHandoff).toEqual(["a", user]);
      expect(h.client.setIdentity.mock.calls.map(([identity]) => identity.userId)).toEqual([
        "a",
        user,
      ]);
      expect(h.sessionListeners.size).toBe(1);
    },
  );

  it("waits for setIdentity even with an early Session event, then reads the current token", async () => {
    const h = harness();
    const gate = deferred<void>();
    h.client.setIdentity.mockImplementation(() => gate.promise);
    h.attach();
    await flush();
    h.event();
    await flush();
    expect(h.client.getSessionToken).not.toHaveBeenCalled();
    expect(h.fetch).not.toHaveBeenCalled();
    h.setSession({ id: "new", token: "fresh" });
    gate.resolve();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    expect(h.fetch.mock.calls[0]![1].body.sessionToken).toBe("fresh");
    h.setSession({ id: "later", token: "later-token" });
    h.event(undefined, { id: "new", startedAt: 1000 });
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    expect(h.client.setIdentity).toHaveBeenCalledTimes(2);
    expect(h.fetch.mock.calls[1]![1].body.sessionToken).toBe("later-token");
  });

  it("serializes identity revisions and cancels the older continuation", async () => {
    const h = harness();
    const gate = deferred<void>();
    h.client.setIdentity.mockImplementationOnce(() => gate.promise);
    h.attach();
    await flush();
    h.emitAuth(signedIn("b"));
    await flush();
    await vi.waitFor(() => expect(h.client.setIdentity).toHaveBeenCalledOnce());
    expect(h.fetch).not.toHaveBeenCalled();
    gate.resolve();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    expect(h.client.setIdentity).toHaveBeenLastCalledWith({ userId: "b", accountId: null });
    expect(h.fetch.mock.calls[0]![1].body.expectedIdentityDigest).toBe(digest("b"));
  });

  it.each(["auth", "detach", "reset", "session"])(
    "discards a pending getSessionToken after %s changes",
    async (change) => {
      const h = harness();
      const gate = deferred<string | null>();
      h.client.getSessionToken.mockImplementationOnce(() => gate.promise);
      h.attach();
      await vi.waitFor(() => expect(h.client.getSessionToken).toHaveBeenCalledOnce());
      if (change === "auth") h.emitAuth(signedOut());
      if (change === "detach") h.detach();
      if (change === "reset") h.retire();
      if (change === "session") {
        h.setSession(null);
        h.event(null);
      }
      gate.resolve("stale");
      await flush();
      expect(h.fetch).not.toHaveBeenCalled();
      if (change === "reset") expect(h.authListeners.size + h.sessionListeners.size).toBe(2);
    },
  );

  it("does not post a null Session and applies identity when the first Session is confirmed", async () => {
    const h = harness();
    h.setSession(null);
    h.attach();
    await flush();
    expect(h.fetch).not.toHaveBeenCalled();
    h.setSession({ id: "new", token: "new-token" });
    h.event();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    expect(h.client.setIdentity).toHaveBeenCalledOnce();
  });

  it.each(["signed-in", "signed-out"])(
    "deduplicates a %s declaration across a gap in the same Session",
    async (state) => {
      const anonymous = state === "signed-out";
      const h = harness({
        initial: anonymous ? signedOut() : signedIn(),
        resetSessionOnSignOut: true,
      });
      const identity = anonymous ? h.client.resetIdentity : h.client.setIdentity;
      h.attach();
      await vi.waitFor(() => expect(identity).toHaveBeenCalledOnce());
      if (!anonymous) await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
      h.setSession(null);
      h.event();
      await flush();
      expect(identity).toHaveBeenCalledOnce();
      expect(h.fetch).toHaveBeenCalledTimes(anonymous ? 0 : 1);

      h.setSession({ id: "session-a", token: "renewed-token" });
      h.event();
      await flush();
      if (!anonymous) await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
      expect(identity).toHaveBeenCalledOnce();
      expect(h.client.resetSession).not.toHaveBeenCalled();

      h.setSession(null);
      h.event();
      h.setSession({ id: "replacement", token: "replacement-token" });
      h.event();
      await vi.waitFor(() => expect(identity).toHaveBeenCalledTimes(2));
      expect(h.client.resetSession).not.toHaveBeenCalled();
    },
  );

  it("applies a pending anonymous reset to the replacement when the Session changes mid-reset", async () => {
    const h = harness({ initial: signedOut() });
    const gate = deferred<void>();
    h.client.resetIdentity.mockImplementationOnce(() => gate.promise);
    h.attach();
    await vi.waitFor(() => expect(h.client.resetIdentity).toHaveBeenCalledOnce());
    const original = h.client.session;
    h.setSession({ id: "replacement", token: "replacement-token" });
    h.event(undefined, original);
    gate.resolve();
    await vi.waitFor(() => expect(h.client.resetIdentity).toHaveBeenCalledTimes(2));
    expect(h.client.resetSession).not.toHaveBeenCalled();
  });

  it("finishes a missing handoff and associates once after a new collection grant", async () => {
    const h = harness();
    h.fetch.mockResolvedValueOnce({ data: { status: "missing" }, error: null });
    h.attach();
    await vi.waitFor(() => expect(h.fetch.mock.calls[0]?.[1].signal.aborted).toBe(true));
    h.event();
    await flush();
    expect(h.fetch).toHaveBeenCalledOnce();
    expect(h.client.getSessionToken.mock.calls).toEqual([[]]);
    h.setSession(null);
    h.event();
    h.setSession({ id: "new", token: "new-token" });
    h.event();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    expect(h.fetch.mock.calls.map(([, request]) => request.body.sessionToken)).toEqual([
      "token-a",
      "new-token",
    ]);
    expect(h.client.setIdentity).toHaveBeenCalledTimes(2);
    expect(h.store.notify).not.toHaveBeenCalled();
    expect(h.client.resetIdentity).not.toHaveBeenCalled();
  });

  it("reapplies route refresh identity while skipping an already verified tuple in memory", async () => {
    const login = signedIn("a", null, undefined, "login-1");
    const h = harness({ initial: login });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.emitAuth({ ...login, isRefetching: true });
    h.emitAuth(login);
    await flush();
    h.event();
    await flush();
    await vi.waitFor(() => expect(h.client.setIdentity).toHaveBeenCalledTimes(2));
    expect(h.fetch).toHaveBeenCalledOnce();
  });

  it("rechecks the same pair when Better Auth reports a new login without a signed-out event", async () => {
    const h = harness({ initial: signedIn("a", null, undefined, "login-1") });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.emitAuth(signedIn("a", null, undefined, "login-2"));
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    expect(h.client.session?.id).toBe("session-a");
  });

  it.each(["mismatch", 409, 403])(
    "handles %s without resetting, retrying or switching identity",
    async (answer) => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const h = harness();
      h.fetch.mockResolvedValue(
        answer === "mismatch"
          ? { data: { sessionId: "session-a", status: answer }, error: null }
          : {
              data: null,
              error: { status: Number(answer), code: "UNRELATED_ERROR" },
            },
      );
      h.attach();
      await flush();
      await vi.advanceTimersByTimeAsync(60_000);
      await flush();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
      expect(h.client.resetIdentity).not.toHaveBeenCalled();
      expect(h.client.resetSession).not.toHaveBeenCalled();
      h.setSession({ id: "session-b", token: "token-b" });
      h.event();
      await flush();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
      expect(h.client.setIdentity).toHaveBeenCalledTimes(2);
    },
  );

  it("submits once when auth and the initial Session callback see the same Session", async () => {
    const h = harness();
    const token = deferred<string>();
    h.client.getSessionToken.mockImplementationOnce(() => token.promise);
    h.attach();
    await vi.waitFor(() => expect(h.client.getSessionToken).toHaveBeenCalledOnce());
    h.event();
    h.event();
    await flush();
    expect(h.client.getSessionToken).toHaveBeenCalledOnce();
    token.resolve("token-a");
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
  });

  it("discards a verification with a server Session ID different from the submitted Session", async () => {
    const h = harness();
    h.fetch.mockResolvedValueOnce({
      data: { sessionId: "wrong-session", status: "verified" },
      error: null,
    });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    await flush();
    h.emitAuth(signedIn());
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
  });

  it.each([{ status: "verified" }, { status: "mismatch" }, { status: "verified", sessionId: "" }])(
    "rejects an identify reply without the checked Session ID: %j",
    async (data) => {
      const h = harness();
      h.fetch.mockResolvedValueOnce({ data, error: null });
      h.attach();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
      await flush();
      h.emitAuth(signedIn());
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    },
  );

  it("forces one refresh and applies identity before the successor handoff", async () => {
    const h = harness();
    const conflict = {
      data: { status: "missing", retryWithNewToken: true },
      error: null,
    };
    h.fetch.mockResolvedValue(conflict);
    h.client.getSessionToken.mockImplementation(async (options) => {
      if (options?.forceRefresh) {
        h.setSession(null);
        h.event();
        h.setSession({ id: "replacement", token: "replacement-token" });
        h.event();
        return "replacement-token";
      }
      return h.client.session?.id === "replacement" ? "replacement-token" : "token-a";
    });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    await flush();
    expect(h.fetch.mock.calls.map(([, request]) => request.body.sessionToken)).toEqual([
      "token-a",
      "replacement-token",
    ]);
    expect(h.client.getSessionToken.mock.calls).toEqual([[], [{ forceRefresh: true }], []]);
    expect(h.client.setIdentity).toHaveBeenCalledTimes(2);
    expect(h.client.resetSession).not.toHaveBeenCalled();
  });

  it("defers association if the refresh cannot confirm a token", async () => {
    const h = harness();
    h.client.getSessionToken.mockImplementation(async (options) =>
      options?.forceRefresh ? null : "token-at-send",
    );
    h.client.getSessionToken.mockResolvedValueOnce("token-before-hook");
    h.fetch.mockImplementationOnce(async (_path, request) => {
      const actual = await request.plugins[0]!.hooks.onRequest({});
      expect(JSON.parse((actual as { body: string }).body).sessionToken).toBe("token-at-send");
      return { data: { status: "missing", retryWithNewToken: true }, error: null };
    });
    h.attach();
    await vi.waitFor(() =>
      expect(h.client.getSessionToken).toHaveBeenCalledWith({ forceRefresh: true }),
    );
    expect(h.fetch).toHaveBeenCalledOnce();
  });

  it("retries once when the server confirms the same token", async () => {
    const h = harness();
    h.fetch.mockResolvedValue({
      data: { status: "missing", retryWithNewToken: true },
      error: null,
    });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    await flush();
    expect(h.fetch.mock.calls.map(([, request]) => request.body.sessionToken)).toEqual([
      "token-a", "token-a",
    ]);
    expect(h.client.getSessionToken.mock.calls.filter(([options]) => options?.forceRefresh)).toHaveLength(1);
    expect(h.client.resetSession).not.toHaveBeenCalled();
  });

  it("discards a late token confirmation after the signed-in user changes", async () => {
    const h = harness();
    const refresh = deferred<string>();
    h.client.getSessionToken.mockImplementation(async (options) =>
      options?.forceRefresh ? refresh.promise : h.client.session?.id ?? null,
    );
    h.fetch.mockResolvedValueOnce({
      data: { status: "missing", retryWithNewToken: true },
      error: null,
    });
    h.attach();
    await vi.waitFor(() =>
      expect(h.client.getSessionToken).toHaveBeenCalledWith({ forceRefresh: true }),
    );
    h.emitAuth(signedIn("b", "workspace"));
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    refresh.resolve("confirmed-token-for-a");
    await flush();
    expect(h.fetch.mock.calls.map(([, request]) => request.body.expectedIdentityDigest)).toEqual([
      digest("a"), digest("b", "workspace"),
    ]);
    expect(h.fetch.mock.calls.some(([, request]) => request.body.sessionToken === "confirmed-token-for-a")).toBe(false);
  });

  it("refreshes auth once after 412, permits later events and avoids a self-triggered refresh loop", async () => {
    const h = harness();
    h.fetch.mockResolvedValue({ data: null, error: { status: 412 } });
    h.attach();
    await vi.waitFor(() => expect(h.store.notify).toHaveBeenCalledOnce());
    await flush();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.setSession({ id: "session-after-refresh", token: "fresh-session-token" });
    h.event();
    await flush();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.emitAuth(signedIn());
    await flush();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    expect(h.store.notify).toHaveBeenCalledOnce();
    h.setSession({ id: "another-session", token: "another-token" });
    h.event();
    await flush();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(3));
    expect(h.store.notify).toHaveBeenCalledTimes(2);
    h.emitAuth(signedIn("b"));
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(4));
    expect(h.client.resetSession).not.toHaveBeenCalled();
  });

  it("stops permanent failures until the resolved auth or Session changes", async () => {
    const require = createRequire(import.meta.url);
    const { createFetch } = await import(
      createRequire(require.resolve("better-auth/client")).resolve("@better-fetch/fetch")
    );
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const login = signedIn("a", null, undefined, "login-1");
    const h = harness({ initial: login });
    const network = vi.fn(async () =>
      Response.json({ code: "SWITCHFROG_IDENTITY_CHECK_REJECTED" }, { status: 502 }),
    );
    h.fetch.mockImplementation(
      createFetch({ baseURL: "https://auth.example", customFetchImpl: network }),
    );
    h.attach();
    await flush();
    expect(network).toHaveBeenCalledOnce();
    h.event();
    h.client.setIdentity.mockImplementationOnce(async () => {
      h.setSession(null);
      h.event();
      h.setSession({ id: "session-a", token: "token-a" });
      h.event();
    });
    h.emitAuth({ ...login, isRefetching: true });
    h.emitAuth(login);
    await flush();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(network).toHaveBeenCalledOnce();
    h.emitAuth(signedIn("a", null, undefined, "login-2"));
    await flush();
    expect(network).toHaveBeenCalledTimes(2);
    h.setSession({ id: "session-a", token: "token-a", startedAt: 2000 });
    h.event();
    await flush();
    expect(network).toHaveBeenCalledTimes(3);
  });

  it("bounds transient retries by elapsed time for the current auth and Session", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const h = harness();
    h.fetch.mockResolvedValue({ data: null, error: { status: 503 } });
    h.attach();
    await flush();
    await vi.advanceTimersByTimeAsync(1_000);
    const count = h.fetch.mock.calls.length;
    expect(count).toBeGreaterThan(1);
    h.setSession(null);
    h.event();
    expect(h.fetch.mock.calls.at(-1)![1].signal.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(29_000);
    expect(h.fetch).toHaveBeenCalledTimes(count);
    h.setSession({ id: "session-a", token: "token-a" });
    h.event();
    await flush();
    expect(h.fetch).toHaveBeenCalledTimes(count);
    h.emitAuth(signedIn());
    await vi.advanceTimersByTimeAsync(60_000);
    expect(h.fetch).toHaveBeenCalledTimes(count);
    h.setSession({ id: "session-b", token: "token-b" });
    h.event();
    await flush();
    expect(h.fetch).toHaveBeenCalledTimes(count + 1);
  });

  it("rereads the token on a transient retry", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const h = harness();
    h.fetch.mockResolvedValueOnce({ data: null, error: { status: 503 } });
    h.attach();
    await flush();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.setSession({ id: "session-a", token: "renewed-token" });
    await vi.advanceTimersByTimeAsync(1000);
    await flush();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    expect(h.fetch.mock.calls[1]![1].body.sessionToken).toBe("renewed-token");
  });

  it.each(["retry", "Session gap", "new auth", "repeated 429"])(
    "honors Retry-After from an actual Better Fetch 429 after %s",
    async (change) => {
      const require = createRequire(import.meta.url);
      const { createFetch } = await import(
        createRequire(require.resolve("better-auth/client")).resolve("@better-fetch/fetch")
      );
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
      const h = harness();
      const network = vi.fn(async () => Response.json(verified.data));
      const rateLimited = () =>
        Response.json({ code: "RATE_LIMITED" }, { status: 429, headers: { "Retry-After": "60" } });
      network.mockResolvedValueOnce(rateLimited());
      if (change === "repeated 429") network.mockResolvedValueOnce(rateLimited());
      h.fetch.mockImplementation(
        createFetch({ baseURL: "https://auth.example", customFetchImpl: network }),
      );
      h.attach();
      await flush();
      expect(network).toHaveBeenCalledOnce();
      if (change === "Session gap") {
        h.setSession(null);
        h.event();
        h.setSession({ id: "session-a", token: "token-a" });
        h.event();
      }
      if (change === "new auth") h.emitAuth(signedIn("a", "next-workspace"));
      await flush();
      expect(network).toHaveBeenCalledOnce();
      await vi.advanceTimersByTimeAsync(59_999);
      expect(network).toHaveBeenCalledOnce();
      await vi.advanceTimersByTimeAsync(1);
      expect(network).toHaveBeenCalledTimes(2);
      if (change === "repeated 429") {
        await vi.advanceTimersByTimeAsync(120_000);
        expect(network).toHaveBeenCalledTimes(2);
        h.emitAuth(signedIn());
        await flush();
        expect(network).toHaveBeenCalledTimes(2);
      }
    },
  );

  it.each(["auth", "client", "session", "detach"])(
    "stops backoff when %s changes",
    async (change) => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const h = harness();
      h.fetch.mockResolvedValue({ data: null, error: { status: 503 } });
      h.attach();
      await flush();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
      if (change === "auth") h.emitAuth(signedOut());
      if (change === "client") h.retire();
      if (change === "session") h.setSession({ id: "changed-without-event", token: "new" });
      if (change === "detach") h.detach();
      await vi.advanceTimersByTimeAsync(60_000);
      await flush();
      await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    },
  );

  it("aborts stale auth responses on sign-out", async () => {
    const h = harness();
    const gate = deferred<typeof verified>();
    h.fetch.mockImplementationOnce(() => gate.promise);
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    h.emitAuth(signedOut());
    await flush();
    expect(h.fetch.mock.calls[0]![1].signal.aborted).toBe(true);
    gate.resolve(verified);
    await flush();
    expect(h.client.resetIdentity).toHaveBeenCalledOnce();
    expect(h.fetch).toHaveBeenCalledOnce();
  });

  it("uses the fresh auth returned after 412 and never re-applies the rejected snapshot", async () => {
    const h = harness();
    h.fetch.mockResolvedValueOnce({ data: null, error: { status: 412 } });
    h.store.notify.mockImplementation(() => {
      h.emitAuth(signedIn("b", "workspace"));
    });
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(2));
    expect(h.fetch.mock.calls[1]![1].body.expectedIdentityDigest).toBe(digest("b", "workspace"));
    expect(h.client.setIdentity.mock.calls.map(([value]) => value.userId)).toEqual(["a", "b"]);
    expect(h.client.resetSession).not.toHaveBeenCalled();
  });

  it("rechecks ownership after host fetch hooks await, before the actual network send", async () => {
    const h = harness();
    h.attach();
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce());
    const request = h.fetch.mock.calls[0]![1];
    h.retire();
    await expect(
      Promise.resolve().then(() => request.plugins[0]!.hooks.onRequest({})),
    ).rejects.toBeDefined();
    expect(request.signal.aborted).toBe(true);
  });

  it.each(["token", "reset", "auth", "session"])(
    "checks %s after delayed real Better Fetch hooks",
    async (change) => {
      const require = createRequire(import.meta.url);
      const { createFetch } = await import(
        createRequire(require.resolve("better-auth/client")).resolve("@better-fetch/fetch")
      );
      const h = harness();
      const gate = deferred<void>();
      const entered = vi.fn();
      const network = vi.fn(async (_url: unknown, request: RequestInit) => {
        request.signal?.throwIfAborted();
        return Response.json({ sessionId: "session-a", status: "verified" });
      });
      const actualFetch = createFetch({
        baseURL: "https://auth.example",
        customFetchImpl: network,
        plugins: [
          {
            id: "delay",
            name: "delay",
            hooks: {
              onRequest: async () => {
                entered();
                await gate.promise;
              },
            },
          },
        ],
      });
      h.fetch.mockImplementation(actualFetch);
      h.attach();
      await vi.waitFor(() => expect(entered).toHaveBeenCalledOnce());
      if (change === "token") h.setSession({ id: "session-a", token: "token-at-send" });
      if (change === "reset") h.retire();
      if (change === "auth") h.emitAuth(signedOut());
      if (change === "session") h.setSession({ id: "other-session", token: "other-token" });
      gate.resolve();
      await flush();
      if (change === "token") {
        expect(network).toHaveBeenCalledOnce();
        expect(JSON.parse(String(network.mock.calls[0]![1].body))).toEqual({
          sessionToken: "token-at-send",
          expectedIdentityDigest: digest(),
        });
      } else expect(network).not.toHaveBeenCalled();
    },
  );
});
