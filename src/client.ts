import type { BetterAuthClientPlugin } from "better-auth/client";
import {
  computeIdentityDigest,
  resolveSessionIdentity,
  type SessionIdentity,
} from "./identity-digest";

type Session = Readonly<{ id: string; startedAt: number }>;

/** Structural subset accepted from either the ESM or hosted v2 SDK. */
export type SwitchfrogBrowser = Readonly<{
  version: string;
  session: Session | null;
  setIdentity(identity: { userId: string; accountId?: string | null | undefined }): Promise<void>;
  resetIdentity(): Promise<void>;
  resetSession(): Promise<void>;
  getSessionToken(options?: { forceRefresh?: boolean }): Promise<string | null>;
  on(
    event: "session",
    listener: (session: Session | null, previous: Session | null) => void,
  ): () => void;
}>;

export type SwitchfrogClientOptions = Readonly<{
  /** Start a new Session after a resolved sign-out. */
  resetSessionOnSignOut?: boolean;
}>;

type ClientFetch = Parameters<NonNullable<BetterAuthClientPlugin["getActions"]>>[0];
type ClientStore = Parameters<NonNullable<BetterAuthClientPlugin["getActions"]>>[1];
type ClientOptions = Parameters<NonNullable<BetterAuthClientPlugin["getActions"]>>[2];
type Auth =
  { kind: "anonymous" } | { kind: "signedIn"; identity: SessionIdentity; loginId: string | null };
type Applied = { digest: string; key: string; session: Session; allowRefresh: boolean };
type HandOff = {
  controller: AbortController;
  session: Session | null;
  recovering: boolean;
  timer?: ReturnType<typeof setTimeout>;
};
type Attachment = {
  client: SwitchfrogBrowser;
  revision: number;
  queue: Promise<void>;
  applied?: Applied;
  waitingForSession: boolean;
  resolvedAuthKey?: string;
  knownSignedIn?: boolean;
  anonymousApplied?: Session;
  cutOnSignOut: boolean;
  unsubscribe: Array<() => void>;
  handOff?: HandOff;
  retry?: {
    session: Session;
    deadline?: number;
    terminal?: boolean;
    finalRateLimitRetry?: "pending" | "attempted";
  };
  rateLimit?: { sessionId: string; until: number };
  verified?: { sessionId: string; digest: string };
  refreshPending: boolean;
};

function readAuth(store: ClientStore): Auth | null {
  try {
    const value: unknown = store.atoms.session.get();
    if (typeof value !== "object" || value === null) return null;
    const state = value as {
      data?: unknown;
      error?: unknown;
      isPending?: unknown;
      isRefetching?: unknown;
    };
    if (state.error != null || state.isPending !== false || state.isRefetching !== false)
      return null;
    if (state.data === null) return { kind: "anonymous" };
    if (typeof state.data !== "object" || state.data === null) return null;
    const data = state.data as { user?: { id?: unknown }; session?: unknown };
    if (typeof data.session !== "object" || data.session === null || Array.isArray(data.session))
      return null;
    const identity = resolveSessionIdentity(data.user?.id, data.session);
    const loginId =
      "id" in data.session && typeof data.session.id === "string" ? data.session.id : null;
    return identity ? { kind: "signedIn", identity, loginId } : null;
  } catch {
    return null;
  }
}

function authKey(auth: Auth | null): string | undefined {
  if (!auth) return undefined;
  if (auth.kind === "anonymous") return "anonymous";
  const { actorId, effectiveUserId, accountId } = auth.identity;
  return JSON.stringify([auth.loginId, actorId, effectiveUserId, accountId]);
}

function sameSession(left: Session | null | undefined, right: Session | null): boolean {
  return left?.id === right?.id && left?.startedAt === right?.startedAt;
}

function safely(work: () => unknown): void {
  try {
    void Promise.resolve(work()).catch(() => {});
  } catch {
    /* Observer/cleanup failures are contained. */
  }
}

function retryAfterMs(header: string | null): number | undefined {
  if (!header) return undefined;
  if (/^\d+$/.test(header)) return Number(header) * 1_000;
  const date = Date.parse(header);
  return Number.isFinite(date) ? Math.max(0, date - Date.now()) : undefined;
}

export function switchfrogClient(options: SwitchfrogClientOptions = {}) {
  return {
    id: "switchfrog",
    getActions(fetch: ClientFetch, store: ClientStore, _clientOptions: ClientOptions) {
      let attached: Attachment | undefined;

      const cancelHandOff = (a: Attachment) => {
        const job = a.handOff;
        a.handOff = undefined;
        job?.controller.abort();
        if (job?.timer !== undefined) clearTimeout(job.timer);
      };
      const detach = () => {
        const a = attached;
        attached = undefined;
        if (!a) return;
        ++a.revision;
        cancelHandOff(a);
        a.applied = undefined;
        a.verified = undefined;
        a.refreshPending = false;
        a.knownSignedIn = undefined;
        for (const unsubscribe of a.unsubscribe.splice(0)) safely(unsubscribe);
      };
      const owns = (a: Attachment): boolean => attached === a;
      const current = (a: Attachment, revision: number): boolean =>
        owns(a) && a.revision === revision;

      const handOff = (
        a: Attachment,
        session: Session | null,
        fromSessionEvent = false,
        recoveryUsed = false,
      ) => {
        if (!owns(a)) return;
        if (!session) {
          a.verified = undefined;
          // Keep the exact Session's retry limits if a transient gap resolves to it.
          // An awaited recovery has already finished its HTTP request. It owns the
          // next read until the SDK supplies a confirmed replacement or no token.
          if (!a.handOff?.recovering) {
            ++a.revision;
            cancelHandOff(a);
            a.waitingForSession = true;
          }
          return;
        }
        if (a.handOff?.recovering) return;
        if (!sameSession(a.retry?.session, session)) a.retry = undefined;
        if (a.rateLimit?.sessionId !== session.id) a.rateLimit = undefined;
        if (!a.applied || !sameSession(a.applied.session, session)) return;
        if (a.handOff && sameSession(a.handOff.session, session)) return;
        cancelHandOff(a);
        const retryState = (a.retry ??= { session });
        if (retryState.terminal) return;
        const applied = a.applied;
        const allowRefresh = fromSessionEvent || applied.allowRefresh;
        const revision = a.revision;
        const job: HandOff = {
          controller: new AbortController(),
          session,
          recovering: false,
        };
        a.handOff = job;
        const valid = () => {
          if (
            !current(a, revision) ||
            a.handOff !== job ||
            job.controller.signal.aborted ||
            (!job.recovering && !sameSession(a.client.session, job.session))
          )
            return false;
          // Read again at send boundaries: a store change can precede its notification.
          if (authKey(readAuth(store)) !== applied.key) {
            observeAuth(a);
            return false;
          }
          return true;
        };
        const rateLimitDelay = () => {
          const limit = a.rateLimit;
          return limit && limit.sessionId === job.session?.id
            ? Math.max(0, Math.ceil(limit.until - performance.now()))
            : 0;
        };
        const retryDeadline = () =>
          retryState.finalRateLimitRetry === "pending" ? undefined : retryState.deadline;
        const attempt = async (
          retry: number,
          replacementToken?: string,
          deadline?: number,
        ): Promise<void> => {
          const canSend = () => valid() && (deadline === undefined || performance.now() < deadline);
          try {
            if (!canSend()) return;
            const sessionId = job.session?.id;
            if (!sessionId) return;
            if (a.verified?.sessionId === sessionId && a.verified.digest === applied.digest) return;
            const remaining = rateLimitDelay();
            if (remaining > 0) {
              schedule(retry, remaining, deadline);
              return;
            }
            const token = replacementToken ?? (await a.client.getSessionToken());
            if (!canSend() || !token) return;
            if (retryState.finalRateLimitRetry === "pending")
              retryState.finalRateLimitRetry = "attempted";
            const response = await fetch("/switchfrog/identify", {
              method: "POST",
              body: { sessionToken: token, expectedIdentityDigest: applied.digest },
              signal: job.controller.signal,
              retry: 0,
              throw: false,
              // Better Fetch runs request-local hooks after customer hooks. Recheck after
              // those awaits and refresh the token at the actual network boundary as well.
              plugins: [
                {
                  id: "switchfrog-attachment",
                  name: "Switchfrog attachment",
                  hooks: {
                    async onRequest(request) {
                      if (!canSend()) job.controller.abort();
                      if (job.controller.signal.aborted)
                        throw new DOMException("Attachment changed", "AbortError");
                      const latest = await a.client.getSessionToken();
                      if (!canSend() || !latest) job.controller.abort();
                      if (job.controller.signal.aborted)
                        throw new DOMException("Attachment changed", "AbortError");
                      return {
                        ...request,
                        signal: job.controller.signal,
                        body: JSON.stringify({
                          sessionToken: latest,
                          expectedIdentityDigest: applied.digest,
                        }),
                      };
                    },
                    onError({ response }) {
                      if (response.status !== 429) return;
                      const delay = retryAfterMs(response.headers.get("Retry-After"));
                      if (delay === undefined) return;
                      const until = performance.now() + delay;
                      if (a.rateLimit?.sessionId !== sessionId || a.rateLimit.until < until)
                        a.rateLimit = { sessionId, until };
                    },
                  },
                },
              ],
            });
            if (!valid()) return;
            const { data, error } = response;
            if (
              !error &&
              typeof data === "object" &&
              data !== null &&
              "status" in data &&
              data.status === "missing"
            ) {
              retryState.terminal = true;
              if (
                recoveryUsed ||
                !("retryWithNewToken" in data) ||
                data.retryWithNewToken !== true
              ) {
                cancelHandOff(a);
                return;
              }

              recoveryUsed = true;
              job.recovering = true;
              let next: string | null = null;
              try {
                next = await a.client.getSessionToken({ forceRefresh: true });
              } catch {
                // Finish quietly when recovery cannot obtain a replacement.
              }
              if (!valid()) return;
              job.session = a.client.session;
              job.recovering = false;
              if (!job.session || !next) {
                cancelHandOff(a);
                return;
              }
              if (!sameSession(applied.session, job.session)) {
                observeAuth(a, true, recoveryUsed);
                return;
              }
              await attempt(0, next);
              return;
            }
            if (error && "code" in error && error.code === "SWITCHFROG_IDENTITY_CHECK_REJECTED") {
              retryState.terminal = true;
              return;
            }
            if (error?.status === 412) {
              if (!valid() || !allowRefresh || a.refreshPending) return;
              // Refresh once in this chain. If that fresh state is also rejected, stop;
              // a later independent auth/Session event may start another check/read.
              a.refreshPending = true;
              a.applied = undefined;
              safely(() => store.notify("$sessionSignal"));
              if (current(a, revision) && authKey(readAuth(store)) !== applied.key) observeAuth(a);
              return;
            }
            if (
              !error &&
              typeof data === "object" &&
              data !== null &&
              "sessionId" in data &&
              data.sessionId === sessionId &&
              "status" in data &&
              data.status === "verified"
            ) {
              a.verified = { sessionId: data.sessionId, digest: applied.digest };
              a.refreshPending = false;
              return;
            }
            if (error && (error.status === 408 || error.status === 429 || error.status >= 500))
              retryLater(retry, error.status === 429);
          } catch {
            if (valid()) retryLater(retry);
          }
        };
        const schedule = (retry: number, delay: number, deadline?: number) => {
          // Larger delays exceed the timer range and could fire immediately.
          if (!valid() || delay > 0x7fffffff) return;
          if (deadline !== undefined && performance.now() + delay >= deadline) return;
          job.timer = setTimeout(() => {
            job.timer = undefined;
            void attempt(retry, undefined, deadline);
          }, delay);
        };
        const retryLater = (retry: number, rateLimited = false) => {
          if (retryState.finalRateLimitRetry) {
            retryState.finalRateLimitRetry = "attempted";
            return;
          }
          const now = performance.now();
          const deadline = (retryState.deadline ??= now + 30_000);
          const remaining = rateLimitDelay();
          const delay = Math.max(Math.min(30_000, 500 * 2 ** retry), remaining);
          // Honor an advertised delay beyond the window for one final attempt.
          if (rateLimited && remaining > 0 && now + remaining >= deadline)
            retryState.finalRateLimitRetry = "pending";
          schedule(Math.min(retry + 1, 6), delay, retryDeadline());
        };
        void attempt(0, undefined, retryDeadline());
      };

      const observeAuth = (a: Attachment, fromSessionEvent = false, recoveryUsed = false) => {
        if (!owns(a)) return;
        const auth = readAuth(store);
        const key = authKey(auth);
        const allowRefresh = !a.refreshPending;
        if (auth) {
          a.refreshPending = false;
          if (a.resolvedAuthKey !== key) {
            a.verified = undefined;
            a.retry = undefined;
          }
          a.resolvedAuthKey = key;
        }
        const revision = ++a.revision;
        cancelHandOff(a);
        const previous = a.applied;
        a.applied = undefined;
        a.waitingForSession = false;
        if (auth?.kind === "signedIn") {
          a.knownSignedIn = true;
          a.anonymousApplied = undefined;
          a.cutOnSignOut = false;
        } else if (auth?.kind === "anonymous") {
          if (a.knownSignedIn) a.cutOnSignOut = options.resetSessionOnSignOut === true;
          a.knownSignedIn = false;
        }
        a.queue = a.queue
          .then(async () => {
            if (!current(a, revision) || !auth) return;
            const selected = a.client.session;
            if (!selected) {
              a.waitingForSession = true;
              return;
            }
            if (auth.kind === "anonymous") {
              if (!sameSession(a.anonymousApplied, selected)) {
                const cut = a.cutOnSignOut;
                a.cutOnSignOut = false;
                await (cut ? a.client.resetSession() : a.client.resetIdentity());
                if (!current(a, revision)) return;
                const session = a.client.session;
                if (!session) {
                  a.cutOnSignOut = cut;
                  a.waitingForSession = true;
                  return;
                }
                if (!cut && !sameSession(selected, session)) {
                  observeAuth(a, true);
                  return;
                }
                a.anonymousApplied = session;
              }
              return;
            }
            if (
              fromSessionEvent &&
              previous &&
              previous.key === key &&
              sameSession(previous.session, selected)
            ) {
              a.applied = { ...previous, allowRefresh };
              handOff(a, selected, true, recoveryUsed);
              return;
            }
            const { actorId, effectiveUserId, accountId } = auth.identity;
            const digest = await computeIdentityDigest(actorId, effectiveUserId, accountId);
            if (!current(a, revision)) return;
            if (!a.client.session) {
              a.waitingForSession = true;
              return;
            }
            await a.client.setIdentity({ userId: actorId, accountId });
            if (!current(a, revision)) return;
            const session = a.client.session;
            if (!session) {
              a.waitingForSession = true;
              return;
            }
            a.applied = { digest, key: key!, session, allowRefresh };
            handOff(a, session, fromSessionEvent, recoveryUsed);
          })
          .catch(() => {});
      };

      const attach = (client: SwitchfrogBrowser): (() => void) => {
        if (
          !client ||
          typeof client.version !== "string" ||
          !/^2\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(client.version) ||
          !["setIdentity", "resetIdentity", "resetSession", "getSessionToken", "on"].every(
            (method) =>
              typeof (client as unknown as Record<string, unknown>)[method] === "function",
          ) ||
          !("session" in client)
        )
          return () => {};
        detach();
        const a: Attachment = {
          client,
          revision: 0,
          queue: Promise.resolve(),
          waitingForSession: false,
          cutOnSignOut: false,
          refreshPending: false,
          unsubscribe: [],
        };
        attached = a;
        const dispose = () => {
          if (owns(a)) detach();
        };
        // Register cleanup even if a synchronous notification caused detachment.
        const subscribe = (register: () => () => void) => {
          const unsubscribe = register();
          if (owns(a)) a.unsubscribe.push(unsubscribe);
          else safely(unsubscribe);
        };
        try {
          subscribe(() =>
            client.on("session", (session) => {
              if (
                session &&
                !a.handOff?.recovering &&
                (a.waitingForSession ||
                  (a.applied && !sameSession(a.applied.session, session)) ||
                  (a.anonymousApplied && !sameSession(a.anonymousApplied, session)))
              ) {
                observeAuth(a, true);
                return;
              }
              handOff(a, session, true);
            }),
          );
          if (!owns(a)) return dispose;
          subscribe(() => store.atoms.session.subscribe(() => observeAuth(a)));
          // Stores need not emit synchronously when subscribed.
          if (owns(a) && a.revision === 0) observeAuth(a);
        } catch {
          dispose();
        }
        return dispose;
      };
      return { switchfrog: { attach } };
    },
  } satisfies BetterAuthClientPlugin;
}
