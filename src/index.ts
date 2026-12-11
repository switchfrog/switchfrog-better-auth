import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, sensitiveSessionMiddleware } from "better-auth/api";
import { z } from "zod";

import { createIdentityVerifier } from "./identify-transport";
import { computeIdentityDigest, resolveSessionIdentity } from "./identity-digest";

const identifyBody = z
  .object({
    sessionToken: z.string().trim().min(1).max(8192),
    expectedIdentityDigest: z.string().regex(/^[0-9a-f]{64}$/),
  })
  .strict();

export function switchfrog(
  options: Readonly<{
    secretKey: string;
    apiUrl?: string;
  }>,
) {
  const verifyIdentity = createIdentityVerifier(options);

  return {
    id: "switchfrog",
    endpoints: {
      identifySession: createAuthEndpoint(
        "/switchfrog/identify",
        {
          method: "POST",
          body: identifyBody,
          requireHeaders: true,
          use: [sensitiveSessionMiddleware],
        },
        async (ctx) => {
          const { session, user } = ctx.context.session;
          const identity = resolveSessionIdentity(user.id, session);
          if (!identity) {
            throw new APIError("FORBIDDEN", {
              message: "Better Auth identity could not be confirmed",
            });
          }
          const { actorId, effectiveUserId, accountId } = identity;

          if (accountId !== null) {
            let member: unknown = null;
            try {
              member = await ctx.context.adapter.findOne({
                model: "member",
                where: [
                  { field: "userId", value: effectiveUserId },
                  { field: "organizationId", value: accountId },
                ],
              });
            } catch {
              // Membership that cannot be freshly confirmed is not authority.
            }
            if (!member) {
              throw new APIError("FORBIDDEN", {
                message: "Active organization membership could not be confirmed",
              });
            }
          }

          const identityDigest = await computeIdentityDigest(actorId, effectiveUserId, accountId);
          if (identityDigest !== ctx.body.expectedIdentityDigest) {
            throw APIError.from("PRECONDITION_FAILED", {
              code: "SWITCHFROG_IDENTITY_CHANGED",
              message: "Better Auth identity changed",
            });
          }

          const result = await verifyIdentity(ctx.body.sessionToken, actorId, accountId);
          if (result.status === "verified" || result.status === "mismatch") {
            return { status: result.status, sessionId: result.sessionId };
          }
          if (result.status === "missing") return result;
          if (result.status === "rate_limited") {
            throw new APIError(
              "TOO_MANY_REQUESTS",
              {
                code: "SWITCHFROG_IDENTITY_RATE_LIMITED",
                message: "Too many Switchfrog identity checks",
              },
              result.retryAfterSeconds === undefined
                ? undefined
                : { "Retry-After": String(result.retryAfterSeconds) },
            );
          }
          if (result.status === "rejected") {
            ctx.context.logger.warn("Switchfrog identity check rejected", { reason: result.reason });
            throw APIError.from("BAD_GATEWAY", {
              code: "SWITCHFROG_IDENTITY_CHECK_REJECTED",
              message: "Switchfrog identity association failed",
            });
          }
          throw new APIError("BAD_GATEWAY", {
            message: "Switchfrog identity association failed",
          });
        },
      ),
    },
  } satisfies BetterAuthPlugin;
}
