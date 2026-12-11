export type SessionIdentity = Readonly<{
  actorId: string;
  effectiveUserId: string;
  accountId: string | null;
}>;

export function resolveSessionIdentity(
  effectiveUserId: unknown,
  session: unknown,
): SessionIdentity | null {
  if (typeof effectiveUserId !== "string" || effectiveUserId.trim().length === 0) return null;
  const metadata =
    typeof session === "object" && session !== null
      ? (session as { impersonatedBy?: unknown; activeOrganizationId?: unknown })
      : {};
  const actorId = metadata.impersonatedBy ?? effectiveUserId;
  if (typeof actorId !== "string" || actorId.trim().length === 0) return null;
  const accountId =
    typeof metadata.activeOrganizationId === "string" &&
    metadata.activeOrganizationId.trim().length > 0
      ? metadata.activeOrganizationId
      : null;
  return { actorId, effectiveUserId, accountId };
}

async function computeDigest(tuple: readonly (string | null)[]): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify(tuple));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function computeIdentityDigest(
  actorId: string,
  effectiveUserId: string,
  accountId: string | null,
): Promise<string> {
  return computeDigest([actorId, effectiveUserId, accountId]);
}
