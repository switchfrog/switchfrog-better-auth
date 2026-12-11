import { DatabaseSync } from "node:sqlite";

import { convertSetCookieToCookie } from "better-auth/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createExampleAuth } from "../example/auth";
import { computeIdentityDigest } from "../src/identity-digest";

vi.mock("@switchfrog/better-auth", async () => import("../src/index"));

const origin = "http://localhost:3000";
const upstreamEndpoint = "https://api.switchfrog.dev";
const sessionId = "s_01h455vb4pex5vsknk084sn02q";
const upstreamFetch = vi.fn<typeof fetch>();
const databases: DatabaseSync[] = [];

beforeEach(() => {
  upstreamFetch.mockReset();
  upstreamFetch.mockImplementation(async (url) => {
    if (String(url) !== `${upstreamEndpoint}/v2/identify`) {
      throw new Error("Unexpected upstream request in the example auth fixture");
    }
    return Response.json({ sessionId, status: "verified" });
  });
  vi.stubGlobal("fetch", upstreamFetch);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  for (const database of databases.splice(0)) database.close();
});

async function setupExample() {
  const database = new DatabaseSync(":memory:");
  databases.push(database);
  const fixtureOptions = {
    baseURL: origin,
    betterAuthSecret: "example-auth-test-secret-with-at-least-32-characters",
    database,
    secretKey: "sf_sk_test",
    apiUrl: upstreamEndpoint,
  };
  const auth = await createExampleAuth(fixtureOptions);
  const signUp = await auth.handler(
    new Request(`${origin}/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json", origin },
      body: JSON.stringify({
        name: "Example Auth Test",
        email: "example-auth@example.test",
        password: "synthetic-test-password",
      }),
    }),
  );
  expect(signUp.status).toBe(200);
  const { user } = (await signUp.json()) as { user: { id: string } };
  const headers = convertSetCookieToCookie(signUp.headers);
  expect(headers.get("cookie")).toContain("session_token=");
  headers.set("content-type", "application/json");
  headers.set("origin", origin);
  const sessionToken = `header.${btoa(JSON.stringify({ sdkMajor: 2 }))}.signature`;
  const body = {
    sessionToken,
    expectedIdentityDigest: await computeIdentityDigest(user.id, user.id, null),
  };
  const post = () =>
    auth.handler(
      new Request(`${origin}/api/auth/switchfrog/identify`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      }),
    );
  return { post, user, sessionToken };
}

describe("createExampleAuth identity checks", () => {
  it("forwards an authenticated SDK v2 identity check", async () => {
    const fixture = await setupExample();

    const verified = await fixture.post();
    expect(verified.status).toBe(200);
    expect(await verified.json()).toEqual({ sessionId, status: "verified" });
    expect(upstreamFetch).toHaveBeenCalledOnce();
    const [url, init] = upstreamFetch.mock.calls[0]!;
    expect(String(url)).toBe(`${upstreamEndpoint}/v2/identify`);
    expect(new Headers(init?.headers).get("Switchfrog-Session-Token")).toBe(fixture.sessionToken);
    expect(JSON.parse(String(init?.body))).toEqual({
      userId: fixture.user.id,
    });
  });
});
