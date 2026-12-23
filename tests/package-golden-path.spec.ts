import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  chromium,
  expect,
  request as playwrightRequest,
  type APIRequestContext,
  type Browser,
  type BrowserContext,
  type Page,
  type Request as PlaywrightRequest,
  type Response as PlaywrightResponse,
} from "@playwright/test";

type VerifierConfiguration = Readonly<{
  inputTarball?: string;
  mode: VerificationMode;
  node22Binary?: string;
  outputTarball?: string;
  version: string;
}>;

type VerificationMode =
  | Readonly<{
      kind: "hermetic";
      localRuntime?: Readonly<{ sdkPath: string; apiOrigin: string }>;
    }>
  | Readonly<{
      kind: "production";
      origin: string;
      publishableKey: string;
      secretKey: string;
    }>
  | Readonly<{
      kind: "staging";
      origin: string;
      publishableKey: string;
      secretKey: string;
    }>;

type PackageManifest = Readonly<{
  dependencies: Readonly<Record<string, string>>;
  devDependencies: Readonly<Record<string, string>>;
  engines: Readonly<Record<string, string>>;
  packageManager: string;
  peerDependencies: Readonly<Record<string, string>>;
  version: string;
  volta: Readonly<{ node: string }>;
}>;

type NpmPackResult = Readonly<{
  filename: string;
  files: readonly Readonly<{ path: string }>[];
}>;

type VerifiedConsumer = Readonly<{
  consumerRoot: string;
  tarballBytes: Buffer;
}>;

type IdentityCall = Readonly<{
  path: string;
  accountId?: string;
  accepted: boolean;
  authorizationMatches: boolean;
  contentTypeMatches: boolean;
  sessionFingerprint: string;
  status: number;
  userId: string;
}>;

type PendingGate = Readonly<{
  promise: Promise<void>;
  release(): void;
}>;

type LifecycleResources = {
  apiRequestContext?: APIRequestContext;
  browser?: Browser;
  context?: BrowserContext;
  example?: Readonly<{ close(): Promise<void>; origin: string }>;
  pendingGate?: PendingGate;
  stopBridge?: () => Promise<void>;
};

const packageRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const packageManifest = JSON.parse(
  readFileSync(join(packageRoot, "package.json"), "utf8"),
) as PackageManifest;
const expectedPackedFiles = [
  "CHANGELOG.md",
  "LICENSE",
  "README.md",
  "dist/client.d.ts",
  "dist/client.js",
  "dist/identify-transport.js",
  "dist/identity-digest.d.ts",
  "dist/identity-digest.js",
  "dist/index.d.ts",
  "dist/index.js",
  "package.json",
] as const;
const expectedPackedArchiveMembers = expectedPackedFiles.map((path) => `package/${path}`).sort();
const exampleFiles = [
  "auth.ts",
  "client.ts",
  "index.html",
  "server.ts",
  "tsconfig.json",
  "tsdown.config.mjs",
] as const;
const packageBuildSourceFiles = [
  "CHANGELOG.md",
  "LICENSE",
  "README.md",
  "package.json",
  "pnpm-lock.yaml",
  "pnpm-workspace.yaml",
  "tsconfig.json",
  "tsdown.config.ts",
  "src/client.ts",
  "src/identity-digest.ts",
  "src/identify-transport.ts",
  "src/index.ts",
] as const;
const verifierConfiguration = readConfiguration(process.env);

test("ordinary lifecycle events select hermetic mode without reading canary values", () => {
  const canaryNames = new Set([
    "SWITCHFROG_BETTER_AUTH_CANARY",
    "SWITCHFROG_CANARY_ORIGIN",
    "SWITCHFROG_PUBLISHABLE_KEY",
    "SWITCHFROG_SITE_SECRET_KEY",
  ]);

  for (const lifecycleEvent of [undefined, "verify", "verify:package", "test"]) {
    const environment = new Proxy<NodeJS.ProcessEnv>(
      { npm_lifecycle_event: lifecycleEvent },
      {
        get(target, property, receiver) {
          if (typeof property === "string" && canaryNames.has(property)) {
            throw new Error("ordinary verification read a canary value");
          }
          return Reflect.get(target, property, receiver) as string | undefined;
        },
      },
    );

    assert.deepEqual(readConfiguration(environment).mode, { kind: "hermetic" });
  }
});

test("staging canary fixes the API origin", () => {
  const environment = {
    npm_lifecycle_event: "smoke:canary",
    SWITCHFROG_BETTER_AUTH_CANARY: "staging",
    SWITCHFROG_CANARY_ORIGIN: "https://canary.example",
    SWITCHFROG_PUBLISHABLE_KEY: "sf_pk_fakeP2",
    SWITCHFROG_SITE_SECRET_KEY: "sf_sk_fakeS2",
  };
  const mode = readConfiguration(environment).mode;
  assert.equal(mode.kind, "staging");
  assert.equal(apiEndpoint(mode), "https://api.switchfrog.dev");
  for (const origin of [
    "https://api.switchfrog.com",
    "https://app.switchfrog.com",
    "https://switchfrog.com",
  ]) {
    assert.throws(
      () => readConfiguration({ ...environment, SWITCHFROG_CANARY_ORIGIN: origin }),
      /forbidden/,
    );
  }
});

test("staging server fetch refuses production before reaching the network", async () => {
  let originalFetchReached = false;
  const fetcher = createServerFetch(
    {
      kind: "staging",
      origin: "https://canary.example",
      publishableKey: "sf_pk_stage",
      secretKey: "sf_sk_stage",
    },
    (async () => {
      originalFetchReached = true;
      return Response.json({ status: "accepted" });
    }) as typeof fetch,
    [],
  );
  await assert.rejects(
    fetcher("https://api.switchfrog.com/v2/identify"),
    /production request is forbidden/,
  );
  assert.equal(originalFetchReached, false);
  await fetcher("https://api.switchfrog.dev/v2/identify", {
    body: JSON.stringify({ userId: "stage-user" }),
    headers: {
      authorization: "Bearer sf_sk_stage",
      "content-type": "application/json",
      "Switchfrog-Session-Token": "stage",
    },
  });
  assert.equal(originalFetchReached, true);
});

test("local SDK conformance requires paired file and loopback targets", () => {
  const environment = {
    SWITCHFROG_BETTER_AUTH_TEST_SDK_PATH: fileURLToPath(import.meta.url),
    SWITCHFROG_BETTER_AUTH_TEST_API_ORIGIN: "http://127.0.0.1:4321",
  };
  assert.deepEqual(readVerificationMode(environment), {
    kind: "hermetic",
    localRuntime: {
      sdkPath: environment.SWITCHFROG_BETTER_AUTH_TEST_SDK_PATH,
      apiOrigin: environment.SWITCHFROG_BETTER_AUTH_TEST_API_ORIGIN,
    },
  });
  for (const apiOrigin of [
    undefined,
    "https://127.0.0.1:4321",
    "http://example.com",
    "http://localhost:4321",
    "http://user:secret@127.0.0.1:4321",
    "http://127.0.0.1:4321/path",
    "http://127.0.0.1:4321?query=1",
  ]) {
    assert.throws(() =>
      readVerificationMode({ ...environment, SWITCHFROG_BETTER_AUTH_TEST_API_ORIGIN: apiOrigin }),
    );
  }
  for (const sdkPath of [undefined, "relative.js", packageRoot]) {
    assert.throws(() =>
      readVerificationMode({ ...environment, SWITCHFROG_BETTER_AUTH_TEST_SDK_PATH: sdkPath }),
    );
  }
});

test("production canary mode requires exact opaque configuration", () => {
  const validEnvironment = {
    npm_lifecycle_event: "smoke:canary",
    SWITCHFROG_BETTER_AUTH_TEST_SDK_PATH: "ignored",
    SWITCHFROG_BETTER_AUTH_TEST_API_ORIGIN: "https://ignored.invalid",
    SWITCHFROG_BETTER_AUTH_CANARY: "production",
    SWITCHFROG_CANARY_ORIGIN: "https://canary.example",
    SWITCHFROG_PUBLISHABLE_KEY: "sf_pk_fakeP1",
    SWITCHFROG_SITE_SECRET_KEY: "sf_sk_fakeS1",
  } satisfies NodeJS.ProcessEnv;
  assert.deepEqual(readConfiguration(validEnvironment).mode, {
    kind: "production",
    origin: "https://canary.example",
    publishableKey: "sf_pk_fakeP1",
    secretKey: "sf_sk_fakeS1",
  });

  const invalidValues = [
    ["SWITCHFROG_BETTER_AUTH_CANARY", ""],
    ["SWITCHFROG_BETTER_AUTH_CANARY", "production "],
    ["SWITCHFROG_BETTER_AUTH_CANARY", "Production"],
    ["SWITCHFROG_CANARY_ORIGIN", " https://canary.example"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://one.example\nhttps://two.example"],
    ["SWITCHFROG_CANARY_ORIGIN", "http://canary.example"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://user:password@canary.example"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://canary.example/path"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://canary.example?query=true"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://canary.example#fragment"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://api.switchfrog.com"],
    ["SWITCHFROG_CANARY_ORIGIN", "https://api.switchfrog.com."],
    ["SWITCHFROG_CANARY_ORIGIN", "https://api.switchfrog.com..."],
    ["SWITCHFROG_PUBLISHABLE_KEY", ""],
    ["SWITCHFROG_PUBLISHABLE_KEY", " sf_pk_fakeP1"],
    ["SWITCHFROG_PUBLISHABLE_KEY", "sf_pk_fakeP1\nextra"],
    ["SWITCHFROG_PUBLISHABLE_KEY", "sf_pk_replace_me"],
    ["SWITCHFROG_PUBLISHABLE_KEY", "sf_pk_..."],
    ["SWITCHFROG_PUBLISHABLE_KEY", "sf_sk_fakeP1"],
    ["SWITCHFROG_SITE_SECRET_KEY", ""],
    ["SWITCHFROG_SITE_SECRET_KEY", " sf_sk_fakeS1"],
    ["SWITCHFROG_SITE_SECRET_KEY", "sf_sk_fakeS1\nextra"],
    ["SWITCHFROG_SITE_SECRET_KEY", "sf_sk_replace_me"],
    ["SWITCHFROG_SITE_SECRET_KEY", "sf_sk_..."],
    ["SWITCHFROG_SITE_SECRET_KEY", "sf_pk_fakeS1"],
  ] as const;

  for (const [name, suppliedValue] of invalidValues) {
    const invalidEnvironment = { ...validEnvironment, [name]: suppliedValue };
    assert.throws(
      () => readConfiguration(invalidEnvironment),
      (error) => {
        assert.ok(error instanceof Error);
        for (const value of Object.values(invalidEnvironment)) {
          if (value && value !== "smoke:canary") {
            assert.equal(error.message.includes(value), false);
          }
        }
        return true;
      },
      name,
    );
  }
});

test("server fetch never falls through for unexpected Switchfrog URLs", async () => {
  const modes: readonly VerificationMode[] = [
    { kind: "hermetic" },
    {
      kind: "production",
      origin: "https://canary.example",
      publishableKey: "sf_pk_fakeP1",
      secretKey: "sf_sk_fakeS1",
    },
  ];

  for (const mode of modes) {
    let originalFetchReached = false;
    const fetcher = createServerFetch(
      mode,
      (async () => {
        originalFetchReached = true;
        return new Response();
      }) as typeof fetch,
      [],
    );

    await assert.rejects(
      fetcher("https://api.switchfrog.com/v1/unexpected"),
      /unexpected Switchfrog server request/,
    );
    assert.equal(originalFetchReached, false);
  }
});

test(
  "HTTPS bridge preserves cookies, aborts unknown paths, and delays stale identify",
  { timeout: 30_000 },
  async (context) => {
    let sessionCookieReachedLoopback = false;
    let organizationCookieReachedLoopback = false;
    let identifyReachedLoopback = false;
    let unknownReachedLoopback = false;
    let delayIdentifyResponse = false;
    let delayedIdentifyReachedLoopback = 0;
    let server: ReturnType<typeof createServer> | undefined;
    let browser: Browser | undefined;
    let browserContext: BrowserContext | undefined;
    let requestContext: APIRequestContext | undefined;
    let stopBridge: (() => Promise<void>) | undefined;
    const gate = createPendingGate();
    const lateResponse = createPendingGate();
    const cleanupErrors: unknown[] = [];
    context.after(async () => {
      await cleanup(cleanupErrors, () => gate.release());
      await cleanup(cleanupErrors, () => lateResponse.release());
      await cleanup(cleanupErrors, () => stopBridge?.());
      await cleanup(cleanupErrors, () => browserContext?.unrouteAll({ behavior: "wait" }));
      await cleanup(cleanupErrors, () => requestContext?.dispose());
      await cleanup(cleanupErrors, () => browserContext?.close());
      await cleanup(cleanupErrors, () => browser?.close());
      await cleanup(cleanupErrors, () => {
        const activeServer = server;
        return activeServer?.listening ? activeServer[Symbol.asyncDispose]() : undefined;
      });
      finishVerification({ kind: "hermetic" }, undefined, cleanupErrors);
    });

    server = createServer((request, response) => {
      request.resume();
      if (request.method === "GET" && request.url === "/") {
        response.writeHead(200, { "content-type": "text/html" }).end("bridge");
        return;
      }
      if (request.method === "POST" && request.url === "/api/auth/sign-up/email") {
        response
          .writeHead(200, {
            "content-type": "application/json",
            "set-cookie":
              "better-auth.session_token=bridge-session; Path=/; HttpOnly; Secure; SameSite=Lax",
          })
          .end("{}");
        return;
      }
      if (request.method === "GET" && request.url === "/api/auth/get-session") {
        sessionCookieReachedLoopback =
          request.headers.cookie?.includes("better-auth.session_token=bridge-session") === true;
        response.writeHead(200, { "content-type": "application/json" }).end("{}");
        return;
      }
      if (request.method === "GET" && request.url === "/api/auth/organization/list") {
        organizationCookieReachedLoopback =
          request.headers.cookie?.includes("better-auth.session_token=bridge-session") === true;
        response.writeHead(200, { "content-type": "application/json" }).end("[]");
        return;
      }
      if (request.method === "POST" && request.url === "/api/auth/switchfrog/identify") {
        identifyReachedLoopback = true;
        if (delayIdentifyResponse) {
          delayedIdentifyReachedLoopback++;
          void lateResponse.promise.then(() => response.writeHead(412).end());
          return;
        }
        response.writeHead(412).end();
        return;
      }
      unknownReachedLoopback = true;
      response.writeHead(404).end();
    });
    const bridgeServer = server;
    await new Promise<void>((resolveListen, rejectListen) => {
      bridgeServer.once("error", rejectListen);
      bridgeServer.listen(0, "127.0.0.1", resolveListen);
    });
    const address = bridgeServer.address();
    assert.ok(typeof address === "object" && address !== null);
    const loopbackOrigin = `http://127.0.0.1:${address.port}`;
    browser = await chromium.launch();
    const activeBrowser = browser;
    browserContext = await activeBrowser.newContext({ serviceWorkers: "block" });
    const activeBrowserContext = browserContext;
    requestContext = await playwrightRequest.newContext();
    const activeRequestContext = requestContext;
    const gatedStatuses: number[] = [];
    let identifyWasGated = false;

    stopBridge = await installCanaryBridge(
      activeBrowserContext,
      activeRequestContext,
      "https://canary.example",
      loopbackOrigin,
      (request) => {
        if (new URL(request.url()).pathname === "/api/auth/switchfrog/identify") {
          identifyWasGated = true;
          return true;
        }
        return false;
      },
      gate,
      gatedStatuses,
    );
    const page = await activeBrowserContext.newPage();
    await page.goto("https://canary.example");
    assert.equal(
      await page.evaluate(
        async () =>
          (
            await fetch("/api/auth/sign-up/email", {
              body: "{}",
              headers: { "content-type": "application/json" },
              method: "POST",
            })
          ).ok,
      ),
      true,
    );
    assert.equal(
      (await activeBrowserContext.cookies("https://canary.example")).some(
        (cookie) => cookie.name === "better-auth.session_token",
      ),
      true,
      "bridge response did not set the browser cookie",
    );
    await page.evaluate(() => fetch("/api/auth/get-session"));
    assert.equal(sessionCookieReachedLoopback, true);
    const errors: string[] = [];
    observePage(page, errors);
    assert.deepEqual(
      await page.evaluate(async () => {
        const response = await fetch("/api/auth/organization/list");
        return response.json();
      }),
      [],
    );
    assert.equal(organizationCookieReachedLoopback, true);
    assert.deepEqual(errors, [], "allowed bridge requests must not produce browser errors");
    assert.equal(
      await page.evaluate(() =>
        fetch("/api/auth/organization/list", { method: "POST" }).then(
          () => false,
          () => true,
        ),
      ),
      true,
    );
    assert.equal(
      await page.evaluate(() =>
        fetch("/unknown").then(
          () => false,
          () => true,
        ),
      ),
      true,
    );
    assert.equal(unknownReachedLoopback, false);

    const identify = page.evaluate(() =>
      fetch("/api/auth/switchfrog/identify", {
        body: "{}",
        headers: { "content-type": "application/json" },
        method: "POST",
      }).then((response) => response.status),
    );
    await waitForCondition(() => identifyWasGated, "bridge identify gate");
    assert.equal(identifyReachedLoopback, false);
    gate.release();
    assert.equal(await identify, 412);
    assert.equal(identifyReachedLoopback, true);
    assert.deepEqual(gatedStatuses, [412]);

    delayIdentifyResponse = true;
    const canceledIdentify = page.evaluate(async () => {
      const controller = new AbortController();
      (window as Window & { abortBridgeIdentify?: () => void }).abortBridgeIdentify = () =>
        controller.abort();
      try {
        await fetch("/api/auth/switchfrog/identify", {
          method: "POST",
          body: "{}",
          signal: controller.signal,
        });
        return "not-aborted";
      } catch (error) {
        return error instanceof Error ? error.name : "unknown";
      }
    });
    await waitForCondition(
      () => delayedIdentifyReachedLoopback === 1,
      "aborted bridge identify reached local server",
    );
    const failedRequest = page.waitForEvent("requestfailed", {
      predicate: (request) => new URL(request.url()).pathname === "/api/auth/switchfrog/identify",
    });
    await page.evaluate(() =>
      (window as Window & { abortBridgeIdentify?: () => void }).abortBridgeIdentify?.(),
    );
    await failedRequest;
    assert.equal(await canceledIdentify, "AbortError");
    const pendingIdentify = page.evaluate(() =>
      fetch("/api/auth/switchfrog/identify", { method: "POST", body: "{}" }).then(
        (response) => response.status,
      ),
    );
    await waitForCondition(
      () => delayedIdentifyReachedLoopback === 2,
      "pending bridge identify reached local server",
    );
    let drained = false;
    const draining = stopBridge().then(() => {
      drained = true;
    });
    await Promise.resolve();
    assert.equal(drained, false, "bridge shutdown must wait for its real server response");
    assert.equal(
      await page.evaluate(() =>
        fetch("/api/auth/get-session").then(
          () => false,
          () => true,
        ),
      ),
      true,
      "a stopping bridge must refuse new upstream work",
    );
    lateResponse.release();
    assert.equal(await pendingIdentify, 412, "shutdown must deliver a real pending response");
    await draining;
    assert.equal(drained, true);
    assert.deepEqual(gatedStatuses, [412, 412, 412]);
    await activeBrowserContext.unrouteAll({ behavior: "wait" });
  },
);

test("rejects a relative input tarball path", () => {
  assert.throws(
    () =>
      readConfiguration({
        SWITCHFROG_BETTER_AUTH_INPUT_TARBALL: "package.tgz",
      }),
    /INPUT_TARBALL must be absolute/,
  );
});

test("rejects a relative output tarball path", () => {
  assert.throws(
    () =>
      readConfiguration({
        SWITCHFROG_BETTER_AUTH_OUTPUT_TARBALL: "package.tgz",
      }),
    /OUTPUT_TARBALL must be absolute/,
  );
});

test("rejects a relative Node 22 runtime path", () => {
  assert.throws(
    () => readConfiguration({ SWITCHFROG_BETTER_AUTH_NODE22: "node" }),
    /NODE22 must be absolute/,
  );
});

test("requires the explicit consumer runtime floor for hermetic CI verification", () => {
  for (const CI of ["true", "1"]) {
    assert.throws(
      () => readConfiguration({ CI }),
      /CI hermetic verification requires SWITCHFROG_BETTER_AUTH_NODE22/,
    );
    const node22Binary = join(tmpdir(), "consumer-node22");
    assert.equal(
      readConfiguration({ CI, SWITCHFROG_BETTER_AUTH_NODE22: node22Binary }).node22Binary,
      node22Binary,
    );
  }
  for (const CI of [undefined, "", "false"]) {
    assert.equal(readConfiguration({ CI }).node22Binary, undefined);
  }
});

test("does not require or read the consumer runtime floor for staging canaries in CI", () => {
  const environment = {
    CI: "true",
    npm_lifecycle_event: "smoke:canary",
    SWITCHFROG_BETTER_AUTH_CANARY: "staging",
    SWITCHFROG_CANARY_ORIGIN: "https://canary.example",
    SWITCHFROG_PUBLISHABLE_KEY: "sf_pk_fakeP2",
    SWITCHFROG_SITE_SECRET_KEY: "sf_sk_fakeS2",
    get SWITCHFROG_BETTER_AUTH_NODE22(): string {
      throw new Error("staging canary read the consumer runtime floor");
    },
  };
  const configuration = readConfiguration(environment);
  assert.equal(configuration.mode.kind, "staging");
  assert.equal(configuration.node22Binary, undefined);
});

test("rejects the wrong runtime before preparing a packed consumer", async (context) => {
  await assert.rejects(
    verifyPackedPackage(context, {
      inputTarball: join(tmpdir(), `missing-runtime-floor-${randomBytes(12).toString("hex")}.tgz`),
      mode: { kind: "hermetic" },
      node22Binary: process.execPath,
      version: packageManifest.devDependencies["better-auth"]!,
    }),
    /runtime floor requires Node 22\.14\.0/,
  );
});

test("rejects one path as both input and output", () => {
  const tarball = join(tmpdir(), "switchfrog-better-auth-input.tgz");

  assert.throws(
    () =>
      readConfiguration({
        SWITCHFROG_BETTER_AUTH_INPUT_TARBALL: tarball,
        SWITCHFROG_BETTER_AUTH_OUTPUT_TARBALL: tarball,
      }),
    /input and output tarballs must differ/,
  );
});

test("rejects cleanup outside an owned verifier root", () => {
  assert.throws(
    () => assertOwnedTempRoot(tmpdir()),
    /refusing to remove an unowned temporary path/,
  );
});

test("cleanup records each failure without skipping later steps", async () => {
  const calls: string[] = [];
  const errors: unknown[] = [];

  await cleanup(errors, async () => {
    calls.push("first");
    throw new Error("first cleanup failed");
  });
  await cleanup(errors, async () => {
    calls.push("second");
    throw new Error("second cleanup failed");
  });
  await cleanup(errors, () => {
    calls.push("third");
  });

  assert.deepEqual(calls, ["first", "second", "third"]);
  assert.deepEqual(
    errors.map((error) => (error as Error).message),
    ["first cleanup failed", "second cleanup failed"],
  );
});

test("a cleanup failure never masks the primary verifier failure", () => {
  const primaryFailure = new Error("primary failure");

  assert.throws(
    () => finishVerification({ kind: "hermetic" }, primaryFailure, [new Error("cleanup failure")]),
    (error) => error === primaryFailure,
  );
});

test("cleanup-only failures are reported together", () => {
  const cleanupErrors = [new Error("first"), new Error("second")];

  assert.throws(
    () => finishVerification({ kind: "hermetic" }, undefined, cleanupErrors),
    (error) =>
      error instanceof AggregateError &&
      error.message === "package verifier cleanup failed" &&
      error.errors[0] === cleanupErrors[0] &&
      error.errors[1] === cleanupErrors[1],
  );
});

test("production verifier failures are opaque", async (context) => {
  const mode: VerificationMode = {
    kind: "production",
    origin: "https://private-canary.example",
    publishableKey: "sf_pk_private",
    secretKey: "sf_sk_private",
  };
  const privateTarball = join(tmpdir(), "private-canary-package.tgz");

  await assert.rejects(
    verifyPackedPackage(context, {
      inputTarball: privateTarball,
      mode,
      version: packageManifest.devDependencies["better-auth"]!,
    }),
    (error) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message, "production canary failed");
      assert.equal(error.cause, undefined);
      assert.equal(String(error).includes(mode.origin), false);
      assert.equal(String(error).includes(privateTarball), false);
      return true;
    },
  );

  assert.throws(
    () => finishVerification(mode, undefined, [new Error("private cleanup")]),
    (error) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message, "production canary failed");
      assert.equal(error.cause, undefined);
      return true;
    },
  );
});

test("production output failures are opaque", () => {
  const mode: VerificationMode = {
    kind: "production",
    origin: "https://private-canary.example",
    publishableKey: "sf_pk_private",
    secretKey: "sf_sk_private",
  };

  assert.throws(
    () =>
      finishVerification(mode, undefined, [], {
        bytes: Buffer.from("private archive"),
        path: packageRoot,
      }),
    (error) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message, "production canary failed");
      assert.equal(error.cause, undefined);
      assert.equal(String(error).includes(packageRoot), false);
      assert.equal(String(error).includes("EEXIST"), false);
      return true;
    },
  );
});

test("browser observer consumes only one tracked stale 412 from the expected URL", () => {
  for (const opaque of [false, true]) {
    const listeners = new Map<string, (event: unknown) => void>();
    const page = {
      on(event: string, listener: (value: unknown) => void) {
        listeners.set(event, listener);
        return this;
      },
    } as unknown as Page;
    const errors: string[] = [];
    const gatedStatuses: number[] = [];
    const origin = opaque ? "https://private-canary.example" : "http://127.0.0.1:3000";
    const expectedStaleUrl = `${origin}/api/auth/switchfrog/identify`;
    const staleText =
      "Failed to load resource: the server responded with a status of 412 (Precondition Failed)";
    const resourceError = (url: string, text = staleText) => ({
      location: () => ({ url }),
      text: () => text,
      type: () => "error",
    });

    observePage(page, errors, opaque, gatedStatuses, expectedStaleUrl);
    listeners.get("console")!(resourceError(expectedStaleUrl)); // Not yet tracked by the gate.
    gatedStatuses.push(412);
    listeners.get("console")!(resourceError(`${origin}/unrelated`));
    listeners.get("console")!(resourceError(expectedStaleUrl, "unexpected console error"));
    listeners.get("console")!(resourceError(expectedStaleUrl)); // The one expected rejection.
    listeners.get("console")!(resourceError(expectedStaleUrl)); // A duplicate remains a failure.
    listeners.get("pageerror")!(new Error("unexpected page error"));
    assert.deepEqual(
      errors,
      opaque
        ? [
            "browser console error",
            "browser console error",
            "browser console error",
            "browser console error",
            "browser page error",
          ]
        : [
            `${staleText} (${expectedStaleUrl})`,
            `${staleText} (${origin}/unrelated)`,
            `unexpected console error (${expectedStaleUrl})`,
            `${staleText} (${expectedStaleUrl})`,
            "unexpected page error",
          ],
    );
  }
});

test("parses npm pack JSON after lifecycle output", () => {
  assert.deepEqual(
    parseNpmPackOutput(
      '> @switchfrog/better-auth@0.1.0 prepack\n> pnpm build\n[{"filename":"package.tgz","files":[]}]\n',
    ),
    [{ filename: "package.tgz", files: [] }],
  );
});

test("rejects extra and duplicate package archive members before extraction", () => {
  const tempRoot = mkdtempSync(join(tmpdir(), "switchfrog-better-auth-"));
  const fixtureRoot = join(tempRoot, "archive-fixture");
  const packageFixtureRoot = join(fixtureRoot, "package");

  try {
    for (const path of expectedPackedFiles) {
      const filePath = join(packageFixtureRoot, path);
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, path);
    }
    writeFileSync(join(fixtureRoot, "unexpected.txt"), "unexpected");

    const extraMemberTarball = createTestTarball(tempRoot, fixtureRoot, "extra-member.tgz", [
      ...expectedPackedArchiveMembers,
      "unexpected.txt",
    ]);
    assert.throws(
      () => extractPackedPackage(tempRoot, extraMemberTarball),
      /package archive inventory must be exact/,
    );
    assert.equal(existsSync(join(tempRoot, "extracted")), false);

    const duplicateMemberTarball = createTestTarball(
      tempRoot,
      fixtureRoot,
      "duplicate-member.tgz",
      [...expectedPackedArchiveMembers, expectedPackedArchiveMembers[0]!],
    );
    assert.throws(
      () => extractPackedPackage(tempRoot, duplicateMemberTarball),
      /package archive inventory must be exact/,
    );
    assert.equal(existsSync(join(tempRoot, "extracted")), false);
  } finally {
    assertOwnedTempRoot(tempRoot);
    rmSync(tempRoot, { force: true, recursive: true });
  }
});

test("shared store discovery preserves PNPM_HOME without forwarding credentials", () => {
  const tempRoot = mkdtempSync(join(tmpdir(), "switchfrog-better-auth-"));
  const previousHome = process.env.PNPM_HOME;
  const previousToken = process.env.NODE_AUTH_TOKEN;
  try {
    writeFileSync(
      join(tempRoot, "package.json"),
      JSON.stringify({ packageManager: packageManifest.packageManager }),
    );
    process.env.PNPM_HOME = join(tempRoot, "pnpm");
    process.env.NODE_AUTH_TOKEN = "sentinel-not-a-credential";
    assert.equal(findSharedStore(tempRoot), join(tempRoot, "pnpm", "store", "v11"));
    assert.equal(safeEnvironment(tempRoot).NODE_AUTH_TOKEN, undefined);
  } finally {
    if (previousHome === undefined) delete process.env.PNPM_HOME;
    else process.env.PNPM_HOME = previousHome;
    if (previousToken === undefined) delete process.env.NODE_AUTH_TOKEN;
    else process.env.NODE_AUTH_TOKEN = previousToken;
    assertOwnedTempRoot(tempRoot);
    rmSync(tempRoot, { force: true, recursive: true });
  }
});

test("pack source copying excludes sentinel npm configuration", () => {
  const tempRoot = mkdtempSync(join(tmpdir(), "switchfrog-better-auth-"));
  const sourceRoot = join(tempRoot, "source");
  const destinationRoot = join(tempRoot, "destination");
  try {
    for (const path of packageBuildSourceFiles) {
      const sourcePath = join(sourceRoot, path);
      mkdirSync(dirname(sourcePath), { recursive: true });
      writeFileSync(sourcePath, path);
    }
    writeFileSync(join(sourceRoot, ".env"), "sentinel");
    writeFileSync(join(sourceRoot, ".npmrc"), "sentinel");

    copyRegularFiles(sourceRoot, destinationRoot, packageBuildSourceFiles);

    assert.equal(existsSync(join(destinationRoot, ".env")), false);
    assert.equal(existsSync(join(destinationRoot, ".npmrc")), false);
  } finally {
    assertOwnedTempRoot(tempRoot);
    rmSync(tempRoot, { force: true, recursive: true });
  }
});

test(
  "verifies the packed package through its Chromium lifecycle",
  { timeout: 240_000 },
  async (context) => {
    await verifyPackedPackage(context, verifierConfiguration);
  },
);

function createTestTarball(
  tempRoot: string,
  fixtureRoot: string,
  filename: string,
  members: readonly string[],
): string {
  const tarballPath = join(tempRoot, filename);
  runCommand("tar", ["-czf", tarballPath, "-C", fixtureRoot, ...members], tempRoot);
  return tarballPath;
}

function readConfiguration(environment: NodeJS.ProcessEnv): VerifierConfiguration {
  const mode = readVerificationMode(environment);
  const inputTarball = environment.SWITCHFROG_BETTER_AUTH_INPUT_TARBALL;
  const outputTarball = environment.SWITCHFROG_BETTER_AUTH_OUTPUT_TARBALL;
  const node22Binary =
    mode.kind === "hermetic" ? environment.SWITCHFROG_BETTER_AUTH_NODE22 : undefined;
  if (inputTarball !== undefined && !isAbsolute(inputTarball)) {
    throw new TypeError("SWITCHFROG_BETTER_AUTH_INPUT_TARBALL must be absolute");
  }
  if (outputTarball !== undefined && !isAbsolute(outputTarball)) {
    throw new TypeError("SWITCHFROG_BETTER_AUTH_OUTPUT_TARBALL must be absolute");
  }
  if (node22Binary !== undefined && !isAbsolute(node22Binary)) {
    throw new TypeError("SWITCHFROG_BETTER_AUTH_NODE22 must be absolute");
  }
  if (
    mode.kind === "hermetic" &&
    environment.CI &&
    environment.CI !== "false" &&
    node22Binary === undefined
  ) {
    throw new TypeError("CI hermetic verification requires SWITCHFROG_BETTER_AUTH_NODE22");
  }
  if (
    inputTarball !== undefined &&
    outputTarball !== undefined &&
    resolve(inputTarball) === resolve(outputTarball)
  ) {
    throw new TypeError("input and output tarballs must differ");
  }

  return {
    ...(inputTarball === undefined ? {} : { inputTarball }),
    mode,
    ...(node22Binary === undefined ? {} : { node22Binary }),
    ...(outputTarball === undefined ? {} : { outputTarball }),
    version:
      environment.SWITCHFROG_BETTER_AUTH_TEST_VERSION ??
      packageManifest.devDependencies["better-auth"]!,
  };
}

function readVerificationMode(environment: NodeJS.ProcessEnv): VerificationMode {
  if (environment.npm_lifecycle_event !== "smoke:canary") {
    const sdkPath = environment.SWITCHFROG_BETTER_AUTH_TEST_SDK_PATH;
    const apiOrigin = environment.SWITCHFROG_BETTER_AUTH_TEST_API_ORIGIN;
    if (sdkPath === undefined && apiOrigin === undefined) return { kind: "hermetic" };
    if (!sdkPath || !isAbsolute(sdkPath) || !statSync(sdkPath).isFile()) {
      throw new TypeError("test SDK path must be an absolute regular file");
    }
    let url: URL;
    try {
      url = new URL(apiOrigin ?? "");
    } catch {
      throw new TypeError("test API origin must be loopback");
    }
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || apiOrigin !== url.origin) {
      throw new TypeError("test API origin must be loopback");
    }
    return { kind: "hermetic", localRuntime: { sdkPath, apiOrigin } };
  }
  const kind = environment.SWITCHFROG_BETTER_AUTH_CANARY;
  if (kind !== "production" && kind !== "staging") {
    throw new TypeError("canary acknowledgment is required");
  }

  const origin = environment.SWITCHFROG_CANARY_ORIGIN;
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(origin ?? "");
  } catch {
    throw new TypeError("canary origin is invalid");
  }
  if (origin !== parsedOrigin.origin || parsedOrigin.protocol !== "https:") {
    throw new TypeError("canary origin is invalid");
  }
  if (
    parsedOrigin.hostname.replace(/\.+$/u, "") === "api.switchfrog.com" ||
    (kind === "staging" && isProductionUrl(parsedOrigin))
  ) {
    throw new TypeError("canary origin is forbidden");
  }

  const publishableKey = environment.SWITCHFROG_PUBLISHABLE_KEY;
  if (!isCanaryKey(publishableKey, "sf_pk_")) {
    throw new TypeError("canary publishable key is invalid");
  }
  const secretKey = environment.SWITCHFROG_SITE_SECRET_KEY;
  if (!isCanaryKey(secretKey, "sf_sk_")) {
    throw new TypeError("canary Site secret key is invalid");
  }

  return { kind, origin, publishableKey, secretKey };
}

function apiEndpoint(mode: VerificationMode): string {
  return mode.kind === "staging" ? "https://api.switchfrog.dev" : "https://api.switchfrog.com";
}

function isProductionUrl(url: URL): boolean {
  const host = url.hostname.replace(/\.+$/u, "").toLowerCase();
  return host === "switchfrog.com" || host.endsWith(".switchfrog.com");
}

function isCanaryKey(value: string | undefined, prefix: "sf_pk_" | "sf_sk_"): value is string {
  if (value === undefined || !new RegExp(`^${prefix}[A-Za-z0-9_-]+$`).test(value)) {
    return false;
  }
  return !["placeholder", "replace_me", "your_publishable_key", "your_site_secret_key"].includes(
    value.slice(prefix.length).toLowerCase(),
  );
}

function testPublishableKey(mode: VerificationMode): string {
  return mode.kind !== "hermetic"
    ? mode.publishableKey
    : mode.localRuntime
      ? "sf_pk_better_auth_conformance"
      : "sf_pk_test";
}

function testSiteSecret(mode: VerificationMode): string {
  return mode.kind !== "hermetic"
    ? mode.secretKey
    : mode.localRuntime
      ? "sf_sk_better_auth_conformance_secret"
      : "sf_sk_test";
}

function createServerFetch(
  mode: VerificationMode,
  originalFetch: typeof fetch,
  calls: IdentityCall[],
): typeof fetch {
  return async (input, init) => {
    const url = new URL(
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url,
    );
    if (mode.kind === "staging" && isProductionUrl(url))
      throw new Error("production request is forbidden in staging");
    if (url.origin !== apiEndpoint(mode)) {
      return originalFetch(input, init);
    }
    if (url.pathname !== "/v2/identify" || url.search !== "") {
      throw new Error("unexpected Switchfrog server request");
    }

    const body = JSON.parse(String(init?.body)) as Readonly<{
      accountId?: string;
      sessionToken?: string;
      userId: string;
    }>;
    const headers = new Headers(init?.headers);
    const sessionToken = headers.get("Switchfrog-Session-Token");
    if (!sessionToken || Object.hasOwn(body, "sessionToken") || Object.hasOwn(body, "contextId")) {
      throw new Error("unexpected Switchfrog identity request");
    }
    const observation = {
      path: url.pathname,
      ...(body.accountId === undefined ? {} : { accountId: body.accountId }),
      authorizationMatches: headers.get("authorization") === `Bearer ${testSiteSecret(mode)}`,
      contentTypeMatches: headers.get("content-type") === "application/json",
      sessionFingerprint: fingerprintToken(sessionToken),
      userId: body.userId,
    };
    if (mode.kind === "hermetic" && !mode.localRuntime) {
      calls.push({ ...observation, accepted: true, status: 200 });
      return Response.json({ sessionId: sessionIdFromToken(sessionToken), status: "verified" });
    }

    const response = await originalFetch(
      mode.kind === "hermetic" ? new URL(url.pathname, mode.localRuntime!.apiOrigin) : input,
      { ...init, redirect: "error" },
    );
    let accepted = false;
    try {
      const result = (await response.clone().json()) as { sessionId?: unknown; status?: unknown };
      accepted =
        result.status === "verified" && typeof result.sessionId === "string" && !!result.sessionId;
    } catch {
      accepted = false;
    }
    calls.push({
      ...observation,
      accepted,
      status: response.status,
    });
    return response;
  };
}

function fingerprintToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function sessionIdFromToken(token: string): string {
  const { sessionId } = JSON.parse(
    Buffer.from(token.split(".")[1]!, "base64url").toString("utf8"),
  ) as { sessionId: string };
  return sessionId;
}

const bridgedRequestMethods = new Map([
  ["/", "GET"],
  ["/client.js", "GET"],
  ["/config.json", "GET"],
  ["/api/auth/get-session", "GET"],
  ["/api/auth/sign-up/email", "POST"],
  ["/api/auth/sign-in/email", "POST"],
  ["/api/auth/sign-out", "POST"],
  ["/api/auth/organization/create", "POST"],
  ["/api/auth/organization/list", "GET"],
  ["/api/auth/organization/set-active", "POST"],
  ["/api/auth/switchfrog/identify", "POST"],
]);
const droppedBridgeHeaders = new Set([
  "connection",
  "content-length",
  "host",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

async function installCanaryBridge(
  browserContext: BrowserContext,
  requestContext: APIRequestContext,
  canaryOrigin: string,
  loopbackOrigin: string,
  shouldGate: (request: PlaywrightRequest) => boolean,
  gate: PendingGate,
  gatedStatuses: number[],
): Promise<() => Promise<void>> {
  let stopping = false;
  const inFlight = new Set<Promise<void>>();
  await browserContext.route(
    (url) => url.origin === canaryOrigin,
    (route) => {
      const task = (async () => {
        if (stopping) {
          await route.abort("blockedbyclient");
          return;
        }
        const request = route.request();
        const url = new URL(request.url());
        if (bridgedRequestMethods.get(url.pathname) !== request.method()) {
          await route.abort("blockedbyclient");
          return;
        }
        const gated = url.pathname === "/api/auth/switchfrog/identify" && shouldGate(request);
        if (gated) await gate.promise;

        const headers: Record<string, string> = {};
        for (const header of await request.headersArray()) {
          if (!droppedBridgeHeaders.has(header.name.toLowerCase())) {
            headers[header.name] = header.value;
          }
        }
        const body = request.postDataBuffer();
        const response = await requestContext.fetch(
          new URL(`${url.pathname}${url.search}`, loopbackOrigin).href,
          {
            ...(body === null ? {} : { data: body }),
            headers,
            maxRedirects: 0,
            method: request.method(),
          },
        );
        if (gated) gatedStatuses.push(response.status());
        await route.fulfill({ response });
      })();
      inFlight.add(task);
      return task.finally(() => {
        inFlight.delete(task);
      });
    },
  );
  return async () => {
    // Drain before unrouteAll can remove server interception from a pending response.
    stopping = true;
    while (inFlight.size) await Promise.all([...inFlight]);
  };
}

function assertOwnedTempRoot(root: string): void {
  const absoluteRoot = resolve(root);
  if (
    dirname(absoluteRoot) !== resolve(tmpdir()) ||
    !basename(absoluteRoot).startsWith("switchfrog-better-auth-")
  ) {
    throw new TypeError("refusing to remove an unowned temporary path");
  }
}

async function cleanup(errors: unknown[], operation: () => Promise<void> | void): Promise<void> {
  try {
    await operation();
  } catch (error) {
    errors.push(error);
  }
}

function finishVerification(
  mode: VerificationMode,
  primaryFailure: unknown,
  cleanupErrors: readonly unknown[],
  output?: Readonly<{ bytes: Buffer; path: string }>,
): void {
  try {
    if (primaryFailure !== undefined) throw primaryFailure;
    if (cleanupErrors.length > 0) {
      throw new AggregateError(cleanupErrors, "package verifier cleanup failed");
    }
    if (output !== undefined) {
      writeFileSync(output.path, output.bytes, { flag: "wx" });
    }
  } catch (error) {
    if (mode.kind !== "hermetic") throw new Error(`${mode.kind} canary failed`);
    throw error;
  }
}

async function verifyPackedPackage(
  context: TestContext,
  configuration: VerifierConfiguration,
): Promise<void> {
  const tempRoot = mkdtempSync(join(tmpdir(), "switchfrog-better-auth-"));
  const cleanupErrors: unknown[] = [];
  const resources: LifecycleResources = {};
  const originalFetch = globalThis.fetch;
  let primaryFailure: unknown;
  let verified: VerifiedConsumer | undefined;
  let verifiedPort: number | undefined;

  try {
    verified = prepareVerifiedConsumer(tempRoot, configuration);
    verifiedPort = await verifyChromiumLifecycle(
      context,
      verified,
      resources,
      configuration.mode,
      originalFetch,
    );
  } catch (error) {
    primaryFailure = error;
  } finally {
    await releaseLifecycle(resources, cleanupErrors, originalFetch);
    await cleanup(cleanupErrors, () => {
      assertOwnedTempRoot(tempRoot);
      rmSync(tempRoot, { force: true, recursive: true });
    });
  }

  if (primaryFailure !== undefined) {
    for (const error of cleanupErrors) {
      context.diagnostic(
        configuration.mode.kind !== "hermetic"
          ? `${configuration.mode.kind} canary cleanup failed`
          : `cleanup error: ${String(error)}`,
      );
    }
  }
  finishVerification(
    configuration.mode,
    primaryFailure,
    cleanupErrors,
    configuration.outputTarball === undefined || verified === undefined
      ? undefined
      : { bytes: verified.tarballBytes, path: configuration.outputTarball },
  );
  assert.equal(existsSync(tempRoot), false);
  assert.ok(verified);
  assert.ok(verifiedPort);
  if (configuration.node22Binary !== undefined) {
    context.diagnostic("packed consumer runtime and declarations passed on Node 22.14.0");
  }
  context.diagnostic(
    configuration.mode.kind !== "hermetic"
      ? `${configuration.mode.kind} canary cleanup passed`
      : `verified ephemeral port ${verifiedPort}; removed ${tempRoot}`,
  );
}

async function releaseLifecycle(
  resources: LifecycleResources,
  cleanupErrors: unknown[],
  originalFetch: typeof fetch,
): Promise<void> {
  await cleanup(cleanupErrors, () => resources.pendingGate?.release());
  await cleanup(cleanupErrors, () => resources.stopBridge?.());
  await cleanup(cleanupErrors, () => resources.context?.unrouteAll({ behavior: "wait" }));
  await cleanup(cleanupErrors, () => resources.apiRequestContext?.dispose());
  await cleanup(cleanupErrors, () => resources.context?.close());
  await cleanup(cleanupErrors, () => resources.browser?.close());
  await cleanup(cleanupErrors, () => resources.example?.close());
  globalThis.fetch = originalFetch;
  for (const key of Object.keys(resources) as (keyof LifecycleResources)[]) delete resources[key];
}

function prepareVerifiedConsumer(
  tempRoot: string,
  configuration: VerifierConfiguration,
): VerifiedConsumer {
  writeFileSync(
    join(tempRoot, "package.json"),
    `${JSON.stringify({ packageManager: packageManifest.packageManager })}\n`,
  );
  if (configuration.node22Binary !== undefined) {
    assert.equal(
      runCommand(configuration.node22Binary, ["--version"], tempRoot).trim(),
      "v22.14.0",
      "runtime floor requires Node 22.14.0",
    );
  }
  const defaultVersion = packageManifest.devDependencies["better-auth"]!;
  const sharedStore = findSharedStore(tempRoot);
  const tarballPath = configuration.inputTarball
    ? copyInputTarball(tempRoot, configuration.inputTarball)
    : packLocalPackage(tempRoot, sharedStore);
  const tarballBytes = readFileSync(tarballPath);
  const extractedPackageRoot = extractPackedPackage(tempRoot, tarballPath);
  const extractedManifest = JSON.parse(
    readFileSync(join(extractedPackageRoot, "package.json"), "utf8"),
  ) as { exports?: Record<string, unknown>; dependencies?: Record<string, string>; peerDependencies?: Record<string, string> };
  assert.deepEqual(Object.keys(extractedManifest.exports ?? {}).sort(), [".", "./client"]);
  assert.ok(
    !Object.keys({ ...extractedManifest.dependencies, ...extractedManifest.peerDependencies })
      .some((name) => name.startsWith("@switchfrog/")),
    "the adapter installs independently of other Switchfrog npm packages",
  );

  runCommand(
    join(packageRoot, "node_modules", ".bin", "publint"),
    ["run", extractedPackageRoot, "--strict", "--pack", "false"],
    tempRoot,
  );

  const consumerRoot = join(tempRoot, "consumer");
  mkdirSync(consumerRoot);
  copyRegularFiles(packageRoot, consumerRoot, ["pnpm-workspace.yaml"]);
  writeFileSync(
    join(consumerRoot, "package.json"),
    `${JSON.stringify(
      {
        private: true,
        type: "module",
        packageManager: packageManifest.packageManager,
        dependencies: {
          "@switchfrog/better-auth": `file:${tarballPath}`,
          "better-auth": configuration.version,
        },
        devDependencies: {
          "@types/node": packageManifest.devDependencies["@types/node"],
        },
      },
      null,
      2,
    )}\n`,
  );
  if (configuration.version === defaultVersion) {
    copyFileSync(join(packageRoot, "pnpm-lock.yaml"), join(consumerRoot, "pnpm-lock.yaml"));
  }
  const installArguments = [
    "install",
    "--cache-dir",
    join(tempRoot, "pnpm-cache"),
    "--store-dir",
    configuration.version === defaultVersion ? sharedStore : join(tempRoot, "release-store"),
    "--virtual-store-dir",
    join(consumerRoot, "node_modules", ".pnpm"),
  ];
  installArguments.push("--no-frozen-lockfile");
  if (configuration.version === defaultVersion) installArguments.push("--prefer-offline");
  runCommand("pnpm", installArguments, consumerRoot, { CI: "true" });

  copyRegularFiles(join(packageRoot, "example"), join(consumerRoot, "example"), exampleFiles);
  writeFileSync(
    join(consumerRoot, "example", "public-api-types.ts"),
    readFileSync(join(packageRoot, "tests", "public-api-types.ts"), "utf8")
      .replaceAll('"../src/index"', '"@switchfrog/better-auth"')
      .replaceAll('"../src/client"', '"@switchfrog/better-auth/client"'),
  );
  assertInstalledPackagePaths(consumerRoot);
  verifyConsumerTypes(consumerRoot, configuration.node22Binary);
  if (configuration.node22Binary !== undefined) {
    verifyConsumerRuntime(consumerRoot, configuration.node22Binary);
  }
  bundleBrowserEntry(consumerRoot);

  return {
    consumerRoot,
    tarballBytes,
  };
}

function extractPackedPackage(tempRoot: string, tarballPath: string): string {
  const archiveMembers = runCommand("tar", ["-tzf", tarballPath], tempRoot)
    .split(/\r?\n/)
    .filter(Boolean)
    .sort();
  assert.deepEqual(
    archiveMembers,
    expectedPackedArchiveMembers,
    "package archive inventory must be exact",
  );
  const extractedRoot = join(tempRoot, "extracted");
  mkdirSync(extractedRoot);
  runCommand("tar", ["-xzf", tarballPath, "-C", extractedRoot], tempRoot);
  const extractedPackageRoot = join(extractedRoot, "package");
  assert.deepEqual(packageFiles(extractedPackageRoot), expectedPackedFiles);
  return extractedPackageRoot;
}

async function verifyChromiumLifecycle(
  context: TestContext,
  verified: VerifiedConsumer,
  resources: LifecycleResources,
  mode: VerificationMode,
  originalFetch: typeof fetch,
): Promise<number> {
  const upstreamCalls: IdentityCall[] = [];
  const localRuntime = mode.kind === "hermetic" ? mode.localRuntime : undefined;
  const stubbed = mode.kind === "hermetic" && !localRuntime;
  const canary = mode.kind !== "hermetic";
  const sdkSource = localRuntime ? readFileSync(localRuntime.sdkPath, "utf8") : hostedSdkV2Stub;

  const adapterStorageKey = `switchfrog:better-auth:v2:${
    mode.kind === "staging" ? `${apiEndpoint(mode)}:` : ""
  }${testPublishableKey(mode)}`;
  const sameTarget = (call: IdentityCall, target: { sessionFingerprint: string }) =>
    call.sessionFingerprint === target.sessionFingerprint;
  // Wait until every page shares one settled Session with the expected association.
  const waitForSharedSession = async (
    pages: readonly Page[],
    label: string,
    associated?: (call: IdentityCall) => boolean,
  ): Promise<string> => {
    let fingerprint = "";
    let settledSince = 0;
    await waitForCondition(async () => {
      const fingerprints = await Promise.all(pages.map((page) => pageSessionFingerprint(page)));
      const shared =
        fingerprints.every((value) => value === fingerprints[0]) &&
        (associated === undefined ||
          upstreamCalls.some(
            (call) =>
              call.accepted && call.sessionFingerprint === fingerprints[0] && associated(call),
          ));
      if (!shared || fingerprints[0] !== fingerprint) {
        fingerprint = shared ? fingerprints[0]! : "";
        settledSince = Date.now();
        return false;
      }
      return Date.now() - settledSince >= 500;
    }, label);
    return fingerprint;
  };
  globalThis.fetch = createServerFetch(mode, originalFetch, upstreamCalls);

  const examplePath = join(verified.consumerRoot, "example", "server.ts");
  assertPathWithin(verified.consumerRoot, examplePath);
  const exampleModule = (await import(pathToFileURL(examplePath).href)) as {
    startExampleServer?: unknown;
  };
  assert.equal(typeof exampleModule.startExampleServer, "function");
  const startupErrors: string[] = [];
  const originalConsoleError = console.error;
  console.error = (...args: unknown[]) => {
    startupErrors.push(args.map(String).join(" "));
    originalConsoleError(...args);
  };
  try {
    resources.example = await (
      exampleModule.startExampleServer as (
        options: Readonly<{
          authOrigin?: string;
          betterAuthSecret: string;
          port: number;
          publishableKey: string;
          secretKey: string;
          apiUrl?: string;
          src?: string;
        }>,
      ) => Promise<Readonly<{ close(): Promise<void>; origin: string }>>
    )({
      ...(canary ? { authOrigin: mode.origin } : {}),
      ...(mode.kind === "staging" ? { apiUrl: apiEndpoint(mode), src: `${apiEndpoint(mode)}/sdk/v2.js` } : {}),
      betterAuthSecret: randomBytes(32).toString("base64url"),
      port: 0,
      publishableKey: testPublishableKey(mode),
      secretKey: testSiteSecret(mode),
    });
  } finally {
    console.error = originalConsoleError;
  }
  assert.equal(
    startupErrors.some((message) => /schema mismatch/i.test(message)),
    false,
    "fresh example database must migrate before auth schema validation",
  );
  const loopbackOrigin = resources.example.origin;
  const pageOrigin = canary ? mode.origin : loopbackOrigin;
  const port = Number(new URL(loopbackOrigin).port);
  assert.ok(Number.isInteger(port) && port > 0);

  const browser = await chromium.launch();
  resources.browser = browser;
  const browserContext = await browser.newContext({ serviceWorkers: "block" });
  resources.context = browserContext;
  const sdkStatuses: number[] = [];
  const sdkPath = "/sdk/v2.js";
  const sdkUrl = `${apiEndpoint(mode)}${sdkPath}`;
  let productionRequests = 0;
  let gatedPage: Page | undefined;
  browserContext.on("response", (response) => {
    if (response.url() === sdkUrl) {
      sdkStatuses.push(response.status());
    }
  });
  let usedGate = false;
  const gate = createPendingGate();
  resources.pendingGate = gate;
  const gatedStatuses: number[] = [];
  if (mode.kind === "hermetic") {
    await browserContext.route("https://api.switchfrog.com/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === "GET" && url.pathname === sdkPath && url.search === "") {
        return route.fulfill({
          body: sdkSource,
          contentType: "application/javascript",
          status: 200,
        });
      }
      if (localRuntime && url.pathname.startsWith("/v2/sdk/")) {
        const headers = request.headers();
        delete headers.host;
        delete headers.cookie;
        const response = await originalFetch(new URL(url.pathname, localRuntime.apiOrigin), {
          method: request.method(),
          headers,
          body: request.postData(),
          redirect: "error",
        });
        return route.fulfill({
          status: response.status,
          headers: Object.fromEntries(response.headers),
          body: Buffer.from(await response.arrayBuffer()),
        });
      }
      return route.abort("blockedbyclient");
    });
    await browserContext.route(`${loopbackOrigin}/api/auth/switchfrog/identify`, async (route) => {
      if (!usedGate && gatedPage !== undefined && route.request().frame().page() === gatedPage) {
        usedGate = true;
        await gate.promise;
        const response = await route.fetch();
        gatedStatuses.push(response.status());
        await route.fulfill({ response });
        return;
      }
      await route.continue();
    });
  } else {
    resources.apiRequestContext = await playwrightRequest.newContext();
    resources.stopBridge = await installCanaryBridge(
      browserContext,
      resources.apiRequestContext,
      mode.origin,
      loopbackOrigin,
      (request) => {
        if (!usedGate && gatedPage !== undefined && request.frame().page() === gatedPage) {
          usedGate = true;
          return true;
        }
        return false;
      },
      gate,
      gatedStatuses,
    );
  }

  if (mode.kind === "staging") {
    await browserContext.route(
      (url) => isProductionUrl(url),
      (route) => {
        productionRequests++;
        return route.abort("blockedbyclient");
      },
    );
  }

  const runId = canary ? randomBytes(12).toString("hex") : "package";
  const email = canary ? `switchfrog-canary-${runId}@example.invalid` : "test@example.com";
  const password = canary ? randomBytes(24).toString("base64url") : "password123";
  const organizationAName = canary ? `Canary A ${runId}` : "Organization A";
  const organizationASlug = canary ? `canary-a-${runId}` : "organization-a";
  const organizationBName = canary ? `Canary B ${runId}` : "Organization B";
  const organizationBSlug = canary ? `canary-b-${runId}` : "organization-b";

  const pageA = await browserContext.newPage();
  const pageErrors: string[] = [];
  observePage(pageA, pageErrors, canary);
  await pageA.goto(pageOrigin);
  assert.equal(await pageA.title(), "Switchfrog Better Auth example");
  await waitForExampleReady(pageA, pageErrors);
  await expect(pageA.getByRole("button", { name: "Create account" })).toBeEnabled();
  if (stubbed) {
    await waitForPageCall(pageA, "init", 1);
  }
  {
    if (stubbed) await waitForPageCall(pageA, "resetIdentity", 1);
    assert.equal(await pageA.evaluate((key) => localStorage.getItem(key), adapterStorageKey), null);
  }
  if (stubbed) assert.equal(await pageCallCount(pageA, "stop"), 0);
  const anonymousFingerprint = await pageSessionFingerprint(pageA);
  const boundaryCall = "resetSession";
  const resetCountBeforeLogin = stubbed ? await pageCallCount(pageA, boundaryCall) : 0;

  await pageA.locator("#sign-up-name").fill("Package Tester");
  await pageA.locator("#sign-up-email").fill(email);
  await pageA.locator("#sign-up-password").fill(password);
  await pageA.getByRole("button", { name: "Create account" }).click();
  try {
    await waitForCondition(
      () => upstreamCalls.some((call) => call.accountId === undefined),
      "authenticated user association",
    );
  } catch (error) {
    if (mode.kind === "hermetic") {
      const state = await pageA.evaluate(() => {
        const counts: Record<string, number> = {};
        for (const call of (
          window as Window & { __switchfrogCalls?: ReadonlyArray<{ type: string }> }
        ).__switchfrogCalls ?? []) {
          counts[call.type] = (counts[call.type] ?? 0) + 1;
        }
        return {
          status: document.querySelector<HTMLOutputElement>("#status")?.value,
          calls: counts,
        };
      });
      context.diagnostic(JSON.stringify({ ...state, pageErrors }));
    }
    throw error;
  }
  await expect(pageA.locator("#status")).toHaveJSProperty("value", "Account created.");
  assert.equal(
    (await pageSessionFingerprint(pageA)) === anonymousFingerprint,
    true,
    "initial authentication must preserve the anonymous session",
  );
  if (stubbed) {
    assert.equal(await pageCallCount(pageA, boundaryCall), resetCountBeforeLogin);
  }
  const userOnlyCall = upstreamCalls.find((call) => call.accountId === undefined);
  assert.ok(userOnlyCall);
  assert.equal(
    userOnlyCall.sessionFingerprint === anonymousFingerprint,
    true,
    "server association must use the anonymous session",
  );
  assert.equal(userOnlyCall.authorizationMatches, true);
  assert.equal(userOnlyCall.contentTypeMatches, true);
  assert.equal(userOnlyCall.accepted, true);

  const organizationA = await createOrganization(pageA, organizationAName, organizationASlug);
  await pageA.locator("#active-organization").selectOption(organizationA);
  await pageA.getByRole("button", { name: "Set active organization" }).click();
  await waitForCondition(
    () => upstreamCalls.some((call) => call.accountId === organizationA),
    "organization A association",
  );
  await expect(pageA.locator("#status")).toHaveJSProperty("value", "Active organization updated.");
  const organizationAFingerprint = await waitForSharedSession(
    [pageA],
    "SDK v2 organization A Session",
    (call) => call.accountId === organizationA,
  );

  assert.equal(
    organizationAFingerprint === anonymousFingerprint,
    true,
    "organization change must preserve the shared Session",
  );

  const organizationB = await createOrganization(pageA, organizationBName, organizationBSlug);
  const organizationBIdentityDigest = createHash("sha256")
    .update(JSON.stringify([userOnlyCall.userId, userOnlyCall.userId, organizationB]))
    .digest("hex");
  const isOrganizationBResponse = (response: PlaywrightResponse): boolean => {
    const request = response.request();
    return (
      response.ok() &&
      new URL(request.url()).pathname === "/api/auth/switchfrog/identify" &&
      (request.postDataJSON() as { expectedIdentityDigest?: string } | null)
        ?.expectedIdentityDigest === organizationBIdentityDigest
    );
  };

  const pageB = await browserContext.newPage();
  let pageBOrganizationBAccepted = false;
  pageB.on("response", (response) => {
    if (isOrganizationBResponse(response)) pageBOrganizationBAccepted = true;
  });
  observePage(
    pageB,
    pageErrors,
    canary,
    gatedStatuses,
    new URL("/api/auth/switchfrog/identify", pageOrigin).href,
  );
  gatedPage = pageB;
  await pageB.goto(pageOrigin);
  await waitForExampleReady(pageB, pageErrors);
  await waitForCondition(() => usedGate, "tab B organization A reassertion");
  assert.equal(
    (await pageSessionFingerprint(pageA)) === organizationAFingerprint,
    true,
    "tab A must retain the organization A session",
  );
  assert.equal(
    (await pageSessionFingerprint(pageB)) === organizationAFingerprint,
    true,
    "tab B must share the organization A session",
  );

  const callsBeforeOrganizationB = upstreamCalls.length;
  await pageA.locator("#active-organization").selectOption(organizationB);
  // Prove the switch itself succeeded, so a missing association points at synchronization.
  const [organizationBResponse] = await Promise.all([
    pageA.waitForResponse(
      (response) =>
        response.request().method() === "POST" &&
        new URL(response.url()).pathname === "/api/auth/organization/set-active",
      { timeout: 10_000 },
    ),
    pageA.getByRole("button", { name: "Set active organization" }).click(),
  ]);
  assert.equal(organizationBResponse.status(), 200, "organization switch must succeed");
  assert.equal(
    ((await organizationBResponse.json()) as { id?: unknown }).id,
    organizationB,
    "organization switch must activate organization B",
  );
  await waitForCondition(
    () =>
      upstreamCalls
        .slice(callsBeforeOrganizationB)
        .some((call) => call.accountId === organizationB),
    "organization B association",
  );
  let organizationBFingerprint = await pageSessionFingerprint(pageA);

  const callsBeforeGateRelease = upstreamCalls.length;
  gate.release();
  await waitForCondition(() => gatedStatuses.includes(412), "tab B stale identity rejection");
  {
    // V2 workspace changes preserve the Session and have no legacy cache broadcast.
    // Release the stale request so its 412 can trigger the adapter's fresh auth read.
    await waitForCondition(
      () => pageBOrganizationBAccepted,
      "tab B organization B association after stale identity refresh",
    );
  }
  assert.equal(
    upstreamCalls.slice(callsBeforeGateRelease).some((call) => call.accountId === organizationA),
    false,
  );
  {
    organizationBFingerprint = await waitForSharedSession(
      [pageA, pageB],
      "SDK v2 organization B Session",
      (call) => call.accountId === organizationB,
    );
    assert.equal(
      organizationBFingerprint,
      organizationAFingerprint,
      "SDK v2 organization change must preserve the Session",
    );
  }
  await waitForCondition(
    async () =>
      (await pageSessionFingerprint(pageA)) === organizationBFingerprint &&
      (await pageSessionFingerprint(pageB)) === organizationBFingerprint,
    "two-tab Switchfrog token convergence",
  );

  const tabBContext = await readCurrentSession(pageB);
  const tabBCall = upstreamCalls.find(
    (call) => sameTarget(call, tabBContext) && call.accountId === organizationB,
  );
  assert.ok(tabBCall, "tab B must associate the current Session with the active organization");

  const signOutCall = "resetIdentity";
  const resetCountsBeforeSignOut = stubbed
    ? await Promise.all([pageCallCount(pageA, signOutCall), pageCallCount(pageB, signOutCall)])
    : [0, 0];
  await pageA.getByRole("button", { name: "Sign out" }).click();
  await expect(pageA.locator("#status")).toHaveJSProperty("value", "Signed out.");
  await waitForCondition(
    async () =>
      stubbed
        ? (await pageCallCount(pageA, signOutCall)) > resetCountsBeforeSignOut[0]! ||
          (await pageCallCount(pageB, signOutCall)) > resetCountsBeforeSignOut[1]!
        : (await pageA.locator("#auth-state").textContent()) === "Signed out",
    "resolved sign-out identity transition",
  );
  await expect(pageA.locator("#active-organization option")).toHaveCount(1);
  await expect(pageA.locator("#active-organization")).toHaveValue("");
  await expect(pageB.locator("#active-organization option")).toHaveCount(1);
  await expect(pageB.locator("#active-organization")).toHaveValue("");
  const anonymousSuccessorFingerprint = await waitForSharedSession(
    [pageA, pageB],
    "SDK v2 signed-out Session",
  );

  assert.equal(
    anonymousSuccessorFingerprint === organizationBFingerprint,
    true,
    "default SDK v2 sign-out must preserve the bound Session",
  );
  if (stubbed) {
    const emittedToken = await pageA.evaluate(() => {
      const pageWindow = window as unknown as Window & {
        __switchfrogEmit(payload: unknown): string;
      };

      return pageWindow.__switchfrogEmit({ type: "anonymous-successor" });
    });
    assert.equal(fingerprintToken(emittedToken) === anonymousSuccessorFingerprint, true);
  }
  await pageA.reload();
  await waitForExampleReady(pageA, pageErrors);
  if (stubbed) {
    await waitForPageCall(pageA, "init", 1);
    await waitForPageCall(pageA, "resetIdentity", 1);
    assert.equal(await pageCallCount(pageA, "stop"), 0);
  }
  assert.equal(
    (await pageSessionFingerprint(pageA)) === anonymousSuccessorFingerprint,
    true,
    "reload must preserve the signed-out Session",
  );
  await pageA.locator("#sign-in-email").fill(email);
  await pageA.locator("#sign-in-password").fill(password);

  const reloadedContext = await readCurrentSession(pageA);

  const callsBeforeReauthentication = upstreamCalls.length;
  await pageA.getByRole("button", { name: "Sign in" }).click();
  await waitForCondition(
    () =>
      upstreamCalls
        .slice(callsBeforeReauthentication)
        .some((call) => call.accountId === undefined && sameTarget(call, reloadedContext)),
    "authenticated successor association",
  );
  await expect(pageA.locator("#status")).toHaveJSProperty("value", "Signed in.");
  assert.equal(
    (await pageSessionFingerprint(pageA)) === anonymousSuccessorFingerprint,
    true,
    "reauthentication by the same user must preserve the Session",
  );
  const successorCall = upstreamCalls
    .slice(callsBeforeReauthentication)
    .find((call) => call.accountId === undefined && sameTarget(call, reloadedContext))!;
  assert.equal(
    successorCall.sessionFingerprint === anonymousSuccessorFingerprint,
    true,
    "reauthentication must associate the anonymous successor session",
  );
  assert.equal(successorCall.accepted, true);

  await expect(pageA.locator("#active-organization option")).toHaveCount(3);
  const beforeReturningSelection = upstreamCalls.length;
  const returningAssociation = (call: IdentityCall) =>
    call.accountId === organizationA && upstreamCalls.indexOf(call) >= beforeReturningSelection;
  await pageA.locator("#active-organization").selectOption(organizationA);
  await pageA.getByRole("button", { name: "Set active organization" }).click();
  {
    await waitForSharedSession(
      [pageA, pageB],
      "SDK v2 returning organization Session",
      returningAssociation,
    );
  }
  const returningContext = await readCurrentSession(pageA);
  const returningCall = upstreamCalls.find(
    (call) => call.accepted && sameTarget(call, returningContext) && returningAssociation(call),
  );
  assert.ok(returningCall, "returning user must associate the selected existing organization");
  assert.equal(returningCall.accepted, true);

  {
    assert.equal(
      returningCall.sessionFingerprint,
      anonymousSuccessorFingerprint,
      "SDK v2 organization change must preserve the Session",
    );
    // The optional shared-device policy cuts only a resolved signed-in -> signed-out transition.
    const callsBeforeNavigation = upstreamCalls.length;
    await pageA.goto(`${pageOrigin}/?reset-session-on-sign-out`);
    await waitForExampleReady(pageA, pageErrors);
    await waitForCondition(
      () => upstreamCalls.slice(callsBeforeNavigation).some(returningAssociation),
      "returning sign-in association after loading the sign-out option",
    );
    const beforeSharedSignOut = await pageSessionFingerprint(pageA);
    if (stubbed) assert.equal(await pageCallCount(pageA, "resetSession"), 0);
    await pageA.getByRole("button", { name: "Sign out" }).click();
    await expect(pageA.locator("#status")).toHaveJSProperty("value", "Signed out.");
    await waitForCondition(
      async () => (await pageSessionFingerprint(pageA)) !== beforeSharedSignOut,
      "shared-device sign-out starts an anonymous Session",
    );
    if (stubbed) assert.equal(await pageCallCount(pageA, "resetSession"), 1);
    await pageA.locator("#sign-in-email").fill(email);
    await pageA.locator("#sign-in-password").fill(password);
    const callsBeforeSignIn = upstreamCalls.length;
    await pageA.getByRole("button", { name: "Sign in" }).click();
    await expect(pageA.locator("#status")).toHaveJSProperty("value", "Signed in.");
    await waitForCondition(
      () => upstreamCalls.slice(callsBeforeSignIn).some((call) => call.accepted),
      "user association after a sign-out reset",
    );
  }

  if (mode.kind === "hermetic" || mode.kind === "staging") {
    await pageB.close();
    await pageA.close();
    // Earlier tabs can finish server requests after closing; observe this page's requests.
    const consentPage = await browserContext.newPage();
    observePage(consentPage, pageErrors, canary);
    const identifyUrl = `${pageOrigin}/api/auth/switchfrog/identify`;
    let consentRequests = 0;
    let collectionRequests = 0;
    consentPage.on("request", (request) => {
      if (request.url() === identifyUrl && request.method() === "POST") consentRequests++;
      const url = new URL(request.url());
      if (url.origin === apiEndpoint(mode) && /^\/v2\/sdk\/(?:init|events)$/.test(url.pathname))
        collectionRequests++;
    });
    const demoGate = mode.kind === "hermetic" ? createPendingGate() : undefined;
    if (demoGate) {
      resources.pendingGate = {
        promise: demoGate.promise,
        release() {
          gate.release();
          demoGate.release();
        },
      };
      await consentPage.route(sdkUrl, async (route) => {
        await demoGate.promise;
        await route.fallback();
      });
    }

    await consentPage.goto(`${pageOrigin}/?consent-demo`, {
      waitUntil: mode.kind === "hermetic" ? "domcontentloaded" : "load",
    });
    await waitForExampleReady(consentPage, pageErrors);
    const permission = consentPage.getByLabel("Collection permission");
    await expect(permission).toBeVisible();
    if (demoGate) {
      await permission.selectOption("allowed");
      await permission.selectOption("denied");
      demoGate.release();
      await expect(consentPage.locator("#status")).toHaveJSProperty("value", "Collection blocked.");
      assert.equal(await pageCallCount(consentPage, "start"), 0);
    }
    {
      if (!demoGate) await permission.selectOption("denied");
      await expect(consentPage.locator("#status")).toHaveJSProperty("value", "Collection blocked.");
      if (stubbed) {
        assert.equal(await pageCallCount(consentPage, "init"), 1);
        assert.equal(await pageCallCount(consentPage, "start"), 0);
        assert.equal(await pageCallCount(consentPage, "getSessionToken"), 0);
      }
      await expectPausedV2Client(consentPage);
    }
    assert.equal(consentRequests, 0, "denied consent must not send an identity request");
    if (mode.kind === "staging") {
      assert.equal(
        collectionRequests,
        0,
        "held consent must not initialize or upload a staging Session",
      );
    }

    const grantCollection = async () => {
      const callsBeforeGrant = upstreamCalls.length;
      const responsePending = consentPage.waitForResponse(
        (response) => response.url() === identifyUrl && response.request().method() === "POST",
      );
      await permission.selectOption("allowed");
      const response = await responsePending;
      assert.equal(response.status(), 200);
      const { sessionToken } = response.request().postDataJSON() as { sessionToken: string };
      assert.deepEqual(await response.json(), {
        sessionId: sessionIdFromToken(sessionToken),
        status: "verified",
      });
      const fingerprint = fingerprintToken(sessionToken);
      const observed = upstreamCalls
        .slice(callsBeforeGrant)
        .find((call) => call.sessionFingerprint === fingerprint);
      assert.ok(observed, "the consent page request must reach the upstream API");
      assert.equal(observed.accepted, true);

      return observed;
    };
    const firstGranted = await grantCollection();
    assert.equal(firstGranted.userId, userOnlyCall.userId);
    await permission.selectOption("denied");
    await expect(consentPage.locator("#status")).toHaveJSProperty("value", "Collection blocked.");
    await expectPausedV2Client(consentPage);
    assert.equal(
      await consentPage.evaluate((key) => localStorage.getItem(key), adapterStorageKey),
      null,
    );
    if (mode.kind === "staging") {
      const requestsAfterWithdrawal = {
        identity: consentRequests,
        collection: collectionRequests,
      };
      await consentPage.reload();
      await waitForExampleReady(consentPage, pageErrors);
      assert.equal(
        consentRequests,
        requestsAfterWithdrawal.identity,
        "a new authenticated page must stay unassociated while held",
      );
      assert.equal(
        collectionRequests,
        requestsAfterWithdrawal.collection,
        "withdrawal must survive reload without collection",
      );
    }
    const regranted = await grantCollection();
    assert.equal(regranted.userId, userOnlyCall.userId);
    assert.notEqual(regranted.sessionFingerprint, firstGranted.sessionFingerprint);
    if (stubbed) {
      assert.equal(await pageCallCount(consentPage, "init"), 1);
      assert.equal(await pageCallCount(consentPage, "start"), 2);
    }
    if (mode.kind === "staging") {
      context.diagnostic(
        `staging CMP hold, withdrawal, reload and authenticated regrant passed; SDK v2`,
      );
    }
  }
  assert.deepEqual(pageErrors, [], "browser and authentication errors are forbidden");
  assert.equal(productionRequests, 0, "production requests are forbidden in staging");
  assert.equal(
    upstreamCalls.every((call) => call.path === "/v2/identify"),
    true,
    "SDK v2 associations must use /v2/identify",
  );

  if (canary) {
    assert.equal(
      sdkStatuses.some((status) => status >= 200 && status < 300),
      true,
      "hosted SDK request must succeed",
    );
    assert.equal(
      upstreamCalls.every(
        (call) => call.accepted && call.authorizationMatches && call.contentTypeMatches,
      ),
      true,
      `all ${mode.kind} identity associations must be accepted`,
    );
    context.diagnostic(
      `mode ${mode.kind} pass; SDK v2; production requests ${productionRequests}; run ${runId}; user ${userOnlyCall.userId}; organizations ${organizationA},${organizationB}; SDK status ${sdkStatuses[0]}; identity statuses ${upstreamCalls.map((call) => call.status).join(",")}; timestamp ${new Date().toISOString()}`,
    );
  } else {
    context.diagnostic(
      `Chromium sequence passed on ${loopbackOrigin}: SDK v2, 412 gate, ${upstreamCalls.length} accepted associations across ${new Set(upstreamCalls.map((call) => call.sessionFingerprint)).size} Sessions`,
    );
  }
  return port;
}

// Model the v2 facade: init can hold collection, stop pauses the same client,
// and identity operations preserve a bound user's Session across workspace/sign-out changes.
const hostedSdkV2Stub = String.raw`(() => {
  const tokenKey = "switchfrog:test:v2:session-token";
  const counterKey = "switchfrog:test:v2:session-counter";
  const identityKey = "switchfrog:test:v2:identity";
  window.__switchfrogCalls = [];

  let initialized = false;
  let running = false;
  let metadata = null;
  let sessionNotificationQueued = false;
  const sessionListeners = new Map();
  const record = (type, details = {}) => {
    window.__switchfrogCalls.push({ type, ...details });
  };
  // The loopback verifier reads the Session ID from its synthetic token.
  const createToken = (counter) =>
    "stub." +
    btoa(JSON.stringify({ sdkMajor: 2, sessionId: "s_01h455vb4pex5vsknk"+counter.toString(16).padStart(8,"0") })).replaceAll("=", "") +
    ".signature";
  const observeToken = (token) => {
    if (!initialized || !running) return;
    const id = token === null ? null : JSON.parse(atob(token.split(".")[1])).sessionId;
    if (id === (metadata?.id ?? null)) return;
    metadata = id === null ? null : Object.freeze({ id, startedAt: 1000 });
    notifySession();
  };
  const notifySession = () => {
    if (sessionNotificationQueued) return;
    sessionNotificationQueued = true;
    queueMicrotask(() => {
      sessionNotificationQueued = false;
      if (!initialized) return;
      const session = metadata;
      for (const [listener, previous] of [...sessionListeners]) {
        if (!sessionListeners.has(listener)) continue;
        if (previous !== undefined && previous?.id === session?.id) continue;
        sessionListeners.set(listener, session);
        listener(session, previous ?? null);
      }
    });
  };
  const nextSession = () => {
    const counter = Number(localStorage.getItem(counterKey) ?? "-1") + 1;
    const token = createToken(counter);
    localStorage.setItem(counterKey, String(counter));
    localStorage.setItem(tokenKey, token);
    localStorage.removeItem(identityKey);
    observeToken(token);
    return token;
  };
  const currentToken = () => {
    const token = localStorage.getItem(tokenKey);
    if (token === null) return nextSession();
    observeToken(token);
    return token;
  };
  // Another tab's reset activates its new Session here too.
  window.addEventListener("storage", (event) => {
    if (event.key === tokenKey) observeToken(event.newValue);
  });

  const sdk = {
    version: "2.0.0",
    get status() {
      return !initialized ? "uninitialized" : running ? "collecting" : "stopped";
    },
    init(publishableKey, options) {
      if (initialized) return sdk;
      record("init", { publishableKey });
      initialized = true;
      running = options?.autoStart !== false;
      if (running) currentToken();
      return sdk;
    },
    start() {
      if (!initialized || running) return;
      running = true;
      nextSession();
      record("start");
    },
    stop() {
      if (!running) return;
      observeToken(null);
      running = false;
      record("stop");
    },
    on(event, listener) {
      if (event !== "session") throw new TypeError("Unknown Switchfrog event");
      const registration = (session, previous) => listener(session, previous);
      sessionListeners.set(registration, undefined);
      notifySession();
      return () => sessionListeners.delete(registration);
    },
    get session() {
      return metadata;
    },
    async getSessionToken() {
      if (!initialized || !running) return null;
      record("getSessionToken");
      return currentToken();
    },
    async setIdentity(identity) {
      if (!initialized || !running) return;
      const previous = JSON.parse(localStorage.getItem(identityKey) ?? "null");
      if (previous?.userId && identity.userId && previous.userId !== identity.userId) nextSession();
      localStorage.setItem(identityKey, JSON.stringify({
        userId: identity.userId ?? previous?.userId ?? null,
        accountId: identity.userId
          ? identity.accountId ?? null
          : identity.accountId === undefined ? previous?.accountId ?? null : identity.accountId,
        signedIn: true,
      }));
      record("setIdentity", { identity });
    },
    async resetIdentity() {
      if (!initialized || !running) return;
      const previous = JSON.parse(localStorage.getItem(identityKey) ?? "null");
      if (previous) localStorage.setItem(identityKey, JSON.stringify({ ...previous, signedIn: false }));
      record("resetIdentity");
    },
    async resetSession() {
      if (!initialized || !running) return;
      const before = currentToken();
      record("resetSession", { before, after: nextSession() });
    },
  };
  window.Switchfrog = sdk;
  window.__switchfrogEmit = (payload) => {
    const token = currentToken();
    record("traffic", { payload, token });
    return token;
  };
})();`;

function createPendingGate(): PendingGate {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = () => resolve();
  });
  return { promise, release };
}

function observePage(
  page: Page,
  errors: string[],
  opaque = false,
  gatedStatuses: readonly number[] = [],
  expectedStaleUrl?: string,
): void {
  let pendingStaleUrl = expectedStaleUrl;
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    if (
      pendingStaleUrl !== undefined &&
      gatedStatuses.includes(412) &&
      message.location().url === pendingStaleUrl &&
      message.text() ===
        "Failed to load resource: the server responded with a status of 412 (Precondition Failed)"
    ) {
      pendingStaleUrl = undefined;
      return;
    }
    errors.push(opaque ? "browser console error" : `${message.text()} (${message.location().url})`);
  });
  page.on("pageerror", (error) => errors.push(opaque ? "browser page error" : error.message));
}

async function waitForExampleReady(page: Page, pageErrors: readonly string[]): Promise<void> {
  try {
    await expect(page.getByRole("button", { name: "Create account" })).toBeEnabled({
      timeout: 20_000,
    });
  } catch (error) {
    throw new Error(
      `example did not initialize: ${String(error)}; status: ${await page.locator("#status").textContent()}; page errors: ${pageErrors.join(" | ")}`,
    );
  }
}

async function createOrganization(page: Page, name: string, slug: string): Promise<string> {
  await page.locator("#organization-name").fill(name);
  await page.locator("#organization-slug").fill(slug);
  await page.getByRole("button", { name: "Create organization" }).click();
  const option = page.locator("#active-organization option").filter({ hasText: name });
  await expect(option).toHaveCount(1);
  const id = await option.getAttribute("value");
  if (!id) throw new TypeError("organization option has no ID");
  return id;
}

async function pageCallCount(page: Page, type: string): Promise<number> {
  return page.evaluate(
    (callType) =>
      (
        (
          window as Window & {
            __switchfrogCalls?: ReadonlyArray<Readonly<{ type?: string }>>;
          }
        ).__switchfrogCalls ?? []
      ).filter((call) => call.type === callType).length,
    type,
  );
}

async function expectPausedV2Client(page: Page): Promise<void> {
  const snapshot = await page.evaluate(() => {
    const sdk = (
      window as Window & {
        Switchfrog?: { status: string; session: unknown };
      }
    ).Switchfrog;
    return { initialized: sdk?.status === "stopped", session: sdk?.session ?? null };
  });
  assert.deepEqual(snapshot, { initialized: true, session: null });
}

async function waitForPageCall(page: Page, type: string, count: number): Promise<void> {
  await page.waitForFunction(
    ({ callCount, callType }) =>
      (
        (
          window as Window & {
            __switchfrogCalls?: ReadonlyArray<Readonly<{ type?: string }>>;
          }
        ).__switchfrogCalls ?? []
      ).filter((call) => call.type === callType).length >= callCount,
    { callCount: count, callType: type },
  );
}

async function readCurrentSession(page: Page): Promise<{ sessionFingerprint: string }> {
  await page.waitForFunction(
    () => Boolean((window as Window & { Switchfrog?: { session?: unknown } }).Switchfrog?.session),
    undefined,
    { timeout: 10_000 },
  );
  return page.evaluate(async () => {
    const sdk = (
      window as Window & {
        Switchfrog?: { getSessionToken(): Promise<string | null> };
      }
    ).Switchfrog;
    const token = await sdk?.getSessionToken();
    if (!token) throw new Error("Switchfrog SDK v2 has no current Session");
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
    const sessionFingerprint = Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
    return { sessionFingerprint };
  });
}

async function pageSessionFingerprint(page: Page): Promise<string> {
  return (await readCurrentSession(page)).sessionFingerprint;
}

async function settledPredicate(predicate: () => boolean | Promise<boolean>): Promise<boolean> {
  try {
    return await predicate();
  } catch (error) {
    if (error instanceof Error && error.message.includes("Switchfrog operation was superseded")) {
      return false;
    }
    throw error;
  }
}

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  label: string,
  timeout = 10_000,
): Promise<void> {
  const deadline = Date.now() + timeout;
  while (!(await settledPredicate(predicate))) {
    if (Date.now() >= deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise<void>((resolve) => setTimeout(resolve, 25));
  }
}

function findSharedStore(tempRoot: string): string {
  return runCommand("pnpm", ["store", "path", "--silent"], tempRoot, {
    PNPM_HOME: process.env.PNPM_HOME,
  }).trim();
}

function copyInputTarball(tempRoot: string, inputTarball: string): string {
  if (!statSync(inputTarball).isFile()) {
    throw new TypeError("input tarball must be a regular file");
  }
  const tarballPath = join(tempRoot, "input.tgz");
  copyFileSync(inputTarball, tarballPath, constants.COPYFILE_EXCL);
  return tarballPath;
}

function packLocalPackage(tempRoot: string, sharedStore: string): string {
  const sourceRoot = join(tempRoot, "source");
  copyRegularFiles(packageRoot, sourceRoot, packageBuildSourceFiles);
  runCommand(
    "pnpm",
    [
      "install",
      "--frozen-lockfile",
      "--prefer-offline",
      "--store-dir",
      sharedStore,
      "--virtual-store-dir",
      join(sourceRoot, "node_modules", ".pnpm"),
    ],
    sourceRoot,
    { CI: "true" },
  );
  const nativeTypescriptVersion = /^npm:typescript@(7\.\S+)$/.exec(
    packageManifest.devDependencies["@typescript/native"] ?? "",
  )?.[1];
  assert.ok(nativeTypescriptVersion, "package must pin TypeScript 7 for @typescript/native");
  assert.equal(
    runCommand(join(sourceRoot, "node_modules", ".bin", "tsc"), ["--version"], sourceRoot).trim(),
    `Version ${nativeTypescriptVersion}`,
    "standalone package must select the native compiler",
  );
  assert.equal(
    runCommand("node", ["--version"], sourceRoot).trim(),
    `v${packageManifest.volta.node}`,
    "package builds on its pinned Node runtime",
  );
  const stdout = runCommand(
    "npm",
    ["pack", "--silent", "--json", "--pack-destination", tempRoot],
    sourceRoot,
    { npm_config_cache: join(tempRoot, "npm-cache") },
  );
  const results = parseNpmPackOutput(stdout);
  assert.equal(results.length, 1);
  const result = results[0]!;
  assert.deepEqual(result.files.map(({ path }) => path).sort(), expectedPackedFiles);
  const tarballPath = resolve(tempRoot, result.filename);
  assert.equal(dirname(tarballPath), tempRoot);
  assert.equal(statSync(tarballPath).isFile(), true);
  return tarballPath;
}

function parseNpmPackOutput(output: string): NpmPackResult[] {
  const jsonStart = output.lastIndexOf("\n[");
  const json = output.slice(jsonStart < 0 ? 0 : jsonStart + 1).trim();
  return JSON.parse(json) as NpmPackResult[];
}

function packageFiles(root: string, directory = root): string[] {
  return readdirSync(directory, { withFileTypes: true })
    .flatMap((entry) => {
      const path = join(directory, entry.name);
      if (entry.isSymbolicLink()) {
        throw new TypeError(`packed package contains a symlink: ${relative(root, path)}`);
      }
      if (entry.isDirectory()) return packageFiles(root, path);
      if (!entry.isFile()) {
        throw new TypeError(`packed package contains a non-file: ${relative(root, path)}`);
      }
      return [relative(root, path)];
    })
    .sort();
}

function assertInstalledPackagePaths(consumerRoot: string): void {
  const distRoot = join(consumerRoot, "node_modules", "@switchfrog", "better-auth", "dist");
  for (const filename of ["index.js", "client.js"]) {
    assertPathWithin(consumerRoot, join(distRoot, filename));
  }
}

function verifyConsumerTypes(consumerRoot: string, nodeBinary = process.execPath): void {
  runCommand(
    nodeBinary,
    [
      join(packageRoot, "node_modules", "typescript", "bin", "tsc6"),
      "--project",
      "example/tsconfig.json",
    ],
    consumerRoot,
  );
  runCommand(
    nodeBinary,
    [
      join(packageRoot, "node_modules", "@typescript", "native", "bin", "tsc"),
      "--project",
      "example/tsconfig.json",
    ],
    consumerRoot,
  );
}

function verifyConsumerRuntime(consumerRoot: string, node22Binary: string): void {
  runCommand(
    node22Binary,
    [
      "--input-type=module",
      "--eval",
      `
import assert from "node:assert/strict";
import { switchfrog } from "@switchfrog/better-auth";
import { switchfrogClient } from "@switchfrog/better-auth/client";
assert.equal(switchfrog({ secretKey: "sf_sk_runtime_floor" }).id, "switchfrog");
assert.equal(switchfrogClient().id, "switchfrog");
await assert.rejects(import("@switchfrog/server"), { code: "ERR_MODULE_NOT_FOUND" });
await assert.rejects(import("@switchfrog/browser"), { code: "ERR_MODULE_NOT_FOUND" });
assert.throws(() => switchfrog({ secretKey: "invalid" }), /secretKey/);
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
assert.equal(require("@switchfrog/better-auth").switchfrog, switchfrog);
assert.equal(require("@switchfrog/better-auth/client").switchfrogClient, switchfrogClient);
`,
    ],
    consumerRoot,
  );
}

function bundleBrowserEntry(consumerRoot: string): void {
  runCommand(
    join(packageRoot, "node_modules", ".bin", "tsdown"),
    ["--config", "example/tsdown.config.mjs"],
    consumerRoot,
  );
  assert.equal(statSync(join(consumerRoot, "example", "dist", "client.js")).isFile(), true);
}

function assertPathWithin(root: string, path: string): void {
  const realRoot = realpathSync(root);
  const realPath = realpathSync(path);
  const pathFromRoot = relative(realRoot, realPath);
  assert.equal(
    pathFromRoot !== "" &&
      pathFromRoot !== ".." &&
      !pathFromRoot.startsWith(`..${sep}`) &&
      !isAbsolute(pathFromRoot),
    true,
    `${realPath} must be beneath ${realRoot}`,
  );
}

function copyRegularFiles(
  sourceRoot: string,
  destinationRoot: string,
  paths: readonly string[],
): void {
  for (const path of paths) {
    const sourcePath = join(sourceRoot, path);
    const information = lstatSync(sourcePath, { throwIfNoEntry: false });
    if (!information || information.isSymbolicLink() || !information.isFile()) {
      throw new TypeError(`expected a regular source file: ${path}`);
    }
    const destinationPath = join(destinationRoot, path);
    mkdirSync(dirname(destinationPath), { recursive: true });
    copyFileSync(sourcePath, destinationPath);
  }
}

function safeEnvironment(cwd: string, overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const inherited: NodeJS.ProcessEnv = {};
  for (const name of [
    "COREPACK_HOME",
    "HOME",
    "LOCALAPPDATA",
    "PATH",
    "Path",
    "SystemRoot",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "XDG_CACHE_HOME",
  ]) {
    const value = process.env[name];
    if (value !== undefined) inherited[name] = value;
  }
  const nullDevice = process.platform === "win32" ? "NUL" : "/dev/null";
  return {
    ...inherited,
    XDG_CONFIG_HOME: join(cwd, ".switchfrog-empty-config"),
    npm_config_globalconfig: nullDevice,
    npm_config_registry: "https://registry.npmjs.org/",
    npm_config_userconfig: join(cwd, ".switchfrog-empty-npmrc"),
    pnpm_config_globalconfig: nullDevice,
    pnpm_config_registry: "https://registry.npmjs.org/",
    pnpm_config_userconfig: join(cwd, ".switchfrog-empty-pnpmrc"),
    ...overrides,
    COREPACK_ENABLE_NETWORK: "0",
    npm_config_offline: "true",
    npm_config_update_notifier: "false",
    NODE_OPTIONS: "--max-old-space-size=4096",
  };
}

function runCommand(
  command: string,
  arguments_: readonly string[],
  cwd: string,
  environment: NodeJS.ProcessEnv = {},
): string {
  const result = spawnSync(command, arguments_, {
    cwd,
    encoding: "utf8",
    env: safeEnvironment(cwd, environment),
    maxBuffer: 20 * 1_024 * 1_024,
  });
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(
      `${command} ${arguments_.join(" ")} exited ${String(result.status)}\n${output}`,
    );
  }
  return result.stdout ?? "";
}
