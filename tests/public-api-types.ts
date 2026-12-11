import { betterAuth } from "better-auth";
import { createAuthClient } from "better-auth/client";
import { createAuthClient as createReactAuthClient } from "better-auth/react";
import { createAuthClient as createVueAuthClient } from "better-auth/vue";
import { organizationClient } from "better-auth/client/plugins";
import { switchfrog } from "../src/index";
import {
  switchfrogClient,
  type SwitchfrogBrowser,
  type SwitchfrogClientOptions,
} from "../src/client";

const client = createAuthClient({
  plugins: [organizationClient(), switchfrogClient()],
});

void client.organization.setActive({ organizationId: "organization" });
// @ts-expect-error Organization identifiers must remain strings.
void client.organization.setActive({ organizationId: 123 });

const plugins = [organizationClient(), switchfrogClient()];
const reactClient = createReactAuthClient({ plugins });
const vueClient = createVueAuthClient({ plugins });
void reactClient.organization.setActive({ organizationId: "organization" });
void vueClient.organization.setActive({ organizationId: "organization" });
// @ts-expect-error React must preserve the organization plugin's parameter types.
void reactClient.organization.setActive({ organizationId: 123 });
// @ts-expect-error Vue must preserve the organization plugin's parameter types.
void vueClient.organization.setActive({ organizationId: 123 });

const server = betterAuth({ plugins: [switchfrog({ secretKey: "sf_sk_test" })] });
void server.api.identifySession({
  headers: new Headers(),
  body: { sessionToken: "session-token", expectedIdentityDigest: "0".repeat(64) },
});
void server.api.identifySession({
  headers: new Headers(),
  // @ts-expect-error SDK v2 has no tab Context.
  body: { contextId: "ctx_1234", sessionToken: "token", expectedIdentityDigest: "0".repeat(64) },
});
void betterAuth({
  plugins: [switchfrog({ secretKey: "sf_sk_test", apiUrl: "https://api.switchfrog.dev" })],
});

type Equal<Left, Right> =
  (<Value>() => Value extends Left ? 1 : 2) extends <Value>() => Value extends Right ? 1 : 2
    ? true
    : false;
const serverOptionsAreExact: Equal<
  Parameters<typeof switchfrog>[0],
  Readonly<{ secretKey: string; apiUrl?: string }>
> = true;
const identifyStatusIsExact: Equal<
  Awaited<ReturnType<typeof server.api.identifySession>>["status"],
  "verified" | "mismatch" | "missing"
> = true;
void serverOptionsAreExact;
void identifyStatusIsExact;

declare const sdk: SwitchfrogBrowser;
const adapterOptions: SwitchfrogClientOptions = { resetSessionOnSignOut: true };
const configuredClient = createAuthClient({ plugins: [switchfrogClient(adapterOptions)] });
const detach: () => void = configuredClient.switchfrog.attach(sdk);
detach();
reactClient.switchfrog.attach(sdk)();
vueClient.switchfrog.attach(sdk)();
// @ts-expect-error The one-object SDK provides both version and Session methods.
client.switchfrog.attach({ getClient: () => sdk });
// @ts-expect-error The attachment receives the SDK object, never a key.
client.switchfrog.attach("sf_pk_test");
// @ts-expect-error The SDK is passed to attach, not to switchfrogClient.
switchfrogClient({ sdk });
// @ts-expect-error The Site key belongs to SDK init.
switchfrogClient({ publishableKey: "sf_pk_test" });
// @ts-expect-error The CMP owns consent.
switchfrogClient({ waitForConsent: true });
// @ts-expect-error No SDK init action is exposed through Better Auth.
client.switchfrog.init("sf_pk_test");
