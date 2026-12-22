# Switchfrog for Better Auth

Associate the signed-in Better Auth user with the current Switchfrog SDK v2 Session. The browser plugin follows your Better Auth session, and the server plugin verifies the association with Switchfrog after reading the authoritative Better Auth session.

Requires Switchfrog SDK v2, Better Auth 1.7.17 or later in 1.x, and Node 22.14 or later for Node applications. The package is ESM. On supported Node versions, `require()` can also load its exports.

## Install the adapter

To install from [the v2 source](https://github.com/switchfrog/switchfrog-better-auth), build a tarball in the checkout using the Node and pnpm versions pinned in the repository:

```sh
pnpm install --frozen-lockfile
pnpm pack
```

In your Better Auth application, install the resulting file:

```sh
npm install /path/to/switchfrog-better-auth-0.1.0.tgz
```

If version 0.1.0 is available on npm, you can instead run `npm install @switchfrog/better-auth@0.1.0`. The adapter works with the hosted Switchfrog browser SDK and verifies identity through the v2 HTTP API. Neither the Browser nor Server SDK npm package is required.

## Add the plugins

In your application's Better Auth server configuration, add the plugin alongside your other auth plugins. Load `secretKey` from server configuration.

```ts
import { betterAuth } from "better-auth";
import { switchfrog } from "@switchfrog/better-auth";

export const auth = betterAuth({
  ...authOptions,
  plugins: [...(authOptions.plugins ?? []), switchfrog({ secretKey })],
});
```

In your application's Better Auth client configuration, add the client plugin.

```ts
import { createAuthClient } from "better-auth/client";
import { switchfrogClient } from "@switchfrog/better-auth/client";

export const authClient = createAuthClient({
  ...authClientOptions,
  plugins: [...(authClientOptions.plugins ?? []), switchfrogClient()],
});
```

Initialize the hosted SDK and attach the adapter once from your browser application's entry point. Copy the SDK URL and publishable key from the same Site. The following example starts collection immediately. For CMP installations, pass `{ autoStart: false }` to `init()` and apply the visitor’s choice with the [consent guide](https://docs.switchfrog.com/sdk/consent-and-stop).

```js
const script = document.createElement("script");
script.src = "https://api.switchfrog.com/sdk/v2.js";
script.async = true;
script.onload = () => {
  const sdk = window.Switchfrog;
  if (!sdk) return;
  sdk.init("sf_pk_your_publishable_key");
  authClient.switchfrog.attach(sdk);
};
document.head.appendChild(script);
```

If your application already initializes the SDK, call `authClient.switchfrog.attach(sdk)` there instead. Keep the adapter attached during temporary collection pauses. Call the returned detach function on teardown. To switch Sites, also call `sdk.close()` before initializing the next Site.

### Optional npm browser loader

Use this alternative only if your application already has `@switchfrog/browser`. Otherwise, use the hosted script above. Handle loader failures separately from sign-in so they don't block authentication.

```ts
import { loadSwitchfrog } from "@switchfrog/browser";

const sdk = await loadSwitchfrog().catch(() => null);
if (sdk) {
  sdk.init("sf_pk_your_publishable_key");
  authClient.switchfrog.attach(sdk);
}
```

### React and Next.js

Create the auth client with `better-auth/react`. If a Client Component owns the attachment, pass it the initialized SDK through React state instead of attaching in the script's load callback. Start with `sdk` set to `null` and update it after `sdk.init()` runs.

```tsx
useEffect(() => {
  if (!sdk) return;
  return authClient.switchfrog.attach(sdk);
}, [sdk]);
```

### Vue and Nuxt

Create the auth client with `better-auth/vue`. Attach from your browser-only entry point or a client plugin. For a component-owned integration, call the detach function when the component unmounts.

## Consent

Use the [CMP integration example](https://docs.switchfrog.com/sdk/consent-and-stop#apply-the-cmp-decision) when your consent manager controls collection. Keep the Better Auth adapter attached while collection is stopped. It applies the current resolved auth state once a Switchfrog Session is available.

## Identity behavior

The browser declares the Better Auth user ID and, if you use the Organization plugin, the active Organization ID as the Switchfrog Account ID. These values are unverified until the server checks the Better Auth session and active organization membership and verifies the association with Switchfrog. During impersonation, the original actor is the Switchfrog user and membership is checked for the effective user.

By default, signing out resets the current Session's signed-in identity. To start a new anonymous Session when someone signs out on a shared device, configure `switchfrogClient({ resetSessionOnSignOut: true })`.

If the server requests Session confirmation, the adapter awaits one forced token refresh and retries the identity check once with any confirmed token.

## Options

| Plugin | Option | Description |
| --- | --- | --- |
| Server | `secretKey: string` | Site secret key. Keep it in server configuration. |
| Server | `apiUrl?: string` | Alternate Switchfrog API base URL. The default is `https://api.switchfrog.com`. |
| Client | `resetSessionOnSignOut?: boolean` | Start a new anonymous Session after a confirmed sign-out. Defaults to `false`. |

Read the [integration guide](https://docs.switchfrog.com/sdk/integrations/better-auth) for identity and consent details.

## Run the example

Use the Node version in `.nvmrc` and the pnpm version in `package.json`. Set the local example values listed in `.env.example`, then run `pnpm dev`. The example uses a temporary SQLite database and exposes a consent panel when you open it with `?consent-demo`.

## Verify and release

Run `pnpm install --frozen-lockfile`, `pnpm exec playwright install chromium`, then `pnpm verify`. The adapter calls the v2 identity endpoint directly. You can use the hosted browser SDK or the npm loader in your application. The publish workflow runs the same package verifier and publishes its resulting archive with npm provenance.

This project is licensed under [Apache-2.0](./LICENSE).
