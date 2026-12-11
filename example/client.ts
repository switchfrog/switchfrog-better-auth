import { createAuthClient } from "better-auth/client";
import { organizationClient } from "better-auth/client/plugins";
import { switchfrogClient, type SwitchfrogBrowser } from "@switchfrog/better-auth/client";

type HostedBrowser = SwitchfrogBrowser & {
  init(key: string, options?: { autoStart?: boolean; apiUrl?: string }): HostedBrowser;
  start(): void;
  stop(): void;
};

const controls = document.querySelector<HTMLFieldSetElement>("#controls")!;
const status = document.querySelector<HTMLOutputElement>("#status")!;
const activeOrganization = document.querySelector<HTMLSelectElement>("#active-organization")!;
const authState = document.querySelector<HTMLElement>("#auth-state")!;
const organizationState = document.querySelector<HTMLElement>("#organization-state")!;
const collectionState = document.querySelector<HTMLElement>("#collection-state")!;
function setStatus(message: string, error = false): void {
  status.value = message;
  status.dataset.error = String(error);
}

function resultMessage(result: { error?: { message?: string } | null }): string | null {
  return result.error ? (result.error.message ?? "The request failed. Try again.") : null;
}

async function submit(button: HTMLButtonElement, action: () => Promise<void>): Promise<void> {
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  try {
    await action();
  } catch {
    setStatus("The request could not complete. Check your connection and try again.", true);
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}

async function bootstrap(): Promise<void> {
  const response = await fetch("/config.json");
  if (!response.ok) throw new Error("Configuration is unavailable. Restart the example server.");
  const configuration: unknown = await response.json();
  const publishableKey =
    typeof configuration === "object" &&
    configuration !== null &&
    typeof (configuration as { publishableKey?: unknown }).publishableKey === "string"
      ? (configuration as { publishableKey: string }).publishableKey.trim()
      : "";
  if (!publishableKey.startsWith("sf_pk_") || publishableKey.length === 6) {
    throw new Error("Set SWITCHFROG_PUBLISHABLE_KEY in .env and restart the example server.");
  }
  const settings = configuration as { apiUrl?: unknown };
  const apiUrl = typeof settings.apiUrl === "string" ? settings.apiUrl : undefined;
  const consentDemo = new URLSearchParams(location.search).has("consent-demo");
  const permission = document.querySelector<HTMLSelectElement>("#collection-permission")!;
  const auth = createAuthClient({
    baseURL: `${location.origin}/api/auth`,
    plugins: [
      organizationClient(),
      switchfrogClient({
        resetSessionOnSignOut: new URLSearchParams(location.search).has(
          "reset-session-on-sign-out",
        ),
      }),
    ],
  });

  let sdk: HostedBrowser | undefined;
  const applyPermission = () => {
    if (!consentDemo || !permission.value) return;
    const allowed = permission.value === "allowed";
    collectionState.textContent = allowed ? "Allowed" : "Blocked";
    if (sdk) {
      if (allowed) sdk.start();
      else sdk.stop();
      setStatus(allowed ? "Collection allowed." : "Collection blocked.");
    }
  };
  const connect = () => {
    const hosted = (window as Window & { Switchfrog?: HostedBrowser }).Switchfrog;
    if (sdk || !hosted?.version.startsWith("2.")) return;
    hosted.init(publishableKey, {
      ...(apiUrl === undefined ? {} : { apiUrl }),
      ...(consentDemo ? { autoStart: false } : {}),
    });
    auth.switchfrog.attach(hosted);
    sdk = hosted;
    if (consentDemo) applyPermission();
    else collectionState.textContent = "Allowed";
  };

  if (consentDemo) {
    document.querySelector<HTMLFieldSetElement>("#consent-demo")!.hidden = false;
    collectionState.textContent = "Waiting for your decision";
    permission.addEventListener("change", applyPermission);
  }
  document.getElementById("switchfrog-sdk-v2")?.addEventListener("load", connect, { once: true });
  connect();

  let organizationOwner: string | undefined;
  let stopOrganizations: (() => void) | undefined;
  const showActiveOrganization = () => {
    const session = auth.useSession.get();
    if (session.error) {
      organizationState.textContent = "Session unavailable";
      return;
    }
    if (organizationOwner && auth.useListOrganizations.get().error) {
      organizationState.textContent = "Organization list unavailable";
      return;
    }
    const activeId = session.data?.session.activeOrganizationId;
    organizationState.textContent = activeId
      ? ([...activeOrganization.options].find((option) => option.value === activeId)?.text ??
        "Active organization")
      : "None";
  };
  auth.useSession.subscribe(({ data, error, isPending, isRefetching }) => {
    if (isPending || isRefetching) return;
    authState.textContent = error ? "Session unavailable" : (data?.user.email ?? "Signed out");
    const userId = error ? undefined : data?.user.id;
    if (organizationOwner !== userId) {
      stopOrganizations?.();
      stopOrganizations = undefined;
      organizationOwner = userId;
      activeOrganization.replaceChildren(new Option("Select an organization", ""));
      if (userId) {
        // Use Better Auth's own query store; do not keep a second membership cache.
        void auth.useListOrganizations.get().refetch();
        stopOrganizations = auth.useListOrganizations.subscribe((result) => {
          if (result.isPending || result.isRefetching) return;
          if (result.error) {
            showActiveOrganization();
            return;
          }
          const selected = activeOrganization.value;
          activeOrganization.replaceChildren(
            new Option("Select an organization", ""),
            ...(result.data ?? []).map(
              (organization) => new Option(organization.name, organization.id),
            ),
          );
          activeOrganization.value =
            selected || auth.useSession.get().data?.session.activeOrganizationId || "";
          showActiveOrganization();
        });
      }
    }
    showActiveOrganization();
  });

  const signUp = document.querySelector<HTMLFormElement>("#sign-up")!;
  const signIn = document.querySelector<HTMLFormElement>("#sign-in")!;
  const organization = document.querySelector<HTMLFormElement>("#organization")!;
  const active = document.querySelector<HTMLFormElement>("#active-organization-form")!;
  const signOut = document.querySelector<HTMLButtonElement>("#sign-out")!;

  signUp.addEventListener("submit", (event) => {
    event.preventDefault();
    void submit(signUp.querySelector("button")!, async () => {
      const form = new FormData(signUp);
      const result = await auth.signUp.email({
        email: String(form.get("email") ?? ""),
        name: String(form.get("name") ?? ""),
        password: String(form.get("password") ?? ""),
      });
      const error = resultMessage(result);
      setStatus(error ?? "Account created.", error !== null);
    });
  });
  signIn.addEventListener("submit", (event) => {
    event.preventDefault();
    void submit(signIn.querySelector("button")!, async () => {
      const form = new FormData(signIn);
      const result = await auth.signIn.email({
        email: String(form.get("email") ?? ""),
        password: String(form.get("password") ?? ""),
      });
      const error = resultMessage(result);
      setStatus(error ?? "Signed in.", error !== null);
    });
  });
  organization.addEventListener("submit", (event) => {
    event.preventDefault();
    void submit(organization.querySelector("button")!, async () => {
      const form = new FormData(organization);
      const result = await auth.organization.create({
        keepCurrentActiveOrganization: true,
        name: String(form.get("name") ?? ""),
        slug: String(form.get("slug") ?? ""),
      });
      const error = resultMessage(result);
      if (!error && result.data) {
        if (![...activeOrganization.options].some((option) => option.value === result.data.id)) {
          activeOrganization.add(new Option(result.data.name, result.data.id));
        }
        activeOrganization.value = result.data.id;
      }
      setStatus(error ?? "Organization created.", error !== null);
    });
  });
  active.addEventListener("submit", (event) => {
    event.preventDefault();
    void submit(active.querySelector("button")!, async () => {
      const result = await auth.organization.setActive({
        organizationId: activeOrganization.value,
      });
      const error = resultMessage(result);
      setStatus(error ?? "Active organization updated.", error !== null);
    });
  });
  signOut.addEventListener("click", () => {
    void submit(signOut, async () => {
      // The adapter resets identity only after the auth store resolves signed out.
      // With resetSessionOnSignOut enabled, the adapter starts a new Session.
      const result = await auth.signOut();
      const error = resultMessage(result);
      if (!error) activeOrganization.replaceChildren(new Option("Select an organization", ""));
      setStatus(error ?? "Signed out.", error !== null);
    });
  });

  controls.disabled = false;
  setStatus("Ready.");
}

void bootstrap().catch((error: unknown) =>
  setStatus(error instanceof Error ? error.message : "Configuration is unavailable.", true),
);
