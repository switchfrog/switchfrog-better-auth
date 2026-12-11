import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { organization } from "better-auth/plugins";
import type { DatabaseSync } from "node:sqlite";

import { switchfrog } from "@switchfrog/better-auth";

export async function createExampleAuth(
  options: Readonly<{
    baseURL: string;
    betterAuthSecret: string;
    database: DatabaseSync;
    secretKey: string;
    apiUrl?: string;
  }>,
) {
  const configuration = {
    basePath: "/api/auth",
    baseURL: options.baseURL,
    database: options.database,
    emailAndPassword: { enabled: true },
    plugins: [
      organization(),
      switchfrog({
        secretKey: options.secretKey,
        ...(options.apiUrl === undefined ? {} : { apiUrl: options.apiUrl }),
      }),
    ],
    secret: options.betterAuthSecret,
  } satisfies BetterAuthOptions;
  // Migrate the disposable database before Better Auth checks its schema.
  await (await getMigrations(configuration)).runMigrations();
  return betterAuth(configuration);
}
