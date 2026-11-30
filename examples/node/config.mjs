// Settings come from the environment, so the secret never sits in code.
//   ALIASZERO_ENDPOINT        e.g. http://127.0.0.1:8090/inbound on the VM itself
//   ALIASZERO_SECRET          the same value as on the AliasZero server
//   ALIASZERO_SUPPORT_ADDRESS e.g. support@buildforpeople.dev
//   ALLOWED_ORIGINS           optional, comma separated, for a frontend on another origin
import { AliasZeroClient } from "@aliaszero/client/node";

export function clientFromEnv(env = process.env) {
  for (const k of ["ALIASZERO_ENDPOINT", "ALIASZERO_SECRET", "ALIASZERO_SUPPORT_ADDRESS"]) {
    if (!env[k]) throw new Error(`${k} is not set`);
  }
  return new AliasZeroClient({
    endpoint: env.ALIASZERO_ENDPOINT,
    secret: env.ALIASZERO_SECRET,
    supportAddress: env.ALIASZERO_SUPPORT_ADDRESS,
  });
}

export function allowedOrigins(env = process.env) {
  return (env.ALLOWED_ORIGINS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}
