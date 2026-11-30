// Browser entry point. It holds no secret: it posts the form as JSON to your
// own backend, and your backend calls AliasZero with the server client.

import { normalizeContact, validateContact, type ContactInput, type ContactResponse } from "./contact.js";

export * from "./contact.js";

export interface SubmitOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
  /** Skip the checks in the browser. The server checks again either way. */
  skipValidation?: boolean;
}

/** submitContact posts contact input to your backend endpoint, for example "/api/contact". */
export async function submitContact(endpoint: string, input: ContactInput, o: SubmitOptions = {}): Promise<ContactResponse> {
  const c = normalizeContact(input as unknown as Record<string, unknown>);
  if (!o.skipValidation) {
    const errors = validateContact(c);
    if (Object.keys(errors).length) return { ok: false, errors };
  }
  let res: Response;
  try {
    res = await (o.fetch ?? globalThis.fetch)(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(c),
      signal: o.signal,
    });
  } catch {
    return { ok: false, error: "Could not reach the server. Check your connection and try again." };
  }
  try {
    const data = (await res.json()) as ContactResponse;
    if (typeof data === "object" && data && "ok" in data) return data;
  } catch {
    // fall through
  }
  return { ok: false, error: `Unexpected answer from the server (HTTP ${res.status}).` };
}
