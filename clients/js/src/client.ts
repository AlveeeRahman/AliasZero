// Server-side client for the AliasZero inbound API. It holds the shared
// secret, so it refuses to run in a browser.

import { buildContactMessage } from "./message.js";
import { asciiLower } from "./fold.js";
import { normalizeContact, validateContact, type ContactErrors, type ContactInput } from "./contact.js";
import { headerValue, sign, toBytes, type Body } from "./signature.js";

export type HandledStatus = "forwarded" | "replied" | "dropped" | "duplicate";

/** Base class for every error the client throws. */
export class AliasZeroError extends Error {
  constructor(message: string, readonly httpStatus?: number) {
    super(message);
    this.name = new.target.name;
  }
}
/** The relay refused the message for good (HTTP 413 or 422). Do not retry. */
export class AliasZeroRejected extends AliasZeroError {}
/** Bad secret, or the clocks are more than five minutes apart (HTTP 401). */
export class AliasZeroAuthError extends AliasZeroError {}
/** The request was malformed (HTTP 400). */
export class AliasZeroBadRequest extends AliasZeroError {}
/** Network failure, timeout or a 5xx. Safe to retry later. */
export class AliasZeroTemporaryError extends AliasZeroError {}
/** The contact input failed validation. Nothing was sent. */
export class AliasZeroValidationError extends AliasZeroError {
  constructor(readonly errors: ContactErrors) {
    super("contact input is not valid");
  }
}

export interface ClientOptions {
  /** Full URL of the inbound endpoint, for example http://127.0.0.1:8090/inbound or https://example.com/aliaszero/inbound. */
  endpoint: string;
  /** ALIASZERO_SECRET. Read it from an environment variable, never from code. */
  secret: string;
  /** Default support address for contact form messages, for example support@example.com. */
  supportAddress?: string;
  /** Request timeout. Default 30 seconds. */
  timeoutMs?: number;
  /** Health URL. Defaults to the endpoint with /inbound replaced by /healthz. */
  healthUrl?: string;
  fetch?: typeof fetch;
  /** Clock in milliseconds, for tests. */
  now?: () => number;
}

export interface SendOptions {
  /** Envelope recipient: a support address or a reply address. */
  to: string;
  /** Envelope sender. May be empty. */
  from?: string;
  signal?: AbortSignal;
}

/**
 * plainHttpWarning explains the risk when the endpoint uses http:// to a host
 * other than this machine, where anyone on the path can read the message. It
 * only warns, because a private network between two containers can be fine.
 */
export function plainHttpWarning(endpoint: string): string {
  let u: URL;
  try {
    u = new URL(endpoint);
  } catch {
    return "";
  }
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (u.protocol !== "http:" || host === "localhost" || host === "::1" || host.startsWith("127.")) return "";
  return `AliasZero: ${u.host} is reached over plain http, so the message travels unencrypted. Use https:// unless this is a private network you control.`;
}

export function inBrowser(): boolean {
  const g = globalThis as { window?: { document?: unknown } };
  return typeof g.window !== "undefined" && typeof g.window.document !== "undefined";
}

export class AliasZeroClient {
  private readonly opts: Required<Pick<ClientOptions, "endpoint" | "secret" | "timeoutMs">> & ClientOptions;

  constructor(opts: ClientOptions) {
    if (inBrowser()) {
      throw new AliasZeroError(
        "AliasZeroClient holds ALIASZERO_SECRET and must not run in a browser. Post the form to your own backend and use @aliaszero/client/browser there.",
      );
    }
    if (!opts.endpoint) throw new AliasZeroError("endpoint is required");
    if (!opts.secret || opts.secret.length < 32) throw new AliasZeroError("secret must be at least 32 characters, the same rule the server uses");
    const warning = plainHttpWarning(opts.endpoint);
    if (warning) console.warn(warning);
    this.opts = { timeoutMs: 30_000, ...opts };
  }

  private fetcher(): typeof fetch {
    return this.opts.fetch ?? globalThis.fetch;
  }

  /** send posts one raw RFC 5322 message, signed, and returns what the relay did. */
  async send(raw: Body, o: SendOptions): Promise<{ status: HandledStatus }> {
    const body = toBytes(raw);
    const from = o.from ?? "";
    const ts = Math.floor((this.opts.now ?? Date.now)() / 1000).toString();
    const sig = await sign(this.opts.secret, ts, from, o.to, body);
    const timeout = AbortSignal.timeout(this.opts.timeoutMs);
    const signal = o.signal ? AbortSignal.any([o.signal, timeout]) : timeout;

    let res: Response;
    try {
      res = await this.fetcher()(this.opts.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "message/rfc822",
          "User-Agent": "aliaszero-js/0.1",
          "X-AliasZero-Timestamp": ts,
          "X-AliasZero-From": headerValue(from),
          "X-AliasZero-To": headerValue(o.to),
          "X-AliasZero-Signature": sig,
        },
        body: body as BodyInit,
        signal,
      });
    } catch (err) {
      throw new AliasZeroTemporaryError(`AliasZero unreachable: ${String(err)}`);
    }

    let data: { status?: string; reject?: string; error?: string } = {};
    try {
      data = await res.json();
    } catch {
      // A proxy in the way may answer with HTML. The status code still decides.
    }
    if (res.ok && (data.status === "forwarded" || data.status === "replied" || data.status === "dropped" || data.status === "duplicate")) {
      return { status: data.status };
    }
    const why = data.reject ?? data.error ?? `HTTP ${res.status}`;
    if (res.status === 413 || res.status === 422) throw new AliasZeroRejected(why, res.status);
    if (res.status === 401) throw new AliasZeroAuthError(why, res.status);
    if (res.status === 400) throw new AliasZeroBadRequest(why, res.status);
    throw new AliasZeroTemporaryError(why, res.status);
  }

  /**
   * submitContact checks contact form input, builds the message and sends it
   * to the support address. A filled honeypot returns "ignored" and sends nothing.
   */
  async submitContact(
    input: ContactInput | Record<string, unknown>,
    o: { to?: string; defaultSubject?: string; signal?: AbortSignal } = {},
  ): Promise<{ status: HandledStatus | "ignored"; messageId?: string }> {
    const c = normalizeContact(input as Record<string, unknown>);
    if (c.website) return { status: "ignored" };
    const errors = validateContact(c);
    const to = o.to ?? this.opts.supportAddress;
    // The relay takes mail from its own domain for its own, so a visitor
    // who types an address there would never be heard. This message wins
    // over the others for the email field, also for "x@support.domain."
    if (to && domainOf(c.email) && domainOf(c.email) === domainOf(to)) errors.email = OWN_ADDRESS_ERROR;
    if (Object.keys(errors).length) throw new AliasZeroValidationError(errors);
    if (!to) throw new AliasZeroError("no support address: pass supportAddress to the client or `to` here");
    const msg = buildContactMessage(c, { to, defaultSubject: o.defaultSubject });
    const res = await this.send(msg.raw, { to: msg.envelopeTo, from: msg.envelopeFrom, signal: o.signal });
    return { ...res, messageId: msg.messageId };
  }

  /** health returns true when GET /healthz answers "ok". It works only where /healthz is reachable, normally the server's own host. */
  async health(): Promise<boolean> {
    const url = this.opts.healthUrl ?? this.opts.endpoint.replace(/\/inbound\/?$/, "/healthz");
    try {
      const res = await this.fetcher()(url, { signal: AbortSignal.timeout(this.opts.timeoutMs) });
      return res.ok && (await res.text()).trim() === "ok";
    } catch {
      return false;
    }
  }
}

/** The message for a contact form sender on the support address's own domain. It matches the other clients. */
export const OWN_ADDRESS_ERROR = "Please enter your own email address.";

/** The domain of `addr` ("Name <a@b>" too), lower case, without a final dot. */
function domainOf(addr: string): string {
  let a = addr.trim();
  const i = a.lastIndexOf("<");
  if (i >= 0 && a.endsWith(">")) a = a.slice(i + 1, -1);
  const at = a.lastIndexOf("@");
  return at < 0 ? "" : asciiLower(a.slice(at + 1)).replace(/\.$/, "");
}
