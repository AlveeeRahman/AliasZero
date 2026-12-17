// aliaszero inbound Email Worker.
//
// Cloudflare Email Routing hands every message for support@ and reply+*@ to
// this Worker. It posts the raw message, signed, to the aliaszero server and
// turns the server's answer into delivery or rejection.
//
// Settings (wrangler.toml [vars] and secrets):
//   ALIASZERO_URL      https://example.com/aliaszero/inbound
//   ALIASZERO_SECRET   the same value as ALIASZERO_SECRET on the server (secret)
//   FALLBACK_TO      a verified Email Routing destination, for example the
//                    owner's Proton address. Used only with
//                    ALIASZERO_FALLBACK=forward-unsafe: then, if the server
//                    cannot take a message, customer mail goes here directly.
//   REPLY_PREFIX     "reply+" unless the server uses another prefix
//   ALIASZERO_FALLBACK what happens when the server can't take a message.
//                    "retry" (the default) answers with a temporary SMTP
//                    error, so the sending server tries again later and the
//                    mail still goes through the relay. "forward" is read as
//                    "retry" since 1.6.0: a raw forward keeps the customer's
//                    From and Reply-To (Cloudflare's forward() can only add
//                    X- headers), so pressing Reply on it answered the
//                    customer from the owner's own address.
//                    "forward-unsafe" keeps that old raw forward to
//                    FALLBACK_TO. "off" refuses the mail for good.
//   ALIASES          optional, comma separated support addresses. When set,
//                    only mail to one of them is ever sent to FALLBACK_TO,
//                    even if Email Routing sends other addresses here.
//   ALIASZERO_TIMEOUT_MS optional, how long to wait for the server's answer,
//                    in milliseconds. 90000 (90 seconds) by default. When the
//                    wait runs out, the mail goes to fallback(), which by
//                    default tells the sending server to try again later.
//
// The server's answer decides what happens:
//   2xx            delivered.
//   413, 422       refused for good with the server's reason (setReject), for
//                  a message that is too large or that the relay refuses.
//   401, 3xx       a settings problem, handled by fallback() and flagged.
//   anything else  every other 4xx and 5xx, no answer, or a timeout goes to
//                  fallback(). A 4xx can come from a proxy or the web server
//                  in front of the relay, not from the relay, so it is never
//                  taken as a refusal of the message.
//
// The Worker fails closed. It only posts to an https:// URL with a secret of
// at least 32 characters, so customer mail and the signature never travel in
// clear text. When the setup is wrong or the server rejects the signature,
// it never sends mail around the relay without saying so: a fallback copy
// carries an X-AliasZero-Fallback header that says why.

const enc = new TextEncoder();

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// sign must match server.Sign: HMAC-SHA256 over
// "<unix seconds>\n<envelope from>\n<envelope to>\n<sha256 hex of body>".
export async function sign(secret, ts, from, to, body) {
  const bodyHash = hex(await crypto.subtle.digest("SHA-256", body));
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}\n${from}\n${to}\n${bodyHash}`)));
}

export function isReplyAddress(to, prefix) {
  return to.toLowerCase().startsWith((prefix || "reply+").toLowerCase());
}

// configProblem returns why the Worker settings are unsafe, or "" when they
// are fine.
export function configProblem(env) {
  if (!env.ALIASZERO_SECRET || env.ALIASZERO_SECRET.length < 32) return "ALIASZERO_SECRET is missing or shorter than 32 characters";
  let url;
  try {
    url = new URL(env.ALIASZERO_URL);
  } catch {
    return "ALIASZERO_URL is not a URL";
  }
  if (url.protocol !== "https:") return "ALIASZERO_URL must start with https://";
  if (url.username || url.password || url.search) return "ALIASZERO_URL must not carry a user name, password or query string";
  return "";
}

// fallbackAllowed says whether mail to this address may go straight to
// FALLBACK_TO. Owner replies never do, and with ALIASES set only the listed
// support addresses do.
export function fallbackMode(env) {
  const v = String(env.ALIASZERO_FALLBACK || "retry").trim().toLowerCase();
  if (v === "off" || v === "forward-unsafe") return v;
  return "retry";
}

export function fallbackAllowed(to, env) {
  if (fallbackMode(env) !== "forward-unsafe") return false;
  if (!env.FALLBACK_TO || isReplyAddress(to, env.REPLY_PREFIX)) return false;
  const list = String(env.ALIASES || "").split(",").map((a) => a.trim().toLowerCase()).filter(Boolean);
  return list.length === 0 || list.includes(String(to).toLowerCase());
}

// RetryLater is thrown so Email Routing answers with a temporary SMTP error
// and the sending server delivers the message again later.
export class RetryLater extends Error {}

async function fallback(message, env, why) {
  console.log("aliaszero fallback", why);
  if (fallbackMode(env) === "retry") {
    // No copy goes around the relay, so nothing can be answered from the
    // owner's own address. The sender's server keeps the mail and retries.
    throw new RetryLater("aliaszero relay unavailable, try again later: " + why);
  }
  if (fallbackAllowed(message.to, env)) {
    const h = new Headers();
    h.set("X-AliasZero-Fallback", why + ". This copy skipped the relay, so do not reply to it from your personal address.");
    await message.forward(env.FALLBACK_TO, h);
    return;
  }
  if (fallbackMode(env) === "forward-unsafe") {
    // Owner replies and unlisted addresses never skip the relay, so they wait
    // at the sender's server instead of bouncing.
    throw new RetryLater("aliaszero relay unavailable, try again later: " + why);
  }
  // off: setReject is a permanent 5xx error, so the sender gets a bounce and
  // does not retry. The text must not promise a retry.
  message.setReject("The support relay could not take this message, it was not delivered");
}

// relayReason is the short "error" text the relay puts in a JSON answer.
// Anything else, such as a proxy's error page, gives "", so no outside text
// lands in a log line or a fallback header.
export async function relayReason(res) {
  try {
    const why = (await res.json()).error;
    return typeof why === "string" && /^[a-z ]{1,60}$/.test(why) ? why : "";
  } catch {
    return "";
  }
}

// timeoutMs reads ALIASZERO_TIMEOUT_MS, or 90 seconds when it is unset or
// not a positive number.
export function timeoutMs(env) {
  const n = Number(env.ALIASZERO_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? n : 90000;
}

// fetch only takes header characters up to U+00FF, so a UTF-8 address goes
// in one byte per character. The server reads the bytes back as UTF-8, and
// the signature covers the original text.
export function headerValue(s) {
  let out = "";
  for (const b of new TextEncoder().encode(s)) out += String.fromCharCode(b);
  return out;
}

export default {
  async email(message, env) {
    const problem = configProblem(env);
    if (problem) return fallback(message, env, "relay settings problem: " + problem);

    const body = await new Response(message.raw).arrayBuffer();
    const ts = Math.floor(Date.now() / 1000).toString();
    const sig = await sign(env.ALIASZERO_SECRET, ts, message.from, message.to, body);

    let res = null;
    try {
      res = await fetch(env.ALIASZERO_URL, {
        method: "POST",
        headers: {
          "Content-Type": "message/rfc822",
          "User-Agent": "aliaszero-worker/1",
          "X-AliasZero-Timestamp": ts,
          "X-AliasZero-From": headerValue(message.from),
          "X-AliasZero-To": headerValue(message.to),
          "X-AliasZero-Signature": sig,
        },
        body,
        // A redirect is never followed, so the signed message cannot be
        // sent on to a host the URL did not name.
        redirect: "manual",
        // A server that never answers must not hold the mail until the
        // Worker is killed. A timeout goes to fallback() below.
        signal: AbortSignal.timeout(timeoutMs(env)),
      });
    } catch (err) {
      console.log("aliaszero unreachable", String(err));
    }

    if (res && res.ok) return;

    if (res && res.status >= 300 && res.status < 400) return fallback(message, env, "the relay answered with a redirect, check ALIASZERO_URL and the SSL/TLS mode");

    if (res && res.status === 401) return fallback(message, env, "the relay rejected the signature, check that ALIASZERO_SECRET matches on both sides");

    // Only the relay's own refusals are permanent. Any other 4xx, from a
    // proxy or the web server in front of the relay, goes to fallback().
    if (res && (res.status === 413 || res.status === 422)) {
      let reason = "Message refused";
      try {
        reason = (await res.json()).reject || reason;
      } catch {}
      message.setReject(reason);
      return;
    }

    // The server is down, busy, timed out or answered with another status.
    // fallback() decides by ALIASZERO_FALLBACK:
    // retry later (default), a marked raw copy (forward-unsafe), or a bounce (off).
    // The relay's own reason, such as its daily sending limit, goes into the
    // log so a delay can be told apart from an outage.
    const said = res ? await relayReason(res) : "";
    return fallback(message, env, "the relay is unreachable or busy (" + (res ? res.status : "no response") + (said ? ": " + said : "") + ")");
  },
};
