// aliaszero inbound Email Worker.
//
// Cloudflare Email Routing hands every message for support@ and reply+*@ to
// this Worker. It posts the raw message, signed, to the aliaszero server and
// turns the server's answer into delivery or rejection.
//
// Settings (wrangler.toml [vars] and secrets):
//   ALIASZERO_URL      https://buildforpeople.dev/aliaszero/inbound
//   ALIASZERO_SECRET   the same value as ALIASZERO_SECRET on the server (secret)
//   FALLBACK_TO      a verified Email Routing destination, for example the
//                    owner's Proton address. If the server cannot be reached,
//                    customer mail goes here directly so nothing is lost.
//   REPLY_PREFIX     "reply+" unless the server uses another prefix
//   ALIASZERO_FALLBACK "forward" (default) sends customer mail to FALLBACK_TO
//                    when the server is down. "off" refuses it instead, so
//                    no mail ever skips the relay.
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

async function fallback(message, env, why) {
  console.log("aliaszero fallback", why);
  const off = String(env.ALIASZERO_FALLBACK || "forward").toLowerCase() === "off";
  if (!off && env.FALLBACK_TO && !isReplyAddress(message.to, env.REPLY_PREFIX)) {
    const h = new Headers();
    h.set("X-AliasZero-Fallback", why + ". This copy skipped the relay, so do not reply to it from your personal address.");
    await message.forward(env.FALLBACK_TO, h);
    return;
  }
  message.setReject("Temporary problem delivering this message, please send it again later");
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
          "X-AliasZero-From": message.from,
          "X-AliasZero-To": message.to,
          "X-AliasZero-Signature": sig,
        },
        body,
      });
    } catch (err) {
      console.log("aliaszero unreachable", String(err));
    }

    if (res && res.ok) return;

    if (res && res.status === 401) return fallback(message, env, "the relay rejected the signature, check that ALIASZERO_SECRET matches on both sides");

    if (res && res.status >= 400 && res.status < 500 && res.status !== 429) {
      let reason = "Message refused";
      try {
        reason = (await res.json()).reject || reason;
      } catch {}
      message.setReject(reason);
      return;
    }

    // The server is down or busy. Customer mail still reaches the owner,
    // marked as a fallback copy. An owner reply cannot go out without the
    // server, so it bounces back to the owner with a note to send it again.
    return fallback(message, env, "the relay is unreachable or busy (" + (res ? res.status : "no response") + ")");
  },
};
