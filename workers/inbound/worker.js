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

export default {
  async email(message, env) {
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

    if (res && res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 429) {
      let reason = "Message refused";
      try {
        reason = (await res.json()).reject || reason;
      } catch {}
      message.setReject(reason);
      return;
    }

    // The server is down, busy or misconfigured. Customer mail still reaches
    // the owner. An owner reply cannot go out without the server, so it
    // bounces back to the owner with a note to send it again.
    console.log("aliaszero failed", res ? res.status : "no response");
    if (env.FALLBACK_TO && !isReplyAddress(message.to, env.REPLY_PREFIX)) {
      await message.forward(env.FALLBACK_TO);
      return;
    }
    message.setReject("Temporary problem delivering this reply, please send it again later");
  },
};
