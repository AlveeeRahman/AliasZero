// Serves an MTA-STS policy (RFC 8461) at
// https://mta-sts.YOUR-DOMAIN/.well-known/mta-sts.txt from a Cloudflare Worker.
// Set MODE, MX and MAX_AGE as Worker variables; `aliaszero mta-sts` prints the
// values for your domain. Add mta-sts.YOUR-DOMAIN as the Worker's custom domain.

const MODES = new Set(["testing", "enforce", "none"]);
const MAX_AGE_LIMIT = 31557600;
const PATH = "/.well-known/mta-sts.txt";

function mxList(env) {
  return String(env.MX || "")
    .split(",")
    .map((m) => m.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);
}

function validMX(m) {
  const host = m.startsWith("*.") ? m.slice(2) : m;
  return host.includes(".") && !/[\s*]/.test(host) && host.split(".").every((l) => l.length > 0 && l.length <= 63);
}

// configProblem says what is wrong with the Worker's variables, or "" when
// they make a valid policy.
export function configProblem(env) {
  const mode = String(env.MODE || "");
  if (!MODES.has(mode)) return `MODE must be testing, enforce or none, not "${mode}"`;
  const mx = mxList(env);
  if (mode !== "none" && mx.length === 0) return "MX lists no host";
  const bad = mx.find((m) => !validMX(m));
  if (bad) return `MX "${bad}" is not a host name or *.host name`;
  const age = String(env.MAX_AGE || "");
  if (!/^[0-9]{1,10}$/.test(age) || Number(age) < 1 || Number(age) > MAX_AGE_LIMIT) {
    return `MAX_AGE must be seconds from 1 to ${MAX_AGE_LIMIT}`;
  }
  return "";
}

// policyText builds the policy file with CRLF line ends.
export function policyText(env) {
  const lines = ["version: STSv1", `mode: ${env.MODE}`, ...mxList(env).map((m) => `mx: ${m}`), `max_age: ${Number(env.MAX_AGE)}`];
  return lines.join("\r\n") + "\r\n";
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== PATH || (request.method !== "GET" && request.method !== "HEAD")) {
      return new Response("Not found\n", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    const problem = configProblem(env);
    if (problem) {
      // Senders treat a failed fetch as no policy, which is safer than a
      // wrong one. The reason goes to the Worker's log, not to the sender.
      console.error("mta-sts: " + problem);
      return new Response("Policy not configured\n", { status: 503, headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    return new Response(request.method === "HEAD" ? null : policyText(env), {
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" },
    });
  },
};
