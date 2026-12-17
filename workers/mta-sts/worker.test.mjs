// Run: node --test workers/mta-sts/worker.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { configProblem, policyText } from "./worker.js";

const env = { MODE: "testing", MX: "mx1.example.com, *.mx.example.net.", MAX_AGE: "86400" };

test("serves the policy with CRLF line ends", async () => {
  const res = await worker.fetch(new Request("https://mta-sts.example.com/.well-known/mta-sts.txt"), env);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^text\/plain/);
  assert.equal(await res.text(), "version: STSv1\r\nmode: testing\r\nmx: mx1.example.com\r\nmx: *.mx.example.net\r\nmax_age: 86400\r\n");
});

test("HEAD has no body, other paths are 404", async () => {
  const head = await worker.fetch(new Request("https://mta-sts.example.com/.well-known/mta-sts.txt", { method: "HEAD" }), env);
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");
  const other = await worker.fetch(new Request("https://mta-sts.example.com/"), env);
  assert.equal(other.status, 404);
  const post = await worker.fetch(new Request("https://mta-sts.example.com/.well-known/mta-sts.txt", { method: "POST" }), env);
  assert.equal(post.status, 404);
});

test("bad variables give no policy", async () => {
  for (const bad of [
    { ...env, MODE: "strict" },
    { ...env, MX: "" },
    { ...env, MX: "*.*.example.com" },
    { ...env, MX: "localhost" },
    { ...env, MAX_AGE: "31557601" },
    { ...env, MAX_AGE: "soon" },
  ]) {
    assert.notEqual(configProblem(bad), "", JSON.stringify(bad));
    const orig = console.error;
    console.error = () => {};
    const res = await worker.fetch(new Request("https://mta-sts.example.com/.well-known/mta-sts.txt"), bad);
    console.error = orig;
    assert.equal(res.status, 503);
  }
  assert.equal(configProblem(env), "");
  assert.equal(policyText({ MODE: "none", MX: "", MAX_AGE: "60" }), "version: STSv1\r\nmode: none\r\nmax_age: 60\r\n");
});
