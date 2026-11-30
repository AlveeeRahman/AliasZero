import { describe, expect, it } from "vitest";
import { sign, verifySignature } from "../src/index.js";
// The Cloudflare Worker's own sign(), so the three implementations stay in step.
// @ts-expect-error plain JavaScript module without types
import { sign as workerSign } from "../../../workers/inbound/worker.js";
import { vector } from "./helpers.js";

describe("signature", () => {
  it("matches the shared vector the Go server tests use", async () => {
    expect(await sign(vector.secret, vector.ts, vector.from, vector.to, vector.body)).toBe(vector.signature);
  });

  it("matches the Worker for string and binary bodies", async () => {
    const bytes = new TextEncoder().encode(vector.body);
    const ours = await sign(vector.secret, vector.ts, vector.from, vector.to, bytes);
    expect(await workerSign(vector.secret, vector.ts, vector.from, vector.to, bytes.buffer)).toBe(ours);
  });

  it("verifies inside the clock window only", async () => {
    const h = { timestamp: vector.ts, from: vector.from, to: vector.to, signature: vector.signature };
    const at = (s: number) => ({ now: () => s * 1000 });
    expect(await verifySignature(vector.secret, h, vector.body, at(1_800_000_000))).toBe(true);
    expect(await verifySignature(vector.secret, h, vector.body, at(1_800_000_000 + 299))).toBe(true);
    expect(await verifySignature(vector.secret, h, vector.body, at(1_800_000_000 + 301))).toBe(false);
    expect(await verifySignature(vector.secret, h, vector.body + "x", at(1_800_000_000))).toBe(false);
    expect(await verifySignature(vector.secret, { ...h, to: "other@x.example" }, vector.body, at(1_800_000_000))).toBe(false);
    expect(await verifySignature(vector.secret, { ...h, timestamp: "1.8e9" }, vector.body, at(1_800_000_000))).toBe(false);
  });
});
