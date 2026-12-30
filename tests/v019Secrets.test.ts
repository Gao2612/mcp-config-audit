import assert from "node:assert/strict";
import test from "node:test";
import { knownToken } from "../src/secrets.js";

test("knownToken detects Replicate, Linear, Supabase, and DigitalOcean tokens", () => {
  assert.equal(knownToken(["r8", "Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq9"].join("_"))?.label, "Replicate token");
  assert.equal(knownToken(["lin", "api", "Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq"].join("_"))?.label, "Linear API key");
  assert.equal(knownToken(["sbp", "9f3c7a2e8b4d601f9a2c4e6b8d0f1a3c5e7b9d2f"].join("_"))?.label, "Supabase token");
  assert.equal(
    knownToken(["dop", "v1", "9f3c7a2e8b4d601f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b2d4f6a8c1e3a5b7d"].join("_"))?.label,
    "DigitalOcean token"
  );
});
