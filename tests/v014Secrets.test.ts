import assert from "node:assert/strict";
import test from "node:test";
import { knownToken } from "../src/secrets.js";

test("knownToken detects OpenRouter, Groq, Perplexity, and xAI API keys", () => {
  assert.equal(knownToken("sk-or-v1-9f3c7a2e8b4d601f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b2d4f6a8c")?.label, "OpenRouter key");
  assert.equal(knownToken("gsk_Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq9Xk5")?.label, "Groq key");
  assert.equal(knownToken("pplx-Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2")?.label, "Perplexity key");
  assert.equal(knownToken("xai-Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq9Xk5")?.label, "xAI key");
});
