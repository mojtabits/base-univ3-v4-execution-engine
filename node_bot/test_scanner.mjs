import test from "node:test";
import assert from "node:assert/strict";
import {
  TOPIC_UNIV3_POOL_CREATED,
  TOPIC_UNIV4_INITIALIZE,
  BASE_WETH,
  analyzeV4HookAddress,
  decodeBasePoolLog,
} from "./base_v3_v4_scanner.mjs";

test("Uniswap v4 14-bit Hook inspector flags BEFORE_SWAP_RETURNS_DELTA honeypot hooks", () => {
  // 0x0088 = BEFORE_SWAP (0x80) | BEFORE_SWAP_RETURNS_DELTA (0x08)
  const risky = analyzeV4HookAddress("0xbeef000000000000000000000000000000000088");
  assert.equal(risky.customDeltaHoneypotRisk, true);
  assert.ok(risky.activeFlags.includes("BEFORE_SWAP_RETURNS_DELTA"));

  // 0x0080 = BEFORE_SWAP only
  const clean = analyzeV4HookAddress("0xcafe000000000000000000000000000000000080");
  assert.equal(clean.customDeltaHoneypotRisk, false);
});

test("Decodes Base Uniswap v3 PoolCreated and Uniswap v4 Singleton Initialize logs", () => {
  const padAddr = (a) => "0x" + a.replace(/^0x/, "").padStart(64, "0");
  const padUint = (n) => n.toString(16).padStart(64, "0");

  const v3Log = {
    topics: [
      TOPIC_UNIV3_POOL_CREATED,
      padAddr(BASE_WETH),
      padAddr("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"),
      "0x" + padUint(3000),
    ],
    data: "0x" + padUint(60) + "1111111111111111111111111111111111111111".padStart(64, "0"),
  };
  const d3 = decodeBasePoolLog(v3Log);
  assert.equal(d3.version, "v3");
  assert.equal(d3.fee, 3000);
  assert.equal(d3.tickSpacing, 60);
  assert.equal(d3.safeForAutoEntry, true);

  const v4Log = {
    topics: [
      TOPIC_UNIV4_INITIALIZE,
      "0x" + "aa".repeat(32),
      padAddr(BASE_WETH),
      padAddr("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"),
    ],
    data:
      "0x" +
      padUint(3000) +
      padUint(60) +
      "beef000000000000000000000000000000000088".padStart(64, "0") +
      padUint(1000000) +
      padUint(0),
  };
  const d4 = decodeBasePoolLog(v4Log);
  assert.equal(d4.version, "v4");
  assert.equal(d4.safeForAutoEntry, false, "Malicious custom-delta hook must block auto-entry");
});
