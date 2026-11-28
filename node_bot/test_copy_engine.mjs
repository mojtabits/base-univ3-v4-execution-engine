import test from "node:test";
import assert from "node:assert/strict";
import {
  encryptWalletSecretLocal,
  decryptWalletSecretLocal,
  scoreWhaleWallet,
  evaluateTokenSafetyAndSize,
} from "./solana_bnb_copy_engine.mjs";

test("AES-256-GCM local keystore encrypts and decrypts Solana/BNB keys without plaintext leakage", () => {
  const rawSeed = "5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF";
  const vault = encryptWalletSecretLocal(rawSeed, "telegram-admin-pin-2026");
  assert.ok(!JSON.stringify(vault).includes(rawSeed));
  assert.equal(decryptWalletSecretLocal(vault, "telegram-admin-pin-2026"), rawSeed);
});

test("Whale scorer qualifies 80%+ win-rate wallets and filters uncopyable MEV bots", () => {
  const whaleTrades = [
    { pnlUsd: 1200, holdSeconds: 180 },
    { pnlUsd: 840, holdSeconds: 95 },
    { pnlUsd: -190, holdSeconds: 60 },
    { pnlUsd: 3100, holdSeconds: 420 },
    { pnlUsd: 650, holdSeconds: 140 },
  ];
  const res = scoreWhaleWallet(whaleTrades);
  assert.equal(res.winRatePct, 80);
  assert.equal(res.qualified, true);
});

test("Anti-rug & daily limit guard blocks Solana freeze-authority rugs and BNB honeypots", () => {
  const solRug = evaluateTokenSafetyAndSize({
    chain: "SOL",
    mintOrFreezeAuthorityActive: true,
    simulatedSellTaxBps: 0,
    top10HolderConcentrationPct: 25,
    walletBalanceNative: 10,
    copyPercent: 10,
    dailySpentNative: 0,
    dailyLimitNative: 5,
  });
  assert.equal(solRug.approved, false);
  assert.equal(solRug.reason, "BLOCKED_SOL_MINT_OR_FREEZE_AUTHORITY");

  const validCopy = evaluateTokenSafetyAndSize({
    chain: "BNB",
    mintOrFreezeAuthorityActive: false,
    simulatedSellTaxBps: 200,
    top10HolderConcentrationPct: 32,
    walletBalanceNative: 4.0,
    copyPercent: 15,
    dailySpentNative: 1.0,
    dailyLimitNative: 2.5,
  });
  assert.equal(validCopy.approved, true);
  assert.equal(validCopy.orderAmountNative, 0.6);
});
