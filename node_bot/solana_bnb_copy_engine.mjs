/**
 * Dual-Chain (Solana + BNB) Copy-Trading Engine: AES-256-GCM Local Keystore,
 * 80%+ Win-Rate Whale Scorer, Daily Risk Guard, and Anti-Rug / Honeypot Pre-Check.
 * Author: Mojtaba Ghadimi (@mojtabits)
 */
import crypto from "node:crypto";

export function encryptWalletSecretLocal(plaintextKey, masterPassphrase) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(masterPassphrase, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintextKey, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    kdf: "scrypt",
    cipher: "aes-256-gcm",
    saltHex: salt.toString("hex"),
    ivHex: iv.toString("hex"),
    tagHex: authTag.toString("hex"),
    ciphertextHex: ciphertext.toString("hex"),
  };
}

export function decryptWalletSecretLocal(vaultObj, masterPassphrase) {
  const key = crypto.scryptSync(masterPassphrase, Buffer.from(vaultObj.saltHex, "hex"), 32);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(vaultObj.ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(vaultObj.tagHex, "hex"));
  const out = Buffer.concat([
    decipher.update(Buffer.from(vaultObj.ciphertextHex, "hex")),
    decipher.final(),
  ]);
  return out.toString("utf8");
}

export function scoreWhaleWallet(closedTrades) {
  if (!Array.isArray(closedTrades) || closedTrades.length < 5) {
    return { qualified: false, winRatePct: 0, totalPnlUsd: 0, score: 0 };
  }
  const wins = closedTrades.filter((t) => t.pnlUsd > 0).length;
  const winRatePct = +((wins / closedTrades.length) * 100).toFixed(2);
  const totalPnlUsd = +closedTrades.reduce((s, t) => s + t.pnlUsd, 0).toFixed(2);
  const avgHoldSec = closedTrades.reduce((s, t) => s + t.holdSeconds, 0) / closedTrades.length;

  // Penalize sub-3-second MEV sandwich bots that cannot be profitably copy-traded
  const latencyExecutable = avgHoldSec >= 12;
  const score = Math.min(100, Math.round(winRatePct * 0.65 + Math.min(35, totalPnlUsd / 500)));

  return {
    qualified: winRatePct >= 80 && totalPnlUsd > 0 && latencyExecutable,
    winRatePct,
    totalPnlUsd,
    score,
  };
}

export function evaluateTokenSafetyAndSize({
  chain, // "SOL" | "BNB"
  mintOrFreezeAuthorityActive,
  simulatedSellTaxBps,
  top10HolderConcentrationPct,
  walletBalanceNative,
  copyPercent,
  dailySpentNative,
  dailyLimitNative,
}) {
  if (chain === "SOL" && mintOrFreezeAuthorityActive) {
    return { approved: false, reason: "BLOCKED_SOL_MINT_OR_FREEZE_AUTHORITY" };
  }
  if (simulatedSellTaxBps > 1000) {
    return { approved: false, reason: "BLOCKED_HONEYPOT_OR_HIGH_SELL_TAX" };
  }
  if (top10HolderConcentrationPct > 65) {
    return { approved: false, reason: "BLOCKED_RUG_CONCENTRATION_RISK" };
  }

  const rawOrder = +(walletBalanceNative * (copyPercent / 100)).toFixed(6);
  if (rawOrder <= 0 || dailySpentNative + rawOrder > dailyLimitNative) {
    return { approved: false, reason: "BLOCKED_DAILY_RISK_LIMIT_REACHED" };
  }

  return { approved: true, orderAmountNative: rawOrder, dynamicSlippageBps: chain === "SOL" ? 250 : 180 };
}
