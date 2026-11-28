/**
 * Base L2 (OP Stack) Uniswap v3 & v4 Real-Time Pool Detector + Flashblocks Stream Decoder
 * Author: Mojtaba Ghadimi (@mojtabits)
 *
 * Handles Base-specific execution architecture:
 *  - Base has no public P2P mempool; monitors Base `Flashblocks` (200ms pre-confirmation sub-blocks)
 *    and `eth_subscribe("logs")` for both:
 *      1) UniswapV3Factory `PoolCreated(address,address,uint24,int24,address)`
 *      2) Uniswap v4 Singleton PoolManager `Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)`
 *  - Decodes 14-bit Uniswap v4 Hook permission flags directly from the hook contract address before routing.
 */

export const BASE_CHAIN_ID = 8453;
export const BASE_WETH = "0x4200000000000000000000000000000000000006";
export const BASE_UNIV3_FACTORY = "0x33128a8fc17869897dce68ed026d694621f6fdfd";
export const BASE_UNIV4_POOL_MANAGER = "0x498581ff718922c3f8e6a244956af099b2652b2b";

// keccak256("PoolCreated(address,address,uint24,int24,address)")
export const TOPIC_UNIV3_POOL_CREATED =
  "0x783cca1c0412dd0d695e784568c96da2e9c22ff989357a2e8b1d9b2b4e6b7118";

// keccak256("Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)")
export const TOPIC_UNIV4_INITIALIZE =
  "0xdd466e674ea557f56295e2d0218a125ea4b4f0f6f3307b95f85e6110838d6438";

export const V4_HOOK_FLAGS = {
  BEFORE_INITIALIZE: 1 << 13,
  AFTER_INITIALIZE: 1 << 12,
  BEFORE_ADD_LIQUIDITY: 1 << 11,
  AFTER_ADD_LIQUIDITY: 1 << 10,
  BEFORE_REMOVE_LIQUIDITY: 1 << 9,
  AFTER_REMOVE_LIQUIDITY: 1 << 8,
  BEFORE_SWAP: 1 << 7,
  AFTER_SWAP: 1 << 6,
  BEFORE_DONATE: 1 << 5,
  AFTER_DONATE: 1 << 4,
  BEFORE_SWAP_RETURNS_DELTA: 1 << 3,
  AFTER_SWAP_RETURNS_DELTA: 1 << 2,
};

export function analyzeV4HookAddress(hookAddress) {
  const clean = String(hookAddress || "").toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(clean) || /^0x0{40}$/.test(clean)) {
    return { isZeroHook: true, mask14: 0, activeFlags: [], customDeltaHoneypotRisk: false };
  }
  const mask14 = parseInt(clean.slice(-4), 16) & 0x3fff;
  const activeFlags = Object.entries(V4_HOOK_FLAGS)
    .filter(([, bit]) => (mask14 & bit) !== 0)
    .map(([name]) => name);

  const customDeltaHoneypotRisk =
    (mask14 & (V4_HOOK_FLAGS.BEFORE_SWAP_RETURNS_DELTA | V4_HOOK_FLAGS.AFTER_SWAP_RETURNS_DELTA)) !== 0;

  return { isZeroHook: false, mask14, activeFlags, customDeltaHoneypotRisk };
}

function wordToAddress(hexWord) {
  return "0x" + hexWord.replace(/^0x/, "").slice(24).toLowerCase();
}

function wordToSignedInt24(hexWord) {
  const raw = BigInt("0x" + hexWord.replace(/^0x/, ""));
  const masked = Number(raw & 0xffffffn);
  return masked >= 0x800000 ? masked - 0x1000000 : masked;
}

export function decodeBasePoolLog(log) {
  const topic0 = String(log.topics?.[0] || "").toLowerCase();
  const dataHex = String(log.data || "0x").replace(/^0x/, "");

  if (topic0 === TOPIC_UNIV3_POOL_CREATED) {
    const token0 = wordToAddress(log.topics[1]);
    const token1 = wordToAddress(log.topics[2]);
    const fee = parseInt(log.topics[3], 16);
    const tickSpacing = wordToSignedInt24(dataHex.slice(0, 64));
    const pool = wordToAddress(dataHex.slice(64, 128));
    return { version: "v3", pool, token0, token1, fee, tickSpacing, safeForAutoEntry: true };
  }

  if (topic0 === TOPIC_UNIV4_INITIALIZE) {
    const poolId = log.topics[1].toLowerCase();
    const currency0 = wordToAddress(log.topics[2]);
    const currency1 = wordToAddress(log.topics[3]);
    const fee = parseInt(dataHex.slice(0, 64), 16);
    const tickSpacing = wordToSignedInt24(dataHex.slice(64, 128));
    const hooks = wordToAddress(dataHex.slice(128, 192));
    const hookAudit = analyzeV4HookAddress(hooks);
    return {
      version: "v4",
      poolId,
      currency0,
      currency1,
      fee,
      tickSpacing,
      hooks,
      hookAudit,
      safeForAutoEntry: !hookAudit.customDeltaHoneypotRisk,
    };
  }

  return null;
}
