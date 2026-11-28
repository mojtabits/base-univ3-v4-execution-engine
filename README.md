# Base L2 (OP Stack) Uniswap v3 & v4 Atomic Execution Engine

[![Base Uniswap v3 & v4 Foundry + Node.js CI](https://github.com/mojtabits/base-univ3-v4-execution-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/mojtabits/base-univ3-v4-execution-engine/actions/workflows/ci.yml)

Production-grade **Solidity `0.8.24` (`cancun`) + Node.js 22** execution engine tailored for **Base Mainnet (`Chain ID 8453`)** supporting both **Uniswap v3** and **Uniswap v4 Singleton (`PoolManager` + `Hooks`)**:

- **[`src/BaseUniV3V4AtomicRouter.sol`](src/BaseUniV3V4AtomicRouter.sol)** — Atomic swap executor implementing Uniswap v4 `unlockCallback` flash-accounting (`BalanceDelta` `int128` unpacking, `sync`/`settle`/`take`), **14-bit Hook Address Permission Filtering** (blocking `BEFORE_SWAP_RETURNS_DELTA` & `AFTER_SWAP_RETURNS_DELTA` custom-tax honeypots), **EIP-1153 `tstore`/`tload` transient callback locks**, and post-transfer ERC-20 balance verification against hidden fee-on-transfer taxes.
- **[`node_bot/base_v3_v4_scanner.mjs`](node_bot/base_v3_v4_scanner.mjs)** — Zero-dependency Node.js stream decoder for Base **Flashblocks (`200ms` sub-blocks)**, `UniswapV3Factory.PoolCreated`, and Uniswap v4 `PoolManager.Initialize` events with automatic 14-bit hook risk scoring.
- **[`test/BaseUniV3V4AtomicRouter.t.sol`](test/BaseUniV3V4AtomicRouter.t.sol) & [`node_bot/test_scanner.mjs`](node_bot/test_scanner.mjs)** — Automated Foundry 256-run fuzz suite + Node.js unit tests.
