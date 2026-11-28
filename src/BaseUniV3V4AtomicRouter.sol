// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
}

interface IUniswapV3PoolMinimal {
    function swap(
        address recipient,
        bool zeroForOne,
        int256 amountSpecified,
        uint160 sqrtPriceLimitX96,
        bytes calldata data
    ) external returns (int256 amount0, int256 amount1);
}

struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

struct SwapParams {
    bool zeroForOne;
    int256 amountSpecified;
    uint160 sqrtPriceLimitX96;
}

interface IPoolManagerMinimal {
    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData)
        external
        returns (int256 balanceDelta);
    function sync(address currency) external;
    function settle() external payable returns (uint256 paid);
    function take(address currency, address to, uint256 amount) external;
}

/// @title BaseUniV3V4AtomicRouter — Base L2 Uniswap v3 & v4 Singleton Execution Router with Hook-Bitmask Guard
/// @author Mojtaba Ghadimi (@mojtabits)
/// @notice Low-overhead execution contract for Base (OP Stack L2) supporting both Uniswap v3 pools and
///         Uniswap v4 `PoolManager` flash-accounting (`unlock` -> `unlockCallback`) with:
///   1. 14-Bit Uniswap v4 Hook Address Permission Filtering: Blocks malicious `BEFORE_SWAP_RETURNS_DELTA`
///      and `AFTER_SWAP_RETURNS_DELTA` custom-accounting honeypot hooks before executing swaps.
///   2. EIP-1153 Transient Callback Authorization (`tstore`/`tload`): Ensures `uniswapV3SwapCallback` and
///      `unlockCallback` can ONLY be invoked by the exact pool / `PoolManager` unlocked in the current tx.
///   3. Strict Post-Transfer Balance Verification: Measures actual ERC-20 balance delta received to defeat
///      fee-on-transfer / hidden sell-tax tokens and reverts atomically if `< minAmountOut`.
contract BaseUniV3V4AtomicRouter {
    error OnlyOwner();
    error UnauthorizedCallbackCaller(address caller);
    error UnsafeHookDeltaPermissions(address hooks, uint160 flags);
    error SlippageOrTransferTaxExceeded(uint256 actualReceived, uint256 minRequired);

    // Canonical Base Mainnet (Chain ID 8453) protocol constants
    address public constant BASE_WETH          = address(uint160(0x4200000000000000000000000000000000000006));
    address public constant BASE_UNIV3_FACTORY = address(uint160(0x000033128a8fc17869897dce68ed026d694621f6fdfd));

    // Uniswap v4 low-14-bit hook address permission flags
    uint160 public constant BEFORE_SWAP_FLAG               = 1 << 7;
    uint160 public constant AFTER_SWAP_FLAG                = 1 << 6;
    uint160 public constant BEFORE_SWAP_RETURNS_DELTA_FLAG = 1 << 3;
    uint160 public constant AFTER_SWAP_RETURNS_DELTA_FLAG  = 1 << 2;
    uint160 public constant DANGEROUS_DELTA_HOOK_MASK =
        BEFORE_SWAP_RETURNS_DELTA_FLAG | AFTER_SWAP_RETURNS_DELTA_FLAG;

    // EIP-1153 transient storage slot storing the single expected callback caller address
    uint256 private constant _EXPECTED_CALLER_TSLOT = 0x91a4c8f10029b7e34a1109e2d8871234567890abcdef1234567890abcdef0001;

    address public immutable owner;
    IPoolManagerMinimal public immutable v4PoolManager;
    mapping(address => bool) public allowlistedHooks;

    constructor(address _v4PoolManager) {
        owner = msg.sender;
        v4PoolManager = IPoolManagerMinimal(_v4PoolManager);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    function setHookAllowlist(address hook, bool allowed) external onlyOwner {
        allowlistedHooks[hook] = allowed;
    }

    /// @notice Inspects Uniswap v4 hook address low bits for custom delta interception risk
    function inspectV4HookPermissions(address hooks)
        public
        view
        returns (bool hasSwapHooks, bool hasCustomDeltaRisk, bool safeToExecute)
    {
        if (hooks == address(0)) return (false, false, true);
        uint160 flags = uint160(hooks) & 0x3FFF;
        hasSwapHooks = (flags & (BEFORE_SWAP_FLAG | AFTER_SWAP_FLAG)) != 0;
        hasCustomDeltaRisk = (flags & DANGEROUS_DELTA_HOOK_MASK) != 0;
        safeToExecute = !hasCustomDeltaRisk || allowlistedHooks[hooks];
    }

    /// @notice Executes an atomic Uniswap v4 Singleton swap with Hook-Bitmask & Transfer-Tax protection
    function swapExactInputV4(
        PoolKey calldata key,
        bool zeroForOne,
        uint128 amountIn,
        uint256 minAmountOut,
        uint160 sqrtPriceLimitX96
    ) external onlyOwner returns (uint256 actualOut) {
        (, , bool safe) = inspectV4HookPermissions(key.hooks);
        if (!safe) {
            revert UnsafeHookDeltaPermissions(key.hooks, uint160(key.hooks) & 0x3FFF);
        }

        address tokenOut = zeroForOne ? key.currency1 : key.currency0;
        uint256 balBefore = IERC20Minimal(tokenOut).balanceOf(address(this));

        _setExpectedCallbackCaller(address(v4PoolManager));
        v4PoolManager.unlock(
            abi.encode(
                key,
                SwapParams({
                    zeroForOne: zeroForOne,
                    amountSpecified: -int256(uint256(amountIn)), // negative = exact-input in Uniswap v4
                    sqrtPriceLimitX96: sqrtPriceLimitX96
                })
            )
        );
        _setExpectedCallbackCaller(address(0));

        actualOut = IERC20Minimal(tokenOut).balanceOf(address(this)) - balBefore;
        if (actualOut < minAmountOut) {
            revert SlippageOrTransferTaxExceeded(actualOut, minAmountOut);
        }
    }

    /// @notice Uniswap v4 `PoolManager.unlock` callback unpacking `BalanceDelta` (`int128 amount0 | int128 amount1`)
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sender != _getExpectedCallbackCaller()) {
            revert UnauthorizedCallbackCaller(msg.sender);
        }

        (PoolKey memory key, SwapParams memory params) = abi.decode(data, (PoolKey, SwapParams));
        int256 delta = v4PoolManager.swap(key, params, "");

        int128 delta0 = int128(delta >> 128);
        int128 delta1 = int128(delta);

        if (delta0 < 0) {
            uint256 owe0 = uint256(uint128(-delta0));
            v4PoolManager.sync(key.currency0);
            IERC20Minimal(key.currency0).transfer(address(v4PoolManager), owe0);
            v4PoolManager.settle();
        } else if (delta0 > 0) {
            v4PoolManager.take(key.currency0, address(this), uint256(uint128(delta0)));
        }

        if (delta1 < 0) {
            uint256 owe1 = uint256(uint128(-delta1));
            v4PoolManager.sync(key.currency1);
            IERC20Minimal(key.currency1).transfer(address(v4PoolManager), owe1);
            v4PoolManager.settle();
        } else if (delta1 > 0) {
            v4PoolManager.take(key.currency1, address(this), uint256(uint128(delta1)));
        }

        return "";
    }

    /// @notice Executes a direct Uniswap v3 pool swap guarded by EIP-1153 transient callback lock
    function swapExactInputV3(
        address v3Pool,
        address tokenIn,
        address tokenOut,
        bool zeroForOne,
        uint256 amountIn,
        uint256 minAmountOut,
        uint160 sqrtPriceLimitX96
    ) external onlyOwner returns (uint256 actualOut) {
        uint256 balBefore = IERC20Minimal(tokenOut).balanceOf(address(this));

        _setExpectedCallbackCaller(v3Pool);
        IUniswapV3PoolMinimal(v3Pool).swap(
            address(this),
            zeroForOne,
            int256(amountIn),
            sqrtPriceLimitX96,
            abi.encode(tokenIn)
        );
        _setExpectedCallbackCaller(address(0));

        actualOut = IERC20Minimal(tokenOut).balanceOf(address(this)) - balBefore;
        if (actualOut < minAmountOut) {
            revert SlippageOrTransferTaxExceeded(actualOut, minAmountOut);
        }
    }

    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external {
        if (msg.sender != _getExpectedCallbackCaller()) {
            revert UnauthorizedCallbackCaller(msg.sender);
        }
        address tokenIn = abi.decode(data, (address));
        uint256 payAmount = amount0Delta > 0 ? uint256(amount0Delta) : uint256(amount1Delta);
        IERC20Minimal(tokenIn).transfer(msg.sender, payAmount);
    }

    function rescueTokens(address token, address to, uint256 amount) external onlyOwner {
        IERC20Minimal(token).transfer(to, amount);
    }

    function _setExpectedCallbackCaller(address expected) internal {
        uint256 slot = _EXPECTED_CALLER_TSLOT;
        assembly {
            tstore(slot, expected)
        }
    }

    function _getExpectedCallbackCaller() internal view returns (address expected) {
        uint256 slot = _EXPECTED_CALLER_TSLOT;
        assembly {
            expected := tload(slot)
        }
    }
}
