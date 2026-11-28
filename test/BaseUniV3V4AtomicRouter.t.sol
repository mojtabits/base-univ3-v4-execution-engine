// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {BaseUniV3V4AtomicRouter, PoolKey, SwapParams} from "../src/BaseUniV3V4AtomicRouter.sol";

interface VmBase {
    function prank(address msgSender) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
}

contract MockERC20 {
    mapping(address => uint256) public balanceOf;
    uint256 public transferTaxBps; // simulates hidden fee-on-transfer / honeypot token tax

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function setTaxBps(uint256 bps) external {
        transferTaxBps = bps;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(balanceOf[msg.sender] >= value, "bal");
        balanceOf[msg.sender] -= value;
        uint256 fee = (value * transferTaxBps) / 10_000;
        balanceOf[to] += (value - fee);
        return true;
    }
}

contract MockV4PoolManager {
    uint256 public quoteRateNumerator = 2_500; // 1 WETH -> 2500 TOKEN

    function unlock(bytes calldata data) external returns (bytes memory) {
        return BaseUniV3V4AtomicRouter(msg.sender).unlockCallback(data);
    }

    function swap(PoolKey memory, SwapParams memory params, bytes calldata)
        external
        view
        returns (int256 balanceDelta)
    {
        // params.amountSpecified < 0 means exact input
        uint128 inAmt = uint128(uint256(-params.amountSpecified));
        uint128 outAmt = uint128((uint256(inAmt) * quoteRateNumerator) / 1);
        int128 d0 = params.zeroForOne ? -int128(inAmt) : int128(outAmt);
        int128 d1 = params.zeroForOne ? int128(outAmt) : -int128(inAmt);
        balanceDelta = (int256(d0) << 128) | (int256(uint256(uint128(d1))));
    }

    function sync(address) external {}

    function settle() external payable returns (uint256) {
        return 0;
    }

    function take(address currency, address to, uint256 amount) external {
        MockERC20(currency).transfer(to, amount);
    }
}

contract BaseUniV3V4AtomicRouterTest {
    VmBase private constant vm = VmBase(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockERC20 private weth;
    MockERC20 private launchToken;
    MockV4PoolManager private pm;
    BaseUniV3V4AtomicRouter private router;

    function setUp() public {
        weth = new MockERC20();
        launchToken = new MockERC20();
        pm = new MockV4PoolManager();
        router = new BaseUniV3V4AtomicRouter(address(pm));

        weth.mint(address(router), 100 ether);
        launchToken.mint(address(pm), 10_000_000 ether);
    }

    function testBlocksMaliciousV4CustomDeltaHoneypotHook() public {
        // Low bits 0x0088 = BEFORE_SWAP_FLAG (1<<7) | BEFORE_SWAP_RETURNS_DELTA_FLAG (1<<3)
        address maliciousHook = address(uint160(0xBEEF000000000000000000000000000000000088));
        PoolKey memory key = PoolKey({
            currency0: address(weth),
            currency1: address(launchToken),
            fee: 3000,
            tickSpacing: 60,
            hooks: maliciousHook
        });

        vm.expectRevert(
            abi.encodeWithSelector(
                BaseUniV3V4AtomicRouter.UnsafeHookDeltaPermissions.selector, maliciousHook, uint160(0x0088)
            )
        );
        router.swapExactInputV4(key, true, 1 ether, 2_400 ether, 0);
    }

    function testBlocksDirectSpoofedCallbackCall() public {
        vm.prank(address(0xDEAD));
        vm.expectRevert(
            abi.encodeWithSelector(BaseUniV3V4AtomicRouter.UnauthorizedCallbackCaller.selector, address(0xDEAD))
        );
        router.uniswapV3SwapCallback(1 ether, -2000 ether, abi.encode(address(weth)));
    }

    function testExecutesV4SwapAndRevertsOnHiddenSellOrTransferTax() public {
        // Standard hook without custom-delta bits (0x0080 = BEFORE_SWAP_FLAG only)
        address benignHook = address(uint160(0xCAFE000000000000000000000000000000000080));
        PoolKey memory key = PoolKey({
            currency0: address(weth),
            currency1: address(launchToken),
            fee: 3000,
            tickSpacing: 60,
            hooks: benignHook
        });

        uint256 outClean = router.swapExactInputV4(key, true, 1 ether, 2_490 ether, 0);
        require(outClean == 2_500 ether, "exact v4 output received");

        // Token deployer flips hidden 25% transfer tax -> router reverts atomically, saving capital
        launchToken.setTaxBps(2_500);
        vm.expectRevert();
        router.swapExactInputV4(key, true, 1 ether, 2_490 ether, 0);
    }

    /// @notice 256-run Fuzz Test: Router never accepts net output below `minAmountOut` under arbitrary hidden token taxes
    function testFuzz_AtomicTaxAndSlippageProtection(uint64 amountInWei, uint16 hiddenTaxBps) public {
        uint128 amtIn = uint128((uint256(amountInWei) % 10 ether) + 1e12);
        uint256 tax = uint256(hiddenTaxBps) % 5_000; // 0% to 50%
        launchToken.setTaxBps(tax);

        PoolKey memory key = PoolKey({
            currency0: address(weth),
            currency1: address(launchToken),
            fee: 3000,
            tickSpacing: 60,
            hooks: address(0)
        });

        uint256 grossOut = uint256(amtIn) * 2_500;
        uint256 expectedNet = grossOut - ((grossOut * tax) / 10_000);
        uint256 strictMinOut = (grossOut * 9_900) / 10_000; // 1.00% max slippage tolerance

        if (expectedNet < strictMinOut) {
            vm.expectRevert();
            router.swapExactInputV4(key, true, amtIn, strictMinOut, 0);
        } else {
            uint256 got = router.swapExactInputV4(key, true, amtIn, strictMinOut, 0);
            require(got >= strictMinOut, "minAmountOut strictly respected");
        }
    }
}
