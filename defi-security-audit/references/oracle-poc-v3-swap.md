# Uniswap V3 Swap PoC — Oracle Manipulation

## Key Parameters for V3 Pool.swap()

```solidity
interface IV3Pool {
    function slot0() external view returns (uint160, int24, uint16, uint16, uint16, uint8, bool);
    function swap(address, bool, int256, uint160, bytes calldata) external returns (int256, int256);
}
```

### swap() parameters by direction

| Direction | zeroForOne | sqrtPriceLimitX96 |
|-----------|-----------|-------------------|
| Sell token0, buy token1 | `true` | `MIN_SQRT_RATIO = 4295128740` |
| Sell token1, buy token0 | `false` | `MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342` |
| exactInput (amountSpecified > 0) | per above | same as above |
| exactOutput (amountSpecified < 0) | per above | must match exact boundary |

### Common swap errors

| Error | hex | Cause |
|-------|-----|-------|
| SPL | — | sqrtPriceLimitX96 set to 0 or wrong value. Use MIN_SQRT_RATIO (not 0) for zeroForOne=true. |
| IIA | — | Insufficient Input Amount. Callback `uniswapV3SwapCallback` is NOT optional — the pool calls it and expects payment. **You cannot use `deal()` cheatcode without the callback.** |
| STF | — | Swap too large for pool liquidity. Reduce swap amount. |

### Required callback

```solidity
// Without this, swap reverts with IIA.
function uniswapV3SwapCallback(int256 amount0Delta, int256, bytes calldata) external {
    if (amount0Delta > 0) {
        IERC20(token0).transferFrom(address(this), msg.sender, uint256(amount0Delta));
    }
}
```

Token order matters: if WETH is token0 and USDC is token1, selling WETH for USDC means zeroForOne=true and amount0Delta will be positive.

### Checking pool token order

```bash
cast call <POOL> 'token0()(address)' --rpc-url <RPC>
cast call <POOL> 'token1()(address)' --rpc-url <RPC>
```

### Known V3 callback selectors

| Protocol | Function | Selector |
|----------|----------|----------|
| Uniswap V3 | `uniswapV3SwapCallback` | `0xfa461e33` |
| PancakeSwap V3 | `pancakeV3SwapCallback` | `0x23a69e75` |
| QuickSwap | Custom | Check bytecode |

```bash
# Verify callback selector in pool bytecode
cast code <POOL> --rpc-url <RPC> | grep -c "fa461e33"
cast code <POOL> --rpc-url <RPC> | grep -c "23a69e75"
```

### Measuring price impact

```solidity
(uint160 sqrtBefore,,,,,,) = POOL.slot0();
// ... execute swap ...
(uint160 sqrtAfter,,,,,,) = POOL.slot0();
uint256 bps = (sqrtAfter > sqrtBefore ? sqrtAfter - sqrtBefore : sqrtBefore - sqrtAfter) * 10000 / sqrtBefore;
```

Example: 1 WETH ($2k) on 0.01% WETH/USDC pool (~$53k liq) → ~15 bps impact. 10 WETH ($20k) → ~150+ bps.

### What this proves

If a protocol reads **spot price** from a low-liquidity V3 pool instead of using a TWAP oracle, an attacker can:
1. Flash loan capital from Aave
2. Swap on the low-liq pool to manipulate price
3. Exploit the protocol's price-dependent action (liquidate, mint, redeem)
4. Reverse the swap and repay flash loan

Protocols that are **safe from this**: those using Chainlink, TWAP (≥30 min), or multiple oracle sources.
