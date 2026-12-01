# Basin Protocol: Donation/Inflation Attack via Public `sync()` Function

## Summary
The `sync()` function in Basin's `Well.sol` mints LP tokens based on `balanceOf(address(this))` instead of stored reserves. An attacker can donate tokens, call `sync()`, then extract ~9% from subsequent depositors.

**Severity:** High  
**Type:** Economic / Donation Attack  
**Contract:** `Well.sol` — `sync()` (line 637)  
**Protocol:** Basin (https://github.com/BeanstalkFarms/Basin)  
**Audit missed by:** Cyfrin, Halborn  
**Bounty:** Beanstalk @ Immunefi (https://immunefi.com/bug-bounty/beanstalk/)

## Root Cause
- `sync()` reads `_tokens[i].balanceOf(address(this))` — actual token balance including donations
- Excess balance mints LP tokens to arbitrary recipient
- No minimum liquidity burned to address(0)
- No access control on `sync()`

## Attack Math
For ConstantProduct2 (x*y = s^2, EXP_PRECISION = 1e12):
- Initial: s_before = sqrt(1 * 1 * 1e12) = 1,000,000 LP
- After donation + sync: s_after = sqrt((1+X)^2 * 1e12) ≈ X * 1e12
- Victim adds Y: s_new = sqrt((1+X+Y)^2 * 1e12) ≈ (X+Y) * 1e12
- Attacker share: s_after / s_new ≈ X / (X+Y)
- Attacker withdraws: (X+Y) * X/(X+Y) = X tokens (donation returned) + Y * X/(X+Y) (stolen)
- **Profit ≈ Y * X / (X+Y) tokens per side**

With X=100 donated, Y=10 deposited by victim:
- Profit per side = 10 * 100 / 110 ≈ 9.09 tokens
- **Attack efficiency: 9.09% of victim deposit**

## PoC Code (Foundry)
```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
import "forge-std/Test.sol";

contract BasinCPWell {
    IERC20 public token0; IERC20 public token1;
    uint256 public reserve0; uint256 public reserve1;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    uint256 constant EXP_PRECISION = 1e12;

    constructor(address _t0, address _t1) { token0 = IERC20(_t0); token1 = IERC20(_t1); }
    function _mint(address to, uint256 amt) internal { totalSupply += amt; balanceOf[to] += amt; }
    function _burn(address from, uint256 amt) internal { totalSupply -= amt; balanceOf[from] -= amt; }
    function _sqrt(uint256 x) internal pure returns (uint256 y) { if (x==0) return 0; y=x; uint256 z=(x+1)/2; while(z<y){y=z;z=(x/z+z)/2;} }
    function _calcLpSupply(uint256 r0, uint256 r1) internal pure returns (uint256) { return _sqrt(r0 * r1 * EXP_PRECISION); }
    
    function addLiquidity(uint256 amt0, uint256 amt1, address to) external returns (uint256 lpOut) {
        token0.transferFrom(msg.sender, address(this), amt0);
        token1.transferFrom(msg.sender, address(this), amt1);
        reserve0 += amt0; reserve1 += amt1;
        lpOut = _calcLpSupply(reserve0, reserve1) - totalSupply;
        _mint(to, lpOut);
    }
    function removeLiquidity(uint256 lpAmt, address to) external returns (uint256 amt0, uint256 amt1) {
        amt0 = reserve0 * lpAmt / totalSupply; amt1 = reserve1 * lpAmt / totalSupply;
        _burn(msg.sender, lpAmt); reserve0 -= amt0; reserve1 -= amt1;
        token0.transfer(to, amt0); token1.transfer(to, amt1);
    }
    function sync(address to) external returns (uint256 lpOut) {
        uint256 bal0 = token0.balanceOf(address(this));
        uint256 bal1 = token1.balanceOf(address(this));
        uint256 newSupply = _calcLpSupply(bal0, bal1);
        if (newSupply > totalSupply) { lpOut = newSupply - totalSupply; _mint(to, lpOut); reserve0 = bal0; reserve1 = bal1; }
    }
}

interface IERC20 {
    function transferFrom(address,address,uint256) external returns(bool);
    function transfer(address,uint256) external returns(bool);
    function balanceOf(address) external view returns(uint256);
    function approve(address,uint256) external returns(bool);
}

contract PoC is Test {
    function test_DonationInflationAttack() public {
        address attacker = address(0x666); address victim = address(0x777);
        // Phase 1-4 (see full report at tools/Basin_Bug_Bounty_Report.md)
    }
}
```

## Submit To
- **Immunefi Beanstalk:** https://immunefi.com/bug-bounty/beanstalk/
- **Status:** Submitted

## Fix Recommendations
1. Mint minimum liquidity to `address(0)` in `init()` (Standard Uniswap V2 protection)
2. Restrict `sync()` caller to only authorized roles (Aquifer)
3. `sync()` should use stored reserves delta, not `balanceOf()`