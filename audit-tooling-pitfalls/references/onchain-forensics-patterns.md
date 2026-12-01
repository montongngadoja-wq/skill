# On-Chain Forensics Reference (web3.py / ethers.js)

## RPC Endpoint Status (2026-08)

| RPC | Status | Limits |
|-----|--------|--------|
| `https://ethereum-rpc.publicnode.com` | ✓ Works | Rate limited ~50 calls/min, state override WORKS |
| `https://1rpc.io/eth` | ✓ Works | getLogs limited to 5 blocks, rate limited ~30 calls |
| `https://eth.llamarpc.com` | ✓ Works | Backup, moderate limits |
| `https://rpc.ankr.com/eth` | ✗ REQUIRES API KEY | Changed in 2026 |
| `https://mainnet.base.org` | ✓ Works | No key needed |

## State Override (eth_call with stateDiff)

Works on publicnode.com. Slot keys MUST be full 66-char hex strings:
```python
w3.eth.call(
    {'to': contract, 'data': calldata},
    state_override={contract: {'stateDiff': {
        '0x' + '0'*64: '0x' + '0'*24 + attacker_addr[2:]
    }}}
)
```

## CREATE2 Address Prediction (Uniswap V2)

**CRITICAL:** Salt uses `abi.encodePacked` (20 bytes per address), NOT `abi.encode` (32 bytes):
```python
# CORRECT:
salt = keccak256(token0_bytes20 ++ token1_bytes20)  # 40 bytes total
# WRONG (gives wrong address):
salt = keccak256(token0_zfill64 ++ token1_zfill64)  # 128 bytes
```

## Uniswap V2 Pair Token Order

Always check `token0()` and `token1()` before interpreting reserves:
- USDT/WETH pair (0x0d4a...): token0=WETH(18dec), token1=USDT(6dec)
- USDC/WETH pair (0xB4e1...): token0=USDC(6dec), token1=WETH(18dec)

## Aave V3 getUserAccountData Decode

Returns 6 uint256 values (each 32 bytes):
```
[0:32]   totalCollateralBase (USD 8 decimals)
[32:64]  totalDebtBase (USD 8 decimals)
[160:192] healthFactor (18 decimals)
```
**Critical:** healthFactor=0 + debt=0 means NO POSITION, not liquidatable.

## Proxy Admin Recovery (5 methods, try in order)

1. EIP-1967 admin slot: `0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103`
2. EIP-1967 impl slot: `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`
3. `owner()` function call (selector 0x8da5cb5b)
4. `getAdmin()` function call (selector 0x6e9960c3)
5. Storage slot 0 fallback (older contracts)

## EIP-7702 Detection

Delegated EOA code = exactly 23 bytes starting with `0xef0100`:
```python
code = w3.eth.get_code(addr)
if len(code) == 23 and code.hex().startswith('ef0100'):
    delegation_target = '0x' + code.hex()[6:]
```

## Proper Bytecode Disassembly (CRITICAL)

Raw byte scanning gives FALSE POSITIVES. Always skip PUSH data:
```python
i = 0
while i < len(code_bytes):
    op = code_bytes[i]
    if 0x60 <= op <= 0x7f:  # PUSH1-PUSH32
        i += (op - 0x5f) + 1  # skip data bytes
    else:
        # This is a real opcode
        i += 1
```

## Stablecoin Depeg Check

Use USDC/WETH as $1.00 reference:
```
implied_price = usdc_per_eth / other_stable_per_eth
depeg_pct = (implied_price - 1.0) * 100
```
