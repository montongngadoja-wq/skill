---
name: evm-unverified-facet-reversing
description: Use when auditing unverified proxy/facet EVM contracts.
version: 1.0.0
author: IRONCLAW
license: MIT
metadata:
  hermes:
    tags: [evm, reversing, proxy, facet, bytecode, read-only, bug-bounty]
    related_skills: [web3-onchain-recon, smart-contract-vulnerabilities, security-finding-falsification]
---

# Reversing kontrak proxy/facet TANPA source (read-only)

## When to Use
- Target pakai proxy + delegatecall facet (Flap Portal, Diamond/EIP-2535, ds-proxy) dan facet inti 404 di Sourcify.
- Perlu tahu apakah fungsi facet yang "menarik" (withdraw/setFeeReceiver/setBeneficiary) bisa dipanggil dari luar.
- Mau screening auth pada permukaan kontrak tanpa source sama sekali.
Jangan pakai untuk kontrak yang sudah verified (baca source langsung — jauh lebih murah).

Dipakai saat target pakai pola proxy + delegatecall facet (Flap Portal, Diamond/EIP-2535, ds-proxy) dan
facet-nya **tidak terverifikasi di Sourcify/Blockscout**. Semua langkah READ-ONLY: `eth_call`,
`eth_getLogs`, `cast call --trace`, anvil fork. NOL transaksi mainnet.

## 0. Prasyarat
- foundry (`cast`, `forge`) di PATH; `python3`; WSL (untuk heimdall); RPC target.
- Sourcify v2: `https://sourcify.dev/server/v2/contract/<chainId>/<addr>` (404 = tak terverifikasi).
  `fields=` hanya menerima `sources,compilation,abi,metadata,creationBytecode,proxyResolution`
  (`match` BUKAN field valid); endpoint list besar (`/contracts/<id>?limit=...`) sering balikin 0 hasil.
- Blockscout di belakang Cloudflare: akses via `https://r.jina.ai/<url>`.

## 1. Peta PERAN facet (jangan menebak — trace)
`cast call <PROXY> "<sig>" <args> --from <anon> --trace --rpc-url <RPC>`.
Baris `[delegatecall]` pertama = impl proxy; `[delegatecall]` KEDUA = facet yang menangani selector itu.
Contoh: `swapExactInput` → impl Portal → facet DEX_ROUTER. Hasil: tabel peran→alamat
(DEX_ROUTER, LENS, ROLLER, TWEAK, LAUNCHER, MIGRATOR, …).

## 2. Aturan REACHABILITY (wajib dicek sebelum lapor apa pun)
Fungsi facet HANYA bisa dipanggil kalau:
 (a) selector-nya ADA di ABI proxy (proxy = dispatcher eksplisit), ATAU
 (b) proxy punya `fallback()` yang meneruskan ke facet.
Cek: `grep -n "fallback\|receive()" <ProxySource>.sol` + bandingkan selector facet vs ABI proxy
(Sourcify `_abi.json`, hitung selector dgn `cast keccak "<sig>"`).
Uji empiris: `cast call <PROXY> "<sigFungsiEkstra>" <args> --from <anon> --rpc-url <RPC>`.
Revert data `0x` = selector tak dikenal = **unreachable → bukan vektor serangan**.
Kalau fallback ADA → jalur ini kandidat HIGH terkuat (uji auth-nya).

## 3. Inventory selector dari bytecode
1. `cast code <addr> --rpc-url <RPC> > facet.hex`
2. Ekstrak PUSH4 di region dispatch (window ~9 KB pertama): opcode walker, PUSH1..PUSH32 = 0x60..0x7f
   (lompati operand), kumpulkan opcode 0x63. Buang `00000000`/`ffffffff`.
3. Resolve signature: `https://api.openchain.xyz/signature-database/v1/lookup?function=0x...,0x...&filter=true`
   (batch; 4byte.directory satu-satu lebih lambat).

## 4. Screening AUTH tanpa sumber (paling produktif)
Untuk SETIAP fungsi state-changing pada permukaan REACHABLE:
`cast call <PROXY> "<sig>" <dummyArgs> --from 0x000000000000000000000000000000000000dEaD --rpc-url <RPC>`
Dummy: address→token target, uint→1, bool→true, bytes32→0x..01, bytes/string→0x.
Klasifikasi revert:
- `AccessControl: … is missing role` / `NotGuardian` / `NotRoller` / `CallerNotBeneficiary`
  / custom selector library (mis. ManageRoleCheck) → **tergated ✔**
- revert-lain (arg/state) → netral, catat
- **TANPA revert, atau revert `0x`** → selidiki manual
PITFALL: (a) revert `0x` = "selector tak dikenal (unreachable)", BUKAN "auth hilang";
(b) sebagian permissionless itu BENAR: ERC-6909 `setOperator` = `isOperator[msg.sender][operator]`
(self-scoped), `emit`-only seperti `sendMsg`, `dispatch()` keeper. Cek source/tipenya dulu.

## 5. Buktikan perilaku ekonomi (jangan cuma baca)
Uji di anvil fork (nol tx mainnet): entry swap dengan `minOutputAmount = type(uint256).max`
→ harus revert `SlippageTooHigh`/`InsufficientOutputAmount`. Kalau SUKSES = temuan nyata.
Cek struct param: ada field `from`/`recipient` yang dikendalikan pemanggil? (ada → drain approval).
Bandingkan output nyata vs `getAmountsOut` (selisih 0 = math benar).

## 6. Decompile (kalau butuh logika)
Heimdall-rs via WSL (tanpa rust):
```
curl -sL -o heimdall.bin https://github.com/Jon-Becker/heimdall-rs/releases/latest/download/heimdall-linux-amd64
wsl.exe -e bash -lc 'cd /mnt/c/<path> && chmod +x heimdall.bin && \
 ./heimdall.bin decompile "$(cat facet.hex)" -d --include-sol -o out_f -n f'
```
Output: `out_f/f-decompiled.sol`, `f-abi.json`, `disassembled.asm`.
PITFALL: 0.9.2 **tidak punya flag `-b`** (target positional); hex besar > limit argv Windows → `$(cat file)`
harus dieksekusi DI DALAM WSL; fungsi bertipe `tuple` gagal didekompilasi (jadi `Unresolved_*`)
walau dikasih `-a <abi.json>`; output ditulis ke file (stdout = warning saja). Alternatif `-o print`.

## 7. Urutan aman sebelum lapor
1. Reachability dulu → unreachable = tutup lane.
2. Auth screening pada permukaan reachable.
3. PoC fork untuk tiap dugaan ekonomi.
4. Cek ulang: apakah "mencurigakan" itu desain standar (ERC-6909 operator, emit-only, self-scoped setter)?
   Kalau ya → batalkan, jangan dilaporkan.
