# Installing cargo-scout-audit without sudo (WSL, missing dev packages)

`cargo-scout-audit` (CoinFabrik) is the static analyzer for Substrate/ink!/Rust.
On a WSL box with NO sudo and NO `libssl-dev`/`pkg-config`, the `openssl-sys`
build fails twice. Workaround = build OpenSSL locally in `~/.local` and point the
build at it. Full sequence:

## 1. Build OpenSSL locally (no root needed)

```bash
cd /tmp
curl -sL --retry 3 "https://github.com/openssl/openssl/releases/download/openssl-3.5.5/openssl-3.5.5.tar.gz" -o openssl.tar.gz
tar xzf openssl.tar.gz && cd openssl-3.5.5
./config --prefix=$HOME/.local/openssl --openssldir=$HOME/.local/openssl no-shared no-tests
make -j$(nproc)          # minutes; run in background with notify_on_complete
make install_sw
```

## 2. Symlink lib64 → lib (openssl-sys expects lib/, but 3.x installs to lib64/)

```bash
cd ~/.local/openssl
ln -sf lib64 lib
ln -sf lib64/pkgconfig pkgconfig
ls lib/libssl.a lib/libcrypto.a   # confirm both exist
```

## 3. cargo-scout-audit also pins a nightly toolchain

Build script calls `rustup` for `nightly-2025-08-07`. Install it first or the
build fails with "Missing manifest in toolchain":

```bash
rustup toolchain install nightly-2025-08-07 --profile minimal
```

## 4. Install with the local OpenSSL pointed at

```bash
export OPENSSL_DIR=$HOME/.local/openssl
export OPENSSL_STATIC=1
export PKG_CONFIG_PATH=$HOME/.local/openssl/lib64/pkgconfig
cargo install cargo-scout-audit
```

Run it in the target repo: `cargo scout-audit`. Note: it scans for common
Substrate/ink! issue patterns — it is NOT a substitute for the manual
storage/origin/fee audit in SKILL.md.

## 5. /tmp tmpfs fills up — redirect the cargo target dir (REAL failure)

The compile pulls in `libsqlite3-sys` (a ~250k-line `sqlite3.c`), and on WSL `/tmp`
is a **tmpfs** (often ~3G). The build can die with:

```
fatal error: error writing to /tmp/ccXXXX.s: No space left on device
error: failed to compile `cargo-scout-audit v0.3.16`
```

Symptoms: `df -h /tmp` shows 100% on a small tmpfs while `/` has hundreds of GB free.
Fix — point cargo's target dir at the real disk and clean the tmpfs:

```bash
rm -rf /tmp/cargo-install* /tmp/openssl-* /tmp/openssl.tar.gz   # free the tmpfs
mkdir -p ~/.cargo/target
export CARGO_TARGET_DIR=/home/galih/.cargo/target
# re-run the install with CARGO_TARGET_DIR set (plus the OPENSSL_* vars from §4)
```

`CARGO_TARGET_DIR` is also the reason a *retry* after a tmpfs failure restarts from
scratch if it was never set — the cached artifacts lived in the wiped tmpfs.

## Notes / pitfalls

- `cargo-scout-audit` has no `vendored-openssl` feature flag — forcing vendoring
  via `--features vendored-openssl` fails. Point `OPENSSL_DIR` at a local build instead.
- The first attempt will still fail at the `pkg-config` stage even after a local
  OpenSSL build unless `OPENSSL_DIR` is set (openssl-sys prefers pkg-config). Set all
  three env vars above.
- `cargo install` for this crate compiles a large dep tree — expect >10 min; run it
  backgrounded with notify_on_complete, not a foreground 600s timeout.
