#!/usr/bin/env python3
"""Mine a minified JS bundle set for its API surface (RPC wrapper, action names, tables).

Why: minified bundles are one giant line, so `grep -oE '.{150}pattern'` misses matches and long
regexes get truncated in agent tool calls. Python regex over the whole file is reliable.

Usage:
    python mine_rpc_calls.py <dir-with-js> [--lib-exclude supabase] [--wrapper rpcRequest]

Outputs, in order:
  1. every call site of the API wrapper (with ~260 chars of payload context),
  2. literal strings that look like action/table names (snake_case),
  3. Supabase-ish endpoints found as literals (rest/v1, storage/v1, functions/v1, auth/v1).

Proven 2026-09-30 on a Supabase-backed web app: recovered
`ps_public(p_week)`, `ps_profile(p_payload)`, `ps_action(p_action,p_payload)` etc. and the
action vocabulary, all without an account.
"""
import argparse
import collections
import glob
import os
import re


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", help="directory containing .js bundles (searched non-recursively)")
    ap.add_argument("--lib-exclude", default="supabase",
                    help="skip files whose name contains this (vendored libs)")
    ap.add_argument("--wrapper", default="",
                    help="wrapper function name to locate (e.g. rpcRequest); auto-detected if empty")
    args = ap.parse_args()

    files = [f for f in glob.glob(os.path.join(args.dir, "*.js"))
             if args.lib_exclude.lower() not in os.path.basename(f).lower()]
    if not files:
        print(f"no .js files under {args.dir!r} (after --lib-exclude)")
        return

    wrappers = {args.wrapper} if args.wrapper else set()
    if not wrappers:
        for f in files:
            blob = open(f, encoding="utf-8", errors="replace").read()
            wrappers |= set(re.findall(r"([A-Za-z_$][\w$]{2,20})\(\s*name\s*,", blob))
    wrappers.discard("")

    print("=== wrapper candidates ===", sorted(wrappers) or "(none found, pass --wrapper)")

    for f in files:
        blob = open(f, encoding="utf-8", errors="replace").read()
        name = os.path.basename(f)
        for w in sorted(wrappers):
            for m in re.finditer(re.escape(w) + r"\((.{0,260})", blob):
                print(f"\n{name} > {w}({m.group(1)[:260]})")

    print("\n=== snake_case literals (action / table candidates) ===")
    lits = collections.Counter()
    for f in files:
        blob = open(f, encoding="utf-8", errors="replace").read()
        lits.update(re.findall(r"""['"]([a-z][a-z0-9_]{3,38})['"]""", blob))
    for lit, n in lits.most_common(80):
        print(f"{n:>4} {lit}")

    print("\n=== supabase endpoint literals ===")
    eps = set()
    for f in files:
        blob = open(f, encoding="utf-8", errors="replace").read()
        eps |= set(re.findall(r"""['"]([^'"]*(?:rest/v1|storage/v1|functions/v1|auth/v1)[^'"]*)['"]""", blob))
    for e in sorted(eps):
        print(e)


if __name__ == "__main__":
    main()
