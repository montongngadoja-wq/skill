#!/usr/bin/env python3
"""Extract Web3Auth / Auth0 config from a downloaded Next.js JS bundle.

Usage:
    python3 extract-web3auth-config.py /path/to/js/files/

Searches all .js files in the given directory for:
- Auth0 domains (*.auth0.com)
- Google OAuth client IDs (*.apps.googleusercontent.com)
- Web3Auth client IDs (BK... pattern, 80+ chars)
- Verifier names (patterns near 'verifier:' assignments)
- Auth0 passwordless client_id (32-char alnum near auth0/passwordless)
- Network/chain config

Outputs a structured summary for attack planning.
"""

import os, re, sys

def extract_from_dir(d):
    files = [f for f in os.listdir(d) if f.endswith('.js')]
    if not files:
        print(f"No .js files in {d}")
        return

    results = {
        'auth0_domains': set(),
        'google_oauth_client_ids': set(),
        'web3auth_client_ids': set(),
        'verifier_names': set(),
        'auth0_client_ids': set(),
        'networks': set(),
        'rpc_urls': set(),
        'passwordless_urls': set(),
    }

    for f in files:
        data = open(os.path.join(d, f), 'r', errors='ignore').read()

        # Auth0 domains
        for m in re.finditer(r'https?://[a-z0-9-]+\.us\.auth0\.com', data):
            results['auth0_domains'].add(m.group(0))

        # Google OAuth
        for m in re.finditer(r'[0-9]+-[a-zA-Z0-9_]{20,40}\.apps\.googleusercontent\.com', data):
            results['google_oauth_client_ids'].add(m.group(0))

        # Web3Auth client IDs (base64url, 80+ chars starting with B)
        for m in re.finditer(r'BK[A-Za-z0-9_-]{78,}', data):
            results['web3auth_client_ids'].add(m.group(0)[:90] + '...')

        # Verifier names (near verifier assignments)
        for m in re.finditer(r'"([a-z0-9]+-[a-z0-9-]+-(?:verifier|testnet|twitter|google))"', data):
            results['verifier_names'].add(m.group(1))
        for m in re.finditer(r'"(email-passwordless-verifier)"', data):
            results['verifier_names'].add(m.group(1))

        # Auth0 client IDs (32 alnum near auth0/passwordless context)
        for m in re.finditer(r'"([a-zA-Z0-9]{32})"', data):
            candidate = m.group(1)
            # check if it's near auth0/passwordless context
            start = max(0, m.start() - 200)
            ctx = data[start:m.end() + 200]
            if any(kw in ctx.lower() for kw in ['auth0', 'passwordless', 'authclient', 'connection']):
                results['auth0_client_ids'].add(candidate)

        # Network
        for m in re.finditer(r'network:"(testnet|mainnet|sapphire[^"]*)"', data):
            results['networks'].add(m.group(1))
        for m in re.finditer(r'"(sapphire-[0-9]+)"', data):
            results['networks'].add(m.group(1))

        # RPC URLs
        for m in re.finditer(r'https://[a-z0-9.-]+\.rpc\.[a-z0-9.-]+', data):
            results['rpc_urls'].add(m.group(0))

        # Passwordless service URLs
        for m in re.finditer(r'https://[a-z0-9.-]*passwordless[a-z0-9.-]*\.web3auth\.io[a-z0-9/-]*', data):
            results['passwordless_urls'].add(m.group(0))

    # Output
    print("=" * 60)
    print("WEB3AUTH / AUTH0 CONFIG EXTRACTION")
    print("=" * 60)
    for key, vals in results.items():
        if vals:
            print(f"\n### {key.replace('_', ' ').upper()}")
            for v in sorted(vals):
                print(f"  {v}")
    print("\n" + "=" * 60)
    print("NEXT STEPS:")
    print("  1. Hit <auth0_domain>/.well-known/openid-configuration")
    print("  2. Test POST <auth0_domain>/passwordless/start (no captcha? no rate limit?)")
    print("  3. Check grant_types_supported vs what client actually allows")
    print("  4. Test verify endpoint rate limits")

if __name__ == '__main__':
    d = sys.argv[1] if len(sys.argv) > 1 else '.'
    extract_from_dir(d)
