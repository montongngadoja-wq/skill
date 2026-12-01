# Auditing open-source client code as a primary hunt path

When the target ships its client/SDK as open source, the repo is the highest-yield
surface available **without an account** — grade it TINGGI under Q8 and hunt it directly
rather than treating it as a cross-check on a live finding.

## Order that worked

1. **Fetch the repo.** If `git clone` is unavailable or blocked on the host, pull the
   tarball instead:
   ```python
   u = f'https://codeload.github.com/{org}/{repo}/tar.gz/refs/heads/{branch}'
   b = urllib.request.urlopen(urllib.request.Request(u, headers=H), timeout=300, context=ctx).read()
   tf = tarfile.open(fileobj=io.BytesIO(b), mode='r:gz')
   root = tf.getnames()[0].split('/')[0]
   tf.extractall('.', filter='data')
   os.rename(root, repo)
   ```
   No git required, and it works behind the same TLS context as every other probe.

2. **Map the surface before reading.** Use `search_files (target='files')` for the
   crypto/key/share/auth modules by name, `wc -l` them, and read the smallest core file
   first. Newer subsystems (object storage, IAM, a new API version) are the least
   audited — and check whether the feature exists in the SDK at all: webclient-only code
   has had the least review of anything in the org.

3. **Exclude vendor and minified files from every grep.** Filter `vendor/`,
   `node_modules/`, `*.min.js`, and pre-bundled chunks. A grep for `innerHTML|eval(`
   across an unfiltered tree returns hundreds of kilobytes of jQuery/JSZip and buries the
   few real hits; filtered, it returns the handful that matter. When a grep result runs
   past a few hundred lines, assume a minified file is in the set before assuming the
   codebase is dirty.

4. **Prove a crypto claim empirically — never report a read-through alone.** Reimplement
   the target's encoding in Python (BigInt for the bit layout, `base64` for the string
   codec) and round-trip it: `create()` → `decode()` must reproduce the input exactly.
   A working round-trip is the evidence. A mismatch means your model of the code is
   wrong, not that the target is broken — fix the model before writing anything down.

5. **Read a helper's return transformation, not just its loop.** `ntoh`/`hton`-style
   converters routinely end in `base64urlencode(s)`, so the function returns an *encoded
   string*, not raw bytes. Implement the full body including the final encode, or the
   round-trip fails on the last step and you chase a phantom bug for an hour.

6. **Contrast with the vendor's own correct implementation.** When a client leaks a key
   into a URL path, check how the same codebase builds its normal share links — a
   `#fragment` there versus a path segment here is the entire argument, and both sides
   are quotable from the same repo. A bug is far easier to argue when the vendor already
   does it correctly one file over.

7. **State the verification boundary inside the finding.** Source-code evidence plus a
   working round-trip is strong; it is not live proof. Say explicitly what still needs an
   account (intercept the request, confirm server-side handling) and do not submit until
   that gap is closed or flagged to the program.

## Pitfalls specific to this path

- **CORS that reflects an arbitrary Origin is not automatically a finding.** Run the full
  set before writing it up: does `Access-Control-Allow-Credentials` come back `true`, and
  is there any endpoint that returns sensitive data *without* auth? A preflight that
  echoes the requested method and headers but sets no credentials header, against an API
  where every operation requires a signature, gives an attacker nothing. Record it as a
  negative result together with the two conditions that would make it real.
- **Probe every region/endpoint of a multi-region API for config drift.** One
  misconfigured region is a finding; fourteen identical ones is a global policy. The
  check is one request per host and takes under a minute — run it before writing either
  verdict, so the report says which shape it is.
- **A product surface found in client code but absent from the bounty policy is a scope
  question, not a finding.** Name the gap explicitly (which hosts the policy does and
  does not list) and confirm with the program before submitting. The policy's own
  "our infrastructure" wording may well cover it, but that is the program's call, and
  submitting an out-of-scope host burns a report slot on a program with no platform.
- **A weak mask is only a finding if the threat model says so.** A 16-bit repeating XOR
  whose seed is stored in the clear next to the ciphertext provides zero confidentiality
  — but if the encoded blob *is* the credential, extracting it adds no capability. Decide
  which by asking whether the two halves are meant to be separable (public identifier vs
  secret), and say which reading you took in the report.
