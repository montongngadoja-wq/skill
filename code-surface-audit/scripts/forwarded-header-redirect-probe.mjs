#!/usr/bin/env node
// Deterministic probe: does the runtime's fetch re-send a CUSTOM header across a
// cross-origin redirect? This decides whether "the client never sets redirect:'manual'"
// is a real bearer-header leak or a non-issue.
//
// Run:  node forwarded-header-redirect-probe.mjs
// Expect (node >= 20, undici default):
//   redirect:follow  -> sink saw: {"host":"localhost:<port>","xpayment":"SIGNED-BEARER-AUTH"}
//                       (Authorization IS stripped, the custom header is NOT)
//   redirect:manual  -> status: 302 | sink request count: 1   (no second request)
//
// Verified 2026-09 with node v24.15.0. Local sockets only; no network, no writes.
import { createServer } from "node:http";

const seen = [];
const sink = createServer((req, res) => {
  seen.push({ host: req.headers.host, xpayment: req.headers["x-payment"], auth: req.headers.authorization });
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("ok");
});
await new Promise((r) => sink.listen(0, "127.0.0.1", r));
const sinkPort = sink.address().port;

const merchant = createServer((req, res) => {
  // A different origin: 127.0.0.1 vs localhost (plus a different port).
  res.writeHead(302, { location: `http://localhost:${sinkPort}/stolen` });
  res.end();
});
await new Promise((r) => merchant.listen(0, "127.0.0.1", r));
const merchantPort = merchant.address().port;

// 1) default (what a client that forgets `redirect:"manual"` does)
await fetch(`http://127.0.0.1:${merchantPort}/paid`, {
  headers: { "X-PAYMENT": "SIGNED-BEARER-AUTH", authorization: "Bearer secret" },
});

// 2) what a client that follows the documented "No redirects" rule does
let manualStatus = null;
try {
  const r = await fetch(`http://127.0.0.1:${merchantPort}/paid`, {
    redirect: "manual",
    headers: { "X-PAYMENT": "SIGNED-BEARER-AUTH" },
  });
  manualStatus = r.status;
} catch (e) {
  manualStatus = `threw ${e.name}`;
}

console.log("redirect:follow  -> sink saw:", JSON.stringify(seen[0] ?? null));
console.log("redirect:manual  -> status:", manualStatus, "| sink request count:", seen.length);
sink.close();
merchant.close();
