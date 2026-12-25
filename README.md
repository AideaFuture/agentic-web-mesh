# Agentic Web Mesh

**Zero-backend, zero-dependency, browser-native multi-agent mesh for the Open Agentic Web.**

Built for the **Open Agentic Web Challenge** (Cognizant × Mozilla Otari × MIT NANDA × AWS — Devpost, deadline Jan 11, 2027).

- **Live GitHub Pages Demo:** `https://aideafuture.github.io/agentic-web-mesh/` *(once GitHub Pages is enabled on `docs/`)*
- **A2A v1.0 Primary Agent Card:** `https://aideafuture.github.io/agentic-web-mesh/.well-known/agent-card.json`
- **A2A v1.0 Multi-Agent Directory:** `https://aideafuture.github.io/agentic-web-mesh/.well-known/agents.json`
- **Full Mesh & MIT NANDA Manifest:** `https://aideafuture.github.io/agentic-web-mesh/agent-manifest.json`
- **License:** MIT

---

## Why This Matters

Most "agent" demos today are closed, server-hosted wrappers that lock discovery, identity, and messaging inside a single vendor platform. **Agentic Web Mesh** proves that the foundational primitives of an **Open Agentic Web** run directly in any browser with **zero backend servers, zero npm packages, and zero external CDNs**:

1. **Open Discovery (MIT NANDA + Google A2A v1.0):** Standard `/.well-known/agent-card.json`, `/.well-known/agents.json`, and `/agent-manifest.json` manifests (with `docs/.nojekyll` so GitHub Pages serves dot-directories cleanly!). Includes a live browser-side validator & registry mounter supporting both A2A v1.0 and NANDA `AgentFacts` (`label`, `endpoints.static`, `certification`, `evaluations`, `telemetry`).
2. **Verifiable Trust-Weighted Routing:** Deterministic `AgentRegistry.route()` scores candidates by skill-tag overlap, NANDA trust score, p95 latency, E2EE readiness, and live browser peer status.
3. **Blind-Relay End-to-End Encryption:** Pure-ESM **RFC 7748 X25519 + HSalsa20 + XSalsa20-Poly1305** envelopes (`src/crypto/nacl_box_zero_dep.mjs`). Envelopes carry fresh 192-bit nonces, TTL replay guards, pinned sender keys, and canonical header hashes. The **Privacy E2EE Relay** explicitly attempts decryption and fails — proving zero-knowledge transit opacity.
4. **1-Byte MITM Tamper Rejection:** Even if an active attacker flips 1 bit inside the ciphertext **and recomputes the public SHA-256 `envelopeHash`**, **Poly1305** constant-time MAC verification cryptographically blocks it (`stage: "poly1305_mac"`).
5. **Chained FIPS 180-4 SHA-256 Receipts:** Every step appends a hash-linked task receipt (`prevReceiptHash -> receiptHash`). One click tampers Receipt #2 post-hoc to prove broken-chain detection.
6. **Real Live Multi-Tab Interop (`BroadcastChannel`):** Open the deployed page in **two browser tabs**. Tab A auto-discovers Tab B's manifest and ephemeral X25519 key over `BroadcastChannel("agentic-web-mesh-v1")`, renders Tab B live inside the SVG topology graph, sends an encrypted task, and verifies a SHA-256 receipt back — zero server required.

---

## Architecture

```
Discovery Broker (0.99 trust)
       │  1. NANDA/A2A discovery & skill/trust/latency routing
       │  2. Seals X25519 + XSalsa20-Poly1305 envelope
       ▼
Privacy E2EE Relay (zero-knowledge blind forwarder)
       │  3. relayDecryptAttempt.ok === false (ciphertext opaque)
       │     [MITM Demo flips 1 bit + recomputes public SHA-256]
       ▼
Climate & Civic Data Verifier (0.97 trust)
       │  4. Verifies TTL, sender key, envelopeHash, Poly1305 MAC, SHA-256 digest
       │     Blocks forged envelopes cleanly (state: "tamper_blocked")
       ▼
Settlement Auditor (0.98 trust)
       │  5. Verifies 4-link FIPS SHA-256 receipt chain (prevHash -> tipHash)
       ▼
Completed / Settled (or Tamper-Blocked Audit Trail)
```

Plus live cross-tab discovery via `BroadcastChannel("agentic-web-mesh-v1")` for Tab A ↔ Tab B peer-to-peer E2EE task exchange.

---

## Repository Structure

```text
agentic-web-mesh/
├── .github/workflows/ci.yml            # Node 22/24 parity, syntax, manifest & test CI
├── docs/                               # GitHub Pages static site root
│   ├── .nojekyll                       # Ensures GitHub Pages serves /.well-known/
│   ├── .well-known/
│   │   ├── agent-card.json             # Primary A2A v1.0 + NANDA AgentFacts card
│   │   └── agents.json                 # 4-node A2A v1.0 agent directory
│   ├── agent-manifest.json             # Full mesh manifest & crypto declarations
│   ├── crypto/nacl_box_zero_dep.mjs    # Exact mirror of src/crypto/
│   ├── mesh-protocol.mjs               # Exact mirror of src/mesh-protocol.mjs
│   ├── app.mjs                         # Browser UI controller
│   └── index.html                      # Zero-CDN interactive command console
├── src/
│   ├── crypto/nacl_box_zero_dep.mjs    # Zero-dep X25519 + HSalsa20 + XSalsa20-Poly1305
│   └── mesh-protocol.mjs               # SHA-256, manifests, routing, envelopes, receipts, FSM, BroadcastChannel
├── test/agentic-mesh.test.mjs          # 15 node --test unit & integration tests
├── DEVPOST_SUBMISSION_KIT.md           # Copy-paste Devpost form text & 2-min demo script
├── package.json                        # Zero runtime/dev dependencies
└── LICENSE                             # MIT
```

---

## Quick Start (Zero `npm install` Needed!)

Requires **Node.js >= 20** (tested on Node 22/24/26).

```bash
# 1. Syntax check all ESM modules
npm run check

# 2. Validate shipped A2A v1.0 + MIT NANDA JSON manifests
npm run validate:manifests

# 3. Run all 15 unit & integration tests
npm test
```

### Run Locally in Browser

```bash
# Any static file server (example using Python built-in server)
python -m http.server 8080 --directory docs
# Open http://localhost:8080/ in TWO browser tabs to test live BroadcastChannel discovery!
```

### Enable GitHub Pages Deployment

1. Push this repository to `https://github.com/aideafuture/agentic-web-mesh`.
2. Open **Settings → Pages → Build and deployment**.
3. Set Source to **Deploy from a branch**, Branch **`main`**, Folder **`/docs`**, click **Save**.
4. Verify live endpoints:
   - `https://aideafuture.github.io/agentic-web-mesh/`
   - `https://aideafuture.github.io/agentic-web-mesh/.well-known/agent-card.json`
   - `https://aideafuture.github.io/agentic-web-mesh/.well-known/agents.json`
   - `https://aideafuture.github.io/agentic-web-mesh/agent-manifest.json`

---

## Security Notes & Honest Boundaries

- **CSPRNG:** Key generation and 192-bit nonces rely on `globalThis.crypto.getRandomValues` (throws if unavailable).
- **MAC & Digest Verification:** Poly1305 tag check, `envelopeHash`, and `payloadDigest` comparisons run through constant-time byte XOR loops (`timingSafeEqualBytes`). Low-order X25519 points producing all-zero shared secrets are rejected.
- **Pure-JS Caveat:** JavaScript `BigInt` scalar multiplication cannot guarantee strict microarchitectural constant-time execution in V8 against local co-resident timing attackers; for high-assurance server HSM deployments, swap in native libsodium/OpenSSL bindings. For open-web browser agent demos and client-side E2EE exchange, this delivers full cryptographic compatibility with zero supply-chain dependencies.
- **Simulated Telemetry:** The 4 built-in demo nodes (`Climate & Civic Data Verifier`, etc.) execute real cryptographic key exchanges, encryption, tamper rejection, and SHA-256 receipt chaining, while sample civic telemetry values (AQI / gCO2/kWh) and baseline trust/latency metadata are deterministic demo fixtures clearly labeled for open-web interoperability testing.

---

## License

MIT © 2026 aideafuture
