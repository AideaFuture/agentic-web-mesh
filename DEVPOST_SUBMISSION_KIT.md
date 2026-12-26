# Devpost Submission Kit — Open Agentic Web Challenge

> **Event:** Open Agentic Web Challenge (Cognizant × Mozilla Otari × MIT NANDA × AWS)  
> **Prize Pool:** `$10,000 USD` cash (`1st: $5,000`, `2nd: $3,000`, `3rd: $2,000`) + partner credits/perks  
> **Deadline:** January 11, 2027  
> **Live URL:** `https://aideafuture.github.io/agentic-web-mesh/`  
> **GitHub Repo:** `https://github.com/aideafuture/agentic-web-mesh`  
> **MVP Profile 0.3 Endpoints:** `agent-manifest.json` · `agentic_web_mesh.network.json` · `links.json` · `agent-mcp.json` · `.well-known/nsdeploy.json` · `.well-known/nsdeploy-agent.json`  
> **A2A v1.0 / MIT NANDA Endpoints:** `.well-known/agent-card.json` · `.well-known/agents.json`

---

## 1. Copy-Paste Devpost Project Fields

### Project Name
`Agentic Web Mesh`

### Tagline (155 chars — safely under Devpost's 200-char limit)
`Zero-backend browser agent mesh: MIT NANDA & A2A v1.0 discovery, X25519 + XSalsa20-Poly1305 blind-relay E2EE, SHA-256 receipts, and live multi-tab interop.`

### Inspiration (Concrete Problem & Real-World Scenario)
Imagine independent community solar microgrids, municipal air-quality stations, or small regional supply-chain partners that want autonomous agents to request and verify compliance audits across organizations. None of them want to lock identity inside a single SaaS vendor, trust a public relay server with sensitive operational payloads, or expose their LLM API keys (`apiKey` / private `sly_data`) to peer websites.

For the **Open Agentic Web Challenge**, we built the minimal, zero-dependency, cryptographically verifiable mesh that lets static websites discover each other, strip private context before transit, encrypt payloads end-to-end away from relays, and settle tamper-evident SHA-256 receipts — right inside the browser.

### What It Does
**Agentic Web Mesh** turns a pure static GitHub Pages site (`docs/`) into a live, inspectable autonomous agent network:
1. **Triple-Protocol Discovery (WWAW MVP Profile 0.3 + Google A2A v1.0 + MIT NANDA `AgentFacts`):** Publishes `agent-manifest.json`, data-only Neuro SAN `agentic_web_mesh.network.json`, `links.json`, `agent-mcp.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, `.well-known/agent-card.json`, and `.well-known/agents.json` — verified locally against official conformance checks **`M1, M3–M5, L1, N1/N3–N8`**! Ships with `docs/.nojekyll` so GitHub Pages serves dot-directories natively.
2. **In-Browser Manifest Validator & Trust-Weighted Router:** Paste any third-party A2A v1.0 or NANDA JSON manifest to validate it, inspect its SHA-256 `manifestDigest`, and mount it live into the SVG routing topology. External nodes without a local private key are honestly handled via `state: "delegated_remote"` instead of pretending local decryption.
3. **Real End-to-End Encryption (Zero Dependencies):** Pure-ESM **RFC 7748 X25519 + HSalsa20 + XSalsa20-Poly1305** envelopes generated locally with Web Crypto CSPRNG. The **Privacy E2EE Relay** explicitly attempts decryption and fails (`wrong_recipient`), proving zero-knowledge opacity in transit.
4. **Optional BYOK / Mozilla Otari LLM Mode + Zero-Leak Context Stripping:** Runs 100% offline by default with clearly labeled `deterministic-sample-fixture` civic readings. Visitors can optionally supply an OpenAI-compatible gateway (such as Mozilla Otari) strictly inside tab RAM — never persisted to `localStorage` and never forwarded to peers. `sanitizePeerPayload()` automatically strips `apiKey`, `sly_data`, and bearer tokens before any envelope leaves a node.
5. **Active 1-Byte MITM Tamper Rejection:** One click flips a single bit inside the ciphertext **and recomputes the public SHA-256 `envelopeHash`** — **Poly1305** constant-time MAC verification still rejects the forged message (`state: "tamper_blocked"`).
6. **Chained FIPS 180-4 SHA-256 Task Receipts & Live Multi-Tab Interop:** Every hop appends a hash-linked audit receipt (`prevReceiptHash -> receiptHash`). Open two tabs in the same browser profile to watch Tab A auto-discover Tab B via `BroadcastChannel("agentic-web-mesh-v1")`, send an encrypted task, strip private context, and verify a SHA-256 receipt back — zero backend servers.

### How We Built It & Reusable Developer Toolkit
- **Pure Open-Web ES Modules (`0` npm deps, `0` external CDNs, `0` backend servers):** Any static site can drop in `src/mesh-protocol.mjs` and `src/crypto/nacl_box_zero_dep.mjs` in two lines:
  ```js
  import { createDefaultMeshNetwork, runMeshCollaboration } from "./mesh-protocol.mjs";
  const result = runMeshCollaboration({ mesh: createDefaultMeshNetwork() });
  ```
- **Cryptography Core:** Byte-for-byte NaCl Box compatibility (`X25519` with low-order point rejection, `HSalsa20`, `XSalsa20`, `Poly1305`) plus synchronous pure-JS **FIPS 180-4 SHA-256** cross-checked against NIST vectors and `node:crypto`.
- **Verification:** `19` automated `node --test` tests + `scripts/validate-manifests.mjs` (enforcing WWAW MVP Profile 0.3 `M1, M3–M5, L1, N1/N3–N8` plus A2A v1.0 & MIT NANDA) + GitHub Actions CI across Node 22 and 24 verifying `src/` ↔ `docs/` byte-parity, syntax, E2EE round-trips, custom-worker keypair routing & external delegation, `apiKey`/`sly_data` stripping, MITM rejection, receipt chains, and `BroadcastChannel` multi-tab transport.

### Challenges We Ran Into
- **GitHub Pages Dot-Directory Trap:** Jekyll drops `.well-known/` by default; shipping `docs/.nojekyll` and asserting it in CI guarantees `/.well-known/agent-card.json` resolves cleanly.
- **Sync Hashing Across Restricted Origins:** Writing pure-JS FIPS 180-4 SHA-256 avoids `crypto.subtle` secure-context failures across `http://localhost`, HTTPS Pages, and offline `file://` previews.
- **Proving Why MAC Beats Checksums:** In our MITM demo, the attacker flips 1 bit *and* recomputes the public SHA-256 `envelopeHash`, demonstrating why authenticated encryption (`Poly1305`) is mandatory.
- **Honest External Routing:** Early code assumed every routed worker held a local private key (`nodes.verifier.keypair`). Adding proper `localKeypairById` lookup and a `delegated_remote` terminal state ensured custom mounted Agent Cards never trigger false `tamper_blocked` errors.

### Accomplishments & Honest Boundaries
- Zero supply-chain footprint: `0` npm packages, `0` remote CDNs, `0` backend servers.
- Instant 10-second live verification for judges via one-click **Open 2nd Tab** (`BroadcastChannel`, same browser profile & origin).
- **Transparent Boundaries:** All X25519, XSalsa20-Poly1305, and SHA-256 operations are real cryptographic executions; offline civic telemetry readings are clearly tagged `deterministic-sample-fixture` unless the visitor activates BYOK LLM mode. Pure-JS `BigInt` scalar multiplication is ideal for client-side open-web demos; high-assurance server HSMs should swap in native libsodium/OpenSSL.

### What's Next
- Optional **WebRTC DataChannel** signaling adapter so the exact same envelope format works across separate devices and incognito profiles.
- **DID:web** detached Ed25519 signature verification for domain-bound agent cards.
- Live CORS-friendly open civic climate API connectors alongside optional Mozilla Otari routing.

### Built With (Devpost Tags)
`javascript`, `html5`, `css3`, `svg`, `web-crypto`, `a2a-protocol`, `nanda`, `mozilla-otari`, `e2ee`, `x25519`, `poly1305`, `sha256`, `broadcastchannel`, `github-pages`, `zero-dependency`

---

## 2. 2-Minute Judge Demo Video Script

| Timestamp | Visual / Action | Narration Key Point |
| :---: | :--- | :--- |
| `0:00 – 0:15` | Open `https://aideafuture.github.io/agentic-web-mesh/` (dark hero, `READY` honest initial state). | "AI agents shouldn't be locked behind vendor relays that read your prompts or touch your API keys. We packed a verifiable multi-agent encrypted mesh into one zero-backend static site." |
| `0:15 – 0:40` | Open the **Optional BYOK / Mozilla Otari** drawer → check **Inject synthetic `apiKey` & `sly_data`** → click **Run 4-Node E2EE Collaboration**. | "Watch sensitive keys get stripped before transit, the blind relay fail to decrypt (`ok = false`), and `Poly1305 MAC: poly1305-ok` verify the task." |
| `0:40 – 1:00` | Click **Inject 1-Byte MITM Tamper**. Show red edge + `state: tamper_blocked`. | "Even when an active attacker flips 1 bit AND recomputes the public SHA-256 header hash, Poly1305 deterministically blocks it." |
| `1:00 – 1:16` | Switch to **SHA-256 Receipts** → click **Tamper Receipt #2** → row turns red (`CHAIN BROKEN`). | "Every hop commits a hash-linked FIPS SHA-256 receipt; any post-hoc edit breaks the chain immediately." |
| `1:16 – 1:42` | Click **Open 2nd Tab (Live Interop)** side-by-side → watch live `LIVE TAB` node appear on SVG → click **Send E2EE Task** → see verified response & receipt! | "Two independent browser tabs auto-discovered each other over `BroadcastChannel` and completed a real X25519 encrypted exchange with zero server." |
| `1:42 – 2:00` | Show **Manifest Inspector** (`agent-manifest.json`, `network.json`, `links.json`, `agent-mcp.json`, `.well-known/agent-card.json`), flash terminal with `19/19` tests & MVP 0.3 `PASS`. | "Passes WWAW MVP Profile 0.3, A2A v1.0, and MIT NANDA checks out of the box. MIT-licensed, zero dependencies, 19/19 tests passing. Thanks for watching!" |

---

## 3. Required Devpost Media & Final Submit Reminders

- **3 Recommended Screenshots (16:9):**
  1. Dark-mode Hero + 4-node animated green E2EE topology with `relayDecrypt.ok = false`, `strippedKeys`, and `poly1305-ok`.
  2. Red-edge **1-Byte MITM Tamper** (`state: tamper_blocked`) paired with **SHA-256 Receipts** `CHAIN BROKEN at #2`.
  3. Side-by-side dual browser tabs demonstrating live `BroadcastChannel` `LIVE TAB` discovery and verified E2EE receipt.
- **Devpost Form Optional Field:** Include your Mozilla Otari account email / feedback if you test Otari credits during submission.
- **Live Verification Note:** Verify `https://aideafuture.github.io/agentic-web-mesh/.well-known/agent-card.json` returns HTTP 200 JSON before submitting.
