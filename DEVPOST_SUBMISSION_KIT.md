# Devpost Submission Kit — Open Agentic Web Challenge

> **Event:** Open Agentic Web Challenge (Cognizant × Mozilla Otari × MIT NANDA × AWS)  
> **Prize Pool:** `$10,000 USD` cash (`1st: $5,000`, `2nd: $3,000`, `3rd: $2,000`) + partner credits/perks  
> **Deadline:** January 11, 2027  
> **Live URL (after pushing & enabling Pages on `/docs`):** `https://aideafuture.github.io/agentic-web-mesh/`  
> **GitHub Repo:** `https://github.com/aideafuture/agentic-web-mesh`  
> **Manifest URL:** `https://aideafuture.github.io/agentic-web-mesh/.well-known/agent-card.json`

---

## 1. Copy-Paste Devpost Project Fields

### Project Name
`Agentic Web Mesh`

### Tagline (max 200 chars)
`Zero-backend browser-native multi-agent mesh with MIT NANDA / A2A v1.0 discovery, X25519 + XSalsa20-Poly1305 blind-relay E2EE, FIPS SHA-256 receipt chains, and live multi-tab BroadcastChannel interop.`

### Elevator Pitch / Inspiration
Today's AI agents live inside closed, platform-locked silos where discovery, identity, and message confidentiality depend on centralized servers. For the **Open Agentic Web Challenge**, we asked: *What is the minimal, zero-dependency, cryptographically verifiable building block that lets autonomous agents discover each other, negotiate work, keep secrets away from relays, and prove execution — right inside a plain static webpage?*

### What It Does
**Agentic Web Mesh** turns a pure static GitHub Pages site (`docs/`) into a live, inspectable autonomous agent network:
1. **Standard Discovery Manifests (`.well-known/agent-card.json`, `.well-known/agents.json`, `agent-manifest.json`):** Fully compatible with **Google A2A v1.0** and **MIT NANDA `AgentFacts`** (`label`, `endpoints.static`, `certification`, `evaluations`, `telemetry`). Ships with `docs/.nojekyll` so GitHub Pages serves dot-directories natively.
2. **In-Browser Manifest Validator & Trust-Weighted Router:** Paste any third-party A2A v1.0 or NANDA JSON manifest to validate it, inspect its SHA-256 `manifestDigest`, and mount it live into the SVG routing topology.
3. **Real End-to-End Encryption (Zero Dependencies):** Pure-ESM **RFC 7748 X25519 + HSalsa20 + XSalsa20-Poly1305** envelopes generated locally with Web Crypto CSPRNG. The **Privacy E2EE Relay** explicitly attempts decryption and fails (`wrong_recipient`), proving zero-knowledge opacity in transit.
4. **Active 1-Byte MITM Tamper Rejection:** Click one button to flip a single bit in the ciphertext **and even recompute the public SHA-256 `envelopeHash`** — **Poly1305** constant-time MAC verification still rejects the forged message (`state: "tamper_blocked"`).
5. **Chained FIPS 180-4 SHA-256 Task Receipts:** Every workflow step creates a hash-linked audit receipt (`prevReceiptHash -> receiptHash`). One click tampers Receipt #2 post-hoc and flags the exact broken link.
6. **Real Live Multi-Tab Interoperability (`BroadcastChannel`):** Open the live demo in **two browser tabs**. Tab A automatically discovers Tab B's A2A/NANDA manifest and ephemeral X25519 public key, sends an encrypted task across tabs, decrypts on arrival, and verifies a SHA-256 receipt back — with **zero backend servers**.

### How We Built It
- **Pure Open-Web ES Modules (`0` npm runtime/dev deps, `0` external CDNs):** Works offline, over `http://localhost`, and on GitHub Pages HTTPS.
- **Cryptography Core:** Byte-for-byte compatible NaCl Box implementation (`src/crypto/nacl_box_zero_dep.mjs`) covering RFC 7748 X25519 (with low-order point rejection), HSalsa20, XSalsa20, and RFC 8439 Poly1305, paired with a synchronous pure-JS **FIPS 180-4 SHA-256** implementation (cross-checked against NIST vectors and `node:crypto`).
- **Protocol Layer (`src/mesh-protocol.mjs`):** Unified manifest validator, deterministic trust/latency/skill router, A2A-aligned `TaskStateMachine`, 4-node collaboration runner, SHA-256 receipt chain verifier, and `BroadcastChannelTransport`.
- **Interactive UI (`docs/index.html` + `docs/app.mjs`):** Live SVG topology graph with dynamic multi-tab peer rendering, animated cryptographic packet edges, dark/light themes, and live JSON inspector.
- **Verification:** `15` automated `node --test` tests + GitHub Actions CI across Node 22 and 24 checking byte-parity between `src/` and `docs/`, syntax, manifest schemas, E2EE round-trips, MITM rejection, receipt chains, and multi-tab `BroadcastChannel` transport.

### Challenges We Ran Into
- **GitHub Pages Dot-Directory Trap:** Jekyll ignores `.well-known/` by default; adding `docs/.nojekyll` and asserting its presence in CI guarantees `/.well-known/agent-card.json` is served publicly.
- **Cryptographic Verification Without `crypto.subtle` Origin Limits:** Using a synchronous pure-JS FIPS 180-4 SHA-256 digest guarantees consistent receipt hashing across HTTPS, `localhost`, and offline `file://` contexts.
- **Distinguishing Header Tampering from Active Ciphertext Forgery:** Our MITM demo flips 1 bit in the ciphertext *and* recomputes the public SHA-256 `envelopeHash` so judges see why authenticated encryption (Poly1305 MAC) is strictly stronger than checksums alone.

### Accomplishments We're Proud Of
- Zero supply-chain risk: **0 npm dependencies, 0 external CDNs, 0 backend servers**.
- Genuine cross-tab multi-agent discovery & E2EE messaging judges can test in 10 seconds with one click ("Open 2nd Tab").
- Strict interoperability across both **Google A2A v1.0** (`agent-card.json`, `agents.json`) and **MIT NANDA AgentFacts**.

### What's Next
- Add optional **WebRTC DataChannel** signaling adapter so the exact same `BroadcastChannelTransport` envelope format works across different devices/browsers worldwide.
- Add **DID:web** detached signature verification (Ed25519) for persisted domain-bound agent cards.
- Connect live open civic climate APIs (read-only CORS-friendly endpoints) to replace sample district AQI telemetry.

### Built With (Devpost Tags)
`javascript`, `html5`, `css3`, `svg`, `web-crypto`, `a2a-protocol`, `nanda`, `e2ee`, `x25519`, `poly1305`, `sha256`, `broadcastchannel`, `github-pages`, `open-source`, `zero-dependency`

---

## 2. 2-Minute Judge Demo Video Script

| Timestamp | Visual / Action | Narration Key Point |
| :---: | :--- | :--- |
| `0:00 – 0:18` | Open `https://aideafuture.github.io/agentic-web-mesh/` (dark mode hero + 4-node SVG topology). | "Agentic Web Mesh is a zero-backend, zero-dependency open agent network running directly in the browser — built with MIT NANDA, A2A v1.0, and real X25519 E2EE." |
| `0:18 – 0:42` | Click **Run 4-Node E2EE Collaboration**. Show animated packet flow Broker → Relay → Verifier → Auditor, point to `relayDecrypt.ok = false` and `Poly1305 MAC: poly1305-ok`. | "Notice the blind relay cannot decrypt the payload (`ok = false`). Only the routed Climate Verifier unseals it and returns a verified result." |
| `0:42 – 1:02` | Click **Inject 1-Byte MITM Tamper**. Show red edge + `state: tamper_blocked`. | "Even if an active attacker flips 1 bit AND recomputes the public SHA-256 header hash, Poly1305 still rejects it deterministically." |
| `1:02 – 1:18` | Switch to **SHA-256 Receipts** subtab → click **Tamper Receipt #2** → row turns red (`CHAIN BROKEN`). | "Every hop commits a hash-linked FIPS SHA-256 receipt; any post-hoc edit immediately breaks the chain." |
| `1:18 – 1:42` | Click **Open 2nd Tab (Live Interop)** → side-by-side windows! Watch Tab B appear live in Tab A's SVG topology → click **Send E2EE Task** → see verified response & receipt! | "This isn't a simulation: two independent browser tabs just auto-discovered each other via `BroadcastChannel` and completed a real X25519 encrypted exchange with zero server." |
| `1:42 – 2:00` | Scroll to **Manifest Inspector** (`.well-known/agent-card.json` + `.well-known/agents.json` + `Custom Validator`), flash terminal showing `15/15` `node --test` passing. | "Standard A2A v1.0 & MIT NANDA manifests are served straight from GitHub Pages, MIT-licensed, zero npm dependencies, and 15/15 tests pass. Thank you!" |

---

## 3. Pre-Submission Launch Checklist (For Repo Owner)

- [ ] Push `agentic-web-mesh/` to `https://github.com/aideafuture/agentic-web-mesh` (public, MIT License).
- [ ] Confirm GitHub Actions CI passes on Node 22 & 24.
- [ ] Enable **Settings → Pages → Deploy from branch `main` / `/docs`**.
- [ ] Smoke-test live URLs in Chrome/Edge (including **2 tabs** side-by-side):
  - `https://aideafuture.github.io/agentic-web-mesh/`
  - `https://aideafuture.github.io/agentic-web-mesh/.well-known/agent-card.json`
  - `https://aideafuture.github.io/agentic-web-mesh/.well-known/agents.json`
  - `https://aideafuture.github.io/agentic-web-mesh/agent-manifest.json`
- [ ] Record the 2-minute demo video following Section 2 above & upload to YouTube/Vimeo (public/unlisted).
- [ ] Submit on Devpost before **January 11, 2027** with GitHub repo URL, live Pages URL, and video link.
