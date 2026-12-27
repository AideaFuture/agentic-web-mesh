import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

import {
  AgentRegistry,
  BroadcastChannelTransport,
  GENESIS_RECEIPT_HASH,
  TaskStateMachine,
  canonicalJson,
  createAgentIdentity,
  createDefaultMeshNetwork,
  createTaskReceipt,
  normalizeChatCompletionsUrl,
  openEnvelope,
  runMeshCollaboration,
  sanitizePeerPayload,
  sealEnvelope,
  sha256Hex,
  tamperEnvelopeOneByte,
  validateAgentManifest,
  verifyReceiptChain,
  verifyTaskReceipt,
} from "../src/mesh-protocol.mjs";
import { validateMvpProfile03Bundle } from "../scripts/validate-manifests.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

test("1. FIPS 180-4 SHA-256 matches official vectors and node:crypto", () => {
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  const longInput = "open-agentic-web-mesh-".repeat(25) + "unicode-✓";
  const expected = crypto.createHash("sha256").update(longInput, "utf8").digest("hex");
  assert.equal(sha256Hex(longInput), expected);
});

test("2. canonicalJson yields identical output regardless of key order", () => {
  const a = canonicalJson({ z: 1, a: { d: 4, c: [3, 2] }, skip: undefined });
  const b = canonicalJson({ a: { c: [3, 2], d: 4 }, z: 1 });
  assert.equal(a, b);
  assert.equal(a, '{"a":{"c":[3,2],"d":4},"z":1}');
});

test("3. Deployed GitHub Pages JSON manifests pass A2A v1.0 & MIT NANDA validation", () => {
  const card = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs/.well-known/agent-card.json"), "utf8"));
  const cardRes = validateAgentManifest(card);
  assert.equal(cardRes.valid, true, cardRes.errors.join("; "));
  assert.equal(cardRes.standard, "a2a-v1.0+nanda");

  const meshManifest = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs/agent-manifest.json"), "utf8"));
  const meshRes = validateAgentManifest(meshManifest);
  assert.equal(meshRes.valid, true, meshRes.errors.join("; "));
  assert.equal(meshRes.standard, "a2a-v1.0+nanda");

  const directory = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs/.well-known/agents.json"), "utf8"));
  assert.ok(Array.isArray(directory) && directory.length === 4);
  for (const agent of directory) {
    const res = validateAgentManifest(agent);
    assert.equal(res.valid, true, `${agent.name}: ${res.errors.join("; ")}`);
    assert.equal(res.standard, "a2a-v1.0+nanda");
  }
});

test("4. Manifest validator accepts pure NANDA AgentFacts and rejects bad inputs", () => {
  const nandaOnly = {
    label: "Pure NANDA Civic Sensor",
    description: "Reports open urban air quality metrics.",
    version: "1.2.0",
    endpoints: { static: "https://example.org/nanda/sensor" },
    evaluations: { availability90d: 99.4 },
    telemetry: { p95LatencyMs: 90, errorRate: 0.006 },
  };
  const ok = validateAgentManifest(nandaOnly);
  assert.equal(ok.valid, true);
  assert.equal(ok.standard, "nanda-agentfacts");
  assert.equal(ok.normalized.name, "Pure NANDA Civic Sensor");
  assert.equal(ok.normalized.trustScore, 0.994);

  const invalid = validateAgentManifest({
    name: "Broken Agent",
    description: "Invalid key and endpoint",
    version: "1.0.0",
    url: "ftp://not-allowed.invalid",
    publicKey: "not-a-valid-x25519-key",
    capabilities: {},
    agentFacts: { evaluations: { trustScore: 1.5, availability90d: 120 }, telemetry: { p95LatencyMs: -5 } },
  });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.some((e) => e.includes("endpoint")));
  assert.ok(invalid.errors.some((e) => e.includes("X25519")));
  assert.ok(invalid.errors.some((e) => e.includes("trustScore")));
  assert.ok(invalid.errors.some((e) => e.includes("availability90d")));
  assert.ok(invalid.errors.some((e) => e.includes("p95LatencyMs")));
});

test("5. AgentRegistry routes deterministically by skill overlap, trust, and latency", () => {
  const registry = new AgentRegistry();
  const slowTrusted = createAgentIdentity({
    id: "agent-slow",
    name: "Slow Trusted",
    description: "High trust, high latency",
    trustScore: 0.95,
    p95LatencyMs: 420,
    skills: [{ id: "carbon-audit", name: "Carbon Audit", tags: ["climate", "carbon"] }],
  });
  const fastTrusted = createAgentIdentity({
    id: "agent-fast",
    name: "Fast Trusted",
    description: "High trust, low latency",
    trustScore: 0.98,
    p95LatencyMs: 30,
    skills: [{ id: "carbon-audit", name: "Carbon Audit", tags: ["climate", "carbon", "verification"] }],
  });
  const unrelated = createAgentIdentity({
    id: "agent-other",
    name: "Other",
    description: "No matching skill",
    trustScore: 0.99,
    p95LatencyMs: 10,
    skills: [{ id: "music", name: "Music", tags: ["audio"] }],
  });

  registry.register(slowTrusted.manifest);
  registry.register(fastTrusted.manifest);
  registry.register(unrelated.manifest);

  const ranked = registry.route({ skills: ["climate", "verification"], requireE2ee: true });
  assert.equal(ranked.length, 2);
  assert.equal(ranked[0].agent.normalized.id, "agent-fast");
  assert.ok(ranked[0].score > ranked[1].score);
});

test("6. X25519 + XSalsa20-Poly1305 envelope round-trip verifies MAC and SHA-256 digest", () => {
  const alice = createAgentIdentity({ id: "did:example:alice", name: "Alice", description: "Sender" });
  const bob = createAgentIdentity({ id: "did:example:bob", name: "Bob", description: "Recipient" });
  const payload = { secret: "grid-token-2026", readings: [142, 18.4], ok: true };

  const env = sealEnvelope({
    taskId: "t-100",
    fromId: alice.id,
    toId: bob.id,
    payload,
    senderKeypair: alice.keypair,
    recipientPubB64: bob.keypair.publicKeyB64,
  });

  const opened = openEnvelope(env, bob.keypair, { expectedSenderPubB64: alice.keypair.publicKeyB64 });
  assert.equal(opened.ok, true);
  assert.deepEqual(opened.payload, payload);
  assert.equal(opened.verified.envelopeHash, "sha256-ok");
  assert.equal(opened.verified.mac, "poly1305-ok");
  assert.equal(opened.verified.payloadDigest, "sha256-ok");
});

test("7. Blind relay agent cannot decrypt in-transit E2EE envelope", () => {
  const alice = createAgentIdentity({ id: "did:example:a", name: "A", description: "Sender" });
  const bob = createAgentIdentity({ id: "did:example:b", name: "B", description: "Recipient" });
  const relay = createAgentIdentity({ id: "did:example:r", name: "Relay", description: "Blind relay" });

  const env = sealEnvelope({
    taskId: "t-blind",
    fromId: alice.id,
    toId: bob.id,
    payload: { sensitive: "do-not-leak" },
    senderKeypair: alice.keypair,
    recipientPubB64: bob.keypair.publicKeyB64,
  });

  assert.equal(JSON.stringify(env).includes("do-not-leak"), false);
  const relayTry = openEnvelope(env, relay.keypair);
  assert.equal(relayTry.ok, false);
  assert.equal(relayTry.reason, "wrong_recipient");
});

test("8. Naive 1-byte MITM tamper fails at SHA-256 envelopeHash check", () => {
  const alice = createAgentIdentity({ id: "a", name: "A", description: "A" });
  const bob = createAgentIdentity({ id: "b", name: "B", description: "B" });
  const env = sealEnvelope({
    taskId: "t-naive",
    fromId: alice.id,
    toId: bob.id,
    payload: { amount: 10 },
    senderKeypair: alice.keypair,
    recipientPubB64: bob.keypair.publicKeyB64,
  });

  const tampered = tamperEnvelopeOneByte(env, { target: "ct", byteIndex: 20, rehashHeader: false });
  const res = openEnvelope(tampered, bob.keypair);
  assert.equal(res.ok, false);
  assert.equal(res.stage, "envelope_hash");
  assert.equal(res.reason, "header_tampered");
});

test("9. Active 1-byte MITM tamper (with recomputed SHA-256 header) STILL fails Poly1305 MAC", () => {
  const alice = createAgentIdentity({ id: "a", name: "A", description: "A" });
  const bob = createAgentIdentity({ id: "b", name: "B", description: "B" });
  const env = sealEnvelope({
    taskId: "t-active",
    fromId: alice.id,
    toId: bob.id,
    payload: { amount: 10 },
    senderKeypair: alice.keypair,
    recipientPubB64: bob.keypair.publicKeyB64,
  });

  const forgedCt = tamperEnvelopeOneByte(env, { target: "ct", byteIndex: 18, rehashHeader: true });
  const resCt = openEnvelope(forgedCt, bob.keypair);
  assert.equal(resCt.ok, false);
  assert.equal(resCt.stage, "poly1305_mac");

  const forgedNonce = tamperEnvelopeOneByte(env, { target: "nonce", byteIndex: 3, rehashHeader: true });
  const resNonce = openEnvelope(forgedNonce, bob.keypair);
  assert.equal(resNonce.ok, false);
  assert.equal(resNonce.stage, "poly1305_mac");
});

test("10. Envelope rejects wrong pinned sender key and expired TTL (replay protection)", () => {
  const alice = createAgentIdentity({ id: "a", name: "A", description: "A" });
  const bob = createAgentIdentity({ id: "b", name: "B", description: "B" });
  const mallory = createAgentIdentity({ id: "m", name: "M", description: "M" });
  const t0 = Date.parse("2026-12-25T00:00:00.000Z");

  const env = sealEnvelope({
    taskId: "t-ttl",
    fromId: alice.id,
    toId: bob.id,
    payload: { ping: 1 },
    senderKeypair: alice.keypair,
    recipientPubB64: bob.keypair.publicKeyB64,
    ttlMs: 5000,
    nowMs: t0,
  });

  const wrongSender = openEnvelope(env, bob.keypair, { expectedSenderPubB64: mallory.keypair.publicKeyB64, nowMs: t0 + 1000 });
  assert.equal(wrongSender.ok, false);
  assert.equal(wrongSender.reason, "sender_key_mismatch");

  const expired = openEnvelope(env, bob.keypair, { expectedSenderPubB64: alice.keypair.publicKeyB64, nowMs: t0 + 6000 });
  assert.equal(expired.ok, false);
  assert.equal(expired.reason, "envelope_expired");
});

test("11. SHA-256 receipt chain verifies intact links and catches post-hoc tampering", () => {
  const r1 = createTaskReceipt({ step: 1, taskId: "t-rc", fromId: "a", toId: "b", skillId: "s1", status: "ok", latencyMs: 12, prevReceiptHash: GENESIS_RECEIPT_HASH });
  const r2 = createTaskReceipt({ step: 2, taskId: "t-rc", fromId: "b", toId: "c", skillId: "s2", status: "ok", latencyMs: 25, prevReceiptHash: r1.receiptHash });
  const r3 = createTaskReceipt({ step: 3, taskId: "t-rc", fromId: "c", toId: "a", skillId: "s3", status: "ok", latencyMs: 19, prevReceiptHash: r2.receiptHash });

  const intact = verifyReceiptChain([r1, r2, r3]);
  assert.equal(intact.ok, true);
  assert.equal(intact.length, 3);
  assert.equal(verifyTaskReceipt(r2, r1.receiptHash).ok, true);

  const tampered = [{ ...r1 }, { ...r2, latencyMs: 9999 }, { ...r3 }];
  const bad = verifyReceiptChain(tampered);
  assert.equal(bad.ok, false);
  assert.equal(bad.failedAt, 1);
  assert.equal(bad.reason, "receipt_hash_mismatch");

  const brokenLink = [{ ...r1 }, { ...r2, prevReceiptHash: "f".repeat(64) }, { ...r3 }];
  assert.equal(verifyReceiptChain(brokenLink).reason, "broken_chain_link");
});

test("12. TaskStateMachine enforces legal transitions and blocks skipping steps", () => {
  const sm = new TaskStateMachine("t-sm");
  assert.equal(sm.state, "submitted");
  assert.throws(() => sm.transition("completed"), /Illegal task transition/);

  sm.transition("discovered");
  sm.transition("negotiating");
  sm.transition("encrypted");
  sm.transition("working");
  sm.transition("attested");
  sm.transition("completed");
  assert.equal(sm.isTerminal(), true);
  assert.equal(sm.history.length, 7);
});

test("13. Full 4-node mesh collaboration completes cleanly and blocks MITM mode", () => {
  const mesh = createDefaultMeshNetwork();
  const okRun = runMeshCollaboration({ mesh, tamperMode: false });
  assert.equal(okRun.ok, true);
  assert.equal(okRun.state, "completed");
  assert.equal(okRun.relayDecryptAttempt.ok, false);
  assert.equal(okRun.chainCheck.ok, true);
  assert.equal(okRun.receipts.length, 4);

  const badRun = runMeshCollaboration({ mesh, tamperMode: true, tamperTarget: "ct" });
  assert.equal(badRun.ok, false);
  assert.equal(badRun.blocked, true);
  assert.equal(badRun.state, "tamper_blocked");
  assert.equal(badRun.openResult.stage, "poly1305_mac");
  assert.equal(badRun.chainCheck.ok, true); // block receipt itself is still chained & attested!
});

test("14. Live BroadcastChannelTransport discovers peer, exchanges E2EE task, and verifies receipt", () => {
  const bus = new Map();
  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      if (!bus.has(name)) bus.set(name, new Set());
      bus.get(name).add(this);
    }
    postMessage(data) {
      const clone = JSON.parse(JSON.stringify(data));
      for (const peer of bus.get(this.name) || []) {
        if (peer !== this && typeof peer.onmessage === "function") {
          peer.onmessage({ data: clone });
        }
      }
    }
    close() {
      bus.get(this.name)?.delete(this);
    }
  }

  const factory = (name) => new MockBroadcastChannel(name);
  const idA = createAgentIdentity({ id: "tab-a", name: "Tab A", description: "Initiator", skills: [{ id: "client", name: "Client", tags: ["client"] }] });
  const idB = createAgentIdentity({ id: "tab-b", name: "Tab B", description: "Responder", skills: [{ id: "peer", name: "Peer", tags: ["peer", "verification"] }] });

  const eventsA = [];
  const eventsB = [];
  const tA = new BroadcastChannelTransport({ identity: idA, channelFactory: factory, onMessage: (e) => eventsA.push(e) });
  const tB = new BroadcastChannelTransport({ identity: idB, channelFactory: factory, onMessage: (e) => eventsB.push(e) });

  tA.pingDiscover();
  assert.ok(tA.registry.get("tab-b"), "Tab A should discover Tab B");
  assert.ok(tB.registry.get("tab-a"), "Tab B should discover Tab A");

  const env = tA.sendEncryptedTask("tab-b", { prompt: "Verify solar node #7" });
  assert.equal(JSON.stringify(env).includes("solar node #7"), false);

  const handledB = eventsB.find((e) => e.type === "task_handled");
  assert.ok(handledB, "Tab B should handle decrypted task");
  assert.equal(handledB.payload.prompt, "Verify solar node #7");

  const verifiedA = eventsA.find((e) => e.type === "response_verified");
  assert.ok(verifiedA, "Tab A should verify encrypted response from Tab B");
  assert.equal(verifiedA.verified.mac, "poly1305-ok");
  assert.equal(verifiedA.receiptCheck.ok, true);

  tB.close();
  assert.equal(tA.registry.get("tab-b"), null, "Tab A should remove Tab B on GOODBYE");
  tA.close();
});

test("16. Custom high-trust worker with local keypair routes, decrypts, and rejects 1-byte MITM tamper", () => {
  const mesh = createDefaultMeshNetwork();
  const customWorker = createAgentIdentity({
    id: "did:example:custom-fast-verifier",
    name: "Custom High-Trust Verifier",
    role: "worker",
    description: "Overrides default verifier via trust-weighted routing.",
    trustScore: 1.0,
    p95LatencyMs: 1,
    skills: [{ id: "climate-fast", name: "Fast Climate Verification", tags: ["climate", "verification"] }],
  });
  mesh.registry.register(customWorker.manifest, { transport: "local-mesh" });

  const okRun = runMeshCollaboration({
    mesh,
    workerKeypairs: { [customWorker.id]: customWorker.keypair },
    tamperMode: false,
  });
  assert.equal(okRun.ok, true);
  assert.equal(okRun.delegated, false);
  assert.equal(okRun.state, "completed");
  assert.equal(okRun.selectedWorker.id, customWorker.id);
  assert.equal(okRun.verificationResult.workerFingerprint, customWorker.keypair.keyFingerprint);
  assert.equal(okRun.chainCheck.ok, true);

  const tamperRun = runMeshCollaboration({
    mesh,
    workerKeypairs: { [customWorker.id]: customWorker.keypair },
    tamperMode: true,
  });
  assert.equal(tamperRun.ok, false);
  assert.equal(tamperRun.blocked, true);
  assert.equal(tamperRun.state, "tamper_blocked");
  assert.equal(tamperRun.openResult.stage, "poly1305_mac");
});

test("17. External custom worker without local private key honestly delegates instead of false tamper_blocked", () => {
  const mesh = createDefaultMeshNetwork();
  const remotePeer = createAgentIdentity({
    id: "did:example:external-peer-verifier",
    name: "Remote External Verifier",
    role: "worker",
    description: "Hosted externally; local tab does not hold its secret key.",
    trustScore: 1.0,
    p95LatencyMs: 1,
    skills: [{ id: "remote-climate", name: "Remote Climate", tags: ["climate", "verification"] }],
  });
  mesh.registry.register(remotePeer.manifest, { transport: "custom-import" });

  const res = runMeshCollaboration({ mesh, tamperMode: false });
  assert.equal(res.ok, true);
  assert.equal(res.delegated, true);
  assert.equal(res.blocked, false);
  assert.equal(res.state, "delegated_remote");
  assert.equal(res.selectedWorker.id, remotePeer.id);
  assert.equal(res.relayDecryptAttempt.ok, false);
  assert.equal(res.chainCheck.ok, true);

  // Confirm the sealed envelope truly opens with the remote peer's own private key.
  const remoteOpen = openEnvelope(res.sealedRequest, remotePeer.keypair);
  assert.equal(remoteOpen.ok, true);
});

test("18. sanitizePeerPayload strips apiKey, sly_data, and bearer tokens recursively in mesh & BroadcastChannel", () => {
  const dirty = {
    prompt: "Check AQI",
    apiKey: "sk-live-secret",
    sly_data: { token: "hidden" },
    nested: { authorization: "Bearer xyz", keep: 42 },
  };
  const { sanitized, strippedKeys } = sanitizePeerPayload(dirty);
  assert.deepEqual(sanitized, { prompt: "Check AQI", nested: { keep: 42 } });
  assert.equal(strippedKeys.includes("apiKey"), true);
  assert.equal(strippedKeys.includes("sly_data"), true);
  assert.equal(strippedKeys.includes("authorization"), true);

  const mesh = createDefaultMeshNetwork();
  const run = runMeshCollaboration({ mesh, extraContext: { apiKey: "sk-never-send", sly_data: { secret: 1 } } });
  assert.equal(run.ok, true);
  assert.deepEqual(run.privacyAudit.strippedKeys.sort(), ["apiKey", "sly_data"]);
  assert.equal(run.privacyAudit.apiKeyForwarded, false);
  assert.equal(run.privacyAudit.slyDataForwarded, false);
  assert.equal("apiKey" in run.openResult.payload, false);
  assert.equal("sly_data" in run.openResult.payload, false);
});

test("19. Official WWAW MVP Profile 0.3 conformance checks (M1, M3–M5, L1, N1/N3–N8) pass 100%", () => {
  const res = validateMvpProfile03Bundle(path.join(repoRoot, "docs"));
  const failures = res.checks.filter((c) => !c.ok).map((c) => `${c.code}: ${c.detail}`);
  assert.equal(res.ok, true, `MVP 0.3 conformance failures:\n${failures.join("\n")}`);
  for (const requiredCode of ["M1", "M3", "M4", "M5", "L1", "N4", "N5", "N6", "N7", "N8"]) {
    assert.ok(
      res.checks.some((c) => c.code.startsWith(requiredCode) && c.ok),
      `Missing passing check for ${requiredCode}`,
    );
  }
});

test("20. normalizeChatCompletionsUrl normalizes /v1 routers and docs/app.mjs never taints privacy demo with real apiKey", () => {
  assert.equal(
    normalizeChatCompletionsUrl("https://api.otari.ai/api/v1"),
    "https://api.otari.ai/api/v1/chat/completions",
  );
  assert.equal(
    normalizeChatCompletionsUrl("https://api.otari.ai/api/v1/"),
    "https://api.otari.ai/api/v1/chat/completions",
  );
  assert.equal(
    normalizeChatCompletionsUrl("https://api.otari.ai/api/v1/chat/completions"),
    "https://api.otari.ai/api/v1/chat/completions",
  );
  assert.equal(
    normalizeChatCompletionsUrl("http://127.0.0.1:4000"),
    "http://127.0.0.1:4000/v1/chat/completions",
  );
  assert.throws(() => normalizeChatCompletionsUrl("ftp://example.com/v1"), /http or https/);

  const appSource = fs.readFileSync(path.join(repoRoot, "docs/app.mjs"), "utf8");
  assert.equal(
    /apiKey:\s*\$\(["']byokApiKey["']\)/.test(appSource),
    false,
    "docs/app.mjs must never place real #byokApiKey value into synthetic privacy-test payloads",
  );
  assert.equal(
    appSource.includes("sk-synthetic-demo-blocked"),
    true,
    "Privacy-strip demo must use synthetic placeholder key literal only",
  );
});

test("15. Zero external dependency parity: src/ and docs/ mirror files are byte-identical", () => {
  const pairs = [
    ["src/crypto/nacl_box_zero_dep.mjs", "docs/crypto/nacl_box_zero_dep.mjs"],
    ["src/mesh-protocol.mjs", "docs/mesh-protocol.mjs"],
  ];
  for (const [srcRel, docsRel] of pairs) {
    const a = fs.readFileSync(path.join(repoRoot, srcRel));
    const b = fs.readFileSync(path.join(repoRoot, docsRel));
    assert.ok(a.equals(b), `${srcRel} and ${docsRel} must be byte-identical`);
  }
  assert.equal(fs.existsSync(path.join(repoRoot, "docs/.nojekyll")), true);

  const html = fs.readFileSync(path.join(repoRoot, "docs/index.html"), "utf8");
  assert.equal(/https?:\/\/[^"'\s>]*cdn/i.test(html), false, "docs/index.html must not load any external CDN");
  assert.equal(/<script[^>]+src=["']https?:/i.test(html), false, "docs/index.html must not load remote scripts");
  assert.equal(/<link[^>]+href=["']https?:/i.test(html), false, "docs/index.html must not load remote stylesheets");
});
