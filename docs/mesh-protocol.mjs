/**
 * Agentic Web Mesh Protocol (zero-dependency pure ESM — Browser & Node.js compatible)
 *
 * Implements:
 * 1. FIPS 180-4 SHA-256 (synchronous pure-JS so it works over HTTPS, HTTP, and file://)
 * 2. MIT NANDA AgentFacts + Google A2A v1.0 JSON Manifest validator & canonicalizer
 * 3. Autonomous AgentRegistry with trust/latency/skill-overlap capability routing
 * 4. X25519 + XSalsa20-Poly1305 E2EE envelopes (via ./crypto/nacl_box_zero_dep.mjs)
 * 5. Append-only SHA-256 chained task receipts & verification
 * 6. Strict A2A-aligned TaskStateMachine
 * 7. Simulated 4-node Agentic Web Mesh collaboration runner (with blind relay & MITM tamper demo)
 * 8. Real browser-to-browser BroadcastChannel multi-tab agent transport
 *
 * License: MIT
 */

import {
  BOX_NONCE_LENGTH,
  BOX_OVERHEAD_LENGTH,
  E2EE_ALG,
  base64ToBytes,
  bytesToBase64,
  isValidX25519PublicKeyB64,
  isValidX25519SecretKeyB64,
  naclBox,
  randomBytes,
  timingSafeEqualBytes,
} from "./crypto/nacl_box_zero_dep.mjs";

export const MESH_PROTOCOL_VERSION = "a2a-mesh/1.0";
export const MESH_ENVELOPE_VERSION = 1;
export const MESH_CIPHER = E2EE_ALG; // "x25519-xsalsa20-poly1305"
export const MESH_DIGEST_ALG = "sha256";
export const MESH_CHANNEL_NAME = "agentic-web-mesh-v1";
export const GENESIS_RECEIPT_HASH = "0".repeat(64);
export const MAX_ENVELOPE_TTL_MS = 10 * 60 * 1000;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

/* ========================================================================= */
/* 1. FIPS 180-4 SHA-256 & Canonical Serialization                           */
/* ========================================================================= */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/**
 * Pure-JS FIPS 180-4 SHA-256 digest. Accepts string (UTF-8) or Uint8Array.
 * Works identically in Node.js, HTTPS pages, and offline file:// origins.
 * @param {string | Uint8Array} input
 * @returns {Uint8Array} 32-byte digest
 */
export function sha256Bytes(input) {
  const msg = typeof input === "string" ? utf8Encoder.encode(input) : input;
  if (!(msg instanceof Uint8Array)) {
    throw new TypeError("sha256Bytes expects a string or Uint8Array");
  }
  const bitLenHi = Math.floor((msg.length * 8) / 0x100000000);
  const bitLenLo = (msg.length * 8) >>> 0;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hexEqualTimingSafe(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  return timingSafeEqualBytes(utf8Encoder.encode(a), utf8Encoder.encode(b));
}

/**
 * Deterministic canonical JSON (lexicographically sorted object keys).
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",") + "}";
}

/* ========================================================================= */
/* 2. MIT NANDA AgentFacts + Google A2A v1.0 Manifest Validator              */
/* ========================================================================= */

function isValidEndpointUrl(u) {
  if (typeof u !== "string" || !u.trim()) return false;
  if (u.startsWith("broadcast://")) return u.length > "broadcast://".length;
  try {
    const parsed = new URL(u);
    return parsed.protocol === "https:" || parsed.protocol === "http:" || parsed.protocol === "wss:" || parsed.protocol === "ws:";
  } catch {
    return false;
  }
}

/**
 * Validates an A2A v1.0 Agent Card, a MIT NANDA AgentFacts manifest, or a hybrid manifest.
 * @param {object} manifest
 * @returns {{ valid: boolean, standard: string, errors: string[], warnings: string[], normalized: object | null }}
 */
export function validateAgentManifest(manifest) {
  const errors = [];
  const warnings = [];

  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return { valid: false, standard: "unknown", errors: ["Manifest must be a non-null JSON object"], warnings, normalized: null };
  }

  const facts = manifest.agentFacts && typeof manifest.agentFacts === "object"
    ? manifest.agentFacts
    : (manifest.nanda && typeof manifest.nanda === "object" ? manifest.nanda : null);

  const hasA2a = typeof manifest.name === "string" || Array.isArray(manifest.supportedInterfaces) || typeof manifest.url === "string";
  const hasNanda = Boolean(facts) || typeof manifest.label === "string" || Boolean(manifest.endpoints && typeof manifest.endpoints === "object");

  const standard = hasA2a && hasNanda
    ? "a2a-v1.0+nanda"
    : hasA2a
      ? "a2a-v1.0"
      : hasNanda
        ? "nanda-agentfacts"
        : "unknown";

  // Map A2A <-> NANDA fields
  const name = typeof manifest.name === "string" && manifest.name.trim()
    ? manifest.name.trim()
    : (typeof manifest.label === "string" && manifest.label.trim() ? manifest.label.trim() : "");
  if (!name) errors.push("Missing required field: 'name' (A2A) or 'label' (NANDA)");

  const description = typeof manifest.description === "string" ? manifest.description.trim() : "";
  if (!description) errors.push("Missing required field: 'description'");

  const version = typeof manifest.version === "string" ? manifest.version.trim() : "";
  if (!version) {
    errors.push("Missing required field: 'version'");
  } else if (!/^\d+\.\d+\.\d+(-[a-zA-Z0-9.-]+)?$/.test(version)) {
    warnings.push(`Version '${version}' does not follow strict semver (x.y.z)`);
  }

  // Endpoint resolution: url / supportedInterfaces[0].url / endpoints.static
  let primaryUrl = "";
  if (typeof manifest.url === "string" && manifest.url.trim()) {
    primaryUrl = manifest.url.trim();
  } else if (Array.isArray(manifest.supportedInterfaces) && manifest.supportedInterfaces.length > 0 && typeof manifest.supportedInterfaces[0]?.url === "string") {
    primaryUrl = manifest.supportedInterfaces[0].url.trim();
  } else if (manifest.endpoints && typeof manifest.endpoints.static === "string") {
    primaryUrl = manifest.endpoints.static.trim();
  }

  if (!primaryUrl) {
    errors.push("Missing required endpoint: 'url', 'supportedInterfaces[0].url', or 'endpoints.static'");
  } else if (!isValidEndpointUrl(primaryUrl)) {
    errors.push(`Invalid endpoint URL '${primaryUrl}' (must be http/https/ws/wss/broadcast)`);
  }

  if (Array.isArray(manifest.supportedInterfaces)) {
    manifest.supportedInterfaces.forEach((iface, i) => {
      if (!iface || typeof iface !== "object") {
        errors.push(`supportedInterfaces[${i}] must be an object`);
        return;
      }
      if (!isValidEndpointUrl(iface.url)) {
        errors.push(`supportedInterfaces[${i}].url is invalid: ${String(iface.url)}`);
      }
      if (typeof iface.protocolBinding !== "string" && typeof iface.protocol !== "string") {
        warnings.push(`supportedInterfaces[${i}] missing 'protocolBinding'`);
      }
    });
  }

  // Capabilities
  const capabilities = manifest.capabilities && typeof manifest.capabilities === "object" ? manifest.capabilities : null;
  if (!capabilities && hasA2a) {
    errors.push("Missing required A2A object: 'capabilities'");
  }

  // Skills
  const skills = Array.isArray(manifest.skills) ? manifest.skills : [];
  if (skills.length === 0) {
    warnings.push("No 'skills' declared — discovery will fall back to description text only");
  }
  const skillTags = new Set();
  const skillIds = [];
  skills.forEach((sk, i) => {
    if (!sk || typeof sk !== "object") {
      errors.push(`skills[${i}] must be an object`);
      return;
    }
    if (typeof sk.id !== "string" || !sk.id.trim()) {
      errors.push(`skills[${i}].id is required`);
    } else {
      skillIds.push(sk.id.trim());
      skillTags.add(sk.id.trim().toLowerCase());
    }
    if (typeof sk.name !== "string" || !sk.name.trim()) {
      warnings.push(`skills[${i}].name is recommended`);
    }
    if (Array.isArray(sk.tags)) {
      sk.tags.forEach((t) => {
        if (typeof t === "string" && t.trim()) skillTags.add(t.trim().toLowerCase());
      });
    }
  });

  // Security / E2EE public key check
  const pubKey = manifest.publicKey
    || (manifest.securitySchemes?.x25519?.publicKey)
    || (facts?.crypto?.publicKey)
    || null;
  const e2eeEnabled = Boolean(
    capabilities?.e2ee
    || manifest.securitySchemes?.x25519
    || (typeof pubKey === "string" && pubKey.length > 0),
  );
  if (pubKey !== null && !isValidX25519PublicKeyB64(pubKey)) {
    errors.push("Invalid X25519 Base64 public key (must decode to 32 non-zero canonical bytes)");
  }
  if (e2eeEnabled && !pubKey) {
    warnings.push("Agent declares E2EE capability without an inline X25519 'publicKey'");
  }

  // NANDA telemetry & evaluations validation
  const evals = facts?.evaluations || manifest.evaluations || null;
  const telemetry = facts?.telemetry || manifest.telemetry || null;
  const cert = facts?.certification || manifest.certification || null;

  let trustScore = 0.8;
  let availability90d = 99.5;
  let p95LatencyMs = 180;

  if (evals && typeof evals === "object") {
    if (evals.trustScore !== undefined) {
      if (typeof evals.trustScore !== "number" || evals.trustScore < 0 || evals.trustScore > 1) {
        errors.push("evaluations.trustScore must be a number in [0, 1]");
      } else {
        trustScore = evals.trustScore;
      }
    }
    if (evals.availability90d !== undefined) {
      if (typeof evals.availability90d !== "number" || evals.availability90d < 0 || evals.availability90d > 100) {
        errors.push("evaluations.availability90d must be a number in [0, 100]");
      } else {
        availability90d = evals.availability90d;
      }
    }
    if (evals.trustScore === undefined && evals.availability90d !== undefined) {
      trustScore = Number((availability90d / 100).toFixed(4));
    }
  } else {
    warnings.push("Missing NANDA 'evaluations' block — using default trustScore=0.80");
  }

  if (telemetry && typeof telemetry === "object") {
    if (telemetry.p95LatencyMs !== undefined) {
      if (typeof telemetry.p95LatencyMs !== "number" || telemetry.p95LatencyMs < 0) {
        errors.push("telemetry.p95LatencyMs must be a non-negative number");
      } else {
        p95LatencyMs = telemetry.p95LatencyMs;
      }
    }
    if (telemetry.errorRate !== undefined && (typeof telemetry.errorRate !== "number" || telemetry.errorRate < 0 || telemetry.errorRate > 1)) {
      errors.push("telemetry.errorRate must be a number in [0, 1]");
    }
  }

  const id = typeof manifest.id === "string" && manifest.id.trim()
    ? manifest.id.trim()
    : (typeof facts?.agentId === "string" && facts.agentId.trim()
      ? facts.agentId.trim()
      : `agent-${sha256Hex(name + "|" + primaryUrl).slice(0, 12)}`);

  const valid = errors.length === 0;
  return {
    valid,
    standard,
    errors,
    warnings,
    normalized: valid
      ? {
          id,
          name,
          description,
          version,
          url: primaryUrl,
          role: manifest.role || facts?.role || "autonomous-agent",
          standard,
          capabilities: capabilities || { streaming: false, pushNotifications: false },
          skillIds,
          skillTags: Array.from(skillTags),
          e2eeEnabled: Boolean(pubKey && isValidX25519PublicKeyB64(pubKey)),
          publicKey: pubKey && isValidX25519PublicKeyB64(pubKey) ? pubKey : null,
          keyFingerprint: pubKey && isValidX25519PublicKeyB64(pubKey)
            ? sha256Hex(base64ToBytes(pubKey)).slice(0, 16)
            : null,
          trustScore,
          availability90d,
          p95LatencyMs,
          certificationLevel: cert?.level || "self-attested",
          manifestDigest: sha256Hex(canonicalJson(manifest)),
        }
      : null,
  };
}

/* ========================================================================= */
/* 3. Autonomous Agent Identity & Capability Registry                        */
/* ========================================================================= */

export function createAgentIdentity({
  id,
  name,
  description,
  role = "autonomous-agent",
  url = "broadcast://agentic-web-mesh-v1",
  version = "1.0.0",
  skills = [],
  trustScore = 0.96,
  availability90d = 99.9,
  p95LatencyMs = 85,
  certificationLevel = "open-web-verified",
  existingKeypair = null,
}) {
  const kp = existingKeypair
    ? {
        publicKey: base64ToBytes(existingKeypair.publicKeyB64),
        secretKey: base64ToBytes(existingKeypair.secretKeyB64),
      }
    : naclBox.keyPair();

  const publicKeyB64 = bytesToBase64(kp.publicKey);
  const secretKeyB64 = bytesToBase64(kp.secretKey);
  const keyFingerprint = sha256Hex(kp.publicKey).slice(0, 16);
  kp.secretKey.fill(0);

  const manifest = {
    id,
    name,
    label: name,
    description,
    role,
    version,
    protocol: MESH_PROTOCOL_VERSION,
    url,
    supportedInterfaces: [
      { url, protocolBinding: url.startsWith("broadcast://") ? "BroadcastChannel+E2EE" : "A2A-JSON-RPC-1.0" },
    ],
    capabilities: {
      streaming: false,
      pushNotifications: true,
      stateTransitionHistory: true,
      e2ee: true,
      offlineReady: true,
      inputModes: ["application/json", "text/plain"],
      outputModes: ["application/json"],
    },
    securitySchemes: {
      x25519: {
        type: "asymmetric-e2ee",
        cipher: MESH_CIPHER,
        digest: MESH_DIGEST_ALG,
        publicKey: publicKeyB64,
        keyFingerprint,
      },
    },
    supportsAuthenticatedExtendedCard: false,
    publicKey: publicKeyB64,
    skills,
    agentFacts: {
      agentId: id,
      role,
      certification: {
        level: certificationLevel,
        issuer: "agentic-web-mesh-self-attested",
        issuanceDate: "2026-12-25",
      },
      evaluations: {
        trustScore,
        availability90d,
        cipherSuite: MESH_CIPHER,
      },
      telemetry: {
        p95LatencyMs,
        errorRate: Number(((100 - availability90d) / 1000).toFixed(4)),
      },
      crypto: {
        alg: MESH_CIPHER,
        publicKey: publicKeyB64,
        keyFingerprint,
      },
    },
  };

  return {
    id,
    name,
    role,
    keypair: { publicKeyB64, secretKeyB64, keyFingerprint },
    manifest,
  };
}

export class AgentRegistry {
  constructor() {
    this.entries = new Map(); // id -> { manifest, normalized, transport, lastSeenMs, meta }
  }

  register(manifest, { transport = "local-mesh", nowMs = Date.now(), meta = {} } = {}) {
    const validation = validateAgentManifest(manifest);
    if (!validation.valid) {
      throw new Error(`Invalid agent manifest: ${validation.errors.join("; ")}`);
    }
    const entry = {
      manifest,
      normalized: validation.normalized,
      warnings: validation.warnings,
      transport,
      lastSeenMs: nowMs,
      meta,
    };
    this.entries.set(validation.normalized.id, entry);
    return entry;
  }

  unregister(agentId) {
    return this.entries.delete(agentId);
  }

  get(agentId) {
    return this.entries.get(agentId) || null;
  }

  list() {
    return Array.from(this.entries.values());
  }

  /**
   * Filter registered agents by capability tags, trust threshold, latency SLA, E2EE, or transport.
   */
  discover({
    skills = [],
    minTrustScore = 0,
    maxLatencyMs = Infinity,
    requireE2ee = false,
    transport = null,
    excludeIds = [],
  } = {}) {
    const wanted = skills.map((s) => String(s).trim().toLowerCase()).filter(Boolean);
    const excluded = new Set(excludeIds);

    return this.list().filter((entry) => {
      const n = entry.normalized;
      if (excluded.has(n.id)) return false;
      if (n.trustScore < minTrustScore) return false;
      if (n.p95LatencyMs > maxLatencyMs) return false;
      if (requireE2ee && !n.e2eeEnabled) return false;
      if (transport && entry.transport !== transport) return false;
      if (wanted.length > 0) {
        const tagSet = new Set(n.skillTags);
        const matches = wanted.some((t) => tagSet.has(t));
        if (!matches) return false;
      }
      return true;
    });
  }

  /**
   * Deterministic trust + latency + skill-overlap capability router.
   */
  route(query = {}) {
    const wanted = (query.skills || []).map((s) => String(s).trim().toLowerCase()).filter(Boolean);
    const candidates = this.discover(query);

    return candidates
      .map((entry) => {
        const n = entry.normalized;
        const tagSet = new Set(n.skillTags);
        const matchedSkills = wanted.filter((t) => tagSet.has(t));
        const skillScore = wanted.length > 0 ? matchedSkills.length / wanted.length : 0.5;
        const trustComponent = n.trustScore;
        const latencyComponent = 1 / (1 + n.p95LatencyMs / 200);
        const e2eeBonus = n.e2eeEnabled ? 0.08 : 0;
        const livePeerBonus = entry.transport === "broadcast-channel" ? 0.03 : 0;

        const totalScore = Number(
          (skillScore * 0.48 + trustComponent * 0.30 + latencyComponent * 0.14 + e2eeBonus + livePeerBonus).toFixed(4),
        );

        return {
          agent: entry,
          score: totalScore,
          matchedSkills,
          scoreBreakdown: {
            skillScore: Number(skillScore.toFixed(4)),
            trustComponent: Number(trustComponent.toFixed(4)),
            latencyComponent: Number(latencyComponent.toFixed(4)),
            e2eeBonus,
            livePeerBonus,
          },
        };
      })
      .sort((a, b) => b.score - a.score || a.agent.normalized.p95LatencyMs - b.agent.normalized.p95LatencyMs);
  }
}

/* ========================================================================= */
/* 4. Cryptographic Envelope (X25519 + XSalsa20-Poly1305 + SHA-256)          */
/* ========================================================================= */

function computeEnvelopeHash(env) {
  return sha256Hex(
    canonicalJson({
      v: env.v,
      protocol: env.protocol,
      alg: env.alg,
      digestAlg: env.digestAlg,
      taskId: env.taskId,
      messageType: env.messageType,
      fromId: env.fromId,
      toId: env.toId,
      senderPub: env.senderPub,
      recipientPub: env.recipientPub,
      nonce: env.nonce,
      ct: env.ct,
      payloadDigest: env.payloadDigest,
      createdAt: env.createdAt,
      expiresAt: env.expiresAt,
    }),
  );
}

/**
 * Seals an inter-agent payload inside an authenticated X25519 + XSalsa20-Poly1305 envelope
 * with a canonical FIPS SHA-256 payload digest and envelope header commitment.
 */
export function sealEnvelope({
  taskId,
  messageType = "TASK_REQUEST",
  fromId,
  toId,
  payload,
  senderKeypair,
  recipientPubB64,
  ttlMs = MAX_ENVELOPE_TTL_MS,
  nowMs = Date.now(),
}) {
  if (!taskId || !fromId || !toId) {
    throw new Error("sealEnvelope requires taskId, fromId, and toId");
  }
  if (!senderKeypair || !isValidX25519PublicKeyB64(senderKeypair.publicKeyB64) || !isValidX25519SecretKeyB64(senderKeypair.secretKeyB64)) {
    throw new Error("Invalid sender X25519 keypair");
  }
  if (!isValidX25519PublicKeyB64(recipientPubB64)) {
    throw new Error("Invalid recipient X25519 public key");
  }

  const createdAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + Math.max(1000, ttlMs)).toISOString();
  const payloadDigest = sha256Hex(canonicalJson(payload));
  const body = JSON.stringify({
    taskId,
    messageType,
    fromId,
    toId,
    sentAt: createdAt,
    payloadDigest,
    payload,
  });

  const nonce = randomBytes(BOX_NONCE_LENGTH);
  const senderSk = base64ToBytes(senderKeypair.secretKeyB64);
  const recipientPk = base64ToBytes(recipientPubB64);
  let boxed;
  try {
    boxed = naclBox(utf8Encoder.encode(body), nonce, recipientPk, senderSk);
  } finally {
    senderSk.fill(0);
  }

  const envelope = {
    v: MESH_ENVELOPE_VERSION,
    protocol: MESH_PROTOCOL_VERSION,
    alg: MESH_CIPHER,
    digestAlg: MESH_DIGEST_ALG,
    taskId,
    messageType,
    fromId,
    toId,
    senderPub: senderKeypair.publicKeyB64,
    recipientPub: recipientPubB64,
    nonce: bytesToBase64(nonce),
    ct: bytesToBase64(boxed),
    payloadDigest,
    createdAt,
    expiresAt,
  };
  envelope.envelopeHash = computeEnvelopeHash(envelope);
  return envelope;
}

/**
 * Verifies header commitment, expiration, Poly1305 MAC, X25519 key match, and SHA-256 payload digest.
 */
export function openEnvelope(envelope, recipientKeypair, { expectedSenderPubB64 = null, nowMs = Date.now() } = {}) {
  if (!envelope || typeof envelope !== "object") {
    return { ok: false, stage: "schema", reason: "invalid_envelope", error: "Envelope must be a JSON object" };
  }
  if (envelope.v !== MESH_ENVELOPE_VERSION || envelope.protocol !== MESH_PROTOCOL_VERSION || envelope.alg !== MESH_CIPHER) {
    return { ok: false, stage: "schema", reason: "unsupported_version", error: "Unsupported envelope version or cipher suite" };
  }
  if (!recipientKeypair || !isValidX25519SecretKeyB64(recipientKeypair.secretKeyB64)) {
    return { ok: false, stage: "key", reason: "missing_recipient_key", error: "Recipient X25519 secret key unavailable" };
  }
  if (!isValidX25519PublicKeyB64(envelope.senderPub) || !isValidX25519PublicKeyB64(envelope.recipientPub)) {
    return { ok: false, stage: "key", reason: "invalid_public_key", error: "Envelope contains invalid X25519 public key" };
  }
  if (expectedSenderPubB64 && envelope.senderPub !== expectedSenderPubB64) {
    return { ok: false, stage: "identity", reason: "sender_key_mismatch", error: "Sender public key does not match discovered Agent Card" };
  }
  if (envelope.recipientPub !== recipientKeypair.publicKeyB64) {
    return { ok: false, stage: "identity", reason: "wrong_recipient", error: "Envelope was not sealed for this agent's public key" };
  }

  const expiresMs = Date.parse(envelope.expiresAt);
  if (!Number.isFinite(expiresMs) || expiresMs < nowMs) {
    return { ok: false, stage: "freshness", reason: "envelope_expired", error: "Envelope TTL expired (replay protection)" };
  }

  const expectedHash = computeEnvelopeHash(envelope);
  if (!hexEqualTimingSafe(expectedHash, envelope.envelopeHash)) {
    return { ok: false, stage: "envelope_hash", reason: "header_tampered", error: "SHA-256 envelopeHash mismatch — header or ciphertext altered in transit" };
  }

  const nonce = base64ToBytes(envelope.nonce);
  const ct = base64ToBytes(envelope.ct);
  if (!nonce || nonce.length !== BOX_NONCE_LENGTH || !ct || ct.length < BOX_OVERHEAD_LENGTH) {
    return { ok: false, stage: "encoding", reason: "malformed_ciphertext", error: "Malformed nonce or ciphertext encoding" };
  }

  const mySk = base64ToBytes(recipientKeypair.secretKeyB64);
  const senderPk = base64ToBytes(envelope.senderPub);
  let opened;
  try {
    opened = naclBox.open(ct, nonce, senderPk, mySk);
  } finally {
    mySk.fill(0);
  }
  if (!opened) {
    return { ok: false, stage: "poly1305_mac", reason: "mac_verification_failed", error: "Poly1305 authentication tag failed — ciphertext tampered or wrong key" };
  }

  let parsedBody;
  try {
    parsedBody = JSON.parse(utf8Decoder.decode(opened));
  } catch {
    return { ok: false, stage: "decode", reason: "corrupted_plaintext", error: "Decrypted bytes are not valid UTF-8 JSON" };
  }

  if (parsedBody.taskId !== envelope.taskId || parsedBody.fromId !== envelope.fromId || parsedBody.toId !== envelope.toId) {
    return { ok: false, stage: "binding", reason: "header_body_mismatch", error: "Envelope routing metadata does not match signed plaintext body" };
  }

  const recomputedDigest = sha256Hex(canonicalJson(parsedBody.payload));
  if (!hexEqualTimingSafe(recomputedDigest, envelope.payloadDigest) || !hexEqualTimingSafe(recomputedDigest, parsedBody.payloadDigest)) {
    return { ok: false, stage: "payload_digest", reason: "digest_mismatch", error: "FIPS SHA-256 payload digest mismatch" };
  }

  return {
    ok: true,
    body: parsedBody,
    payload: parsedBody.payload,
    verified: {
      envelopeHash: "sha256-ok",
      mac: "poly1305-ok",
      payloadDigest: "sha256-ok",
      senderFingerprint: sha256Hex(senderPk).slice(0, 16),
    },
  };
}

/**
 * MITM simulation helper: flips exactly 1 bit inside ciphertext (or nonce / envelopeHash).
 * When `rehashHeader` is false, both envelopeHash AND Poly1305 fail;
 * when `rehashHeader` is true (a sophisticated MITM who recomputes public SHA-256 header hash),
 * Poly1305 STILL cryptographically rejects the forged ciphertext!
 */
export function tamperEnvelopeOneByte(envelope, { target = "ct", byteIndex = 12, rehashHeader = true } = {}) {
  const copy = { ...envelope };
  if (target === "envelopeHash") {
    const ch = copy.envelopeHash[0] === "a" ? "b" : "a";
    copy.envelopeHash = ch + copy.envelopeHash.slice(1);
    return copy;
  }
  const raw = base64ToBytes(copy[target]);
  if (!raw || raw.length === 0) throw new Error(`Cannot tamper missing field: ${target}`);
  const idx = Math.min(Math.max(0, byteIndex), raw.length - 1);
  raw[idx] ^= 0x01; // Flip exactly 1 bit (1-byte modification)
  copy[target] = bytesToBase64(raw);
  if (rehashHeader) {
    copy.envelopeHash = computeEnvelopeHash(copy);
  }
  return copy;
}

const SENSITIVE_CONTEXT_KEYS = new Set([
  "apikey",
  "api_key",
  "authorization",
  "authtoken",
  "auth_token",
  "accesstoken",
  "access_token",
  "bearer",
  "otarikey",
  "otari_key",
  "password",
  "privatekey",
  "private_key",
  "secret",
  "secretkey",
  "secret_key",
  "slydata",
  "sly_data",
]);

/**
 * Normalizes an OpenAI-compatible router/base URL to its `/chat/completions` endpoint.
 * Examples:
 *  - "https://api.otari.ai/api/v1" -> "https://api.otari.ai/api/v1/chat/completions"
 *  - "https://api.otari.ai/api/v1/" -> "https://api.otari.ai/api/v1/chat/completions"
 *  - "https://api.otari.ai/api/v1/chat/completions" -> unchanged
 * @param {string} raw
 * @returns {string}
 */
export function normalizeChatCompletionsUrl(raw) {
  const input = String(raw || "").trim();
  if (!input) {
    throw new Error("Model router URL is empty");
  }
  const parsed = new URL(input);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Model router endpoint must use http or https");
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath.endsWith("/chat/completions")) {
    parsed.pathname = cleanPath;
  } else if (cleanPath.endsWith("/v1") || /\/v\d+$/.test(cleanPath)) {
    parsed.pathname = `${cleanPath}/chat/completions`;
  } else if (!cleanPath) {
    parsed.pathname = "/v1/chat/completions";
  }
  return parsed.toString();
}

/**
 * Strips sensitive visitor context (`apiKey`, `sly_data`, tokens, secrets) before any
 * payload crosses an inter-agent relay or cross-tab peer boundary.
 * @param {unknown} value
 * @returns {{ sanitized: unknown, strippedKeys: string[] }}
 */
export function sanitizePeerPayload(value) {
  const stripped = new Set();
  const seen = new WeakSet();

  const walk = (node) => {
    if (node === null || typeof node !== "object") return node;
    if (seen.has(node)) return "[Circular]";
    seen.add(node);

    if (Array.isArray(node)) {
      return node.map((item) => walk(item));
    }
    const clean = {};
    for (const [k, v] of Object.entries(node)) {
      if (SENSITIVE_CONTEXT_KEYS.has(k.toLowerCase())) {
        stripped.add(k);
        continue;
      }
      clean[k] = walk(v);
    }
    return clean;
  };

  return {
    sanitized: walk(value),
    strippedKeys: Array.from(stripped),
  };
}

/* ========================================================================= */
/* 5. SHA-256 Chained Task Receipts                                          */
/* ========================================================================= */

function computeReceiptCoreHash(receipt) {
  return sha256Hex(
    canonicalJson({
      step: receipt.step,
      taskId: receipt.taskId,
      fromId: receipt.fromId,
      toId: receipt.toId,
      skillId: receipt.skillId,
      status: receipt.status,
      envelopeHash: receipt.envelopeHash,
      payloadDigest: receipt.payloadDigest,
      latencyMs: receipt.latencyMs,
      timestamp: receipt.timestamp,
      prevReceiptHash: receipt.prevReceiptHash,
    }),
  );
}

export function createTaskReceipt({
  step,
  taskId,
  fromId,
  toId,
  skillId,
  status,
  envelopeHash = GENESIS_RECEIPT_HASH,
  payloadDigest = GENESIS_RECEIPT_HASH,
  latencyMs = 0,
  prevReceiptHash = GENESIS_RECEIPT_HASH,
  timestamp = new Date().toISOString(),
}) {
  const receipt = {
    step,
    taskId,
    fromId,
    toId,
    skillId,
    status,
    envelopeHash,
    payloadDigest,
    latencyMs,
    timestamp,
    prevReceiptHash,
  };
  receipt.receiptHash = computeReceiptCoreHash(receipt);
  return receipt;
}

export function verifyTaskReceipt(receipt, expectedPrevHash = null) {
  if (!receipt || typeof receipt !== "object") {
    return { ok: false, reason: "invalid_receipt" };
  }
  if (expectedPrevHash !== null && !hexEqualTimingSafe(receipt.prevReceiptHash, expectedPrevHash)) {
    return { ok: false, reason: "broken_chain_link" };
  }
  const recomputed = computeReceiptCoreHash(receipt);
  if (!hexEqualTimingSafe(recomputed, receipt.receiptHash)) {
    return { ok: false, reason: "receipt_hash_mismatch" };
  }
  return { ok: true, receiptHash: receipt.receiptHash };
}

export function verifyReceiptChain(chain) {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { ok: false, failedAt: -1, reason: "empty_chain" };
  }
  let prev = GENESIS_RECEIPT_HASH;
  for (let i = 0; i < chain.length; i++) {
    const res = verifyTaskReceipt(chain[i], prev);
    if (!res.ok) return { ok: false, failedAt: i, reason: res.reason };
    prev = chain[i].receiptHash;
  }
  return { ok: true, length: chain.length, tipHash: prev };
}

/* ========================================================================= */
/* 6. A2A-Aligned Task State Machine                                         */
/* ========================================================================= */

const ALLOWED_TRANSITIONS = Object.freeze({
  submitted: ["discovered", "rejected", "failed"],
  discovered: ["negotiating", "rejected", "failed"],
  negotiating: ["encrypted", "rejected", "failed"],
  encrypted: ["working", "delegated_remote", "tamper_blocked", "rejected", "failed"],
  working: ["attested", "tamper_blocked", "failed"],
  attested: ["completed", "tamper_blocked", "failed"],
  completed: [],
  delegated_remote: [],
  rejected: [],
  tamper_blocked: [],
  failed: [],
});

export class TaskStateMachine {
  constructor(taskId, initialDetail = "Task created on open web mesh") {
    this.taskId = taskId;
    this.state = "submitted";
    this.history = [{ state: "submitted", detail: initialDetail, at: new Date().toISOString() }];
  }

  transition(nextState, detail = "") {
    const allowed = ALLOWED_TRANSITIONS[this.state] || [];
    if (!allowed.includes(nextState)) {
      throw new Error(`Illegal task transition: '${this.state}' -> '${nextState}'`);
    }
    this.state = nextState;
    const entry = { state: nextState, detail, at: new Date().toISOString() };
    this.history.push(entry);
    return entry;
  }

  isTerminal() {
    return (ALLOWED_TRANSITIONS[this.state] || []).length === 0;
  }
}

/* ========================================================================= */
/* 7. Simulated 4-Node Open Agentic Web Mesh                                 */
/* ========================================================================= */

export function createDefaultMeshNetwork() {
  const broker = createAgentIdentity({
    id: "did:web:aideafuture.github.io:agentic-web-mesh:broker",
    name: "Discovery Broker",
    role: "broker",
    url: "https://aideafuture.github.io/agentic-web-mesh/.well-known/agent-card.json",
    description: "Zero-backend NANDA/A2A v1.0 discovery directory & trust-weighted capability router.",
    trustScore: 0.99,
    availability90d: 99.98,
    p95LatencyMs: 38,
    skills: [
      { id: "agent-discovery", name: "NANDA/A2A Discovery", tags: ["discovery", "routing", "nanda", "a2a"] },
      { id: "trust-routing", name: "Trust-Weighted Routing", tags: ["trust", "latency", "capability-match"] },
    ],
  });

  const verifier = createAgentIdentity({
    id: "did:web:aideafuture.github.io:agentic-web-mesh:climate-verifier",
    name: "Climate & Civic Data Verifier",
    role: "worker",
    url: "https://aideafuture.github.io/agentic-web-mesh/.well-known/agents.json#climate-verifier",
    description: "Autonomous open-web verifier auditing municipal air quality, grid carbon intensity, and civic datasets.",
    trustScore: 0.97,
    availability90d: 99.92,
    p95LatencyMs: 74,
    skills: [
      { id: "climate-verification", name: "Climate & AQI Verification", tags: ["climate", "aqi", "civic", "carbon", "verification"] },
      { id: "civic-data-audit", name: "Open Civic Data Audit", tags: ["open-data", "audit", "schema"] },
    ],
  });

  const relay = createAgentIdentity({
    id: "did:web:aideafuture.github.io:agentic-web-mesh:e2ee-relay",
    name: "Privacy E2EE Relay",
    role: "relay",
    url: "https://aideafuture.github.io/agentic-web-mesh/.well-known/agents.json#e2ee-relay",
    description: "Zero-knowledge blind transport relay forwarding XSalsa20-Poly1305 envelopes without decryption access.",
    trustScore: 0.96,
    availability90d: 99.95,
    p95LatencyMs: 29,
    skills: [
      { id: "blind-e2ee-relay", name: "Blind E2EE Relay", tags: ["relay", "privacy", "e2ee", "zero-knowledge"] },
    ],
  });

  const auditor = createAgentIdentity({
    id: "did:web:aideafuture.github.io:agentic-web-mesh:settlement-auditor",
    name: "Settlement Auditor",
    role: "auditor",
    url: "https://aideafuture.github.io/agentic-web-mesh/.well-known/agents.json#settlement-auditor",
    description: "Verifies append-only FIPS SHA-256 task receipt chains, SLA telemetry, and zero-tamper settlement proof.",
    trustScore: 0.98,
    availability90d: 99.97,
    p95LatencyMs: 52,
    skills: [
      { id: "receipt-audit", name: "SHA-256 Receipt Chain Audit", tags: ["audit", "sha256", "receipt", "settlement"] },
      { id: "sla-attestation", name: "SLA Attestation", tags: ["sla", "compliance", "attestation"] },
    ],
  });

  const nodes = { broker, verifier, relay, auditor };
  const registry = new AgentRegistry();
  Object.values(nodes).forEach((node) => registry.register(node.manifest, { transport: "local-mesh" }));

  return { nodes, registry };
}

/**
 * Executes a full cryptographically verifiable 4-agent collaboration run.
 * Explicitly proves:
 *  - Standard NANDA/A2A discovery & trust-weighted routing
 *  - Real X25519 + XSalsa20-Poly1305 envelope encryption
 *  - Blind relay opacity (relay CANNOT read plaintext!)
 *  - Optional 1-byte MITM tamper rejection (Poly1305 MAC blocks forged payload even if header SHA-256 is recomputed!)
 *  - Chained FIPS SHA-256 receipt attestation
 */
export function runMeshCollaboration({
  mesh = createDefaultMeshNetwork(),
  taskPrompt = "Verify municipal grid carbon intensity (gCO2/kWh) & AQI compliance for District 4 solar microgrid.",
  requiredSkills = ["climate", "verification"],
  tamperMode = false,
  tamperTarget = "ct",
  workerKeypairs = {},
  extraContext = null,
  llmResult = null,
  onEvent = null,
} = {}) {
  const { nodes, registry } = mesh;
  const taskId = `task-${sha256Hex(taskPrompt + "|" + Date.now() + "|" + bytesToHex(randomBytes(4))).slice(0, 12)}`;
  const sm = new TaskStateMachine(taskId, taskPrompt);
  const events = [];
  const receipts = [];
  const emit = (ev) => {
    const record = { ...ev, at: new Date().toISOString() };
    events.push(record);
    if (typeof onEvent === "function") onEvent(record);
  };

  // Build authoritative id -> keypair map for all nodes whose private keys this runtime holds.
  const localKeypairById = new Map(Object.values(nodes).map((n) => [n.id, n.keypair]));
  if (workerKeypairs && typeof workerKeypairs === "object") {
    for (const [id, kp] of Object.entries(workerKeypairs)) {
      if (kp && isValidX25519PublicKeyB64(kp.publicKeyB64) && isValidX25519SecretKeyB64(kp.secretKeyB64)) {
        localKeypairById.set(id, kp);
      }
    }
  }

  // Step 1: Discovery & Routing via Broker
  const ranked = registry.route({ skills: requiredSkills, requireE2ee: true });
  if (ranked.length === 0) {
    sm.transition("rejected", "No matching E2EE-capable agent found");
    return { ok: false, taskId, state: sm.state, history: sm.history, events, receipts, error: "No matching agent" };
  }
  const selectedWorker = ranked[0].agent;
  const workerKeypair = localKeypairById.get(selectedWorker.normalized.id) || null;
  sm.transition("discovered", `Routed to ${selectedWorker.normalized.name} (score=${ranked[0].score})`);
  emit({ phase: "discover", from: "broker", to: "verifier", title: "NANDA/A2A Discovery & Routing", detail: `Selected ${selectedWorker.normalized.name} with trust=${selectedWorker.normalized.trustScore}, p95=${selectedWorker.normalized.p95LatencyMs}ms, routingScore=${ranked[0].score}` });

  let prevHash = GENESIS_RECEIPT_HASH;
  const r1 = createTaskReceipt({
    step: 1,
    taskId,
    fromId: nodes.broker.id,
    toId: selectedWorker.normalized.id,
    skillId: "agent-discovery",
    status: "discovered",
    payloadDigest: sha256Hex(canonicalJson({ requiredSkills, selected: selectedWorker.normalized.id })),
    latencyMs: 31,
    prevReceiptHash: prevHash,
  });
  receipts.push(r1);
  prevHash = r1.receiptHash;

  // Step 2: Negotiation / Capability handshake
  sm.transition("negotiating", `Verified X25519 key fingerprint ${selectedWorker.normalized.keyFingerprint}`);
  emit({ phase: "negotiate", from: "broker", to: "relay", title: "Key Exchange & Capability Handshake", detail: `Pinned peer X25519 fingerprint ${selectedWorker.normalized.keyFingerprint}; negotiated cipher ${MESH_CIPHER}` });

  // Step 3: Strip sensitive visitor context (apiKey / sly_data) & seal X25519 + XSalsa20-Poly1305 Envelope
  const rawRequestPayload = {
    prompt: taskPrompt,
    requiredSkills,
    datasetRef: "open-civic-grid-2026-12",
    privacyClass: "confidential-civic-telemetry",
    nonceTag: bytesToHex(randomBytes(4)),
    ...(extraContext && typeof extraContext === "object" ? extraContext : {}),
  };
  const { sanitized: requestPayload, strippedKeys } = sanitizePeerPayload(rawRequestPayload);
  const privacyAudit = {
    strippedKeys,
    apiKeyForwarded: false,
    slyDataForwarded: false,
  };
  const sealedRequest = sealEnvelope({
    taskId,
    messageType: "TASK_REQUEST",
    fromId: nodes.broker.id,
    toId: selectedWorker.normalized.id,
    payload: requestPayload,
    senderKeypair: nodes.broker.keypair,
    recipientPubB64: selectedWorker.normalized.publicKey,
  });
  sm.transition("encrypted", `Sealed envelope ${sealedRequest.envelopeHash.slice(0, 16)}…`);
  emit({
    phase: "encrypt",
    from: "broker",
    to: "relay",
    title: "X25519 + XSalsa20-Poly1305 Sealed",
    detail: `Fresh 192-bit nonce, payloadDigest=${sealedRequest.payloadDigest.slice(0, 16)}…, ctBytes=${base64ToBytes(sealedRequest.ct).length}${strippedKeys.length ? ` · stripped [${strippedKeys.join(", ")}]` : ""}`,
  });

  // Step 4: Blind Relay forwarding (explicit zero-knowledge check!)
  const relayDecryptAttempt = openEnvelope(sealedRequest, nodes.relay.keypair);
  const transitEnvelope = tamperMode
    ? tamperEnvelopeOneByte(sealedRequest, { target: tamperTarget, byteIndex: 18, rehashHeader: true })
    : sealedRequest;

  emit({
    phase: tamperMode ? "tamper" : "relay",
    from: "relay",
    to: "verifier",
    title: tamperMode ? "MITM 1-Byte Tamper Injected at Relay!" : "Blind Relay Forwarded (Zero-Knowledge Confirmed)",
    detail: tamperMode
      ? `Relay probe ok=${relayDecryptAttempt.ok} (cannot decrypt). Flipped 1 bit in '${tamperTarget}' and EVEN recomputed SHA-256 envelopeHash to simulate active attacker.`
      : `Relay decrypt attempt ok=${relayDecryptAttempt.ok} (reason=${relayDecryptAttempt.reason}). Ciphertext opaque in transit.`,
    tampered: tamperMode,
  });

  const r2 = createTaskReceipt({
    step: 2,
    taskId,
    fromId: nodes.relay.id,
    toId: selectedWorker.normalized.id,
    skillId: "blind-e2ee-relay",
    status: tamperMode ? "transit_tampered" : "forwarded_blind",
    envelopeHash: transitEnvelope.envelopeHash,
    payloadDigest: transitEnvelope.payloadDigest,
    latencyMs: 26,
    prevReceiptHash: prevHash,
  });
  receipts.push(r2);
  prevHash = r2.receiptHash;

  // External custom worker without a local secret key: never pretend to decrypt using nodes.verifier.keypair!
  if (!workerKeypair) {
    sm.transition("delegated_remote", `Sealed for external peer ${selectedWorker.normalized.id}; awaiting remote decryption`);
    const rRemote = createTaskReceipt({
      step: 3,
      taskId,
      fromId: nodes.relay.id,
      toId: selectedWorker.normalized.id,
      skillId: selectedWorker.normalized.skillIds[0] || "remote-delegation",
      status: tamperMode ? "delegated_tampered_pending_peer_mac" : "delegated_remote",
      envelopeHash: transitEnvelope.envelopeHash,
      payloadDigest: transitEnvelope.payloadDigest,
      latencyMs: 18,
      prevReceiptHash: prevHash,
    });
    receipts.push(rRemote);
    emit({
      phase: "delegated",
      from: "relay",
      to: "verifier",
      title: `Routed & Sealed for External Peer (${selectedWorker.normalized.name})`,
      detail: `Selected external agent key fp:${selectedWorker.normalized.keyFingerprint}. Local tab does not hold its X25519 private key, so decryption is honestly delegated to the remote peer${tamperMode ? " (where Poly1305 MAC will reject the forged byte)" : ""}.`,
    });
    return {
      ok: true,
      delegated: true,
      blocked: false,
      taskId,
      state: sm.state,
      selectedWorker: selectedWorker.normalized,
      history: sm.history,
      routing: ranked,
      privacyAudit,
      relayDecryptAttempt,
      sealedRequest,
      transitEnvelope,
      openResult: {
        ok: true,
        delegated: true,
        reason: "external_peer_holds_private_key",
        workerFingerprint: selectedWorker.normalized.keyFingerprint,
      },
      events,
      receipts,
      chainCheck: verifyReceiptChain(receipts),
    };
  }

  // Step 5: Selected worker decrypts using ITS OWN keypair & verifies Poly1305 MAC + SHA-256 digest
  const openedReq = openEnvelope(transitEnvelope, workerKeypair, {
    expectedSenderPubB64: nodes.broker.keypair.publicKeyB64,
  });

  if (!openedReq.ok) {
    sm.transition("tamper_blocked", `${openedReq.stage}: ${openedReq.reason}`);
    const rBlock = createTaskReceipt({
      step: 3,
      taskId,
      fromId: selectedWorker.normalized.id,
      toId: nodes.auditor.id,
      skillId: "climate-verification",
      status: "tamper_blocked",
      envelopeHash: transitEnvelope.envelopeHash,
      payloadDigest: transitEnvelope.payloadDigest,
      latencyMs: 14,
      prevReceiptHash: prevHash,
    });
    receipts.push(rBlock);
    emit({ phase: "blocked", from: "verifier", to: "auditor", title: "Cryptographic Defense Triggered!", detail: `REJECTED at stage '${openedReq.stage}' (${openedReq.reason}): ${openedReq.error}`, blocked: true });
    return {
      ok: false,
      delegated: false,
      blocked: true,
      taskId,
      state: sm.state,
      selectedWorker: selectedWorker.normalized,
      history: sm.history,
      routing: ranked,
      privacyAudit,
      relayDecryptAttempt,
      sealedRequest,
      transitEnvelope,
      openResult: openedReq,
      events,
      receipts,
      chainCheck: verifyReceiptChain(receipts),
    };
  }

  sm.transition("working", "Worker decrypted payload and executed civic/climate verification");
  const verificationResult = llmResult && typeof llmResult === "object"
    ? {
        ...llmResult,
        telemetrySource: llmResult.telemetrySource || "byok-llm",
        verifiedSourceDigest: sha256Hex(canonicalJson(openedReq.payload)),
        workerFingerprint: workerKeypair.keyFingerprint,
      }
    : {
        verdict: "COMPLIANT",
        district: "District 4 Microgrid",
        aqiPm25: 18.4,
        gridCarbonIntensityGPerKwh: 142,
        renewableSharePct: 76.8,
        telemetrySource: "deterministic-sample-fixture",
        verifiedSourceDigest: sha256Hex(canonicalJson(openedReq.payload)),
        workerFingerprint: workerKeypair.keyFingerprint,
      };

  const sealedResponse = sealEnvelope({
    taskId,
    messageType: "TASK_RESPONSE",
    fromId: selectedWorker.normalized.id,
    toId: nodes.auditor.id,
    payload: verificationResult,
    senderKeypair: workerKeypair,
    recipientPubB64: nodes.auditor.keypair.publicKeyB64,
  });

  emit({
    phase: "work",
    from: "verifier",
    to: "auditor",
    title: "Task Executed & Response Re-Encrypted",
    detail: `MAC=${openedReq.verified.mac}, SHA-256=${openedReq.verified.payloadDigest}, source=${verificationResult.telemetrySource}. Verdict: ${verificationResult.verdict ?? "COMPLETED"}${verificationResult.gridCarbonIntensityGPerKwh !== undefined ? ` (${verificationResult.gridCarbonIntensityGPerKwh} gCO2/kWh)` : ""}`,
  });

  const r3 = createTaskReceipt({
    step: 3,
    taskId,
    fromId: selectedWorker.normalized.id,
    toId: nodes.auditor.id,
    skillId: selectedWorker.normalized.skillIds[0] || "climate-verification",
    status: "worked_verified",
    envelopeHash: sealedResponse.envelopeHash,
    payloadDigest: sealedResponse.payloadDigest,
    latencyMs: 68,
    prevReceiptHash: prevHash,
  });
  receipts.push(r3);
  prevHash = r3.receiptHash;

  // Step 6: Settlement Auditor opens response using the routed worker's pinned public key
  const openedResp = openEnvelope(sealedResponse, nodes.auditor.keypair, {
    expectedSenderPubB64: workerKeypair.publicKeyB64,
  });
  if (!openedResp.ok) {
    sm.transition("failed", openedResp.error);
    return { ok: false, taskId, state: sm.state, history: sm.history, privacyAudit, events, receipts, error: openedResp.error };
  }
  sm.transition("attested", `Auditor verified payload ${openedResp.verified.payloadDigest}`);

  const r4 = createTaskReceipt({
    step: 4,
    taskId,
    fromId: nodes.auditor.id,
    toId: nodes.broker.id,
    skillId: "receipt-audit",
    status: "attested",
    envelopeHash: sealedResponse.envelopeHash,
    payloadDigest: sealedResponse.payloadDigest,
    latencyMs: 41,
    prevReceiptHash: prevHash,
  });
  receipts.push(r4);
  const chainCheck = verifyReceiptChain(receipts);
  if (!chainCheck.ok) {
    sm.transition("failed", `Receipt chain invalid at ${chainCheck.failedAt}`);
    return { ok: false, taskId, state: sm.state, history: sm.history, privacyAudit, events, receipts, chainCheck };
  }

  sm.transition("completed", `Chain length=${chainCheck.length}, tip=${chainCheck.tipHash.slice(0, 16)}…`);
  emit({ phase: "complete", from: "auditor", to: "broker", title: "SHA-256 Receipt Chain Settled", detail: `4-link chain verified OK. Tip hash: ${chainCheck.tipHash.slice(0, 20)}…` });

  return {
    ok: true,
    delegated: false,
    blocked: false,
    taskId,
    state: sm.state,
    selectedWorker: selectedWorker.normalized,
    history: sm.history,
    routing: ranked,
    privacyAudit,
    relayDecryptAttempt,
    sealedRequest,
    transitEnvelope,
    openResult: openedReq,
    verificationResult: openedResp.payload,
    sealedResponse,
    events,
    receipts,
    chainCheck,
  };
}

/* ========================================================================= */
/* 8. Real Browser-to-Browser Multi-Tab Transport (BroadcastChannel)         */
/* ========================================================================= */

/**
 * Enables live multi-tab autonomous discovery & E2EE task exchange with zero backend.
 * Works natively in modern browsers; accepts `channelFactory` for Node.js tests.
 */
export class BroadcastChannelTransport {
  constructor({
    identity,
    registry = new AgentRegistry(),
    channelName = MESH_CHANNEL_NAME,
    channelFactory = null,
    onPeerChange = null,
    onMessage = null,
  }) {
    this.identity = identity;
    this.registry = registry;
    this.channelName = channelName;
    this.onPeerChange = onPeerChange;
    this.onMessage = onMessage;
    this.channel = null;
    this.receipts = [];
    this.lastReceiptHash = GENESIS_RECEIPT_HASH;
    this.supported = false;

    if (typeof channelFactory === "function") {
      this.channel = channelFactory(channelName);
      this.supported = Boolean(this.channel);
    } else if (typeof globalThis.BroadcastChannel === "function") {
      this.channel = new globalThis.BroadcastChannel(channelName);
      this.supported = true;
    }

    if (this.channel) {
      this.channel.onmessage = (event) => this._handleIncoming(event?.data ?? event);
    }
  }

  _post(packet) {
    if (!this.channel) return false;
    this.channel.postMessage(packet);
    return true;
  }

  announce() {
    return this._post({
      kind: "ANNOUNCE_AGENT",
      fromId: this.identity.id,
      manifest: this.identity.manifest,
      sentAt: new Date().toISOString(),
    });
  }

  pingDiscover() {
    this.announce();
    return this._post({
      kind: "DISCOVER_PING",
      fromId: this.identity.id,
      sentAt: new Date().toISOString(),
    });
  }

  sendEncryptedTask(peerId, payload, taskId = `tab-${bytesToHex(randomBytes(6))}`) {
    const peer = this.registry.get(peerId);
    if (!peer || !peer.normalized.publicKey) {
      throw new Error(`Peer '${peerId}' not discovered or missing X25519 public key`);
    }
    const { sanitized, strippedKeys } = sanitizePeerPayload(payload);
    const envelope = sealEnvelope({
      taskId,
      messageType: "TAB_TASK_REQUEST",
      fromId: this.identity.id,
      toId: peerId,
      payload: sanitized,
      senderKeypair: this.identity.keypair,
      recipientPubB64: peer.normalized.publicKey,
    });
    this._post({ kind: "E2EE_TASK_REQUEST", fromId: this.identity.id, toId: peerId, envelope });
    this._emit({ type: "sent_task", peerId, taskId, envelope, strippedKeys });
    return envelope;
  }

  goodbye() {
    return this._post({ kind: "GOODBYE", fromId: this.identity.id, sentAt: new Date().toISOString() });
  }

  close() {
    this.goodbye();
    if (this.channel && typeof this.channel.close === "function") {
      this.channel.close();
    }
    this.channel = null;
  }

  _emit(ev) {
    if (typeof this.onMessage === "function") this.onMessage(ev);
  }

  _recordReceipt(stepInfo) {
    const receipt = createTaskReceipt({
      ...stepInfo,
      step: this.receipts.length + 1,
      prevReceiptHash: this.lastReceiptHash,
    });
    this.receipts.push(receipt);
    this.lastReceiptHash = receipt.receiptHash;
    return receipt;
  }

  _handleIncoming(msg) {
    if (!msg || typeof msg !== "object" || msg.fromId === this.identity.id) return;

    if (msg.kind === "DISCOVER_PING") {
      this.announce();
      return;
    }

    if (msg.kind === "ANNOUNCE_AGENT" && msg.manifest) {
      try {
        const entry = this.registry.register(msg.manifest, { transport: "broadcast-channel" });
        if (typeof this.onPeerChange === "function") this.onPeerChange("joined", entry);
        this._emit({ type: "peer_discovered", peer: entry });
      } catch (err) {
        this._emit({ type: "peer_rejected", error: err.message });
      }
      return;
    }

    if (msg.kind === "GOODBYE" && msg.fromId) {
      const removed = this.registry.unregister(msg.fromId);
      if (removed && typeof this.onPeerChange === "function") this.onPeerChange("left", { id: msg.fromId });
      this._emit({ type: "peer_left", peerId: msg.fromId });
      return;
    }

    if (msg.kind === "E2EE_TASK_REQUEST" && msg.toId === this.identity.id && msg.envelope) {
      const peer = this.registry.get(msg.fromId);
      const opened = openEnvelope(msg.envelope, this.identity.keypair, {
        expectedSenderPubB64: peer?.normalized.publicKey || null,
      });
      if (!opened.ok) {
        this._emit({ type: "task_rejected", peerId: msg.fromId, openResult: opened });
        return;
      }

      const replyPayload = {
        echoPrompt: opened.payload?.prompt || "task",
        handledBy: this.identity.name,
        verifiedRequestDigest: msg.envelope.payloadDigest,
        resultSummary: `Verified & processed locally in peer tab (${this.identity.keypair.keyFingerprint})`,
        processedAt: new Date().toISOString(),
      };
      const replyEnvelope = sealEnvelope({
        taskId: msg.envelope.taskId,
        messageType: "TAB_TASK_RESPONSE",
        fromId: this.identity.id,
        toId: msg.fromId,
        payload: replyPayload,
        senderKeypair: this.identity.keypair,
        recipientPubB64: msg.envelope.senderPub,
      });
      const receipt = this._recordReceipt({
        taskId: msg.envelope.taskId,
        fromId: msg.fromId,
        toId: this.identity.id,
        skillId: "cross-tab-e2ee-task",
        status: "completed",
        envelopeHash: replyEnvelope.envelopeHash,
        payloadDigest: replyEnvelope.payloadDigest,
        latencyMs: 9,
      });
      this._post({
        kind: "E2EE_TASK_RESPONSE",
        fromId: this.identity.id,
        toId: msg.fromId,
        envelope: replyEnvelope,
        receipt,
      });
      this._emit({ type: "task_handled", peerId: msg.fromId, payload: opened.payload, replyPayload, receipt, verified: opened.verified });
      return;
    }

    if (msg.kind === "E2EE_TASK_RESPONSE" && msg.toId === this.identity.id && msg.envelope) {
      const peer = this.registry.get(msg.fromId);
      const opened = openEnvelope(msg.envelope, this.identity.keypair, {
        expectedSenderPubB64: peer?.normalized.publicKey || null,
      });
      const receiptCheck = msg.receipt ? verifyTaskReceipt(msg.receipt) : { ok: false, reason: "missing_receipt" };
      if (!opened.ok) {
        this._emit({ type: "response_rejected", peerId: msg.fromId, openResult: opened });
        return;
      }
      this._emit({
        type: "response_verified",
        peerId: msg.fromId,
        payload: opened.payload,
        verified: opened.verified,
        receipt: msg.receipt,
        receiptCheck,
      });
    }
  }
}
