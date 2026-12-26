/**
 * Validates Agentic Web Mesh manifests against:
 * 1. Cognizant Open Agentic Web MVP Profile 0.3 Stage 1 file checks (M1, M3–M5, L1, N1/N3–N8)
 * 2. Google A2A v1.0 & MIT NANDA AgentFacts hybrid schema checks
 *
 * Pure zero-dependency Node.js ESM.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { validateAgentManifest } from "../src/mesh-protocol.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DOCS_DIR = path.resolve(__dirname, "..", "docs");

const KEYED_PROVIDERS = new Set([
  "api.openai.com",
  "api.otari.ai",
  "eu.api.otari.ai",
  "openrouter.ai",
  "generativelanguage.googleapis.com",
  "api.anthropic.com",
  "api.groq.com",
  "api.mistral.ai",
  "api.deepseek.com",
  "api.x.ai",
  "api.together.xyz",
  "api.fireworks.ai",
  "router.huggingface.co",
]);

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function containsUnresolvedSubstitution(obj) {
  const text = JSON.stringify(obj);
  return /\$\{[^}]+\}/.test(text);
}

export function validateMvpProfile03Bundle(docsDir = DEFAULT_DOCS_DIR) {
  const checks = [];
  const add = (code, ok, detail) => checks.push({ code, ok, detail });

  // M1: agent-manifest.json is a valid JSON object
  const manifestPath = path.join(docsDir, "agent-manifest.json");
  let manifest = null;
  try {
    manifest = readJson(manifestPath);
    add("M1 manifest.read", isPlainObject(manifest), "docs/agent-manifest.json is a valid JSON object");
  } catch (err) {
    add("M1 manifest.read", false, err.message);
    return { ok: false, checks };
  }

  // M3: networks[] lists name, front_man, and hocon
  const networks = manifest.networks;
  const m3Valid =
    Array.isArray(networks) &&
    networks.length > 0 &&
    networks.every(
      (n) =>
        isPlainObject(n) &&
        typeof n.name === "string" &&
        n.name.trim() &&
        typeof n.front_man === "string" &&
        n.front_man.trim() &&
        typeof n.hocon === "string" &&
        /\.(json|hocon)$/i.test(n.hocon),
    ) &&
    new Set(networks.map((n) => n.name)).size === networks.length;
  add("M3 manifest.networks", m3Valid, `Found ${Array.isArray(networks) ? networks.length : 0} network(s) with unique name, front_man, hocon`);

  // M4: llm_router names a default or BYOK LLM router
  const router = manifest.llm_router;
  let routerOk = false;
  if (isPlainObject(router)) {
    const candidate = router.byok_router || router.base_url || "";
    try {
      const parsed = new URL(candidate);
      routerOk = parsed.protocol === "https:" && (KEYED_PROVIDERS.has(parsed.hostname) || parsed.hostname.length > 0);
    } catch {
      routerOk = false;
    }
  }
  add("M4 manifest.router", routerOk, routerOk ? `Router: ${router.byok_router || router.base_url}` : "Missing or invalid llm_router");

  // M5: peer policy declared
  const m5Valid =
    Array.isArray(manifest.allowed_peers) &&
    isPlainObject(manifest.peer_policy) &&
    typeof manifest.peer_policy.mode === "string" &&
    manifest.peer_policy.mode.trim().length > 0;
  add("M5 manifest.peer_policy", m5Valid, m5Valid ? `mode=${manifest.peer_policy.mode}` : "Missing allowed_peers or peer_policy");

  // L1: links.json is valid public JSON (version 1 + networks object)
  const linksPath = path.join(docsDir, "links.json");
  let linksOk = false;
  try {
    const links = readJson(linksPath);
    linksOk = isPlainObject(links) && links.version === 1 && isPlainObject(links.networks);
    add("L1 links.read", linksOk, "docs/links.json has version=1 and networks map");
  } catch (err) {
    add("L1 links.read", false, err.message);
  }

  // N1/N3–N8 for each declared network
  for (const entry of m3Valid ? networks : []) {
    const rel = entry.hocon.replace(/^\.\//, "");
    const netPath = path.join(docsDir, rel);
    let net = null;
    try {
      net = readJson(netPath);
      add(`N1/N3 network.read+parse (${entry.name})`, isPlainObject(net), `Parsed ${rel}`);
    } catch (err) {
      add(`N1/N3 network.read+parse (${entry.name})`, false, `Failed reading ${rel}: ${err.message}`);
      continue;
    }

    const agents = Array.isArray(net.tools) ? net.tools : [];
    const hasCodedTool = agents.some((t) => t && ("class" in t || "toolbox" in t || "command" in t));
    const hasUnresolved = containsUnresolvedSubstitution(net);
    const hasCommonInclude = "include" in net;
    add(
      `N4 network.data_only (${entry.name})`,
      !hasCodedTool && !hasUnresolved && !hasCommonInclude,
      `codedTool=${hasCodedTool}, unresolvedEnv=${hasUnresolved}, include=${hasCommonInclude}`,
    );

    const names = agents.map((a) => (isPlainObject(a) && typeof a.name === "string" ? a.name.trim() : ""));
    const uniqueNames = new Set(names.filter(Boolean));
    const n5Ok = agents.length >= 1 && uniqueNames.size === agents.length;
    add(`N5 network.agents (${entry.name})`, n5Ok, `${uniqueNames.size}/${agents.length} uniquely named agents`);

    const n6Ok = uniqueNames.has(entry.front_man);
    add(`N6 network.front_agent (${entry.name})`, n6Ok, `front_man='${entry.front_man}' present=${n6Ok}`);

    const withInstructions = agents.filter((a) => typeof a?.instructions === "string" && a.instructions.trim().length > 0).length;
    add(`N7 network.model (${entry.name})`, withInstructions >= 1, `${withInstructions} agent(s) carry instructions`);

    const missingRefs = [];
    for (const a of agents) {
      if (!Array.isArray(a?.tools)) continue;
      for (const ref of a.tools) {
        if (typeof ref !== "string" || !uniqueNames.has(ref)) {
          missingRefs.push(`${a.name}->${String(ref)}`);
        }
      }
    }
    add(
      `N8 network.references (${entry.name})`,
      missingRefs.length === 0,
      missingRefs.length === 0 ? "All internal tool references resolve" : `Unresolved: ${missingRefs.join(", ")}`,
    );
  }

  // Companion static files (agent-mcp.json & .well-known/nsdeploy*.json)
  for (const rel of ["agent-mcp.json", ".well-known/nsdeploy-agent.json", ".well-known/nsdeploy.json"]) {
    try {
      const obj = readJson(path.join(docsDir, rel));
      add(`companion ${rel}`, isPlainObject(obj) && typeof obj.protocol === "string", `protocol=${obj.protocol}`);
    } catch (err) {
      add(`companion ${rel}`, false, err.message);
    }
  }

  // Preserve A2A v1.0 + NANDA hybrid checks
  for (const rel of [".well-known/agent-card.json", "agent-manifest.json"]) {
    const obj = readJson(path.join(docsDir, rel));
    const res = validateAgentManifest(obj);
    add(`A2A/NANDA ${rel}`, res.valid, `standard=${res.standard}${res.errors.length ? ` errors=${res.errors.join("; ")}` : ""}`);
  }
  const dirArr = readJson(path.join(docsDir, ".well-known/agents.json"));
  const dirOk = Array.isArray(dirArr) && dirArr.length === 4 && dirArr.every((m) => validateAgentManifest(m).valid);
  add("A2A/NANDA .well-known/agents.json", dirOk, `${Array.isArray(dirArr) ? dirArr.length : 0} directory cards validated`);

  return {
    ok: checks.every((c) => c.ok),
    checks,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = validateMvpProfile03Bundle(DEFAULT_DOCS_DIR);
  for (const c of result.checks) {
    console.log(`${c.ok ? "PASS" : "FAIL"}  ${c.code} — ${c.detail}`);
  }
  if (!result.ok) process.exit(1);
}
