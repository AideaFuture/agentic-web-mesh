import {
  BroadcastChannelTransport,
  MESH_CHANNEL_NAME,
  createAgentIdentity,
  createDefaultMeshNetwork,
  runMeshCollaboration,
  validateAgentManifest,
  verifyReceiptChain,
} from "./mesh-protocol.mjs";

const $ = (id) => document.getElementById(id);
const qsa = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function toast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove("show"), 2600);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/* ==================== STATE & IDENTITY ==================== */
const mesh = createDefaultMeshNetwork();
const tabShortId = Math.random().toString(36).slice(2, 6).toUpperCase();
const tabIdentity = createAgentIdentity({
  id: `did:web:aideafuture.github.io:agentic-web-mesh:tab-${tabShortId.toLowerCase()}`,
  name: `Browser Tab Agent ${tabShortId}`,
  role: "browser-peer",
  url: `broadcast://${MESH_CHANNEL_NAME}`,
  description: `Ephemeral zero-backend browser tab agent (${tabShortId}) exchanging X25519 + XSalsa20-Poly1305 envelopes live.`,
  trustScore: 0.95,
  availability90d: 99.9,
  p95LatencyMs: 14,
  skills: [
    { id: "cross-tab-e2ee-task", name: "Cross-Tab E2EE Task Peer", tags: ["peer", "e2ee", "verification", "broadcast-channel"] },
  ],
});
mesh.registry.register(tabIdentity.manifest, { transport: "self-tab" });

let selectedNodeKey = "broker";
let verifiedRuns = 0;
let blockedRuns = 0;
let currentReceipts = [];
let selectedPeerId = null;
let lastCustomValidated = null;
const livePeers = new Map(); // id -> entry

// Render node fingerprints on SVG
Object.entries(mesh.nodes).forEach(([key, node]) => {
  const el = $(`fp-${key}`);
  if (el) el.textContent = `x25519: ${node.keypair.keyFingerprint}`;
});
$("tabIdentityBadge").textContent = `Tab Agent ${tabShortId} · fp:${tabIdentity.keypair.keyFingerprint.slice(0, 8)}`;

/* ==================== THEME ==================== */
$("btnTheme").addEventListener("click", () => {
  const html = document.documentElement;
  const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
  html.setAttribute("data-theme", next);
  $("btnTheme").textContent = next === "dark" ? "☀ Light" : "🌙 Dark";
});

$("btnOpenSecondTab").addEventListener("click", () => {
  window.open(window.location.href, "_blank", "noopener");
  toast("Opened 2nd tab — switch to Multi-Tab BroadcastChannel panel!");
});

/* ==================== SUBTABS ==================== */
function switchSubtab(targetId) {
  qsa(".stab").forEach((b) => b.classList.toggle("active", b.dataset.stab === targetId));
  qsa(".spanel").forEach((p) => p.classList.toggle("active", p.id === targetId));
}
qsa(".stab").forEach((b) => b.addEventListener("click", () => switchSubtab(b.dataset.stab)));

/* ==================== NODE INSPECTOR ==================== */
function renderNodeInspector(key) {
  selectedNodeKey = key;
  const local = mesh.nodes[key];
  const entry = local ? mesh.registry.get(local.id) : livePeers.get(key);
  if (!entry) return;
  const n = entry.normalized;
  const skillsHtml = (entry.manifest.skills || [])
    .map((s) => `<span class="badge badge-cyan">${escapeHtml(s.id)}</span>`)
    .join(" ");
  $("nodeInspector").innerHTML = `
    <div class="row" style="justify-content:space-between;margin-bottom:6px;">
      <strong>${escapeHtml(n.name)} <span class="badge">${escapeHtml(n.role)}</span></strong>
      <span class="mono badge badge-emerald">trust ${n.trustScore} · p95 ${n.p95LatencyMs}ms</span>
    </div>
    <div style="color:var(--muted);margin-bottom:6px;">${escapeHtml(n.description)}</div>
    <div class="mono" style="font-size:11px;color:var(--dim);margin-bottom:6px;word-break:break-all;">
      DID/ID: ${escapeHtml(n.id)}<br/>
      X25519 fp: ${escapeHtml(n.keyFingerprint || "n/a")} · Standard: ${escapeHtml(n.standard)} · Transport: ${escapeHtml(entry.transport)}
    </div>
    <div class="row">${skillsHtml}</div>
  `;
}

qsa(".mesh-node").forEach((g) => {
  g.addEventListener("click", () => {
    qsa(".mesh-node").forEach((n) => n.classList.remove("selected"));
    g.classList.add("selected");
    renderNodeInspector(g.dataset.node);
  });
});
renderNodeInspector("broker");

/* ==================== KPI & VISUAL PULSE ==================== */
function updateKpis() {
  const peerCount = livePeers.size;
  $("kpiAgents").textContent = String(4 + peerCount);
  $("kpiPeersSub").textContent = `4 local + ${peerCount} live peer tab${peerCount === 1 ? "" : "s"}`;
  $("kpiVerified").textContent = String(verifiedRuns);
  $("kpiBlocked").textContent = String(blockedRuns);
}

function resetEdgeVisuals() {
  ["edge-broker-relay", "edge-relay-verifier", "edge-verifier-auditor", "edge-auditor-broker"].forEach((id) => {
    $(id).classList.remove("hot", "tamper", "ok");
  });
  qsa(".mesh-node").forEach((n) => n.classList.remove("active", "tamper"));
  $("relayEdgeLabel").textContent = "opaque ct";
}

function appendTimeline(containerId, { title, tag, detail, cls = "" }) {
  const el = $(containerId);
  const div = document.createElement("div");
  div.className = `ev-item ${cls}`;
  div.innerHTML = `<div class="ev-top"><span>${escapeHtml(title)}</span><span class="mono">${escapeHtml(tag)}</span></div><div class="ev-det">${escapeHtml(detail)}</div>`;
  el.prepend(div);
}

function renderReceipts(receipts, check = null) {
  currentReceipts = receipts.map((r) => ({ ...r }));
  const tbody = $("receiptTableBody");
  $("btnTamperReceipt").disabled = receipts.length < 2;
  if (!receipts.length) return;

  const verify = check || verifyReceiptChain(currentReceipts);
  const badge = $("chainVerifyBadge");
  if (verify.ok) {
    badge.className = "badge badge-emerald";
    badge.textContent = `CHAIN VALID · ${verify.length} links · tip ${verify.tipHash.slice(0, 10)}…`;
    $("kpiChainSub").textContent = `Receipt chain: OK (${verify.length} links)`;
  } else {
    badge.className = "badge badge-rose";
    badge.textContent = `CHAIN BROKEN at #${verify.failedAt + 1} (${verify.reason})`;
    $("kpiChainSub").textContent = `Receipt chain: TAMPERED (#${verify.failedAt + 1})`;
  }

  const shortId = (did) => String(did).split(":").pop();
  tbody.innerHTML = currentReceipts.map((r, i) => {
    const bad = !verify.ok && i >= verify.failedAt;
    const statusCls = r.status.includes("tamper") || r.status.includes("blocked") ? "badge-rose" : "badge-emerald";
    return `<tr class="${bad ? "bad-row" : ""}">
      <td class="mono">#${r.step}</td>
      <td class="mono">${escapeHtml(shortId(r.fromId))} → ${escapeHtml(shortId(r.toId))}</td>
      <td><span class="badge ${statusCls}">${escapeHtml(r.status)}</span></td>
      <td class="mono" style="font-size:10.5px;">${r.prevReceiptHash.slice(0, 8)}… → <strong>${r.receiptHash.slice(0, 10)}…</strong></td>
    </tr>`;
  }).join("");
}

/* ==================== RUN 4-NODE E2EE COLLABORATION ==================== */
function executeCollaboration(tamperMode = false) {
  switchSubtab("sp-crypto");
  resetEdgeVisuals();
  const prompt = $("taskPromptInput").value.trim() || "Verify civic carbon intensity compliance.";
  $("eventTimeline").innerHTML = "";
  $("btnRunCollab").disabled = true;
  $("btnRunTamper").disabled = true;

  const result = runMeshCollaboration({
    mesh,
    taskPrompt: prompt,
    requiredSkills: ["climate", "verification"],
    tamperMode,
    tamperTarget: "ct",
  });

  // Animated step-by-step playback
  const steps = result.events;
  steps.forEach((ev, idx) => {
    setTimeout(() => {
      const cls = ev.phase === "tamper" ? "ev-tamper"
        : ev.phase === "blocked" ? "ev-blocked"
          : (ev.phase === "complete" || ev.phase === "work") ? "ev-complete" : "";
      appendTimeline("eventTimeline", { title: ev.title, tag: ev.phase.toUpperCase(), detail: ev.detail, cls });

      if (ev.phase === "discover") {
        document.querySelector('[data-node="broker"]').classList.add("active");
        $("edge-broker-relay").classList.add("hot");
      } else if (ev.phase === "relay") {
        document.querySelector('[data-node="relay"]').classList.add("active");
        $("edge-relay-verifier").classList.add("hot");
      } else if (ev.phase === "tamper") {
        document.querySelector('[data-node="relay"]').classList.add("tamper");
        $("edge-relay-verifier").classList.add("tamper");
        $("relayEdgeLabel").textContent = "1-BYTE FORGED!";
      } else if (ev.phase === "blocked") {
        document.querySelector('[data-node="verifier"]').classList.add("tamper");
        document.querySelector('[data-node="auditor"]').classList.add("active");
      } else if (ev.phase === "work") {
        document.querySelector('[data-node="verifier"]').classList.add("active");
        $("edge-verifier-auditor").classList.add("ok");
      } else if (ev.phase === "complete") {
        document.querySelector('[data-node="auditor"]').classList.add("active");
        $("edge-auditor-broker").classList.add("ok");
      }

      if (idx === steps.length - 1) {
        $("btnRunCollab").disabled = false;
        $("btnRunTamper").disabled = false;
        const env = result.transitEnvelope || result.sealedRequest;
        $("proofCipher").textContent =
          `relayDecrypt.ok = ${result.relayDecryptAttempt.ok} (${result.relayDecryptAttempt.reason})\n` +
          `alg = ${env.alg}\n` +
          `nonce = ${env.nonce.slice(0, 22)}…\n` +
          `ct = ${env.ct.slice(0, 64)}…\n` +
          `envelopeHash = ${env.envelopeHash.slice(0, 28)}…`;

        if (result.ok) {
          verifiedRuns++;
          $("runStateBadge").className = "badge badge-emerald";
          $("runStateBadge").textContent = `state: ${result.state}`;
          $("proofPlain").textContent =
            `envelopeHash: ${result.openResult.verified.envelopeHash}\n` +
            `Poly1305 MAC: ${result.openResult.verified.mac}\n` +
            `payloadDigest: ${result.openResult.verified.payloadDigest}\n` +
            `result: ${JSON.stringify(result.verificationResult, null, 2)}`;
          toast("E2EE collaboration completed — 4-link SHA-256 receipt chain verified!");
        } else {
          blockedRuns++;
          $("runStateBadge").className = "badge badge-rose";
          $("runStateBadge").textContent = `state: ${result.state}`;
          $("proofPlain").textContent =
            `REJECTED! stage=${result.openResult.stage}\n` +
            `reason=${result.openResult.reason}\n` +
            `detail=${result.openResult.error}\n` +
            `Note: attacker even recomputed public SHA-256 envelopeHash, yet Poly1305 still blocked it.`;
          toast("MITM 1-byte tamper rejected by Poly1305 MAC!");
        }
        renderReceipts(result.receipts, result.chainCheck);
        updateKpis();
      }
    }, idx * 240);
  });
}

$("btnRunCollab").addEventListener("click", () => executeCollaboration(false));
$("btnRunTamper").addEventListener("click", () => executeCollaboration(true));

$("btnTamperReceipt").addEventListener("click", () => {
  if (currentReceipts.length < 2) return;
  currentReceipts[1].latencyMs += 999; // alter single field post-hoc
  const broken = verifyReceiptChain(currentReceipts);
  renderReceipts(currentReceipts, broken);
  toast(`Post-hoc tamper detected at Receipt #${broken.failedAt + 1} (${broken.reason})`);
});

/* ==================== LIVE MULTI-TAB BROADCAST CHANNEL ==================== */
function renderPeersOnSvgAndList() {
  const nodesLayer = $("peerNodesLayer");
  const linksLayer = $("peerLinksLayer");
  const listEl = $("peerList");
  const peers = Array.from(livePeers.values());

  $("peerHintSvg").style.display = peers.length ? "none" : "block";
  updateKpis();

  if (!peers.length) {
    nodesLayer.innerHTML = "";
    linksLayer.innerHTML = "";
    listEl.innerHTML = `<div style="font-size:12px;color:var(--dim);padding:10px;border:1px dashed var(--border);border-radius:8px;text-align:center;">No peer tabs discovered yet. Click “Open 2nd Tab” above!</div>`;
    $("btnSendPeerTask").disabled = true;
    selectedPeerId = null;
    return;
  }

  if (!selectedPeerId || !livePeers.has(selectedPeerId)) selectedPeerId = peers[0].normalized.id;
  $("btnSendPeerTask").disabled = false;

  // Render up to 3 peer tabs across bottom strip of SVG
  nodesLayer.innerHTML = peers.slice(0, 3).map((p, i) => {
    const x = 35 + i * 245;
    const y = 308;
    const label = p.normalized.name.slice(0, 22);
    return `
      <g class="mesh-node peer" data-peer="${escapeHtml(p.normalized.id)}" transform="translate(${x},${y})">
        <rect class="nbg" width="210" height="44" rx="9"/>
        <circle cx="192" cy="14" r="4" fill="#10b981"/>
        <text x="12" y="17" class="n-tag">LIVE TAB · fp:${escapeHtml((p.normalized.keyFingerprint || "").slice(0, 8))}</text>
        <text x="12" y="34" class="n-title" style="font-size:11px;">${escapeHtml(label)}</text>
      </g>`;
  }).join("");

  linksLayer.innerHTML = peers.slice(0, 3).map((_, i) => {
    const px = 140 + i * 245;
    return `<path d="M 118 135 C 118 270, ${px} 265, ${px} 308" stroke="var(--indigo)" stroke-width="1.8" stroke-dasharray="4 4" fill="none" opacity="0.8"/>`;
  }).join("");

  qsa("[data-peer]", nodesLayer).forEach((g) => {
    g.addEventListener("click", () => renderNodeInspector(g.dataset.peer));
  });

  listEl.innerHTML = peers.map((p) => {
    const active = p.normalized.id === selectedPeerId;
    return `<div class="peer-card" style="${active ? "border-color:var(--cyan);" : ""}">
      <div>
        <strong>${escapeHtml(p.normalized.name)}</strong>
        <div class="mono" style="font-size:10.5px;color:var(--dim);">fp: ${escapeHtml(p.normalized.keyFingerprint)} · trust ${p.normalized.trustScore}</div>
      </div>
      <button class="btn btn-sm ${active ? "btn-primary" : ""}" data-selpeer="${escapeHtml(p.normalized.id)}" type="button">${active ? "Selected" : "Select"}</button>
    </div>`;
  }).join("");

  qsa("[data-selpeer]", listEl).forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedPeerId = btn.dataset.selpeer;
      renderPeersOnSvgAndList();
    });
  });
}

const transport = new BroadcastChannelTransport({
  identity: tabIdentity,
  registry: mesh.registry,
  onPeerChange(event, info) {
    if (event === "joined") {
      livePeers.set(info.normalized.id, info);
      toast(`Discovered live peer tab: ${info.normalized.name}`);
    } else if (event === "left") {
      livePeers.delete(info.id);
    }
    renderPeersOnSvgAndList();
  },
  onMessage(ev) {
    if (ev.type === "peer_discovered") {
      appendTimeline("peerLog", { title: "Peer Manifest Discovered", tag: "A2A/NANDA", detail: `${ev.peer.normalized.name} (fp:${ev.peer.normalized.keyFingerprint})` });
    } else if (ev.type === "task_handled") {
      verifiedRuns++;
      updateKpis();
      appendTimeline("peerLog", { title: "Decrypted & Handled Peer Task", tag: "MAC OK", detail: `Received: "${ev.payload.prompt}" → Sent encrypted reply + receipt ${ev.receipt.receiptHash.slice(0, 12)}…`, cls: "ev-complete" });
      toast("Handled encrypted BroadcastChannel task from peer tab!");
    } else if (ev.type === "response_verified") {
      verifiedRuns++;
      updateKpis();
      appendTimeline("peerLog", { title: "Peer Response & Receipt Verified!", tag: ev.receiptCheck.ok ? "SHA256 OK" : "WARN", detail: `${ev.payload.resultSummary} (mac=${ev.verified.mac}, receipt=${ev.receipt?.receiptHash?.slice(0, 12)}…)`, cls: "ev-complete" });
      toast("Peer tab encrypted response & SHA-256 receipt verified!");
    } else if (ev.type === "task_rejected" || ev.type === "response_rejected") {
      blockedRuns++;
      updateKpis();
      appendTimeline("peerLog", { title: "Rejected Cross-Tab Envelope", tag: "BLOCKED", detail: ev.openResult?.error || "Verification failed", cls: "ev-blocked" });
    }
  },
});

if (transport.supported) {
  $("bcSupportBadge").className = "badge badge-emerald";
  $("bcSupportBadge").textContent = `BroadcastChannel('${MESH_CHANNEL_NAME}') ACTIVE`;
  transport.pingDiscover();
} else {
  $("bcSupportBadge").className = "badge badge-amber";
  $("bcSupportBadge").textContent = "BroadcastChannel unavailable in this browser";
}

$("btnPingTabs").addEventListener("click", () => {
  switchSubtab("sp-tabs");
  transport.pingDiscover();
  appendTimeline("peerLog", { title: "Broadcasted DISCOVER_PING", tag: "TX", detail: `Waiting for open tabs sharing origin on '${MESH_CHANNEL_NAME}'…` });
  toast("Sent live BroadcastChannel discovery ping!");
});
$("btnBcAnnounce").addEventListener("click", () => {
  transport.announce();
  toast("Re-announced this tab's A2A/NANDA manifest");
});
$("btnSendPeerTask").addEventListener("click", () => {
  if (!selectedPeerId) return;
  const prompt = $("peerTaskInput").value.trim() || "Verify peer telemetry";
  try {
    const env = transport.sendEncryptedTask(selectedPeerId, { prompt, fromTab: tabShortId });
    appendTimeline("peerLog", { title: "Sent E2EE Task Envelope", tag: "X25519 TX", detail: `taskId=${env.taskId}, hash=${env.envelopeHash.slice(0, 14)}…` });
  } catch (err) {
    toast(err.message);
  }
});
window.addEventListener("beforeunload", () => transport.close());

/* ==================== MANIFEST INSPECTOR & VALIDATOR ==================== */
function renderValidationPanel(obj, label = "") {
  const isArray = Array.isArray(obj);
  if (isArray) {
    const results = obj.map((item) => ({ name: item.name || "(unnamed)", res: validateAgentManifest(item) }));
    const allOk = results.every((r) => r.res.valid);
    $("manifestValidationPanel").innerHTML = `
      <div class="row" style="justify-content:space-between;margin-bottom:8px;">
        <strong>Directory Array Validation (${results.length} agents)</strong>
        <span class="badge ${allOk ? "badge-emerald" : "badge-rose"}">${allOk ? "ALL VALID" : "ERRORS FOUND"}</span>
      </div>
      ${results.map((r) => `
        <div style="padding:7px 9px;border:1px solid var(--border);border-radius:8px;margin-bottom:6px;background:var(--bg-input);">
          <div class="row" style="justify-content:space-between;">
            <strong>${escapeHtml(r.name)}</strong>
            <span class="badge ${r.res.valid ? "badge-cyan" : "badge-rose"}">${escapeHtml(r.res.standard)}</span>
          </div>
          <div class="mono" style="font-size:10.5px;color:var(--dim);margin-top:3px;">
            trust=${r.res.normalized?.trustScore} · p95=${r.res.normalized?.p95LatencyMs}ms · skills=${r.res.normalized?.skillIds.join(", ")}
          </div>
        </div>`).join("")}
    `;
    return { valid: allOk };
  }

  const res = validateAgentManifest(obj);
  lastCustomValidated = res.valid ? obj : null;
  $("btnMountCustom").disabled = !res.valid;
  $("manifestValidationPanel").innerHTML = `
    <div class="row" style="justify-content:space-between;margin-bottom:8px;">
      <strong>${escapeHtml(label || "Manifest Validation Report")}</strong>
      <span class="badge ${res.valid ? "badge-emerald" : "badge-rose"}">${res.valid ? "VALID" : "INVALID"}</span>
    </div>
    <div class="row" style="margin-bottom:8px;">
      <span class="badge badge-cyan">Standard: ${escapeHtml(res.standard)}</span>
      <span class="badge">Errors: ${res.errors.length}</span>
      <span class="badge">Warnings: ${res.warnings.length}</span>
    </div>
    ${res.errors.length ? `<div style="color:var(--rose);margin-bottom:8px;">${res.errors.map((e) => `• ${escapeHtml(e)}`).join("<br/>")}</div>` : ""}
    ${res.warnings.length ? `<div style="color:var(--amber);margin-bottom:8px;font-size:11.5px;">${res.warnings.map((w) => `• ${escapeHtml(w)}`).join("<br/>")}</div>` : ""}
    ${res.normalized ? `
      <div class="mono" style="font-size:11px;background:var(--bg-input);border:1px solid var(--border);border-radius:8px;padding:9px;word-break:break-all;">
        id: ${escapeHtml(res.normalized.id)}<br/>
        endpoint: ${escapeHtml(res.normalized.url)}<br/>
        trustScore: ${res.normalized.trustScore} | availability90d: ${res.normalized.availability90d}%<br/>
        p95LatencyMs: ${res.normalized.p95LatencyMs} | e2eeEnabled: ${res.normalized.e2eeEnabled}<br/>
        skills: ${escapeHtml(res.normalized.skillIds.join(", ") || "none")}<br/>
        manifestDigest (SHA-256): ${res.normalized.manifestDigest.slice(0, 24)}…
      </div>` : ""}
  `;
  return res;
}

async function loadManifest(path) {
  qsa("#manifestTabRow button").forEach((b) => b.classList.toggle("btn-primary", b.dataset.mfile === path));
  if (path === "custom") {
    $("manifestCodePre").style.display = "none";
    $("customManifestBox").style.display = "block";
    if (!$("customManifestInput").value.trim()) {
      $("customManifestInput").value = JSON.stringify(tabIdentity.manifest, null, 2);
    }
    try {
      renderValidationPanel(JSON.parse($("customManifestInput").value), "Custom JSON Validation");
    } catch (e) {
      $("manifestValidationPanel").innerHTML = `<span style="color:var(--rose);">JSON syntax error: ${escapeHtml(e.message)}</span>`;
    }
    return;
  }

  $("manifestCodePre").style.display = "block";
  $("customManifestBox").style.display = "none";
  try {
    const resp = await fetch(path, { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    $("manifestCodePre").textContent = JSON.stringify(data, null, 2);
    renderValidationPanel(data, path);
  } catch (err) {
    // Graceful fallback when opened directly via file:// (browser blocks relative fetch)
    const fallback = path.includes("agents.json")
      ? Object.values(mesh.nodes).map((n) => n.manifest)
      : mesh.nodes.broker.manifest;
    $("manifestCodePre").textContent =
      `// Note: Direct fetch('${path}') unavailable (${err.message}).\n` +
      `// Showing live in-memory generated manifest (deploy via GitHub Pages / http server to fetch static JSON):\n\n` +
      JSON.stringify(fallback, null, 2);
    renderValidationPanel(fallback, `${path} (in-memory fallback)`);
  }
}

qsa("#manifestTabRow button").forEach((b) => b.addEventListener("click", () => loadManifest(b.dataset.mfile)));
$("btnValidateCustom").addEventListener("click", () => {
  try {
    renderValidationPanel(JSON.parse($("customManifestInput").value), "Custom JSON Validation");
  } catch (e) {
    lastCustomValidated = null;
    $("btnMountCustom").disabled = true;
    $("manifestValidationPanel").innerHTML = `<span style="color:var(--rose);">JSON syntax error: ${escapeHtml(e.message)}</span>`;
  }
});
$("btnMountCustom").addEventListener("click", () => {
  if (!lastCustomValidated) return;
  try {
    const entry = mesh.registry.register(lastCustomValidated, { transport: "custom-import" });
    livePeers.set(entry.normalized.id, entry);
    renderPeersOnSvgAndList();
    renderNodeInspector(entry.normalized.id);
    toast(`Mounted '${entry.normalized.name}' into live registry!`);
  } catch (e) {
    toast(e.message);
  }
});

/* ==================== INIT ==================== */
updateKpis();
loadManifest("./.well-known/agent-card.json");
