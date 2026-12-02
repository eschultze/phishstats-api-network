/* PhishStats API Network UI.
 * All data shown here comes from phishing pages (titles, URLs, hosts), so it is
 * attacker-controlled: it is only ever written with textContent, never innerHTML. */
"use strict";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
};

let TYPES = {};
const nodes = new vis.DataSet();
const edges = new vis.DataSet();
const raw = new Map();        // node id -> node JSON from the server
const busy = new Set();       // node ids being expanded
let selected = null;
let physicsOn = true;
let authenticated = null;    // null until /api/meta answers

// phishstats.info palette (keep in sync with style.css)
const C = { bg: "#121316", fg: "#ecedee", edge: "rgba(255,255,255,0.14)", violet: "#8468f5", violet2: "#a594f9" };
const SKIP_KEY = "phishstats-network:skip-api-key";
const MATCH_KEY = "phishstats-network:match:"; // + type: last equals/contains choice

// A "contains" node is a search (e.g. host contains paypal), not an entity.
const isSearch = (n) => n.match === "like";
const isPage = (n) => n.type === "url" && !isSearch(n);
const kindOf = (n) => ((TYPES[n.type] || {}).label || n.type) + (isSearch(n) ? " contains" : "");

const network = new vis.Network($("network"), { nodes, edges }, {
  autoResize: true,
  nodes: {
    size: 14,
    font: { color: C.fg, size: 12, face: "Geist, system-ui, sans-serif", strokeWidth: 3, strokeColor: C.bg },
    borderWidth: 1,
  },
  edges: {
    color: { color: C.edge, highlight: C.violet2, hover: C.violet },
    width: 1, smooth: false,
  },
  physics: {
    solver: "forceAtlas2Based",
    forceAtlas2Based: { gravitationalConstant: -60, springLength: 90, springConstant: 0.06, avoidOverlap: 0.4 },
    stabilization: { iterations: 150 },
    maxVelocity: 40,
  },
  interaction: { hover: true, tooltipDelay: 250, multiselect: false },
});

// ---------------------------------------------------------------- helpers
async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  const r = await fetch(path, opts);
  let data = {};
  try { data = await r.json(); } catch { /* non-JSON error */ }
  if (!r.ok || data.error) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

function log(message, level = "info") {
  // Running out of anonymous quota is the moment a key matters: offer it again.
  if (level === "error" && authenticated === false && /quota/i.test(message)) setTimeout(openKeyDialog, 0);
  const li = el("li", level);
  li.append(el("time", null, new Date().toLocaleTimeString()), document.createTextNode(message));
  $("log").prepend(li);
  while ($("log").children.length > 200) $("log").lastChild.remove();
}

let toastTimer;
function toast(message) {
  const t = $("toast");
  t.textContent = message;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 6000);
}

function tooltip(n) {
  const d = el("div");
  d.append(el("b", null, kindOf(n)));
  d.append(el("div", "mono", n.props.url || n.value));
  for (const k of ["title", "date", "score", "ip", "asn", "isp", "countryname", "name", "n_times_seen"]) {
    const v = n.props[k];
    if (v !== undefined && v !== null && v !== "" && v !== n.value) d.append(el("div", null, `${k}: ${v}`));
  }
  const hint = isPage(n)
    ? (n.pages_loaded ? "enriched" : "double-click to enrich")
    : (n.exhausted ? "no more results" : `double-click: ${n.pages_loaded ? "next" : "last"} 10 results`);
  d.append(el("div", "muted", hint));
  return d;
}

function toVis(n) {
  const expanded = n.pages_loaded > 0;
  const loading = busy.has(n.id);
  return {
    id: n.id,
    label: (loading ? "⟳ " : "") + n.label,
    shape: n.shape || "dot",
    color: {
      background: n.color, border: expanded ? C.fg : n.color,
      highlight: { background: n.color, border: C.fg }, hover: { background: n.color, border: C.fg },
    },
    borderWidth: expanded ? 3 : 1,
    font: n.shape === "box" ? { color: C.bg, strokeWidth: 0 } : undefined,
    opacity: n.exhausted && !isPage(n) ? 0.75 : 1,
    title: tooltip(n),
  };
}

function edgeVis(e) {
  return { id: e.id, from: e.from, to: e.to, dashes: e.kind === "match", title: e.kind };
}

function updateCounts() {
  const byType = {};
  raw.forEach((n) => { const k = kindOf(n); byType[k] = (byType[k] || 0) + 1; });
  const parts = Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([k, c]) => `${c} ${k}`);
  $("counts").textContent = `${raw.size} nodes, ${edges.length} links` + (parts.length ? ` · ${parts.join(", ")}` : "");
  $("empty").hidden = raw.size > 0;
}

// ---------------------------------------------------------------- graph sync
function applyAdd(newNodes, newEdges) {
  // Place new nodes next to an already-drawn neighbor so the layout does not explode.
  const anchor = new Map();
  for (const e of newEdges) {
    if (nodes.get(e.from) && !nodes.get(e.to)) anchor.set(e.to, e.from);
    if (nodes.get(e.to) && !nodes.get(e.from)) anchor.set(e.from, e.to);
  }
  const add = [], upd = [];
  for (const n of newNodes) {
    raw.set(n.id, n);
    const v = toVis(n);
    if (nodes.get(n.id)) { upd.push(v); continue; }
    if (n.x !== null && n.x !== undefined) { v.x = n.x; v.y = n.y; }
    else if (anchor.has(n.id)) {
      const p = network.getPosition(anchor.get(n.id));
      v.x = p.x + (Math.random() - 0.5) * 120; v.y = p.y + (Math.random() - 0.5) * 120;
    }
    add.push(v);
  }
  if (add.length) nodes.add(add);
  if (upd.length) nodes.update(upd);
  edges.update(newEdges.map(edgeVis));
  updateCounts();
  if (selected && raw.has(selected)) showDetails(selected);
}

async function resync() {
  const g = await api("/api/graph");
  raw.clear(); nodes.clear(); edges.clear();
  applyAdd(g.nodes, g.edges);
  if (g.nodes.length) network.fit({ animation: false });
}

function connectEvents() {
  const es = new EventSource("/api/events");
  es.onopen = () => resync().catch((e) => log(e.message, "error"));
  es.onmessage = (m) => {
    const ev = JSON.parse(m.data);
    if (ev.op === "add") { applyAdd(ev.nodes, ev.edges); refreshMetaSoon(); }
    else if (ev.op === "remove") {
      ev.nodes.forEach((id) => raw.delete(id));
      nodes.remove(ev.nodes); edges.remove(ev.edges);
      if (ev.nodes.includes(selected)) hideDetails();
      updateCounts();
    } else if (ev.op === "clear") {
      raw.clear(); nodes.clear(); edges.clear(); hideDetails(); updateCounts();
    } else if (ev.op === "status") {
      log((ev.actor === "claude" ? "Claude: " : "") + ev.message, ev.actor === "claude" && ev.level === "info" ? "claude" : ev.level);
    } else if (ev.op === "focus") {
      focusNode(ev.id);
      if (ev.note) { toast(`Claude: ${ev.note}`); log(`Claude: ${ev.note}`, "claude"); }
    }
  };
  es.onerror = () => { $("api-status").textContent = "disconnected, retrying…"; };
  es.addEventListener("open", refreshMeta);
}

let metaTimer;
function refreshMetaSoon() { clearTimeout(metaTimer); metaTimer = setTimeout(refreshMeta, 500); }

async function refreshMeta() {
  try {
    const m = await api("/api/meta");
    $("api-status").textContent = `v${m.version} · ${m.api_calls} API calls`;
    setAuthenticated(m.authenticated);
  } catch { /* server restarting */ }
}

// ---------------------------------------------------------------- API key
function setAuthenticated(on) {
  authenticated = on;
  const b = $("btn-key");
  b.hidden = false;
  b.classList.toggle("ok", on);
  $("key-label").textContent = on ? "API key set" : "No API key · 50/day";
  b.title = on ? "Replace the API key" : "Add a PhishStats API key";
}

function openKeyDialog() {
  const d = $("key-dialog");
  if (d.open) return;
  $("key-title").textContent = authenticated ? "Replace your API key" : "Add your API key";
  $("key-error").hidden = true;
  $("key-input").value = "";
  d.showModal();
  $("key-input").focus();
}

function skipKey() {
  try { sessionStorage.setItem(SKIP_KEY, "1"); } catch { /* storage blocked */ }
  $("key-dialog").close();
  log("Continuing without an API key (anonymous quota: 50 calls/day)", "warn");
}

$("key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const key = $("key-input").value.trim();
  const err = $("key-error");
  if (!key) { err.textContent = "Paste a key, or continue without one."; err.hidden = false; return; }
  const btn = $("key-save");
  btn.disabled = true;
  try {
    const r = await api("/api/key", { key, remember: $("key-remember").checked });
    $("key-input").value = "";
    $("key-dialog").close();
    setAuthenticated(r.authenticated);
    toast(r.saved ? "API key saved to .env" : "API key set for this session");
  } catch (ex) {
    err.textContent = ex.message; err.hidden = false;
  } finally { btn.disabled = false; }
});
$("key-skip").onclick = skipKey;
$("key-dialog").addEventListener("cancel", (e) => { e.preventDefault(); skipKey(); }); // Esc = continue without
$("btn-key").onclick = openKeyDialog;

// ---------------------------------------------------------------- actions
async function expand(id) {
  const n = raw.get(id);
  if (!n || busy.has(id)) return;
  if (isPage(n) && n.pages_loaded) { log(`${n.label} is already enriched`); return; }
  if (n.exhausted && !isPage(n)) { log(`${n.label}: no more results`); return; }
  busy.add(id); nodes.update(toVis(n)); if (selected === id) showDetails(id);
  try { await api("/api/expand", { id, size: 10 }); }
  catch (e) { log(e.message, "error"); }
  finally {
    busy.delete(id);
    if (raw.has(id)) { nodes.update(toVis(raw.get(id))); if (selected === id) showDetails(id); }
    refreshMeta();
  }
}

async function addNode(type, value, match, pos, doExpand) {
  try {
    const r = await api("/api/nodes", { type, value, match, x: pos && pos.x, y: pos && pos.y, expand: doExpand, size: 10 });
    const id = r.node;
    if (id && raw.has(id)) focusNode(id);
  } catch (e) { log(e.message, "error"); }
  refreshMeta();
}

function focusNode(id) {
  if (!nodes.get(id)) return;
  network.selectNodes([id]);
  network.focus(id, { scale: 1.2, animation: { duration: 400 } });
  showDetails(id);
}

// ---------------------------------------------------------------- details panel
function showDetails(id) {
  const n = raw.get(id);
  if (!n) return hideDetails();
  selected = id;
  const t = TYPES[n.type] || {};
  $("details").hidden = false;
  const chip = $("d-type");
  chip.replaceChildren(swatch(n.color), document.createTextNode(kindOf(n)));
  $("d-value").textContent = n.props.url || n.value;

  const btn = $("d-expand");
  const isUrl = isPage(n);
  btn.disabled = busy.has(id) || (isUrl ? n.pages_loaded > 0 : n.exhausted);
  btn.textContent = busy.has(id) ? "Loading…"
    : isUrl ? (n.pages_loaded ? "Enriched" : "Enrich page")
    : n.exhausted ? "No more results"
    : n.pages_loaded ? `Next 10 (page ${n.pages_loaded + 1})` : "Pull last 10";
  const does = isSearch(n) ? t.expand_contains : t.expand;
  $("d-expand-note").textContent = does ? `Pulls ${does}.` : "";

  const open = $("d-open");
  const hash = n.props.hash || (isUrl && /^[0-9a-f]{64}$/.test(n.value) ? n.value : null);
  open.hidden = !hash;
  if (hash) open.href = `https://phishstats.info/search/${encodeURIComponent(hash)}`;

  const dl = $("d-props");
  dl.replaceChildren();
  for (const [k, v] of Object.entries(n.props)) {
    if (v === null || v === undefined || v === "" || k === "url") continue;
    dl.append(el("dt", null, k), el("dd", k.includes("hash") ? "mono" : null, typeof v === "object" ? JSON.stringify(v) : v));
  }
  if (n.pages_loaded && !isUrl) dl.append(el("dt", null, "pages loaded"), el("dd", null, n.pages_loaded));

  const nb = network.getConnectedNodes(id);
  $("d-nb-count").textContent = nb.length;
  const ul = $("d-neighbors");
  ul.replaceChildren();
  nb.slice(0, 150).forEach((nid) => {
    const m = raw.get(nid);
    if (!m) return;
    const li = el("li");
    li.append(swatch(m.color), el("span", null, m.label));
    li.title = (TYPES[m.type] || {}).label || m.type;
    li.onclick = () => focusNode(nid);
    ul.append(li);
  });
}

function hideDetails() { selected = null; $("details").hidden = true; }

function swatch(color) { const s = el("span", "swatch"); s.style.background = color; return s; }

// ---------------------------------------------------------------- add-node prompt
let pending = null; // {type, pos}
const matchRadios = () => [...document.querySelectorAll('#prompt-match input[name="match"]')];
const promptMatch = () => (pending && TYPES[pending.type].contains
  ? matchRadios().find((r) => r.checked).value : "eq");

function updatePromptHint() {
  const t = TYPES[pending.type];
  const like = promptMatch() === "like";
  $("prompt-label").textContent = like ? `Contains: ${t.contains}` : `Equals: ${t.hint}`;
  $("prompt-input").placeholder = like ? "text to search for" : "";
}

function openPrompt(type, domX, domY) {
  const t = TYPES[type];
  const stage = $("stage").getBoundingClientRect();
  const x = domX ?? stage.width / 2, y = domY ?? stage.height / 3;
  pending = { type, pos: network.DOMtoCanvas({ x, y }) };
  const f = $("prompt");
  $("prompt-title").replaceChildren(swatch(t.color), document.createTextNode(t.label));
  const canContain = Boolean(t.contains);
  $("prompt-match").hidden = !canContain;
  if (canContain) {
    let last = "eq";
    try { last = localStorage.getItem(MATCH_KEY + type) || "eq"; } catch { /* storage blocked */ }
    matchRadios().forEach((r) => { r.checked = r.value === last; });
    if (!matchRadios().some((r) => r.checked)) matchRadios()[0].checked = true;
  }
  updatePromptHint();
  $("prompt-input").value = "";
  f.style.left = `${Math.min(Math.max(8, x - 160), stage.width - 330)}px`;
  f.style.top = `${Math.min(Math.max(8, y - 20), stage.height - 190)}px`;
  f.hidden = false;
  $("prompt-input").focus();
}
function closePrompt() { $("prompt").hidden = true; pending = null; }
function submitPrompt(doExpand) {
  const v = $("prompt-input").value.trim();
  if (!pending || !v) return;
  const { type, pos } = pending;
  const match = promptMatch();
  if (TYPES[type].contains) {
    try { localStorage.setItem(MATCH_KEY + type, match); } catch { /* storage blocked */ }
  }
  closePrompt();
  addNode(type, v, match, pos, doExpand);
}
matchRadios().forEach((r) => r.addEventListener("change", () => { updatePromptHint(); $("prompt-input").focus(); }));
$("prompt").addEventListener("submit", (e) => { e.preventDefault(); submitPrompt(true); });
$("prompt-only").onclick = () => submitPrompt(false);
$("prompt-cancel").onclick = closePrompt;
$("prompt").addEventListener("keydown", (e) => { if (e.key === "Escape") closePrompt(); });

// drag & drop from the palette
const stage = $("stage");
stage.addEventListener("dragover", (e) => {
  if (e.dataTransfer.types.includes("application/x-phishstats-type")) {
    e.preventDefault(); e.dataTransfer.dropEffect = "copy"; stage.classList.add("drop-target");
  }
});
stage.addEventListener("dragleave", () => stage.classList.remove("drop-target"));
stage.addEventListener("drop", (e) => {
  stage.classList.remove("drop-target");
  const type = e.dataTransfer.getData("application/x-phishstats-type");
  if (!TYPES[type]) return;
  e.preventDefault();
  const r = stage.getBoundingClientRect();
  openPrompt(type, e.clientX - r.left, e.clientY - r.top);
});

// ---------------------------------------------------------------- wiring
network.on("click", (p) => { if (p.nodes.length) showDetails(p.nodes[0]); else hideDetails(); });
network.on("doubleClick", (p) => { if (p.nodes.length) expand(p.nodes[0]); });
network.on("dragEnd", (p) => { if (p.nodes.length) showDetails(p.nodes[0]); });

$("d-expand").onclick = () => selected && expand(selected);
$("d-close").onclick = () => { network.unselectAll(); hideDetails(); };
$("d-copy").onclick = () => {
  const n = raw.get(selected);
  if (n) navigator.clipboard.writeText(n.props.url || n.value).then(() => log("Copied to clipboard"));
};
$("d-remove").onclick = () => selected && api("/api/remove", { id: selected }).catch((e) => log(e.message, "error"));

$("btn-latest").onclick = async (e) => {
  e.target.disabled = true;
  try { const r = await api("/api/latest", { size: 10 }); log(`Added ${r.urls} latest URLs`); }
  catch (err) { log(err.message, "error"); }
  finally { e.target.disabled = false; refreshMeta(); }
};
$("btn-fit").onclick = () => network.fit({ animation: { duration: 400 } });
$("btn-physics").onclick = (e) => {
  physicsOn = !physicsOn;
  network.setOptions({ physics: { enabled: physicsOn } });
  e.target.textContent = physicsOn ? "Physics on" : "Physics off";
  e.target.setAttribute("aria-pressed", String(physicsOn));
};
$("btn-clear").onclick = () => {
  if (confirm("Remove every node from the graph?")) api("/api/clear", {}).catch((e) => log(e.message, "error"));
};
$("btn-export").onclick = async () => {
  const g = await api("/api/graph");
  const pos = network.getPositions();
  g.nodes.forEach((n) => { if (pos[n.id]) { n.x = pos[n.id].x; n.y = pos[n.id].y; } });
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(g, null, 1)], { type: "application/json" }));
  a.download = `phishstats-graph-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "")}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
$("file-import").onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (!f) return;
  try { const r = await api("/api/import", JSON.parse(await f.text())); log(`Imported ${r.added.nodes} nodes, ${r.added.edges} links`); }
  catch (err) { log(`Import failed: ${err.message}`, "error"); }
};
$("filter").addEventListener("input", (e) => {
  const q = e.target.value.trim().toLowerCase();
  if (q.length < 2) { network.unselectAll(); return; }
  const hits = [...raw.values()].filter((n) => n.value.toLowerCase().includes(q) || n.label.toLowerCase().includes(q) ||
    (n.props.url || "").toLowerCase().includes(q)).map((n) => n.id);
  network.selectNodes(hits);
  if (hits.length === 1) focusNode(hits[0]);
});

(async function init() {
  const m = await api("/api/meta");
  TYPES = m.types;
  setAuthenticated(m.authenticated);
  let skipped = false;
  try { skipped = sessionStorage.getItem(SKIP_KEY) === "1"; } catch { /* storage blocked */ }
  if (!m.authenticated && !skipped) openKeyDialog();
  const pal = $("palette");
  for (const [type, t] of Object.entries(TYPES)) {
    const chip = el("div", "chip");
    chip.draggable = true;
    chip.tabIndex = 0;
    chip.setAttribute("role", "button");
    chip.title = t.contains
      ? `Equals: ${t.hint}\nContains: ${t.contains}\nExpands to: ${t.expand}`
      : `${t.hint}\nExpands to: ${t.expand}`;
    chip.append(swatch(t.color), document.createTextNode(t.label));
    chip.addEventListener("dragstart", (e) => {
      e.dataTransfer.setData("application/x-phishstats-type", type);
      e.dataTransfer.effectAllowed = "copy";
    });
    chip.onclick = () => openPrompt(type);
    chip.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openPrompt(type); } };
    pal.append(chip);
  }
  connectEvents();
})().catch((e) => log(`Startup failed: ${e.message}`, "error"));
