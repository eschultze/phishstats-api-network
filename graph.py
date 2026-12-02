"""In-memory phishing graph: node types, how each type is expanded, and
how API rows become nodes and edges.

Every node id is "<type>:<normalized value>", so the same IP, host, GTM id,
etc. coming from different searches lands on the same node. That is what
makes the graph connect campaigns.
"""
from __future__ import annotations

import asyncio
import contextvars
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from phishstats_api import ApiError, PhishStatsClient, cond

# ---------------------------------------------------------------------------
# Node types. `source` says which table answers "show me the last N results
# for this node": phishing, phishing_details or phishing_requests.
# Types with a `contains` entry can also be searched by substring: such a node
# is a search ("host contains paypal"), drawn as a star, not an entity.
# ---------------------------------------------------------------------------
NODE_TYPES: dict[str, dict[str, Any]] = {
    "url":          {"label": "Phishing URL", "color": "#8468f5", "shape": "dot", "source": "enrich",
                     "hint": "a phishing URL (exact) or its SHA-256 hash",
                     "expand": "page details (trackers, favicon, body hash) and the hosts and files the page loads",
                     "contains": "a keyword in the URL, e.g. a brand: paypal",
                     "expand_contains": "latest URLs containing the keyword"},
    "title":        {"label": "Page title", "color": "#c4b5fd", "shape": "box", "source": "phishing",
                     "hint": "exact page title", "expand": "latest URLs with this title",
                     "contains": "part of a page title, e.g. suspended",
                     "expand_contains": "latest URLs whose title contains the text"},
    "host":         {"label": "Host", "color": "#34d399", "shape": "dot", "source": "phishing",
                     "hint": "e.g. login.example.com", "expand": "latest URLs on this host",
                     "contains": "part of a host name, e.g. secure-login",
                     "expand_contains": "latest URLs whose host contains the text"},
    "domain":       {"label": "Domain", "color": "#fb923c", "shape": "dot", "source": "phishing",
                     "hint": "e.g. example.com", "expand": "latest URLs on this registered domain",
                     "contains": "part of the domain name, e.g. paypal (or paypal.com: name contains paypal, TLD com)",
                     "expand_contains": "latest URLs whose registered domain contains the text"},
    "ip":           {"label": "IP address", "color": "#60a5fa", "shape": "diamond", "source": "phishing",
                     "hint": "e.g. 104.21.63.133", "expand": "latest URLs hosted on this IP"},
    "asn":          {"label": "ASN", "color": "#f87171", "shape": "triangle", "source": "phishing",
                     "hint": "e.g. AS13335", "expand": "latest URLs in this network"},
    "country":      {"label": "Country", "color": "#94a3b8", "shape": "square", "source": "phishing",
                     "hint": "2-letter code, e.g. BR", "expand": "latest URLs hosted in this country"},
    "tld":          {"label": "TLD", "color": "#fcd34d", "shape": "square", "source": "phishing",
                     "hint": "e.g. top", "expand": "latest URLs under this TLD",
                     "contains": "part of a TLD, e.g. co (matches co, com, co.uk...)",
                     "expand_contains": "latest URLs whose TLD contains the text"},
    "gtm":          {"label": "GTM ID", "color": "#e879f9", "shape": "hexagon", "source": "details",
                     "hint": "e.g. GTM-ABC1234", "expand": "latest pages using this GTM container"},
    "ga":           {"label": "GA ID", "color": "#e879f9", "shape": "hexagon", "source": "details",
                     "hint": "e.g. G-XXXXXXX or UA-123-1", "expand": "latest pages using this GA id"},
    "fbpixel":      {"label": "FB Pixel ID", "color": "#e879f9", "shape": "hexagon", "source": "details",
                     "hint": "numeric pixel id", "expand": "latest pages using this pixel"},
    "favicon":      {"label": "Favicon hash", "color": "#22d3ee", "shape": "hexagon", "source": "details",
                     "hint": "SHA-256 of the favicon", "expand": "latest pages with the same favicon"},
    "body":         {"label": "Body hash", "color": "#22d3ee", "shape": "hexagon", "source": "details",
                     "hint": "SHA-256 of the HTML body", "expand": "latest pages with an identical body"},
    "req_host":     {"label": "Contacted host", "color": "#a3e635", "shape": "dot", "source": "requests",
                     "hint": "a host that phishing pages load resources from",
                     "expand": "latest pages that load resources from this host",
                     "contains": "part of a contacted host name, e.g. googleapis",
                     "expand_contains": "latest pages that load resources from a host containing the text"},
    "file":         {"label": "File hash", "color": "#a3e635", "shape": "hexagon", "source": "requests",
                     "hint": "SHA-256 of a CSS/JS/image file", "expand": "latest pages that load this exact file"},
}

# Which column answers an expansion, per type.
PHISHING_FIELD = {"title": "title", "host": "host", "ip": "ip", "asn": "asn",
                  "country": "countrycode", "tld": "tld"}
DETAILS_FIELD = {"gtm": ("gtm_ids", "like"), "ga": ("google_analytics_ids", "like"),
                 "fbpixel": ("facebook_pixel_ids", "like"), "favicon": ("favicon_hash", "eq"),
                 "body": ("body_hash", "eq")}
REQUESTS_FIELD = {"req_host": "host", "file": "content_hash"}

# How a node's value is matched: "eq" (equals) or "like" (contains).
_MATCH_ALIASES = {"eq": "eq", "equal": "eq", "equals": "eq", "exact": "eq",
                  "like": "like", "contain": "like", "contains": "like"}


def parse_match(ntype: str, match: Any) -> str:
    m = _MATCH_ALIASES.get(str(match or "eq").strip().lower())
    if m is None:
        raise ValueError(f"unknown match {match!r}; use 'equals' or 'contains'")
    if m == "like" and "contains" not in NODE_TYPES.get(ntype, {}):
        can = ", ".join(t for t, d in NODE_TYPES.items() if "contains" in d)
        raise ValueError(f"{ntype} can only be matched exactly; 'contains' works for: {can}")
    return m

MAX_FILES_PER_PAGE = 8
MAX_REQ_HOSTS_PER_PAGE = 10
MAX_NODES = 5000  # safety valve for a browser graph

# Who triggered the current change ("ui" or "claude"); shown in the activity log.
ACTOR: contextvars.ContextVar[str] = contextvars.ContextVar("actor", default="ui")


def normalize(ntype: str, value: Any) -> str:
    v = str(value or "").strip()
    if ntype in ("host", "domain", "req_host", "tld", "favicon", "body", "file"):
        v = v.lower().rstrip(".")
        if ntype == "tld":
            v = v.lstrip(".")
    elif ntype == "url" and len(v) == 64 and all(c in "0123456789abcdefABCDEF" for c in v):
        v = v.lower()
    elif ntype == "asn":
        v = v.upper().replace(" ", "")
        if v.isdigit():
            v = "AS" + v
    elif ntype in ("country", "gtm"):
        v = v.upper()
    return v


def short(s: str, n: int = 40) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def url_label(url: str) -> str:
    try:
        p = urlsplit(url)
        return short((p.netloc + p.path).rstrip("/") or url, 48)
    except ValueError:
        return short(url, 48)


def split_ids(raw: Any, min_len: int = 4) -> list[str]:
    if not raw:
        return []
    out = []
    for part in str(raw).replace(";", ",").split(","):
        part = part.strip()
        if len(part) >= min_len and part.lower() not in ("null", "none"):
            out.append(part)
    return list(dict.fromkeys(out))


@dataclass
class Node:
    id: str
    type: str
    value: str
    label: str
    props: dict[str, Any] = field(default_factory=dict)
    pages_loaded: int = 0     # how many "last N" pages were fetched for this node
    exhausted: bool = False   # last expansion returned nothing new
    x: float | None = None
    y: float | None = None
    match: str = "eq"         # "like": a "contains" search node rather than an entity

    @property
    def kind(self) -> str:
        """Human name of the node's type, e.g. "Host" or "Host contains"."""
        label = NODE_TYPES[self.type]["label"]
        return f"{label} contains" if self.match == "like" else label

    def to_json(self) -> dict[str, Any]:
        t = NODE_TYPES.get(self.type, {})
        return {"id": self.id, "type": self.type, "match": self.match, "value": self.value, "label": self.label,
                "props": self.props, "pages_loaded": self.pages_loaded, "exhausted": self.exhausted,
                "color": t.get("color"), "shape": "star" if self.match == "like" else t.get("shape"),
                "x": self.x, "y": self.y}


class Graph:
    def __init__(self, client: PhishStatsClient) -> None:
        self.client = client
        self.nodes: dict[str, Node] = {}
        self.edges: dict[str, dict[str, str]] = {}
        self._subscribers: set[asyncio.Queue] = set()
        self._batch_nodes: dict[str, Node] = {}
        self._batch_edges: dict[str, dict[str, str]] = {}

    # --- live updates ---------------------------------------------------
    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def publish(self, event: dict[str, Any]) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:  # slow client: drop it, it will reload the full graph
                self._subscribers.discard(q)

    def flush(self) -> dict[str, int]:
        n, e = list(self._batch_nodes.values()), list(self._batch_edges.values())
        self._batch_nodes, self._batch_edges = {}, {}
        if n or e:
            self.publish({"op": "add", "nodes": [x.to_json() for x in n], "edges": e, "actor": ACTOR.get()})
        return {"nodes": len(n), "edges": len(e)}

    def status(self, message: str, level: str = "info") -> None:
        self.publish({"op": "status", "message": message, "level": level, "actor": ACTOR.get(), "ts": time.time()})

    # --- primitives -----------------------------------------------------
    def node_id(self, ntype: str, value: Any, match: str = "eq") -> str:
        # "host:x" is the host x; "host~:x" is the search "host contains x".
        return f"{ntype}{'~' if match == 'like' else ''}:{normalize(ntype, value)}"

    def add_node(self, ntype: str, value: Any, label: str | None = None,
                 props: dict[str, Any] | None = None, x: float | None = None, y: float | None = None,
                 match: str = "eq") -> Node | None:
        if ntype == "url_contains":  # pre-3.2 type, kept for MCP calls and old exports
            ntype, match = "url", "like"
        if ntype not in NODE_TYPES:
            raise ValueError(f"unknown node type {ntype!r}; valid: {', '.join(NODE_TYPES)}")
        match = parse_match(ntype, match)
        v = normalize(ntype, value)
        if not v or v.lower() in ("none", "null"):
            return None
        nid = self.node_id(ntype, v, match)
        node = self.nodes.get(nid)
        if node is None:
            if len(self.nodes) >= MAX_NODES:
                raise ValueError(f"graph limit of {MAX_NODES} nodes reached; remove nodes or clear the graph")
            node = Node(nid, ntype, v, label or (f"*{short(v, 38)}*" if match == "like" else short(v)),
                        dict(props or {}), x=x, y=y, match=match)
            self.nodes[nid] = node
            self._batch_nodes[nid] = node
        elif props:
            changed = {k: val for k, val in props.items() if val not in (None, "") and node.props.get(k) != val}
            if changed:
                node.props.update(changed)
                self._batch_nodes[nid] = node
        return node

    def add_edge(self, a: Node | None, b: Node | None, kind: str) -> None:
        if not a or not b or a.id == b.id:
            return
        x, y = sorted((a.id, b.id))
        key = f"{x}|{y}"
        if key not in self.edges:
            edge = {"id": key, "from": a.id, "to": b.id, "kind": kind}
            self.edges[key] = edge
            self._batch_edges[key] = edge

    def neighbors(self, nid: str) -> list[str]:
        out = []
        for e in self.edges.values():
            if e["from"] == nid:
                out.append(e["to"])
            elif e["to"] == nid:
                out.append(e["from"])
        return out

    def remove(self, nid: str) -> bool:
        if nid not in self.nodes:
            return False
        del self.nodes[nid]
        gone = [k for k, e in self.edges.items() if nid in (e["from"], e["to"])]
        for k in gone:
            del self.edges[k]
        self.publish({"op": "remove", "nodes": [nid], "edges": gone})
        return True

    def clear(self) -> None:
        self.nodes.clear()
        self.edges.clear()
        self.publish({"op": "clear"})

    def snapshot(self) -> dict[str, Any]:
        return {"nodes": [n.to_json() for n in self.nodes.values()], "edges": list(self.edges.values())}

    def load(self, data: dict[str, Any]) -> dict[str, int]:
        """Import a snapshot produced by snapshot() (e.g. an exported JSON file)."""
        ids: dict[str, str] = {}  # id in the file -> id here (pre-3.2 "url_contains:x" becomes "url~:x")
        for n in data.get("nodes", [])[:MAX_NODES]:
            if (n.get("type") in NODE_TYPES or n.get("type") == "url_contains") and n.get("value"):
                try:
                    node = self.add_node(n["type"], n["value"], n.get("label"), n.get("props") or {},
                                         n.get("x"), n.get("y"), n.get("match") or "eq")
                except ValueError:
                    continue
                if node:
                    node.pages_loaded = max(node.pages_loaded, int(n.get("pages_loaded") or 0))
                    if n.get("id"):
                        ids[str(n["id"])] = node.id
        for e in data.get("edges", []):
            a, b = str(e.get("from")), str(e.get("to"))
            self.add_edge(self.nodes.get(ids.get(a, a)), self.nodes.get(ids.get(b, b)), str(e.get("kind", "link")))
        return self.flush()

    # --- API rows -> nodes ---------------------------------------------
    def add_record(self, r: dict[str, Any]) -> Node | None:
        """Add one /api/phishing row (from this app or from the PhishStats MCP)."""
        url, h = r.get("url"), r.get("hash")
        if not url and not h:
            return None
        props = {k: r.get(k) for k in (
            "url", "hash", "id", "date", "score", "title", "ip", "asn", "isp", "countryname",
            "http_code", "http_server", "technology", "tags", "ssl_issuer", "redirect_url",
            "domain_registered_n_days_ago") if r.get(k) not in (None, "")}
        u = self.add_node("url", h or url, url_label(url or h), props)
        if u is None:
            return None
        if url and u.label != url_label(url):  # node was first added by hash
            u.label = url_label(url)
            self._batch_nodes[u.id] = u
        host = r.get("host")
        if not host and url:
            host = urlsplit(url).hostname
        ip = r.get("ip")
        hn = self.add_node("host", host, props={"n_times_seen": r.get("n_times_seen_host")}) if host and host != ip else None
        self.add_edge(u, hn, "host")
        if r.get("domain") and r.get("tld"):
            d = f"{r['domain']}.{r['tld']}"
            if hn is None or normalize("domain", d) != hn.value:
                dn = self.add_node("domain", d, props={"tld": r.get("tld"), "n_times_seen": r.get("n_times_seen_domain"),
                                                       "registered_n_days_ago": r.get("domain_registered_n_days_ago")})
                self.add_edge(hn or u, dn, "domain")
        ipn = self.add_node("ip", ip, props={"n_times_seen": r.get("n_times_seen_ip"), "bgp": r.get("bgp"),
                                             "ports": r.get("ports")}) if ip else None
        self.add_edge(u, ipn, "ip")
        if r.get("asn"):
            an = self.add_node("asn", r["asn"], label=f"{normalize('asn', r['asn'])} {short(r.get('isp') or '', 24)}".strip(),
                               props={"isp": r.get("isp")})
            self.add_edge(ipn or u, an, "asn")
        if r.get("countrycode"):
            cn = self.add_node("country", r["countrycode"], label=r.get("countryname") or r["countrycode"],
                               props={"name": r.get("countryname")})
            self.add_edge(ipn or u, cn, "country")
        if r.get("title"):
            self.add_edge(u, self.add_node("title", r["title"]), "title")
        return u

    def add_details(self, u: Node, d: dict[str, Any]) -> int:
        before = len(self._batch_nodes) + len(self._batch_edges)
        for gid in split_ids(d.get("gtm_ids")):
            self.add_edge(u, self.add_node("gtm", gid), "tracker")
        for gid in split_ids(d.get("google_analytics_ids"), min_len=6):
            self.add_edge(u, self.add_node("ga", gid), "tracker")
        for pid in split_ids(d.get("facebook_pixel_ids"), min_len=6):
            self.add_edge(u, self.add_node("fbpixel", pid), "tracker")
        if d.get("favicon_hash"):
            self.add_edge(u, self.add_node("favicon", d["favicon_hash"], label="favicon " + d["favicon_hash"][:10]), "favicon")
        if d.get("body_hash") and d.get("body_hash") != d.get("favicon_hash"):
            self.add_edge(u, self.add_node("body", d["body_hash"], label="body " + d["body_hash"][:10]), "body")
        extra = {k: d.get(k) for k in ("rdns", "form_action_urls", "redirect_chain") if d.get(k)}
        if extra:
            self.add_node("url", u.value, props=extra)
        return len(self._batch_nodes) + len(self._batch_edges) - before

    def add_requests(self, u: Node, rows: list[dict[str, Any]]) -> int:
        before = len(self._batch_nodes) + len(self._batch_edges)
        page_host = normalize("host", u.props.get("url") and urlsplit(u.props["url"]).hostname or "")
        hosts, files = 0, 0
        for row in rows:
            host = normalize("req_host", row.get("host"))
            if not host:
                continue
            if host != page_host:
                if hosts < MAX_REQ_HOSTS_PER_PAGE and self.node_id("req_host", host) not in self.neighbors(u.id):
                    self.add_edge(u, self.add_node("req_host", host, props={"ip": row.get("ip"), "asn": row.get("asn")}), "loads")
                    hosts += 1
                continue
            # First-party files only: third-party files (jQuery from a CDN...) would be useless hubs.
            ch, path = row.get("content_hash"), row.get("request_url") or ""
            if (ch and files < MAX_FILES_PER_PAGE and "/cdn-cgi/" not in path
                    and int(row.get("content_length") or 0) >= 256):
                name = urlsplit(path).path.rsplit("/", 1)[-1] or path
                self.add_edge(u, self.add_node("file", ch, label=short(name, 28),
                                               props={"example_url": path, "content_type": row.get("content_type"),
                                                      "content_length": row.get("content_length")}), "file")
                files += 1
        return len(self._batch_nodes) + len(self._batch_edges) - before

    # --- expansion --------------------------------------------------------
    async def expand(self, nid: str, size: int = 10) -> dict[str, Any]:
        """Fetch the next `size` results for a node and merge them into the graph."""
        node = self.nodes.get(nid)
        if node is None:
            raise ValueError(f"no node {nid!r} in the graph")
        size = max(1, min(int(size), 100))
        page = node.pages_loaded + 1
        t, v, op = node.type, node.value, node.match
        self.status(f"Expanding {node.kind} {short(v, 60)} (page {page})…")
        records: list[dict[str, Any]] = []
        more: bool | None = None
        try:
            if t == "url" and op == "eq":
                return await self._enrich(node)
            if t == "url":
                records = await self.client.records(cond("url", "like", v), size, page)
            elif t == "domain":
                # The API stores "example.com" as domain=example, tld=com.
                name, _, tld = v.partition(".")
                where = cond("domain", op, name) if name else ""
                if tld:
                    where += ("~and" if where else "") + cond("tld", "eq", tld)
                records = await self.client.records(where, size, page)
            elif t in PHISHING_FIELD:
                records = await self.client.records(cond(PHISHING_FIELD[t], op, v), size, page)
            elif t in DETAILS_FIELD:
                col, op = DETAILS_FIELD[t]
                hashes = await self.client.details_hashes(cond(col, op, v), size, page)
                records = await self.client.records_by_hashes(hashes) if hashes else []
            elif t in REQUESTS_FIELD:
                hashes, more = await self.client.requests_hashes(cond(REQUESTS_FIELD[t], op, v), size, page)
                records = await self.client.records_by_hashes(hashes) if hashes else []
        except ApiError as e:
            self.status(str(e), "error")
            raise
        new = 0
        for r in records:
            existed = self.node_id("url", r.get("hash") or r.get("url")) in self.nodes
            u = self.add_record(r)
            if u and u.id not in self.neighbors(node.id):
                self.add_edge(node, u, "match")
            new += 0 if existed else 1
        node.pages_loaded = page
        node.exhausted = (not more) if more is not None else len(records) < size
        self._batch_nodes[node.id] = node
        changes = self.flush()
        msg = f"{node.kind} {short(v, 40)}: {len(records)} results, {new} new URLs"
        self.status(msg + (" (no more results)" if node.exhausted else ""))
        return {"node": nid, "page": page, "results": len(records), "new_urls": new,
                "more_available": not node.exhausted, "added": changes, "api_calls_total": self.client.calls}

    async def _enrich(self, u: Node) -> dict[str, Any]:
        h = u.props.get("hash") or (u.value if len(u.value) == 64 else None)
        if not h:  # node was typed as a URL: resolve it first
            rows = await self.client.records(cond("url", "eq", u.value), 1)
            if not rows:
                self.status(f"URL not found in PhishStats: {short(u.value, 60)}", "warn")
                u.exhausted = True
                return {"node": u.id, "results": 0, "message": "URL not found"}
            # Re-key the typed node onto the canonical hash id.
            self.remove(u.id)
            u = self.add_record(rows[0])
            h = rows[0]["hash"]
        elif "url" not in u.props:
            rows = await self.client.records(cond("hash", "eq", h), 1)
            if rows:
                self.add_record(rows[0])
        details, reqs = await asyncio.gather(self.client.details(h), self.client.page_requests(h),
                                             return_exceptions=True)
        errors = [str(x) for x in (details, reqs) if isinstance(x, Exception)]
        n = 0
        if isinstance(details, dict):
            n += self.add_details(u, details)
        if isinstance(reqs, list):
            n += self.add_requests(u, reqs)
        u.pages_loaded = 1
        u.exhausted = True
        self._batch_nodes[u.id] = u
        changes = self.flush()
        self.status(f"Enriched {u.label}: {changes['nodes']} nodes, {changes['edges']} links"
                    + (f" ({'; '.join(errors)})" if errors else ""), "warn" if errors else "info")
        return {"node": u.id, "details_found": isinstance(details, dict),
                "requests_found": len(reqs) if isinstance(reqs, list) else 0,
                "added": changes, "errors": errors, "api_calls_total": self.client.calls}

    # --- summaries for Claude -------------------------------------------
    def summary(self, top: int = 10) -> dict[str, Any]:
        degree: dict[str, int] = {nid: 0 for nid in self.nodes}
        for e in self.edges.values():
            degree[e["from"]] = degree.get(e["from"], 0) + 1
            degree[e["to"]] = degree.get(e["to"], 0) + 1
        by_type: dict[str, int] = {}
        for n in self.nodes.values():
            k = n.type + ("~contains" if n.match == "like" else "")
            by_type[k] = by_type.get(k, 0) + 1
        # Pivots: non-URL nodes shared by more than one phishing URL are the interesting links.
        url_deg: dict[str, int] = {}
        for e in self.edges.values():
            a, b = e["from"], e["to"]
            if a.startswith("url:") and not b.startswith("url:"):
                url_deg[b] = url_deg.get(b, 0) + 1
            elif b.startswith("url:") and not a.startswith("url:"):
                url_deg[a] = url_deg.get(a, 0) + 1
        pivots = sorted((k for k, v in url_deg.items() if v > 1), key=lambda k: -url_deg[k])[:top]
        unexpanded_urls = [n.id for n in self.nodes.values() if n.type == "url" and n.match == "eq" and n.pages_loaded == 0]
        return {
            "nodes": len(self.nodes), "edges": len(self.edges), "by_type": by_type,
            "shared_pivots": [{"id": k, "label": self.nodes[k].label, "urls": url_deg[k],
                               "pages_loaded": self.nodes[k].pages_loaded} for k in pivots],
            "most_connected": [{"id": k, "label": self.nodes[k].label, "degree": d}
                               for k, d in sorted(degree.items(), key=lambda kv: -kv[1])[:top]],
            "urls_not_enriched": len(unexpanded_urls),
            "api_calls_total": self.client.calls,
        }

    def describe(self, nid: str) -> dict[str, Any]:
        node = self.nodes.get(nid)
        if node is None:
            raise ValueError(f"no node {nid!r} in the graph")
        nb = [self.nodes[i] for i in self.neighbors(nid) if i in self.nodes]
        t = NODE_TYPES[node.type]
        return {**node.to_json(), "type_label": node.kind,
                "expand_does": t["expand_contains"] if node.match == "like" else t["expand"],
                "neighbors": [{"id": n.id, "type": n.type, "label": n.label} for n in nb[:200]],
                "neighbor_count": len(nb)}
