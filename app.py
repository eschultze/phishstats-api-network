#!/usr/bin/env python3
"""PhishStats API Network: a live phishing-infrastructure graph.

One local process serves:
  * the graph UI           http://127.0.0.1:5000/
  * a JSON + SSE API       /api/...   (used by the UI)
  * an MCP endpoint        /mcp       (so Claude or any MCP client can build the graph)

Every change, whether it came from the browser or from Claude, is pushed to
all open browser tabs over Server-Sent Events, so the graph grows live.

Run:  python app.py [--host 127.0.0.1] [--port 5000]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse

from graph import ACTOR, NODE_TYPES, Graph
from phishstats_api import ApiError, PhishStatsClient

VERSION = "3.2.0"
STATIC = Path(__file__).parent / "static"


def load_dotenv(path: Path) -> None:
    """Minimal .env loader (KEY=VALUE lines); real environment variables win."""
    if not path.is_file():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.removeprefix("export ").split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip("'\""))


ENV_FILE = Path(__file__).parent / ".env"
KEY_VAR = "PHISHSTATS_API_KEY"


def save_key_to_env(key: str, path: Path = ENV_FILE) -> None:
    """Write PHISHSTATS_API_KEY=<key> into .env (gitignored), keeping its other lines."""
    lines = path.read_text().splitlines() if path.is_file() else [
        "# PhishStats API key, saved from the graph UI. This file is gitignored; never commit it."]
    entry = f"{KEY_VAR}={key}"
    for i, line in enumerate(lines):
        name = line.strip().removeprefix("export ").split("=", 1)[0].strip()
        if name in (KEY_VAR, "PHISHSTATS_API") and "=" in line and not line.lstrip().startswith("#"):
            lines[i] = entry
            break
    else:
        lines.append(entry)
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)


load_dotenv(ENV_FILE)
client = PhishStatsClient()
graph = Graph(client)

INSTRUCTIONS = """\
This server draws a live phishing-infrastructure graph in the user's browser
(http://127.0.0.1:5000). Every tool call updates the open page immediately.

Typical workflow:
1. Seed the graph: graph_add(type, value) with e.g. type="url", value="paypal", match="contains",
   or pass records you already got from the PhishStats MCP (search_phishing, get_latest, ...)
   to graph_add_records.
2. Call graph_summary to see shared pivots (IPs, hosts, trackers, files used by more than one URL).
3. Pivot: graph_expand(node_id) pulls the next 10 results for a node. Expanding a URL node
   loads its page details (GTM/GA/Facebook ids, favicon and body hash) and the hosts and files
   the page loads, which is how separate campaigns get linked.
4. graph_focus(node_id) to point the user at something you found.
Each expansion costs 1-3 PhishStats API calls against the user's daily quota; prefer
expanding shared pivots over expanding everything.
"""

mcp = MCPServer("phishstats-graph", version=VERSION, instructions=INSTRUCTIONS)


def _api_error(e: Exception) -> dict[str, Any]:
    return {"error": str(e)}


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------
@mcp.tool()
async def graph_add(type: str, value: str, match: str = "equals", expand: bool = True,
                    size: int = 10) -> dict[str, Any]:
    """Add a node to the live graph and (by default) pull its latest `size` results.

    type is one of: url, title, host, domain, ip, asn, country, tld,
    gtm, ga, fbpixel, favicon, body, req_host, file.
    match is "equals" (default) or "contains". "contains" works for url, title, host,
    domain, tld and req_host, and adds a search node rather than an entity.
    Examples: ("url", "paypal", "contains"), ("title", "suspended", "contains"),
    ("ip", "104.21.63.133"), ("asn", "AS13335"), ("gtm", "GTM-ABC1234"),
    ("domain", "example.com"), ("country", "BR").
    """
    try:
        node = graph.add_node(type, value, match=match)
        if node is None:
            return {"error": "empty value"}
        graph.flush()
        if not expand:
            return {"node": node.id}
        return await graph.expand(node.id, size)
    except (ValueError, ApiError) as e:
        return _api_error(e)


@mcp.tool()
async def graph_expand(node_id: str, size: int = 10) -> dict[str, Any]:
    """Pull the next `size` (default 10, max 100) results for an existing node.

    Calling it again on the same node fetches the following page. For URL nodes it
    loads phishing_details (trackers, favicon/body hash) and phishing_requests
    (contacted hosts, first-party files). Node ids look like "ip:1.2.3.4" or "url:<sha256>".
    """
    try:
        return await graph.expand(node_id, size)
    except (ValueError, ApiError) as e:
        return _api_error(e)


@mcp.tool()
async def graph_add_records(records: list[dict[str, Any]], link_to: str | None = None) -> dict[str, Any]:
    """Draw PhishStats records you already have (e.g. the output of the PhishStats MCP tools
    search_phishing, search_by_ip, get_latest, get_record_by_id) without spending API calls.

    Each record needs at least `url` or `hash`; ip, host, domain, tld, asn, isp,
    countrycode, countryname and title become linked nodes. Optional `link_to` is a node id
    the records should be connected to (e.g. the node that explains why you searched them).
    """
    anchor = graph.nodes.get(link_to) if link_to else None
    added = []
    for r in records[:500]:
        if isinstance(r, dict):
            u = graph.add_record(r)
            if u:
                added.append(u.id)
                if anchor and u.id not in graph.neighbors(anchor.id):
                    graph.add_edge(anchor, u, "match")
    changes = graph.flush()
    graph.status(f"added {len(added)} records")
    return {"urls": len(added), "added": changes, "url_node_ids": added[:50]}


@mcp.tool()
async def graph_latest(size: int = 10) -> dict[str, Any]:
    """Add the newest `size` phishing URLs from PhishStats to the graph."""
    try:
        rows = await client.latest(size)
    except ApiError as e:
        return _api_error(e)
    for r in rows:
        graph.add_record(r)
    return {"urls": len(rows), "added": graph.flush()}


@mcp.tool()
async def graph_summary(top: int = 10) -> dict[str, Any]:
    """Counts per node type, the pivots shared by several phishing URLs, the most connected
    nodes, and how many URL nodes have not been enriched yet."""
    return graph.summary(top)


@mcp.tool()
async def graph_node(node_id: str) -> dict[str, Any]:
    """All stored properties of a node plus its neighbors."""
    try:
        return graph.describe(node_id)
    except ValueError as e:
        return _api_error(e)


@mcp.tool()
async def graph_find(text: str, limit: int = 20) -> list[dict[str, Any]]:
    """Find node ids whose value or label contains `text` (case-insensitive)."""
    t = text.lower()
    hits = [n for n in graph.nodes.values() if t in n.value.lower() or t in n.label.lower()]
    return [{"id": n.id, "type": n.type, "kind": n.kind, "label": n.label} for n in hits[:limit]]


@mcp.tool()
async def graph_focus(node_id: str, note: str | None = None) -> dict[str, Any]:
    """Select and zoom to a node in the user's browser, with an optional short note."""
    if node_id not in graph.nodes:
        return {"error": f"no node {node_id!r}"}
    graph.publish({"op": "focus", "id": node_id, "note": note})
    return {"focused": node_id}


@mcp.tool()
async def graph_remove(node_id: str) -> dict[str, Any]:
    """Remove a node (and its edges) from the graph."""
    return {"removed": graph.remove(node_id)}


@mcp.tool()
async def graph_clear() -> dict[str, Any]:
    """Remove everything from the graph. Ask the user before calling this."""
    graph.clear()
    return {"cleared": True}


# ---------------------------------------------------------------------------
# Browser routes
# ---------------------------------------------------------------------------
async def _json(request: Request) -> dict[str, Any]:
    if not request.headers.get("content-type", "").startswith("application/json"):
        raise ValueError("expected application/json")
    body = await request.json()
    if not isinstance(body, dict):
        raise ValueError("expected a JSON object")
    return body


def _err(e: Exception, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": str(e)}, status_code=502 if isinstance(e, ApiError) else status)


# Revalidate on every load (a cheap 304 when unchanged), so edits show up without a hard reload.
NO_CACHE = {"Cache-Control": "no-cache"}


@mcp.custom_route("/", methods=["GET"])
async def index(request: Request) -> Response:
    # The ?v= suffix gives every release new asset URLs, so browsers holding an
    # older app.js / style.css in cache cannot keep using them after an update.
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    for asset in ("/static/app.js", "/static/style.css"):
        html = html.replace(f'"{asset}"', f'"{asset}?v={VERSION}"')
    return HTMLResponse(html, headers=NO_CACHE)


@mcp.custom_route("/static/{name}", methods=["GET"])
async def static(request: Request) -> Response:
    name = request.path_params["name"]
    path = (STATIC / name).resolve()
    if path.parent != STATIC.resolve() or not path.is_file():
        return Response(status_code=404)
    return FileResponse(path, headers=NO_CACHE)


@mcp.custom_route("/api/meta", methods=["GET"])
async def meta(request: Request) -> Response:
    return JSONResponse({"version": VERSION, "types": NODE_TYPES, "authenticated": client.authenticated,
                         "api_calls": client.calls})


@mcp.custom_route("/api/key", methods=["POST"])
async def post_key(request: Request) -> Response:
    """Set the API key from the UI. The key is never sent back to the browser.
    The API answers an unknown key like an anonymous request, so it cannot be verified here."""
    try:
        b = await _json(request)
        key = str(b.get("key") or "").strip()
        if not key or len(key) > 256 or not key.isprintable() or any(c.isspace() for c in key):
            raise ValueError("That does not look like an API key (no spaces, up to 256 characters).")
        client.set_key(key)
        os.environ[KEY_VAR] = key
        saved = False
        if b.get("remember"):
            try:
                save_key_to_env(key)
                saved = True
            except OSError as e:
                graph.status(f"API key set for this session, but .env could not be written: {e.strerror}", "warn")
        graph.status("API key set" + (" and saved to .env" if saved else " for this session"))
        return JSONResponse({"authenticated": True, "saved": saved})
    except ValueError as e:
        return _err(e)


@mcp.custom_route("/api/graph", methods=["GET"])
async def get_graph(request: Request) -> Response:
    return JSONResponse(graph.snapshot())


# Set on Ctrl+C so the never-ending event streams finish and the server can stop.
SHUTDOWN = asyncio.Event()


class Server(uvicorn.Server):
    def handle_exit(self, sig, frame) -> None:
        super().handle_exit(sig, frame)
        try:  # signal handlers run on the event loop's thread, between callbacks
            asyncio.get_running_loop().call_soon_threadsafe(SHUTDOWN.set)
        except RuntimeError:
            pass


@mcp.custom_route("/api/events", methods=["GET"])
async def events(request: Request) -> Response:
    q = graph.subscribe()

    async def stream():
        stop = asyncio.ensure_future(SHUTDOWN.wait())
        try:
            yield "retry: 2000\n\n"
            while not SHUTDOWN.is_set():
                get = asyncio.ensure_future(q.get())
                done, _ = await asyncio.wait({get, stop}, timeout=15, return_when=asyncio.FIRST_COMPLETED)
                if get in done:
                    yield f"data: {json.dumps(get.result(), default=str)}\n\n"
                else:
                    get.cancel()
                    if stop not in done:
                        yield ": keepalive\n\n"
        finally:
            stop.cancel()
            graph.unsubscribe(q)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@mcp.custom_route("/api/nodes", methods=["POST"])
async def post_node(request: Request) -> Response:
    try:
        b = await _json(request)
        node = graph.add_node(str(b.get("type")), b.get("value"), x=b.get("x"), y=b.get("y"),
                              match=b.get("match") or "eq")
        if node is None:
            raise ValueError("empty value")
        graph.flush()
        if b.get("expand", True):
            return JSONResponse(await graph.expand(node.id, int(b.get("size", 10))))
        return JSONResponse({"node": node.id})
    except (ValueError, ApiError) as e:
        return _err(e)


@mcp.custom_route("/api/expand", methods=["POST"])
async def post_expand(request: Request) -> Response:
    try:
        b = await _json(request)
        return JSONResponse(await graph.expand(str(b.get("id")), int(b.get("size", 10))))
    except (ValueError, ApiError) as e:
        return _err(e)


@mcp.custom_route("/api/latest", methods=["POST"])
async def post_latest(request: Request) -> Response:
    try:
        b = await _json(request)
        rows = await client.latest(int(b.get("size", 10)))
        for r in rows:
            graph.add_record(r)
        return JSONResponse({"urls": len(rows), "added": graph.flush()})
    except (ValueError, ApiError) as e:
        return _err(e)


@mcp.custom_route("/api/remove", methods=["POST"])
async def post_remove(request: Request) -> Response:
    try:
        b = await _json(request)
        return JSONResponse({"removed": graph.remove(str(b.get("id")))})
    except ValueError as e:
        return _err(e)


@mcp.custom_route("/api/clear", methods=["POST"])
async def post_clear(request: Request) -> Response:
    graph.clear()
    return JSONResponse({"cleared": True})


@mcp.custom_route("/api/import", methods=["POST"])
async def post_import(request: Request) -> Response:
    try:
        return JSONResponse({"added": graph.load(await _json(request))})
    except (ValueError, TypeError) as e:
        return _err(e)


# ---------------------------------------------------------------------------
# Local-only guard: the app holds the user's API key, so refuse requests from
# other websites (Origin check, also blocks CSRF) and DNS-rebinding hosts.
# ---------------------------------------------------------------------------
class LocalOnly:
    def __init__(self, app, allowed_hosts: set[str]):
        self.app, self.allowed_hosts = app, allowed_hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            host = headers.get("host", "")
            origin = headers.get("origin")
            if host not in self.allowed_hosts or (origin and origin.split("://", 1)[-1] not in self.allowed_hosts):
                await Response("Forbidden: this app only accepts local requests", status_code=403)(scope, receive, send)
                return
            if scope["path"].startswith("/mcp"):
                ACTOR.set("claude")  # tasks spawned for this MCP session inherit it
        await self.app(scope, receive, send)


def build_app(host: str, port: int):
    names = {host, "127.0.0.1", "localhost"} if host in ("127.0.0.1", "localhost") else {host}
    names |= set(filter(None, os.environ.get("ALLOWED_HOSTS", "").split(",")))
    allowed = {f"{n}:{port}" for n in names} | (set(names) if port == 80 else set())
    security = TransportSecuritySettings(
        allowed_hosts=sorted(allowed),
        allowed_origins=sorted(f"http://{h}" for h in allowed),
    )
    app = mcp.streamable_http_app(transport_security=security, host=host)
    return LocalOnly(app, allowed)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"),
                    help="interface to bind (default 127.0.0.1; do not expose this app to a network)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5000")))
    args = ap.parse_args()
    print(f"PhishStats API Network v{VERSION}")
    print(f"  Graph UI : http://{args.host}:{args.port}/")
    print(f"  MCP      : http://{args.host}:{args.port}/mcp")
    print(f"  API key  : {'set' if client.authenticated else 'not set (anonymous quota: 50 calls/day)'}")
    # Browser tabs and MCP clients hold long-lived streams open. Ours end on SHUTDOWN; the
    # timeout cancels anything else, so Ctrl+C never waits on an open tab.
    config = uvicorn.Config(build_app(args.host, args.port), host=args.host, port=args.port,
                            log_level="warning", timeout_graceful_shutdown=3)
    try:
        Server(config).run()
    except KeyboardInterrupt:
        pass
    print("Stopped.")


if __name__ == "__main__":
    main()
