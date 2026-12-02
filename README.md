# PhishStats API Network

Build a live graph of phishing infrastructure from the [PhishStats](https://phishstats.info) API,
by hand in the browser or by asking Claude (or any MCP client) to do it for you.

Nodes are phishing URLs and everything they share: hosts, domains, IPs, ASNs, countries, page
titles, Google Tag Manager / Analytics / Facebook Pixel ids, favicon and body hashes, the
third-party hosts a page loads, and first-party files (by content hash). Because every value is
one node, two campaigns that reuse an IP, a tracker id or a kit file end up connected.

## Quick start

```bash
git clone https://github.com/eschultze/phishstats-api-network
cd phishstats-api-network
python3 -m venv .venv && source .venv/bin/activate   # Python 3.10+
pip install -r requirements.txt
cp .env.example .env        # optional: add your PhishStats API key
python app.py               # http://127.0.0.1:5000
```

Without a key the API allows 50 calls a day per IP. A free account key raises that to 150
([create one here](https://phishstats.info/settings/api-keys)); Premium and Enterprise keys get more.
If no key is found at startup, the page asks you to paste one (optionally saving it to `.env`)
or to continue without; the key badge in the sidebar header lets you add or replace it later.
The key stays on the server side of this app and is never sent to the browser.
(An unknown key is answered like an anonymous request, so the app cannot verify a key for you.)

## Using the graph

- **Drag a node type** from the sidebar onto the canvas (or click it), type the value and press
  Enter. The node is added and its **latest 10 results** are pulled in.
- For URL, page title, host, domain, TLD and contacted host, the prompt lets you pick
  **Equals** or **Contains**. *Contains* adds a search node (a star, labelled `*text*`) that links
  to the matching URLs. The prompt remembers your last choice for each type.
- **Click a node** to see its properties and neighbors. **Double-click** (or *Next 10*) pulls the
  next 10 results for that node, so the graph gets richer one pivot at a time.
- **Phishing URL nodes** expand differently: they load the page's `phishing_details`
  (GTM / GA / Facebook Pixel ids, favicon hash, body hash) and `phishing_requests`
  (third-party hosts the page loads, first-party files). Those new nodes can be expanded in turn
  to find other pages with the same tracker, favicon or file.
- *Latest 10* adds the newest phishing URLs. *Export* / *Import* save and restore a graph as JSON.

| Node type | Match | Example value | Expanding it pulls |
|---|---|---|---|
| Phishing URL | equals | full URL or SHA-256 hash | page details + contacted hosts and files |
| | contains | `paypal` | latest URLs containing the keyword |
| Page title | equals / contains | `Account Suspended` / `suspended` | latest URLs with that title |
| Host | equals / contains | `login.example.com` / `secure-login` | latest URLs on matching hosts |
| Domain | equals / contains | `example.com` / `paypal` | latest URLs on matching registered domains |
| TLD | equals / contains | `top` / `co` | latest URLs under matching TLDs |
| IP address / ASN / Country | equals | `104.21.63.133` / `AS13335` / `BR` | latest URLs there |
| GTM ID / GA ID / FB Pixel ID | equals | `GTM-ABC1234` | latest pages using that tracker |
| Favicon hash / Body hash | equals | SHA-256 | latest pages with the same favicon or identical HTML |
| Contacted host | equals / contains | `cdn.example.net` / `googleapis` | latest pages that load resources from matching hosts |
| File hash | equals | SHA-256 | latest pages that load that exact file |

*Contains* on a domain with a dot (`paypal.com`) means "name contains `paypal`, TLD is `com`".

Each expansion costs 1 to 3 API calls; the sidebar shows how many this session has used.

## Let Claude build the graph (MCP)

`app.py` also serves an MCP endpoint at `http://127.0.0.1:5000/mcp`. Whatever Claude does through
it appears in the open browser tab immediately, marked *Claude* in the activity log.

Register it once (the repo's `.mcp.json` already does this for Claude Code sessions started here):

```bash
claude mcp add --transport http phishstats-graph http://127.0.0.1:5000/mcp
```

It works on its own, and pairs well with the hosted **PhishStats MCP** server, which gives Claude
search, counts and top-N statistics:

```bash
claude mcp add --transport http phishstats https://mcp.phishstats.info/mcp \
  --header "Authorization: Bearer $PHISHSTATS_API_KEY"
```

Then ask, for example:

- "Find this week's top hosting ASNs with the PhishStats MCP, add the latest Viaverde phishing to the
  graph and tell me which IPs and trackers they share."
- "Start from GTM-ABC1234, expand the shared pivots two levels deep and focus the node that links
  the most campaigns."
- "Map the latest 20 phishing URLs and enrich the ones that share an IP."

| Tool | What it does |
|---|---|
| `graph_add(type, value, match="equals", expand=True, size=10)` | add a node (or a `contains` search) and pull its latest results |
| `graph_expand(node_id, size=10)` | next page of results for a node (URL nodes: details + requests) |
| `graph_add_records(records, link_to=None)` | draw records Claude already got from the PhishStats MCP, at no API cost |
| `graph_latest(size)` | add the newest phishing URLs |
| `graph_summary()` | counts, pivots shared by several URLs, most connected nodes |
| `graph_node(node_id)` / `graph_find(text)` | inspect a node / look up node ids |
| `graph_focus(node_id, note)` | select and zoom to a node in your browser, with a note |
| `graph_remove(node_id)` / `graph_clear()` | edit the graph |

## Security notes

- The app binds to `127.0.0.1` and rejects requests whose `Host` or `Origin` is not local, so
  other websites cannot drive it or spend your API quota (CSRF / DNS rebinding). Do not expose it
  on a network; it has no authentication.
- Everything in the graph comes from phishing pages and is attacker-controlled. The UI renders it
  as text only, and the links it offers point to phishstats.info, never to the phishing URL.
  Do not open phishing URLs outside an isolated environment.
- On macOS, port 5000 may be taken by AirPlay Receiver. Run `python app.py --port 5050` and use
  `http://127.0.0.1:5050/mcp` in the MCP config.
- The graph lives in memory; restarting the app empties it. Use *Export* to keep one.

## Legacy CLI

`phishapinetwork.py` (pyvis, one static HTML file per search) still works:
`python phishapinetwork.py title like ~facebook~`. It reads `PHISHSTATS_API_KEY` from the environment.

## Changelog

v0.1 - Initial release.

v0.2 - Fetch data from Shodan integration.

v0.3 - Fetch technologies used by the phishing.

v0.4 - Enhanced error handling, added dynamic timeout management, support for optional input parameters and color scheme by Dracula theme.

v3.0 - Live web graph with drag-and-drop nodes and click-to-expand, phishing_details and
phishing_requests pivots (trackers, favicon/body hashes, contacted hosts, files), MCP endpoint so
Claude can build the graph, API key support for api.phishstats.info.

v3.1 - UI restyled to the phishstats.info visual identity (colors, Geist type, logo); the UI
prompts for an API key when none is configured.

v3.2 - URL, page title, host, domain, TLD and contacted host can be searched by *equals* or
*contains*, chosen when the node is added; the separate "URL contains" type is gone (old exports
still import).
