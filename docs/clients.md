# Adding mcpwho to an MCP client

mcpwho is added like any remote MCP server over Streamable HTTP. With `login` configured, the client finds the authorization server from the `401` it gets on the first request, registers itself, opens the browser on mcpwho's consent page and then on Google, and keeps the tokens. Nothing about mcpwho is typed into the client except the address.

The address is `public_url` plus a prefix:

- `https://mcp.example.com/mcp`: every MCP server at once, when `aggregate` is configured. Tools are named `<server>__<tool>`.
- `https://mcp.example.com/mcp/grafana`: one server alone.

The examples below use the address of the [one-command trial](../README.md#try-it-in-one-command), `http://localhost:18080/mcp`.

## Claude Code

```sh
claude mcp add --transport http mcpwho http://localhost:18080/mcp
```

Then, inside Claude Code, `/mcp` lists the server and starts the sign-in.

## Cursor

In `~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project:

```json
{
  "mcpServers": {
    "mcpwho": { "url": "http://localhost:18080/mcp" }
  }
}
```

## VS Code

In `.vscode/mcp.json`, or through the command "MCP: Add Server":

```json
{
  "servers": {
    "mcpwho": { "type": "http", "url": "http://localhost:18080/mcp" }
  }
}
```

## Claude Desktop and claude.ai

Settings, then Connectors, then "Add custom connector", with the address. These connect from Anthropic's servers and not from your machine, so mcpwho has to be reachable on the internet over https; `localhost` does not work there.

## Python SDK

```python
from mcp import Client
from mcp.client.auth import OAuthClientProvider

async with Client("http://localhost:18080/mcp", auth=OAuthClientProvider(...)) as client:
    tools = await client.list_tools()
```

## If the sign-in does not start

- **The address must match `public_url` exactly.** `localhost` and `127.0.0.1` are different origins: a token issued for one is refused at the other.
- **Clients that do not register themselves.** mcpwho accepts dynamic client registration (RFC 7591) and Client ID Metadata Documents. A client that supports neither needs a `client_id` created for it by hand, which mcpwho does not offer.
- **A browser-based client.** Requests that carry an `Origin` header are refused unless the origin is listed in `allowed_origins`.
- **A client that speaks only the stateless revision (2026-07-28).** The single address answers the session revisions (2025-03-26 to 2025-11-25); a client is told so and is expected to fall back to `initialize`. One server's own address, such as `/mcp/grafana`, speaks both.
- **Two replicas.** A sign-in started on one process cannot be finished on another; see "State is per process" in the README.

## What has been run

The table under "Compatibility and testing" in the README lists what was run against mcpwho and with which versions. The snippets on this page are each client's documented way of adding a remote server. If you run one of them, an issue with the client version and what happened is useful either way.
