# mcpwho

[![ci](https://github.com/gmaique/mcpwho/actions/workflows/ci.yml/badge.svg)](https://github.com/gmaique/mcpwho/actions/workflows/ci.yml)
[![Go 1.25+](https://img.shields.io/badge/go-1.25%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Release](https://img.shields.io/github/v/release/gmaique/mcpwho)](https://github.com/gmaique/mcpwho/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**One address and one Google sign-in for your team's MCP servers.** mcpwho is a small gateway for [Model Context Protocol](https://modelcontextprotocol.io) servers over Streamable HTTP. It decides who may call which tool, spreads calls over several upstream accounts, and keeps a verifiable record of who called what.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
  <img src="docs/architecture-light.png" alt="MCP clients reach mcpwho either at /mcp, one address and one sign-in for every tool, published as grafana__ and metrics__ followed by the tool name, or at one path per upstream, /mcp/grafana and /mcp/metrics. Either way a call goes through sign-in and token check, then policy by person, group and tool, then the upstream credential, one of a pool taken in turn for the metrics server, and on to that MCP server. Google is asked only who the person is. Every call on every route is written to a hash-chained audit log and counted in Prometheus metrics.">
</picture>

What a team gets:

- **Sign-in with Google.** People use their own account, limited to your Workspace domain or to a list of addresses. No shared tokens on laptops.
- **Credentials registered once.** Each MCP server and its secrets live in the configuration. Nobody on the team handles them.
- **One address for everything.** A person adds a single server to their client, signs in once, and sees the tools of every MCP server they are allowed to use.
- **Rules per person and group.** Which people may call which tools on which server, with rate limits.
- **Account rotation.** An upstream can have several credentials, used in turn, so one account's rate limit is not the team's.
- **An audit trail.** Every call is recorded with the person, the client, the tool, the decision, the outcome and the credential that served it, in a hash-chained log.

![Recording of a sign-in through mcpwho. A test client page offers to connect; mcpwho's consent page names the application, where the browser will be sent and what it will access; the stand-in sign-in page takes alice@example.com; back in the client, alice sees 10 tools from two servers, two calls succeed and delete_record is refused. Signing in again as bruno@example.com shows 6 tools.](docs/signin.gif)

Recorded against [`docker compose up`](#try-it-in-one-command). The consent page is mcpwho's; the sign-in page is the stand-in for Google that the trial uses; the first and last pages are a test client written for the recording. The two people see different tools because the policy puts them in different groups.

It is one Go binary and one YAML file. There is no database and no web interface to run, and it has no integrations of its own: it stands in front of the MCP servers you already have.

```sh
brew tap gmaique/mcpwho https://github.com/gmaique/mcpwho && brew trust gmaique/mcpwho && brew install mcpwho
# or
docker run --rm -p 8080:8080 -v "$PWD/mcpwho.yaml:/etc/mcpwho/mcpwho.yaml:ro" ghcr.io/gmaique/mcpwho
```

This is `mcpwho audit report` after two people signed in at the single address of the [local trial](#try-sign-in-locally) with the official Python SDK client and made a few calls. The rows with upstream `all` are what the gateway answered itself; the others went on to an MCP server:

![Terminal output of mcpwho audit report: the chain verifies over 16 records; a table of calls per client, person, upstream and method, with the handshake and tool list on the aggregate "all" and the tool calls on the upstreams demo and sandbox, two of them denied; a table of calls per upstream credential, 3 on account-a and 2 on account-b; and a table of denials per person and reason](docs/audit-report.png)

## Why

When an agent calls a tool on an MCP server, the server's logs usually say that *a request arrived*. They rarely say which agent sent it, which person that agent was acting for, or whether that pairing was allowed to call that tool. The MCP specification requires OAuth for HTTP transports, but it defines no audit trail, no per-call agent or user identity, and no rate limiting; each server is left to work that out. mcpwho sits in front of one or more MCP servers, authenticates every call, and writes down an answer to "who called what" that can be checked afterwards.

For each call it records the authenticated agent (the OAuth client), the end user (the token subject), the delegation chain if there is one, the method and tool, the argument keys and a hash of the arguments, the policy decision, and the outcome. Records go to an append-only JSONL file in which each line commits to the previous one.

There are larger MCP gateways: agentgateway (a Linux Foundation project), IBM ContextForge, ToolHive, Teleport and Pomerium are general ones, and products such as mcpgate ship dozens of built-in integrations with an admin interface. mcpwho is the small one: nothing to operate besides a binary and a file you can review in a pull request. [Related projects](#related-projects) says when another fits better.

## What it does

- With `login` configured, is its own OAuth 2.1 authorization server for MCP clients and sends people to Google to sign in. See [Sign-in with Google](#sign-in-with-google).
- Otherwise validates JWT bearer tokens from your identity provider as an OAuth 2.1 resource server: signature (RS256/ES256 from a JWKS URL, with refresh when a new key id appears), issuer, audience, expiry. Serves RFC 9728 protected resource metadata and answers 401/403 with the `WWW-Authenticate` header MCP clients use for discovery.
- Derives **agent** from `client_id` (or `azp`), **user** from `sub`, and the **delegation chain** from the RFC 8693 `act` claim. The claim names are configurable.
- Never forwards the client's token. The upstream receives the proxy's own credential, plus a short-lived ES256-signed JWT (`X-Mcpwho-Identity`) stating who the call is for, which the upstream can verify against the proxy's JWKS.
- Refuses, with 403 and before authentication, any request whose `Origin` header is not in `allowed_origins`. The list is empty by default, so by default every request that carries an `Origin` header is refused; requests without one (anything that is not a browser) are not affected.
- Parses each JSON-RPC message and, for revision 2026-07-28, enforces that the `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version` headers match the body (HTTP 400, JSON-RPC error `-32020` otherwise).
- Applies tool allow/deny rules by agent, by user and by group of users, and token-bucket rate limits keyed by agent, by user, and by agent and tool. Hides tools a caller may not call from `tools/list` responses.
- With `aggregate` configured, publishes the tools of several upstreams at one more address, as `<upstream>__<tool>`, and sends each call to the upstream its name points at. See [One address for several upstreams](#one-address-for-several-upstreams).
- Holds the upstream credentials itself, so they are registered once and nobody on the team sees them. An upstream can have a pool of them: calls take them in turn, one that the upstream answers 429 to is set aside until its `Retry-After` passes, and the audit record names the one used.
- Relays JSON and SSE responses. SSE is forwarded chunk by chunk with a flush after each. Nothing is held back, with one exception: a `tools/list` stream that policy has to filter is forwarded event by event.
- Writes one hash-chained audit record per call. `mcpwho audit verify` checks the chain, `mcpwho audit report` aggregates it.
- Exposes Prometheus metrics. The user is never a metric label.
- For clients on older revisions (2025-06-18, 2025-11-25), binds each `Mcp-Session-Id` to the identity that created it, so a session id cannot be used by anyone else.

## Try it in one command

With Docker and nothing else installed:

```sh
git clone https://github.com/gmaique/mcpwho && cd mcpwho
docker compose up --build
```

That starts mcpwho with sign-in turned on, in front of two MCP servers, with stand-ins from this repository for the servers and for Google. Add `http://localhost:18080/mcp` to an MCP client as an HTTP server ([how, per client](docs/clients.md)) and start the sign-in from the client. The stand-in sign-in page accepts whatever address is typed, with no password:

- `alice@example.com` is in the `sre` group and gets every tool of both servers except `delete_*`.
- Any other address of `example.com` gets `echo`, `add` and `whoami`.
- An address of another domain is refused.

Then see who called what, and with which upstream credential:

```sh
docker compose exec mcpwho mcpwho audit report /var/lib/mcpwho/audit.jsonl
```

The ports are published on `127.0.0.1` only, because the stand-in signs in anyone. [`compose.yaml`](compose.yaml) and [`examples/compose/mcpwho.yaml`](examples/compose/mcpwho.yaml) are the two files involved; the second is a working starting point for a configuration of your own.

## Install

| | |
|---|---|
| Homebrew (macOS, Linux) | `brew tap gmaique/mcpwho https://github.com/gmaique/mcpwho && brew trust gmaique/mcpwho && brew install mcpwho` |
| Container | `docker pull ghcr.io/gmaique/mcpwho` (linux/amd64 and linux/arm64) |
| Binary | Linux, macOS and Windows, on the [releases page](https://github.com/gmaique/mcpwho/releases), with checksums |
| From source | `go install github.com/gmaique/mcpwho/cmd/mcpwho@latest`, with Go 1.25 or newer |

Then `mcpwho init` asks for the address, who may sign in and the MCP servers, and writes a configuration that loads; see [Configuration](#configuration).

The Homebrew package also installs the example configurations, under `$(brew --prefix)/share/mcpwho`. `brew trust` is what Homebrew 7 asks for before it loads a formula from a tap that is not its own; on an older Homebrew, leave that step out.

## Quick start

Requires Go 1.25 or newer and `curl`.

```sh
git clone https://github.com/gmaique/mcpwho
cd mcpwho
make demo
```

`make demo` builds the proxy and a fake MCP server, starts both on localhost, makes calls as two agents, and prints the audit report. Its output is [below](#demo-output).

The same thing by hand:

```sh
go build -o bin/mcpwho ./cmd/mcpwho
go build -o bin/fakemcp ./examples/fakemcp

export MCPWHO_DEV_SECRET=demo-secret-demo-secret-demo-secret
export DEMO_UPSTREAM_TOKEN=credential-only-the-proxy-holds

bin/fakemcp --listen 127.0.0.1:19101 --bearer "$DEMO_UPSTREAM_TOKEN" &
FAKE_PID=$!
bin/mcpwho serve --config examples/mcpwho.yaml &
PROXY_PID=$!
sleep 1

TOKEN=$(bin/mcpwho token mint --config examples/mcpwho.yaml --agent support-bot --user alice)

curl -s http://127.0.0.1:18080/mcp/demo \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: echo' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}'

kill $PROXY_PID $FAKE_PID
bin/mcpwho audit report demo-audit.jsonl
```

`token mint` signs with the HS256 secret in the example configuration. It exists so the proxy can be tried without an identity provider. With a real one, set `auth.jwks_url` and drop `static_keys`; `token mint` then refuses to run.

To put it in front of a real server, run `mcpwho init` (or copy [`mcpwho.example.yaml`](mcpwho.example.yaml), which documents every key) and then `mcpwho serve --config mcpwho.yaml`. Or run the published image:

```sh
docker run --rm -p 8080:8080 -v "$PWD/mcpwho.yaml:/etc/mcpwho/mcpwho.yaml:ro" ghcr.io/gmaique/mcpwho
```

Pass the variables the file refers to with `-e NAME`, and make sure `listen` is not a loopback address: inside a container that is unreachable from the host. The container runs as a non-root user, so the configuration file has to be readable by others. Its working directory, `/var/lib/mcpwho`, is writable by that user, and a named volume mounted there keeps the audit log and `login.state_file` across restarts. A bind mount from the host has to be writable by uid 65532.

## Sign-in with Google

Without `login`, mcpwho expects tokens from an identity provider you already run. With it, mcpwho issues the tokens itself and uses Google only to learn who the person is. Google cannot be the issuer directly: it has no client registration that MCP clients can use, and its tokens are issued for your Google client, not for an MCP server.

```yaml
public_url: https://mcp.example.com
login:
  provider: google
  client_id: ${GOOGLE_CLIENT_ID}
  client_secret: ${GOOGLE_CLIENT_SECRET}
  allowed_domains: [example.com]          # every account of this Google Workspace organization
  allowed_emails: [contractor@example.org] # and these single accounts
  signing_key_file: /var/lib/mcpwho/token-key.pem
  state_file: /var/lib/mcpwho/login.json
```

```mermaid
sequenceDiagram
    autonumber
    actor P as Person
    participant C as MCP client
    participant M as mcpwho
    participant G as Google
    participant U as MCP server
    C->>M: call without a token
    M-->>C: 401, pointer to the metadata
    C->>M: read metadata, register (/oauth/register)
    C->>P: open browser at /oauth/authorize (PKCE)
    P->>M: consent page: approve this client
    M->>G: redirect to Google sign-in
    P->>G: sign in
    G-->>M: /oauth/callback with a code
    M->>G: exchange the code, verify the ID token
    Note over M: admit by domain or e-mail list
    M-->>C: redirect with mcpwho's own code
    C->>M: /oauth/token (code, PKCE verifier)
    M-->>C: access token (1h) and refresh token
    C->>M: tools/call with the access token
    Note over M: policy, rate limit, audit record
    M->>U: same call with the upstream credential
    U-->>M: result
    M-->>C: result
```

A complete file is in [`examples/team.yaml`](examples/team.yaml). To set it up:

1. In the Google Cloud console, create an OAuth client of type **Web application** and add `<public_url>/oauth/callback` as an authorized redirect URI. For a Workspace organization, make the app **Internal**.
2. Create the token key: `openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out token-key.pem`.
3. Start mcpwho behind TLS at `public_url`.
4. Each person adds an upstream to their client by its address, for example `claude mcp add --transport http metrics https://mcp.example.com/mcp/metrics`. The client finds the authorization server on its own, and the person lands on a page of mcpwho that names the client asking for access, then on the Google sign-in.

What happens, and what is checked:

- The client registers itself (RFC 7591 dynamic registration, or a Client ID Metadata Document) and starts an authorization-code flow with PKCE (`S256` only) for one upstream's resource URL.
- mcpwho shows a consent page before anything goes to Google. All clients reach Google under your one Google client, so without this page a link crafted by someone else could ride on a consent the person gave earlier; the page names the client, which is self-declared, and where the code will be sent.
- After Google, mcpwho verifies the ID token (signature, issuer, audience, expiry, nonce) and requires `email_verified`. A person is admitted when the address is in `allowed_emails`, or when the token's `hd` claim is in `allowed_domains`. The domain is never read from the address itself.
- It then issues its own access token: an ES256 JWT of type `at+jwt`, valid for `access_token_ttl`, whose audience is that one upstream, whose `sub` is the e-mail address and whose `client_id` is the client. In policy and in the audit log the **user** is the e-mail address in lower case (with `login`, `users` and group members in the configuration are lower-cased when loaded, so they match) and the **agent** is the client's id, which is a random string for registered clients; write rules by `users` and `groups`.
- Refresh tokens are rotated on every use, and reusing an old one revokes the whole chain. The allow lists are checked again at each refresh, so removing someone takes effect within `access_token_ttl` of the restart that loads the new configuration; there is no reload. A sign-in lasts at most `refresh_token_ttl`.

| Key | Default | Meaning |
| --- | --- | --- |
| `login.provider` | `google` | The only one. |
| `login.client_id`, `login.client_secret` | required | The Google OAuth client. `${NAME}` is read from the environment. |
| `login.allowed_domains` | none | Google Workspace domains admitted, matched against the ID token's `hd` claim. |
| `login.allowed_emails` | none | Single addresses admitted. One of the two lists is required. Both lists expand `${VAR}`. |
| `login.signing_key_file` | unset | PEM EC P-256 private key that signs access tokens. If unset, a key is generated at startup and every token dies with the process. |
| `login.state_file` | unset | JSON file with registered clients and refresh-token hashes. If unset they are kept in memory and everyone signs in again after a restart. |
| `login.access_token_ttl` | `1h` | Lifetime of an access token. |
| `login.refresh_token_ttl` | `168h` | Longest a sign-in lasts before Google is asked again. |
| `login.endpoints` | Google's | `authorization_url`, `token_url`, `jwks_url`, `issuers`. For tests. |

With `login`, leave `auth.issuer`, `auth.jwks_url`, `auth.static_keys` and `auth.authorization_servers` out: the proxy accepts only its own tokens. `auth.required_scopes` and `auth.scopes_supported` still apply. The paths under `/oauth/` and `/.well-known/oauth-authorization-server` are taken.

### Try sign-in locally

Without a Google Cloud project, the flow can be tried on one machine with two stand-ins from this repository: `examples/fakemcp` for the MCP server and `examples/fakeidp` for Google. The second one signs in whoever you type, with no password; it exists for this and nothing else.

```sh
go run ./examples/fakemcp --listen 127.0.0.1:19101 --bearer demo-upstream-token &
go run ./examples/fakeidp --listen 127.0.0.1:19102 &
go run ./cmd/mcpwho serve --config examples/login.yaml
```

Then add `http://127.0.0.1:18080/mcp` to an MCP client as an HTTP server. That is the aggregate address: it publishes the tools of the two upstreams in the file, `demo` and `sandbox` (the same fake server twice), as `demo__echo`, `sandbox__echo` and so on. `http://127.0.0.1:18080/mcp/demo` is one upstream alone. The client is sent to the consent page below, then to the fake sign-in. `alice@example.com` with domain `example.com` is in the `sre` group and may call every tool except `delete_*`; any other address of `example.com` may call `echo`, `add` and `whoami`; a domain other than `example.com` is refused. `mcpwho audit report mcpwho-login-demo-audit.jsonl` shows who called what and with which of the two upstream credentials.

![The consent page: the application's self-declared name, where the browser will be sent, the upstream being accessed, the scopes, and Approve and Deny buttons](docs/consent.png)

### Try it with your Google account

The same trial with Google itself instead of the stand-in.

1. In the [Google Cloud console](https://console.cloud.google.com/apis/credentials), create an OAuth client of type **Web application** with `http://localhost:18080/oauth/callback` as an authorized redirect URI. Google accepts plain `http` in a redirect URI for `localhost`. If the consent screen is in testing mode, add your address as a test user.
2. Start the fake MCP server and mcpwho:

   ```sh
   export GOOGLE_CLIENT_ID=...
   export GOOGLE_CLIENT_SECRET=...
   export MCPWHO_ALLOWED_EMAIL=you@example.com
   go run ./examples/fakemcp --listen 127.0.0.1:19101 --bearer demo-upstream-token &
   go run ./cmd/mcpwho serve --config examples/google-local.yaml
   ```

3. Add it to a client, for example `claude mcp add --transport http mcpwho http://localhost:18080/mcp`, and start the sign-in from the client. Use `localhost` here, not `127.0.0.1`: the address has to match `public_url`.

Any account other than the one in `MCPWHO_ALLOWED_EMAIL` ends on the refusal page. `mcpwho audit report mcpwho-google-local-audit.jsonl` then shows the calls under your address.

With Docker instead of Go, the same three variables and one more Compose file do it; [`examples/compose/google.yaml`](examples/compose/google.yaml) is the configuration it runs:

```sh
docker compose -f compose.yaml -f compose.google.yaml up --build
```

## Demo output

This is the unedited output of `make demo` (`examples/demo.sh`). Request ids, hashes and timings change on every run.

The policy in [`examples/mcpwho.yaml`](examples/mcpwho.yaml) denies by default, lets `support-bot` call `echo`, `add`, `whoami` and `fail`, lets `ide-agent` call anything except `delete_*` when acting for `bob`, and allows three calls per minute per agent and tool.

```text
== no token: 401 with a pointer to the resource metadata
HTTP/1.1 401 Unauthorized
Www-Authenticate: Bearer resource_metadata="http://127.0.0.1:18080/.well-known/oauth-protected-resource/mcp/demo"

== the metadata that pointer leads to (RFC 9728)
{"resource":"http://127.0.0.1:18080/mcp/demo","authorization_servers":["https://idp.example.com"],"bearer_methods_supported":["header"],"resource_name":"demo"}

== support-bot (for alice) lists tools: policy hides what it may not call
{"id":1,"jsonrpc":"2.0","result":{"tools":[{"description":"Returns the text it is given.","inputSchema":{"type":"object"},"name":"echo"},{"description":"Adds two numbers.","inputSchema":{"type":"object"},"name":"add"},{"description":"Always reports a tool error.","inputSchema":{"type":"object"},"name":"fail"},{"description":"Reports the caller identity asserted by the proxy.","inputSchema":{"type":"object"},"name":"whoami"}]}}

== support-bot (for alice) calls echo
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"hello","type":"text"}]}}

== support-bot (for alice) calls whoami: the upstream verifies the proxy's signed identity header
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"verified: agent=support-bot user=alice issuer=https://idp.example.com","type":"text"}]}}

== support-bot (for alice) calls delete_record: not on its allow list
{"error":{"code":-31040,"data":{"reason":"tool_not_allowed","request_id":"b4ff16b2ba7c9f604f2469a6c523bbb3"},"message":"tool \"delete_record\" is not permitted for this client"},"id":1,"jsonrpc":"2.0"}

== ide-agent (for bob, via planner) calls whoami
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"verified: agent=ide-agent user=bob issuer=https://idp.example.com actors=ide-agent,planner","type":"text"}]}}

== ide-agent (for bob) calls countdown: an SSE response, relayed as it is produced
event: message
data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"3","progress":1,"total":3}}

event: message
data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"2","progress":2,"total":3}}

event: message
data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"1","progress":3,"total":3}}

event: message
data: {"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"liftoff","type":"text"}]}}



== ide-agent (for bob) calls fail: the tool reports an error
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"the tool failed on purpose","type":"text"}],"isError":true}}

== ide-agent (for bob) calls delete_record: explicitly denied
{"error":{"code":-31040,"data":{"reason":"tool_denied","request_id":"4049792da2f4d8359c6674099f9dfebb"},"message":"tool \"delete_record\" is not permitted for this client"},"id":1,"jsonrpc":"2.0"}

== header says echo, body says delete_record: rejected with -32020
{"error":{"code":-32020,"message":"Mcp-Name header does not match the body target"},"id":1,"jsonrpc":"2.0"}

== support-bot calls echo three more times: the per-agent-and-tool bucket holds 3
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"call 2","type":"text"}]}}
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"call 3","type":"text"}]}}
{"error":{"code":-31041,"data":{"reason":"rate_limit_agent_tool","request_id":"d05bdf4aa849f1e3979dbb0d3f926932","retry_after_seconds":59},"message":"rate limit exceeded"},"id":1,"jsonrpc":"2.0"}

== old revision (2025-06-18): ide-agent opens a session, support-bot tries to reuse it
ide-agent:   {"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"5","type":"text"}]}} (HTTP 200)
support-bot: {"error":{"code":-31042,"data":{"reason":"session_identity_mismatch","request_id":"e6a0588eb24977f40e16463182d5f987"},"message":"session not found; initialize again"},"id":1,"jsonrpc":"2.0"} (HTTP 404)

== metrics (the user is never a label)
mcpwho_auth_failures_total{reason="missing_token"} 1
mcpwho_calls_total{agent="ide-agent",method="initialize",outcome="ok",tool="",upstream="demo"} 1
mcpwho_calls_total{agent="ide-agent",method="tools/call",outcome="denied",tool="delete_record",upstream="demo"} 1
mcpwho_calls_total{agent="ide-agent",method="tools/call",outcome="invalid",tool="delete_record",upstream="demo"} 1
mcpwho_calls_total{agent="ide-agent",method="tools/call",outcome="ok",tool="add",upstream="demo"} 1
mcpwho_calls_total{agent="ide-agent",method="tools/call",outcome="ok",tool="countdown",upstream="demo"} 1
mcpwho_calls_total{agent="ide-agent",method="tools/call",outcome="ok",tool="whoami",upstream="demo"} 1
mcpwho_calls_total{agent="ide-agent",method="tools/call",outcome="tool_error",tool="fail",upstream="demo"} 1
mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="denied",tool="add",upstream="demo"} 1
mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="denied",tool="delete_record",upstream="demo"} 1
mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="ok",tool="echo",upstream="demo"} 3
mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="ok",tool="whoami",upstream="demo"} 1
mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="rate_limited",tool="echo",upstream="demo"} 1
mcpwho_calls_total{agent="support-bot",method="tools/list",outcome="ok",tool="",upstream="demo"} 1
mcpwho_denials_total{reason="rate_limit_agent_tool",upstream="demo"} 1
mcpwho_denials_total{reason="session_identity_mismatch",upstream="demo"} 1
mcpwho_denials_total{reason="tool_denied",upstream="demo"} 1
mcpwho_denials_total{reason="tool_not_allowed",upstream="demo"} 1

== one audit record
{"seq":4,"time":"2026-12-22T13:15:30.649571Z","request_id":"b4ff16b2ba7c9f604f2469a6c523bbb3","upstream":"demo","protocol_version":"2026-07-28","kind":"request","method":"tools/call","name":"delete_record","rpc_id":"1","agent":"support-bot","user":"alice","issuer":"https://idp.example.com","token_id":"9411b6dbb2ad6fdeb1bf9582","arg_keys":["id"],"args_sha256":"8aa5b6751d68bd72901cea96bbbddca8624efa387d5442a63197d5fedb2b693d","decision":"deny","deny_reason":"tool_not_allowed","outcome":"denied","http_status":200,"rpc_error_code":-31040,"response_bytes":201,"duration_ms":0.13,"ttfb_ms":0.13,"prev_hash":"c68c2698224b2b7f8574ad7865e41f15316870f658d9c8df027f793cff24fa6f","hash":"8b2750e8c1aa280c6898ebf15737b33d61a112d7b030462c1b63d4e2af14182c"}

== mcpwho audit verify
OK  records=15  head=f627ecb8f32314bbee2b75f1f486cba27559783450535e68b1115452b26ff65e

== mcpwho audit report
chain: ok (15 records, head f627ecb8f32314bbee2b75f1f486cba27559783450535e68b1115452b26ff65e)
records: 15   from 2026-12-22T13:15:30.513537Z to 2026-12-22T13:15:31.696402Z

AGENT        USER   UPSTREAM  METHOD      NAME           CALLS  ERRORS  DENIED  ERR%   P50_MS  P95_MS
ide-agent    bob    demo      initialize  -              1      0       0       0.0    0.5     0.5
ide-agent    bob    demo      tools/call  add            1      0       0       0.0    0.4     0.4
ide-agent    bob    demo      tools/call  countdown      1      0       0       0.0    606.9   606.9
ide-agent    bob    demo      tools/call  delete_record  2      1       1       100.0  0.2     0.2
ide-agent    bob    demo      tools/call  fail           1      1       0       100.0  0.7     0.7
ide-agent    bob    demo      tools/call  whoami         1      0       0       0.0    1.0     1.0
support-bot  alice  demo      tools/call  add            1      0       1       -      -       -
support-bot  alice  demo      tools/call  delete_record  1      0       1       -      -       -
support-bot  alice  demo      tools/call  echo           4      0       1       0.0    0.5     0.7
support-bot  alice  demo      tools/call  whoami         1      0       0       0.0    2.7     2.7
support-bot  alice  demo      tools/list  -              1      0       0       0.0    2.9     2.9

denials
AGENT        USER   REASON                     COUNT
ide-agent    bob    tool_denied                1
support-bot  alice  rate_limit_agent_tool      1
support-bot  alice  session_identity_mismatch  1
support-bot  alice  tool_not_allowed           1

== mcpwho audit report --agent support-bot --tool 'delete_*'
chain: ok (15 records, head f627ecb8f32314bbee2b75f1f486cba27559783450535e68b1115452b26ff65e)
records: 1   from 2026-12-22T13:15:30.649571Z to 2026-12-22T13:15:30.649571Z

AGENT        USER   UPSTREAM  METHOD      NAME           CALLS  ERRORS  DENIED  ERR%  P50_MS  P95_MS
support-bot  alice  demo      tools/call  delete_record  1      0       1       -     -       -

denials
AGENT        USER   REASON            COUNT
support-bot  alice  tool_not_allowed  1

== edit one record (alice -> mallory) in a copy, then verify the copy
FAILED after 3 valid records
mcpwho: audit: chain broken at line 4: content does not match its hash (record was modified)

== drop one record from a copy, then verify the copy
FAILED after 5 valid records
mcpwho: audit: chain broken at line 6: prev_hash does not match the preceding record (records were removed, inserted or reordered)
```

## How identity is derived, and what is trusted

| Field in the record | Source | Trust |
|---|---|---|
| `agent` | `client_id` claim, else `azp` (configurable, dotted paths such as `act.sub` allowed) | Authenticated: vouched for by the token issuer. |
| `user` | `sub` claim | Authenticated. |
| `issuer` | `iss` claim | Authenticated; must equal `auth.issuer`. |
| `actors` | nested RFC 8693 `act` claim, current actor first | Authenticated, as far as the issuer populates it. Recorded, not used by policy. |
| `token_id` | `jti` claim | Authenticated. Lets a record be tied to an issued token. |
| `client_declared` | `params.clientInfo` on `initialize`, or `params._meta["io.modelcontextprotocol/clientInfo"]` | **Not authenticated.** Any client can claim any name. Always written with `"verified": false`. |
| `trace_id` | `traceparent` in `_meta` or in the HTTP header | Not authenticated. For correlation only. |

A token is accepted only if all of these hold:

- its signature verifies with a key from the configured JWKS or static keys, using the algorithm that key is for (a JWKS deployment never accepts HS256, and `none` is never accepted);
- `iss` equals `auth.issuer`;
- `aud` contains the route's resource URL (`public_url` + `prefix`), or one of `auth.extra_audiences`;
- `exp` is present and in the future, and `nbf`, if present, is in the past (within `auth.leeway`);
- an agent claim and a user claim are present;
- it carries every scope in `auth.required_scopes`.

Because the audience is per route, a token issued for `/mcp/github` is rejected at `/mcp/tickets`.

"Agent" here means the OAuth client the token was issued to. If ten agent processes share one client id, mcpwho sees one agent. Distinguishing them is the identity provider's job: issue a client per agent, or put the distinction in `act`.

### What the upstream receives

The client's `Authorization` header stops at the proxy, along with cookies, `Origin` and every other header that is not on this allowlist: `Accept`, `Content-Type`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, every header whose name is `Mcp-Param-` followed by a parameter name (the prefix is matched without regard to case, the value is not changed), `Last-Event-ID`, `Traceparent`, `Tracestate`, `Baggage`, `User-Agent`, and `Mcp-Session-Id` for revisions before 2026-07-28 only. The request body is forwarded byte for byte. The query string is not forwarded.

`Mcp-Param-*` headers mirror tool parameters that a server marked with `x-mcp-header`. mcpwho does not know the tool schemas, so it neither checks these headers against the body nor uses them for anything; it forwards them, as the specification requires of an intermediary that does not recognize them, and the upstream validates them.

The upstream gets the credential configured for it (`bearer_token` or `headers`), and `X-Mcpwho-Identity`, a JWT signed by the proxy:

```json
{
  "iss": "https://mcp.example.com",
  "aud": "github",
  "sub": "alice",
  "agent": "support-bot",
  "client_iss": "https://idp.example.com",
  "act_chain": ["support-bot", "planner"],
  "mcp_method": "tools/call",
  "mcp_name": "search",
  "mcp_args_sha256": "8aa5…",
  "jti": "<request id>",
  "iat": 1798000000,
  "exp": 1798000060
}
```

`aud` is the upstream's `name`. The method, name and argument hash bind the assertion to one call, and it expires after `identity_header.ttl` (one minute by default). The verification key is published at `/.well-known/mcpwho/jwks.json`. A header of the same name sent by a client is discarded. An upstream that does not verify this header gains nothing from it; an upstream reachable without going through the proxy is not protected by any of this.

## What clients see

| Situation | HTTP | Body |
|---|---|---|
| `Origin` header not in `allowed_origins` | 403, no `WWW-Authenticate` | JSON-RPC error |
| No token | 401, `WWW-Authenticate: Bearer resource_metadata="…"` | JSON-RPC error |
| Invalid, expired or wrong-audience token | 401, `error="invalid_token"` | JSON-RPC error |
| Token lacks a required scope | 403, `error="insufficient_scope"` | JSON-RPC error |
| Token in the query string | 400, `error="invalid_request"` | JSON-RPC error |
| Signing keys cannot be fetched | 503 | JSON-RPC error |
| Not POST | 405, `Allow: POST` | JSON-RPC error |
| Malformed JSON-RPC, batch, duplicate keys | 400 | `-32700` or `-32600` |
| Request body over `limits.max_request_bytes` | 413 | `-32600` |
| `Mcp-Method`, `Mcp-Name` or `MCP-Protocol-Version` header disagrees with the body (2026-07-28) | 400 | `-32020` |
| Tool not permitted | 200 | `-31040`, `data.reason` = `tool_denied` or `tool_not_allowed` |
| Rate limited | 429, `Retry-After` | `-31041`, `data.reason` names the bucket |
| Unknown or foreign session (old revisions) | 404 | `-31042` |
| Upstream unreachable, or it rejected the proxy's credential | 502 | `-31043` |
| Audit log cannot be written | 503 | `-31043` |

A policy denial is HTTP 200 with a JSON-RPC error on purpose: a 403 would look like an OAuth scope problem and send clients into re-authorization. Codes `-31040` to `-31043` are mcpwho's own. They sit outside the JSON-RPC reserved range on purpose: MCP 2026-07-28 reserves `-32020` to `-32099` for the specification and forbids implementations from emitting codes there that it does not define. Every response carries `X-Mcpwho-Request-Id`, which is the `request_id` of the audit record.

Duplicate object keys, and member names that differ from the expected ones only by letter case, are rejected. The proxy decides policy on its reading of the body and the upstream parses the same bytes with a different parser; a body like `{"name":"read","name":"delete"}` must not be read one way here and another way there.

## Configuration

`mcpwho init` writes a starting file: sign-in with Google, one entry per MCP server, the single address when there is more than one server, the audit log and a policy that lets everyone who may sign in call every tool except `delete_*`. It asks for what its flags leave out and never asks for a secret; the file refers to environment variables, and the command ends by listing them, the redirect URI to register with Google and the addresses to give to clients. It refuses to overwrite a file.

```sh
mcpwho init          # asks
mcpwho init --public-url https://mcp.example.com --allow example.com \
  --upstream grafana=https://grafana.internal/mcp,GRAFANA_MCP_TOKEN \
  --upstream docs=https://docs.internal/mcp
```

[`mcpwho.example.yaml`](mcpwho.example.yaml) is the full reference with comments. Unknown keys are rejected at startup. `${NAME}` is replaced from the environment in `secret`, `bearer_token` and `headers` values, and nowhere else.

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8080` | Address for MCP clients. |
| `admin_listen` | unset | Separate address for `/metrics` and `/healthz`. If unset they are served on `listen`. |
| `public_url` | required | Origin clients use (no path). Resource identifiers derive from it. |
| `allowed_origins` | none | Web origins (`scheme://host[:port]`) accepted in the `Origin` header of requests to MCP endpoints. Scheme and host are compared without regard to case; no wildcards. A request whose `Origin` is not listed gets 403. With the default empty list, every request carrying an `Origin` header is refused. Requests without the header are unaffected. |
| `login.*` | unset | The built-in authorization server; see [Sign-in with Google](#sign-in-with-google). |
| `auth.issuer` | required without `login` | The only accepted `iss`. |
| `auth.jwks_url` | | JWKS of the issuer. RS256 and ES256 (P-256) keys are used. |
| `auth.jwks_cache_ttl` | `10m` | How long fetched keys are used before refetching. |
| `auth.jwks_min_refresh_interval` | `30s` | Minimum time between fetches triggered by an unknown key id. |
| `auth.static_keys[]` | | `kid`, `algorithm` (`HS256`, `RS256`, `ES256`), and `secret` or `public_key_file`. HS256 is for development. |
| `auth.leeway` | `0` | Clock skew tolerated on `exp` and `nbf`. |
| `auth.extra_audiences` | none | Audiences accepted besides each route's resource URL. |
| `auth.authorization_servers` | `[issuer]` | Advertised in the resource metadata. |
| `auth.required_scopes` | none | Scopes every token must carry. |
| `auth.scopes_supported` | none | Advertised in the resource metadata. |
| `auth.claims.agent` | `[client_id, azp]` | Claims tried in order for the agent. |
| `auth.claims.user` | `sub` | Claim for the user. |
| `auth.claims.scope` | `scope` | Claim for scopes (space-separated string or array). |
| `identity_header.disabled` | `false` | Stop sending the identity assertion upstream. |
| `identity_header.name` | `X-Mcpwho-Identity` | Header name. |
| `identity_header.ttl` | `1m` | Lifetime of each assertion. |
| `identity_header.signing_key_file` | unset | PEM ECDSA P-256 private key. If unset, a key is generated at startup and lasts until exit. |
| `upstreams[].name` | required | Label in audit records and metrics; audience of the identity assertion. |
| `upstreams[].prefix` | required | Path the upstream is published at, e.g. `/mcp/github`. Exact match; nothing below it is routed. |
| `upstreams[].url` | required | The upstream MCP endpoint. |
| `upstreams[].bearer_token` | | The proxy's credential for the upstream. |
| `upstreams[].headers` | | Other static headers for the upstream, sent whichever credential is used. |
| `upstreams[].credentials[]` | | A pool of credentials instead of `bearer_token`: each has a `name` (letters, digits, `.`, `-`, `_`) and a `bearer_token` or `headers`. See [Credential pools](#credential-pools). |
| `upstreams[].credential_cooldown` | `1m` | How long a credential is set aside after a 429, 401 or 403 that carries no `Retry-After`. |
| `upstreams[].response_header_timeout` | `2m` | Time allowed for the upstream to start responding. |
| `aggregate.prefix` | unset | Path of one more address that publishes the tools of several upstreams together. Without it there is no such address. |
| `aggregate.name` | `all` | Name of that address in the audit log (`via`) and on the consent page. |
| `aggregate.upstreams` | all | Names of the upstreams behind it. Each must be 1 to 32 letters, digits, dashes or underscores. |
| `aggregate.separator` | `__` | What stands between the upstream's name and the tool's name. |
| `aggregate.timeout` | `10s` | Time allowed for each upstream's part of a `tools/list`, and for opening a session on an upstream. |
| `audit.path` | `mcpwho-audit.jsonl` | The audit log. |
| `audit.log_argument_values` | `false` | Also store raw tool arguments. |
| `audit.sync` | `false` | `fsync` after every record. |
| `policy.default` | `allow` | Decision for tool calls no rule mentions: `allow` or `deny`. |
| `policy.groups` | none | Group name to list of user globs. |
| `policy.rules[]` | none | `agents`, `users`, `groups`, `upstreams`, `allow`, `deny`. All are lists of globs except `groups`, which lists group names. A rule needs at least one of `agents`, `users` and `groups`. |
| `policy.rate_limits.per_agent` | none | `{rate, per, burst}`; counts every message of an agent. |
| `policy.rate_limits.per_user` | none | Counts every message for a user, across agents. |
| `policy.rate_limits.per_agent_tool` | none | Counts `tools/call` per agent, upstream and tool. |
| `sessions.ttl` | `24h` | Idle lifetime of a session binding. |
| `sessions.max` | `100000` | Bindings kept; the least recently used is dropped beyond that. |
| `sessions.unknown` | `reject` | `reject` or `bind`; see below. |
| `limits.max_request_bytes` | `1048576` | Largest request body. |
| `limits.max_inspect_bytes` | `4194304` | Largest JSON response or SSE event read for outcome and filtering. |
| `metrics.max_agent_labels` | `500` | Distinct `agent` label values before the rest become `other`. |
| `metrics.max_tool_labels` | `200` | Same for `tool`. |
| `server.read_header_timeout` | `10s` | |
| `server.read_timeout` | `30s` | Time allowed for a client to send a request body. |
| `server.idle_timeout` | `2m` | |
| `server.shutdown_timeout` | `15s` | Grace period at shutdown; streams still open after it are closed and audited as `cancelled`. |
| `log.level`, `log.format` | `info`, `json` | Operational log on stderr (`log/slog`). |

### Policy

```yaml
policy:
  default: deny
  rules:
    - agents: [support-bot]
      allow: [search_*, get_*]
      deny: [get_secret]
    - agents: [hr-agent]
      users: [alice, hr-*]      # only when acting for these users
      upstreams: [tickets]      # only on this upstream
      allow: ["*"]
```

A rule applies to a call when every selector it lists matches: the agent matches one of `agents`, the user matches one of `users`, the user belongs to one of `groups`, and the upstream matches one of `upstreams`. A selector the rule leaves out matches everything, but a rule has to name at least one of `agents`, `users` and `groups`; write `agents: ["*"]` for a rule about everyone. Among the rules that apply, a matching `deny` wins over any `allow`; a tool no applicable rule mentions gets `policy.default`. In globs, `*` matches any run of characters, including `/` and `.`, and `?` matches one.

Groups are defined in the same section, because the proxy has no other source of membership: it does not ask the identity provider for it.

```yaml
policy:
  default: deny
  groups:
    sre: [alice@example.com, bob@example.com]
    staff: ["*@example.com"]
  rules:
    - groups: [sre]
      allow: ["*"]
    - groups: [staff]
      allow: ["get_*", "list_*", "search_*"]
    - agents: ["*"]
      deny: ["delete_*"]
```

There is no built-in notion of "read" and "write" tools. MCP servers can mark a tool with `readOnlyHint`, but the specification says annotations are hints to be treated as untrusted unless the server itself is trusted, so mcpwho does not decide on it. Reading versus acting is expressed with tool-name patterns, as above, and it is as good as the upstream's naming.

Policy governs `tools/call` and filters `tools/list`. Other methods (`resources/read`, `prompts/get`, and the rest) are forwarded and audited but not subject to rules; rate limits `per_agent` and `per_user` apply to everything.

When any rule exists or the default is `deny`, `tools/list` responses are rewritten to drop tools the caller could not call, in JSON responses and in SSE responses alike. If such a response cannot be read (too large, compressed, not JSON), it is not shown: for a JSON response the client gets a 502; for an SSE response, whose status line has already been sent, the stream is closed without the list. A filtered response is re-serialized, so member order may differ from what the upstream sent; an unfiltered one is forwarded untouched.

Rate limits are token buckets: `{rate: 60, per: 1m, burst: 10}` refills one token per second and holds at most ten.

### One address for several upstreams

```yaml
upstreams:
  - name: grafana
    prefix: /mcp/grafana
    url: https://grafana-mcp.internal.example.com/mcp
  - name: metrics
    prefix: /mcp/metrics
    url: https://metrics-mcp.internal.example.com/mcp
aggregate:
  prefix: /mcp
```

With this, `https://mcp.example.com/mcp` is an MCP server of its own, with its own sign-in, whose tools are those of every upstream: `grafana__search_dashboards`, `metrics__query` and so on. Each upstream keeps its own address as well. A token for the aggregate is not accepted at an upstream's own address, nor the reverse.

mcpwho is the server at that address. It answers `initialize`, `server/discover` and `ping` itself. For `tools/list` it asks every upstream at once, drops the tools the caller may not call, renames the rest and returns one list; an upstream that fails or takes longer than `aggregate.timeout` is left out of the list, and named in the audit record, instead of failing it for the others. A `tools/call` goes to the upstream its name starts with, under the tool's own name.

Nothing changes in the rules. Policy, rate limits, the credential pool, the identity assertion and the audit record all see the upstream and the tool's own name, so `deny: ["delete_*"]` covers `grafana__delete_dashboard`, and a rule with `upstreams: [grafana]` applies at both addresses. A rule that names the aggregate itself is refused when the configuration is loaded, because it would never match.

The aggregate speaks the revisions that have sessions (2025-03-26, 2025-06-18 and 2025-11-25) and no later one. To `server/discover` it names only those, which is how a server tells a 2026-07-28 client to fall back to `initialize`; any other request made in 2026-07-28 is refused with the specification's "unsupported protocol version" error (`-32022`). The reason is that the upstreams behind it need not speak the client's revision: with sessions, the proxy holds a session of its own with each upstream in whatever revision that upstream answers the handshake with, and the client's revision stops mattering. An upstream that speaks only 2026-07-28 and refuses `initialize` cannot be behind an aggregate.

The client's session is with mcpwho, which opens its own session on an upstream the first time the client's session needs it. That session is the proxy's, so when the upstream forgets it, or rate limits the account it was opened with while another account of the pool is free, the proxy opens a new one and sends the call again; the client does not notice.

What it does not do:

- It aggregates tools only. `resources/*` and `prompts/*` are answered with "method not found" there; use the upstream's own address for those.
- Requests a server sends back to the client inside a call (sampling, elicitation) reach the client, but the client's answer cannot be routed to the upstream that asked and is dropped.
- Notifications from the client, `notifications/cancelled` included, are accepted and not passed on. A call cancelled that way keeps running upstream; closing the connection still cancels it.
- Tool-list changes on an upstream are not announced; the client sees them the next time it lists tools.
- The sessions the proxy opens on upstreams are never closed by it; they end when the upstream expires them.
- Published names are longer than the tool's own by the upstream's name and the separator. A client that limits tool names to 64 characters, and prefixes them with its own name for the server, may refuse a long one.

In the audit log a call that arrived this way has `via` set to the aggregate's name. A `tools/list` there produces one record for the list and one for each upstream asked, so the credential used on each is accounted for. The handshake the proxy does with an upstream to open a session is not recorded.

### Credential pools

```yaml
upstreams:
  - name: metrics
    prefix: /mcp/metrics
    url: https://metrics-mcp.internal.example.com/mcp
    credential_cooldown: 1m
    credentials:
      - name: account-a
        headers: {X-Api-Key: "${METRICS_KEY_A}"}
      - name: account-b
        headers: {X-Api-Key: "${METRICS_KEY_B}"}
```

Calls take the credentials in turn. When the upstream answers 429, 401 or 403 to one, that credential is set aside, for the time in `Retry-After` if the response has one (capped at one hour) and for `credential_cooldown` otherwise, and the same call goes out again with the next. Only those three statuses are retried: each means the upstream refused the request before acting on it. A timeout or a 5xx is never retried, because the tool may have run.

When every credential is set aside, a call still tries the one that comes back soonest, once. If that is refused too, the client gets the upstream's own 429 with its `Retry-After`; a 401 or 403 becomes a 502, as with a single credential.

For clients on revisions that have sessions (before 2026-07-28), the credential is chosen at `initialize` and every later request of that session uses the same one, because an upstream session belongs to the account that opened it. Such a request is not moved to another credential when its own is rate limited; it gets the 429. The [aggregate address](#one-address-for-several-upstreams) is the exception, because there the session on the upstream is the proxy's own.

The audit record has `credential` (the name, never the secret) and `credential_retries` (how many credentials were refused before it). `mcpwho audit report` adds a table of calls per credential, and `mcpwho_upstream_credential_requests_total{upstream,credential,result}` counts `ok`, `rate_limited` and `rejected`.

Three things to know before using it. Only an HTTP 429 from the upstream is seen as a rate limit: an MCP server that reports its backend's limit as a tool error inside a 200 response gets no cooldown and no retry, just the plain round-robin. Rotation only helps when the upstream limits per credential: many services limit per organization, and there several keys of one organization share one budget. And a pool is for accounts you are entitled to use this way; spreading load over accounts to get around a provider's limits can be against its terms, which is yours to check.

## Audit log

One JSON object per line, one line per authenticated message. Requests that fail authentication are not in the log (they are counted in `mcpwho_auth_failures_total` and written to the operational log), because no identity can be attributed to them and anyone on the network could otherwise grow the log.

| Field | Meaning |
|---|---|
| `seq` | Position in the log, from 1. |
| `time` | When the call finished, UTC, RFC 3339 with nanoseconds. |
| `request_id` | Random id, also returned in `X-Mcpwho-Request-Id` and as `jti` of the identity assertion. |
| `upstream` | Name of the upstream, or of the aggregate for what the aggregate answered itself. |
| `via` | Name of the aggregate, for a call that reached the upstream through it. |
| `credential`, `credential_retries` | For an upstream with a credential pool: the name of the credential the call went out with, and how many others the upstream refused first. Absent otherwise. |
| `protocol_version` | Value of `MCP-Protocol-Version`, if sent. |
| `kind` | `request`, `notification`, or `response` (a client answering a server-initiated request). |
| `method` | JSON-RPC method. |
| `name` | Tool name, resource URI or prompt name, when the method has one. |
| `rpc_id` | JSON-RPC id as written by the client. |
| `agent`, `user`, `issuer`, `actors`, `token_id` | The authenticated identity. |
| `client_declared` | `{name, version, verified: false, source}`; `source` is `request` or, for old revisions, `session` (remembered from `initialize`). |
| `session_sha256` | SHA-256 of `Mcp-Session-Id` (old revisions). The id itself is a secret and is not stored. |
| `trace_id` | Trace id from `traceparent`. |
| `arg_keys` | Top-level keys of `params.arguments`, sorted. |
| `args_sha256` | SHA-256 of the canonical JSON of `params.arguments`. Equal arguments give equal hashes regardless of key order. |
| `args` | The arguments themselves; only with `audit.log_argument_values: true`. |
| `decision` | `allow` or `deny`. |
| `deny_reason` | `tool_denied`, `tool_not_allowed`, `rate_limit_agent`, `rate_limit_user`, `rate_limit_agent_tool`, `session_unknown`, `session_identity_mismatch`, `audit_unavailable`. |
| `outcome` | `ok`, `accepted` (notification), `input_required` (the result's `resultType` is `input_required`: the server asked the client for input and the call has not completed), `tool_error` (result has `isError`), `rpc_error`, `denied`, `rate_limited`, `invalid`, `upstream_error`, `cancelled`, `incomplete` (stream ended without a response), `unknown` (response not inspected). |
| `http_status` | Status sent to the client; 499 if the client left before any was sent. |
| `rpc_error_code` | JSON-RPC error code, from the upstream or from the proxy. |
| `response_bytes` | Body bytes sent to the client. |
| `streamed` | The response was SSE. |
| `tools_hidden` | Tools removed from a `tools/list` response. |
| `detail` | Short explanation for `invalid` and `upstream_error`. |
| `duration_ms` | From receiving the request to finishing the response. |
| `ttfb_ms` | From receiving the request to the first response body byte sent to the client. |
| `prev_hash` | `hash` of the previous record; 64 zeros for the first. |
| `hash` | SHA-256, hex, of the record's canonical JSON without the `hash` member. |

Canonical JSON here means: keys sorted, no whitespace, no HTML escaping, number literals as written. Since `prev_hash` is part of what is hashed, each record commits to everything before it. Verification works on the JSON as stored, not on a fixed schema, so records with fields added by a later version still verify.

Response bodies are never recorded. Argument values are not recorded unless enabled.

The log is one local file. To have it in Loki, Datadog or wherever your other logs are, tail it with a log collector: [docs/log-shipping.md](docs/log-shipping.md) has a working example with Vector and Loki, and shows that the copy verifies like the file.

### Commands

```text
mcpwho audit verify FILE [--expect-head HASH] [--expect-records N]
mcpwho audit report FILE [--agent GLOB] [--user GLOB] [--tool GLOB] [--since 24h|RFC3339]
```

`verify` exits non-zero and names the first bad line if a record was modified, removed, inserted or reordered. `--expect-head` and `--expect-records` compare the log against a head you recorded elsewhere, which is the only way to notice records missing from the end.

`report` prints calls, errors, denials, error rate and p50/p95 duration per agent, user, upstream, method and name, then denials by reason. Records with outcome `input_required` are counted in `CALLS` and in a column of their own, `INPUT_REQ`, which is printed only when the log has such records; they are not errors and not completed calls. The error rate is over the calls that ran to an answer, so it leaves out denied calls and `input_required` round trips, and so do the durations. Percentiles use the nearest-rank method. It verifies the chain as it reads and reports on the records before the first break.

The proxy logs the head (`records`, `head`) on startup and on shutdown.

## Metrics

Served at `/metrics` (on `admin_listen` if set), along with Go runtime and process metrics.

| Metric | Labels |
|---|---|
| `mcpwho_calls_total` | `agent`, `upstream`, `method`, `tool`, `outcome` |
| `mcpwho_call_duration_seconds` (histogram) | `upstream`, `method`, `outcome` |
| `mcpwho_denials_total` | `upstream`, `reason` |
| `mcpwho_auth_failures_total` | `reason` |
| `mcpwho_in_flight_requests` | `upstream` |
| `mcpwho_upstream_credential_requests_total` | `upstream`, `credential`, `result` (`ok`, `rate_limited`, `rejected`) |
| `mcpwho_audit_records_total`, `mcpwho_audit_write_errors_total` | |

`outcome` takes the same values as the audit record's `outcome`, `input_required` included. `mcpwho_auth_failures_total` counts requests refused before an identity was established: its `reason` is the token problem (`missing_token`, `invalid_token` and so on) or `origin_not_allowed`.

There is no `user` label; per-user questions are answered from the audit log. `tool` is set only for `tools/call`. Tool names are chosen by callers, so `agent` and `tool` values beyond the configured caps are reported as `other`, and methods outside the protocol's vocabulary are reported as `other` too.

## How this maps to the MCP specification

Written against revision **2026-07-28**, with support for clients on 2025-06-18 and 2025-11-25.

What the specification requires and mcpwho implements:

- **Single POST endpoint.** GET and DELETE were removed in 2026-07-28; mcpwho answers 405 to anything but POST, for every revision.
- **Origin validation.** Servers must validate `Origin` against DNS rebinding and answer 403 when it is present and invalid. mcpwho does this on the MCP endpoints with `allowed_origins`, before authentication. The resource metadata and JWKS documents are public and are served whatever the `Origin`.
- **Mirrored headers.** In 2026-07-28, `Mcp-Method` must mirror the body's `method`, and `Mcp-Name` must mirror `params.name` (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`). A mismatch is HTTP 400 with JSON-RPC error `-32020`; mcpwho treats a missing required header the same way. The body is the source of truth: policy and audit always read the body, whatever the headers or the declared revision say, so sending an older `MCP-Protocol-Version` skips the header checks but changes nothing about what is allowed or recorded.
- **Protocol version.** In 2026-07-28 the `MCP-Protocol-Version` header must equal `params._meta["io.modelcontextprotocol/protocolVersion"]`. When the body carries that key and the header differs from it (or the value is not a string), mcpwho answers 400 with `-32020` and does not forward. When the body does not carry the key, mcpwho forwards: the specification makes that a malformed request the *server* rejects with `-32602`, it does not ask intermediaries to, and the upstream still sees the request and applies the rule. Revisions 2025-06-18 and 2025-11-25 have no such key and are not checked.
- **`Mcp-Param-*` headers.** Forwarded unchanged, as an intermediary that does not recognize them must. They are not compared with the body here.
- **Multi round-trip results.** In 2026-07-28 a server that needs sampling, elicitation or roots answers with a result whose `resultType` is `input_required`, and the client sends the request again with the answers. mcpwho records such a result as outcome `input_required`, not `ok`. Each round trip is its own POST and its own audit record; the records of one logical call are not linked to each other.
- **Stateless requests.** 2026-07-28 has no `initialize` and no sessions. The client describes itself per request in `_meta`; mcpwho records that as `client_declared`. `Mcp-Session-Id` is not forwarded for this revision.
- **Responses.** JSON responses, SSE streams, and `202 Accepted` for notifications are relayed. `X-Accel-Buffering: no` is set on streams. A client closing a stream cancels the upstream request.
- **Authorization.** mcpwho is the OAuth resource server for each route: it serves RFC 9728 metadata at `/.well-known/oauth-protected-resource<prefix>`, requires the token audience to be the route's own URL (RFC 8707), answers 401 with `resource_metadata` and 403 with `error="insufficient_scope"`, refuses tokens in the query string, and does not pass the client's token through.
- **Older revisions.** `initialize` and `Mcp-Session-Id` are handled as described under [Sessions](#sessions-in-older-revisions).

What the specification leaves undefined, and mcpwho fills in its own way:

- No semantics for `sub`, `client_id` or `act` in access tokens: mcpwho's mapping is a convention (RFC 9068 for `client_id`/`sub`, RFC 8693 for `act`), not something the spec mandates.
- No way to tell an upstream who a proxied call is for: `X-Mcpwho-Identity` is a mcpwho invention.
- No audit log format, no tamper evidence: the record schema above is mcpwho's.
- No rate limiting and no per-tool authorization model: the policy language and codes `-31040` to `-31043` are mcpwho's.
- `clientInfo` is not authenticated by anything in the protocol; mcpwho does not pretend otherwise.

These are local choices and may not interoperate with other gateways.

### Sessions in older revisions

Before 2026-07-28, a client sends `initialize` and the server may answer with an `Mcp-Session-Id` that the client repeats on later requests. When an upstream issues one, mcpwho binds it to the identity (issuer, agent, user) that sent the `initialize`. A later request carrying that session id under any other identity gets 404 with a JSON-RPC error telling the client to initialize again, the same answer as for a session id that does not exist, and is audited as `session_identity_mismatch`. Requests without `MCP-Protocol-Version` are treated as an old revision: the header check is skipped, session binding applies, and policy still reads the body.

Bindings live in memory. After a restart, or behind several replicas without sticky routing, the proxy sees session ids it has no binding for. With `sessions.unknown: reject` (default) those get 404 and the client initializes again. With `bind`, the first identity to present an unknown id becomes its owner, which is more convenient and weaker: whoever shows up first with a stolen id owns it.

Standalone GET streams and DELETE for session termination are not proxied; both get 405. A client on an older revision that depends on a GET stream for server-initiated messages will not receive them through mcpwho.

## Threat model and limitations

What mcpwho is meant to stop:

- A caller without a valid token for this route reaching the upstream at all.
- An authenticated agent calling a tool it has no rule for, or more often than its limit.
- An agent hiding what it calls by making the headers disagree with the body, or by sending a body that two parsers read differently.
- A client's token being replayed against the upstream, or an upstream collecting client tokens.
- One identity acting inside another identity's session (old revisions).
- Someone editing or removing audit records in place without it showing.

What it does not do, and what to know before relying on it:

**The hash chain is tamper-evident, not tamper-proof, and only up to a point.** There is no secret in it. Anyone who can write the file can change a record and recompute every hash after it, and the result verifies. Anyone can also cut records off the end; a shorter chain is still a valid chain. Both are detectable only by comparing against a head (`seq` and `hash`) recorded where the attacker cannot reach: ship the log off the host as it is written, or store the head periodically in another system, then use `audit verify --expect-head`. mcpwho does neither for you. It does not sign records, does not anchor heads externally, and does not rotate log files.

**The record is written after the call.** If the process is killed between forwarding a call and appending its record, the call happened and the log does not show it. When an append fails, the proxy refuses further calls with 503 until an append succeeds, but the call whose record failed was already served. There is no write-ahead intent record.

**Shared credentials, not per-user ones.** Every call to an upstream is made with one of the credentials in the configuration, whoever the caller is. There is no RFC 8693 token exchange and no per-user credential. An upstream that needs each user's own token (to act as that user against a third-party API, for example) cannot be put behind mcpwho. The upstream learns who the call is for only from `X-Mcpwho-Identity`, and only if it verifies it.

**Sign-in knows what Google said at sign-in.** With `login`, a person removed from the allow lists is out at the next refresh. A person whose Google account was suspended, or who left the organization while still listed by domain, keeps access until the refresh chain ends (`refresh_token_ttl`), because mcpwho does not go back to Google in between. There is no sign-out and no way to revoke one person's tokens short of editing the lists and waiting out `access_token_ttl`, or replacing the signing key, which signs everyone out. The e-mail address is the identity, as it is in the rules; Google advises keying on its `sub` instead, since an address can be reassigned, and that value is recorded in the token as `google_sub` but not used.

**Sign-in has rough edges.** A client that repeats a refresh after losing the response presents a token that was already used, which is indistinguishable from theft: the chain is revoked and the person signs in again. Two sign-ins started at once in the same browser share one cookie, and the earlier one fails. A refused account sees which address was refused but gets no link to try another. The state file holds e-mail addresses and refresh-token hashes unencrypted, readable only by the process owner.

**Anyone can register a client.** Dynamic registration is open, as MCP clients expect, and bounded only by a cap on stored clients. A registered client gets nothing by itself: a person still has to approve it on the consent page and sign in. The client name on that page is whatever the client declared.

**Identity is only as good as the tokens.** mcpwho does not check revocation, does not call an introspection endpoint, and does not support sender-constrained tokens (DPoP, mTLS). A stolen token works until it expires. With `static_keys` and HS256, anyone holding the secret can mint a token for any agent and user; that mode is for development.

**A machine token is recorded as a user.** `user` is whatever `sub` holds. In a `client_credentials` token there is no end user and `sub` is usually the client itself, so the record shows the client in both `agent` and `user`, and nothing marks that no person was involved. `per_user` rate limits and `users` in policy rules then apply to the client as if it were a person.

**The actor chain is recorded, not enforced.** Policy matches on agent and user. Nothing checks that the actors in `act` were permitted to delegate.

**Argument hashes are unsalted.** Someone holding the log who can guess a call's arguments can confirm the guess. For arguments with few possible values, the hash reveals the value.

**The proxy must be the only way in.** If the upstream is reachable directly, calls made that way are neither authorized nor recorded. The identity header helps only if the upstream verifies it.

**Policy is about tools.** Resource reads and prompt fetches are audited but not restricted. For revisions before 2026-07-28, server-initiated requests that travel inside an SSE stream (sampling, elicitation) are relayed without being audited individually. In 2026-07-28 those asks arrive as an `input_required` result, which is audited with that outcome; what the server asked for and what the client answered are not recorded, and the retries of one call are separate records.

**The aggregate address is tools only and speaks the session revisions only.** Resources, prompts and server-to-client requests are not aggregated, and a client that insists on 2026-07-28 cannot use it; see [One address for several upstreams](#one-address-for-several-upstreams) for the list. Behind it there have been the fake server of this repository and two small servers built with the official Python SDK, nothing else.

**State is per process: one replica.** Rate-limit buckets, session bindings, credential cooldowns and sign-ins in progress are in memory, and `login.state_file` is written by one process. Two replicas each allow the full rate, and a session bound on one is unknown to the other.

**Header comparison.** `Mcp-Param-*` headers are forwarded without being compared with the body; that check is left to the upstream, which has the tool schemas. `MCP-Protocol-Version` is compared with the body only when the body carries the `_meta` key. `Mcp-Name` is compared with the body value after trimming whitespace. A value in the specification's Base64 form (`=?base64?...?=`, used for names that are not plain ASCII) is decoded first; anything else is compared as sent, with no Unicode normalization.

**Large responses are relayed but not understood.** A JSON response or SSE event above `limits.max_inspect_bytes` is forwarded with outcome `unknown` (or refused, for a `tools/list` that needed filtering).

**No TLS.** mcpwho listens on plain HTTP and expects TLS to be terminated in front of it. MCP endpoints and the resource metadata send no CORS headers and do not answer preflight requests (only the `login` endpoints for metadata, registration and tokens do), so listing an origin in `allowed_origins` stops mcpwho from refusing that origin but does not by itself make a cross-origin browser client work; browser-based clients also cannot fetch the resource metadata cross-origin. Resource metadata exists only at each route's own path; there is no document at the bare `/.well-known/oauth-protected-resource` unless a route is published at `/`.

**Measured on one machine only.** The proxy parses every request body and, for JSON responses, reads the whole response before sending it. [What it adds to a call](#what-it-adds-to-a-call) and [docs/load.md](docs/load.md) put numbers on that for one process on a laptop, with an upstream that answers at once; there are no figures for large responses, long streams or a real deployment.

**Compatibility is what was verified.** See [Compatibility and testing](#compatibility-and-testing) for the clients and servers mcpwho has been run with.

### Compatibility and testing

Every change runs the test suite in CI against a fake MCP server and a fake OpenID Connect provider that live in this repository. For the security-relevant behaviour (admission by domain, session ownership, policy on the real tool name, credential pinning, token audience), the code was also broken on purpose to confirm that a test fails.

Beyond CI, these were verified by hand with real clients and servers:

| What | With | Verified |
|---|---|---|
| Proxying a single MCP server | Official Python SDK, clients and servers of `mcp` 1.30.0 (protocol 2025-11-25) and `mcp` 2.4.0 (2026-07-28), all four combinations | Discovery or `initialize`, `tools/list` filtering, `tools/call`, SSE progress, `resources/read`, policy denials reaching the client, audit chain verification |
| Sign-in in a browser | Chromium, against the stand-in identity provider | Approval, denial, an account outside the allowed domain, no Content-Security-Policy violation on the redirects |
| Sign-in from an MCP client | OAuth client of the official Python SDK (`mcp` 2.4.0) | Authorization server discovery, client registration, PKCE, token exchange, then calls; two people with different rights saw different tool lists |
| One address for several servers | Two servers built with the official Python SDK (1.30.0 and 2.4.0), clients of both versions | Merged tool list, calls to both servers, progress notifications, policy denials; the 2.4.0 client probes with `server/discover` and falls back to `initialize` |
| The Compose file | `docker compose up --build`, then the OAuth client of the official Python SDK (`mcp` 2.4.0) at the single address | Sign-in across the container boundary (browser-facing and container-facing addresses of the identity provider), 10 tools for one person and 6 for another, a denied call, the audit report read inside the container, the log intact after a restart |
| Google's endpoints | Google's published discovery document and signing keys | The default endpoints match and the keys load |
| The Compose file with Google | `compose.google.yaml` with placeholder credentials | The stack starts and approving the consent page redirects to `accounts.google.com` with the configured client and callback; the sign-in at Google itself was not done |
| Load | `examples/loadtest`: 100, 500 and 1,000 people, each signed in through the whole flow, on one laptop | Latency and failures at one call per second each and at saturation, and the audit chain afterwards; see [docs/load.md](docs/load.md) |
| The audit log copied elsewhere | `compose.logs.yaml`: Vector tailing the file into Loki | The records read back from Loki verify with the same count and head hash as the file; see [docs/log-shipping.md](docs/log-shipping.md) |

Not covered yet, and good first contributions if you try them:

- Sign-in against Google itself, end to end. [Try it with your Google account](#try-it-with-your-google-account) is the recipe.
- Claude Code and Claude Desktop as clients.
- The consent page in Firefox and Safari, and over https, where the cookies take the `__Host-` prefix.
- Other identity providers in front (Keycloak, Entra ID, Okta), with `auth.jwks_url`.
- MCP servers other than the Python SDK's behind the single address.
- Credential rotation against a real service's rate limiting.
- Tools that use `x-mcp-header` and `Mcp-Param-*` against a real SDK server.
- More than one replica, which the per-process state rules out today.

### What it adds to a call

`BenchmarkToolsCall` in `internal/proxy` sends the same `tools/call` straight to an upstream and through mcpwho in front of it, one request at a time over a kept-alive loopback connection. On an Apple M3 Pro the direct call took about 0.08 ms and the call through mcpwho about 0.29 ms, so the proxy added about 0.2 ms. That covers verifying an ES256 access token, evaluating policy and a rate limit, signing an ES256 identity assertion, the second HTTP hop, inspecting the response, and hashing and writing the audit record (without `audit.sync`).

```sh
go test ./internal/proxy -run '^$' -bench ToolsCall -benchtime 5s
```

It is one client with no concurrency, so it is a figure for latency and not for throughput.

For many people at once there is [docs/load.md](docs/load.md): with 1,000 people signed in and each calling once per second, on the same laptop that also ran the load generator and the upstream, the 99th percentile was 19 ms and no call failed; with no pause between calls one process answered between 10 and 16 thousand calls per second. That is one process. It is not evidence that mcpwho scales out, which it does not: see "State is per process" above.

## Related projects

agentgateway (Linux Foundation), IBM ContextForge, ToolHive, Teleport and Pomerium are general MCP gateways. They are broader than this project and cover caller authentication and per-tool policy; agentgateway also exchanges tokens for the upstream. Docker and Microsoft publish MCP gateways as well; their features were not looked at for this README.

mcpgate is a self-hosted product in the same spot as mcpwho's team setup, and much larger: by its README on 2026-12-23 it has more than 50 built-in integrations, per-user OAuth tokens for the services behind it, an admin interface, hooks and PII pseudonymization. It is distributed as a container image under BSL 1.1, free in production up to five users. It was not run for this comparison.

Pick one of those when you need per-user credentials at the upstream, integrations you do not want to host as MCP servers yourself, an interface for non-engineers, more than one replica, or a vendor. mcpwho fits when the MCP servers already exist, a YAML file in a repository is an acceptable way to manage access, and a single MIT-licensed binary with nothing else to run is worth more than features. No comparison of performance is claimed.

## Development

```sh
make test    # go test -race ./...
make lint    # gofmt check and go vet
make build   # bin/mcpwho
make demo
```

The tests talk to `httptest` fakes on loopback only; they need no outside network access and no credentials. One test (`internal/app`) starts the real server on loopback ports it picks itself. Design decisions and their trade-offs are in [`docs/design.md`](docs/design.md).

Layout:

```text
cmd/mcpwho            entry point
internal/auth         token validation, RFC 9728 metadata, WWW-Authenticate
internal/authserver   built-in authorization server: registration, consent, Google sign-in, tokens
internal/jwks         JWKS parsing and cached fetching
internal/identity     identity from claims; the signed assertion for upstreams
internal/mcp          JSON-RPC envelope, mirrored headers, SSE, tools/list filtering
internal/policy       tool rules, groups and token buckets
internal/audit        record, hash chain, verify, report
internal/session      session-to-identity binding for old revisions
internal/proxy        the HTTP handler
internal/metrics      Prometheus collectors
internal/config       YAML configuration
internal/app          wiring and server lifecycle
internal/cli          commands
internal/testserver   fake MCP server used by tests and the demo
examples/             demo configurations, script, fake MCP server, fake sign-in and the load test
compose.yaml          the one-command trial
compose.google.yaml   the same with Google for the sign-in
compose.logs.yaml     the same with the audit log copied to Loki
docs/                 design notes, client setup, load figures, log shipping
```

## License

MIT. See [LICENSE](LICENSE).
