# Design notes

Decisions made while building mcpwho, with what each one costs. The README says what the proxy does; this file says why it does it that way.

## Scope

The project answers one question: which agent, acting for which user, called which tool. Everything in it either produces that answer (authentication, parsing, the audit log) or keeps the answer honest (policy, session binding, the rule against forwarding tokens). Gateway features that do not serve the question, such as a server registry or protocol translation, were left out on purpose. Tool aggregation was left out at first too, and added on 2026-12-23 as an optional extra address: having to add one server per upstream to every client was the main obstacle to using the proxy in a team. It routes by tool name and changes nothing in what is decided or recorded, which is still the upstream and the tool's own name.

## The proxy is the resource server

MCP makes the server an OAuth 2.1 resource server and forbids it from passing the client's token on. A proxy that wants to attribute calls therefore has two options: inspect tokens meant for the upstream and forward them (which the spec rules out, and which hands every upstream a token it could replay), or become the resource server itself. mcpwho does the second. Tokens are issued for the proxy's URL, validated there, and stop there.

Each route is its own resource (`public_url` + `prefix`) with its own audience and its own RFC 9728 document. One audience for the whole proxy would have been simpler to configure, but then a token obtained for one upstream would work on all of them. `auth.extra_audiences` exists for identity providers that cannot issue per-resource audiences; using it gives that separation up.

Cost: the upstream no longer sees the user's token, so it cannot make its own per-user authorization decisions from it. The identity assertion is the replacement.

## Identity assertion instead of token pass-through

The upstream gets `X-Mcpwho-Identity`, a JWT signed by the proxy with ES256. Alternatives considered:

- Plain headers (`X-User: alice`). Trivial to consume, but anything that can reach the upstream can forge them.
- RFC 8693 token exchange against the identity provider. The right answer where the provider supports it, but it adds a network call per request (or a cache with its own invalidation problem) and a dependency on provider features that vary a lot. Not built.

The assertion includes the method, the target name and the argument hash, and lives for a minute. A captured assertion is then useful only for replaying the same call within that minute. The upstream does not have to check those fields; the option is there.

Without `signing_key_file` the key is generated at startup. That is convenient for a single instance and wrong for several: each replica would sign with a different key and publish only its own.

## The body is the source of truth

Revision 2026-07-28 mirrors the method and name into headers so intermediaries can route without parsing JSON. mcpwho parses the body anyway, for three reasons: the audit record needs argument keys and a hash; older revisions have no such headers; and the spec itself says the body wins. Header checking is done for conformance, and policy never depends on it. A client that claims an older revision to skip the check gains nothing.

Parsing brings a differential risk: the proxy authorizes what *its* parser read and the upstream executes what *its* parser read. `encoding/json` takes the last of two duplicate keys and matches struct fields case-insensitively; other parsers differ. So the body is decoded into exact-key maps, never into structs, and documents with duplicate keys, case variants of protocol members, or trailing data are refused. The body is then forwarded byte for byte, not re-encoded, so the upstream sees exactly what was inspected.

Cost: a strictly-conforming but unusual client that repeats keys gets a 400.

What is compared: `Mcp-Method`, `Mcp-Name`, and `MCP-Protocol-Version` against `params._meta["io.modelcontextprotocol/protocolVersion"]`. The version is compared only when the body carries the key. The specification calls a 2026-07-28 request without it malformed and tells the server to answer `-32602`; it does not tell an intermediary to. Rejecting it at the proxy would duplicate a check the upstream performs anyway, on a request whose header and body do not actually disagree. A present key that differs from the header is the case the mirroring rule exists for, and that one is refused with `-32020`.

`Mcp-Param-*` headers are forwarded and not compared. They mirror tool parameters the server chose in its `inputSchema`, and the proxy would have to fetch and cache `tools/list` to know which ones exist. An intermediary that does not recognize such a header must forward it; the upstream, which processes the body, must validate it. Cost: these are the one group of client headers that reaches the upstream by prefix instead of by exact name.

## Origin

The Streamable HTTP transport requires servers to validate `Origin` against DNS rebinding. `allowed_origins` is an exact list, empty by default, and an `Origin` that is not on it gets 403 before the token is looked at. A request with no `Origin` passes, because MCP clients that are not browsers do not send one and a browser cannot omit it on a cross-origin POST. An empty list refusing every `Origin` is the safe default for a proxy whose clients are agents; the cost is one more key to set for anyone building a browser client, who would also need CORS, which mcpwho does not do. The refusal is counted in `mcpwho_auth_failures_total` and not audited, for the same reason failed authentication is not.

## Streaming

SSE responses are copied chunk by chunk with a flush after each write, and a parser reads the same bytes on the side to find the JSON-RPC response and learn the outcome. The parser never holds data the client is waiting for.

The exception is `tools/list` under a restrictive policy. Hiding tools means rewriting the response, so that one stream is forwarded an event at a time. JSON responses are read whole (up to `max_inspect_bytes`) before being sent, because the outcome and the filter both need the complete document.

The outcome comes from the JSON-RPC response: an error, a result with `isError`, or, in 2026-07-28, a result whose `resultType` is `input_required`. The last one is a result in JSON-RPC terms but the tool has not finished; the server is asking the client for sampling, elicitation or roots, and the client will send the request again. Recording it as `ok` would count an unanswered question as a successful call, so it has its own outcome, and the report keeps it out of both the error count and the error-rate denominator. The retries of one logical call are separate POSTs and separate records, and nothing links them.

The filter does not look at the response id: one POST carries one request, so the response on its stream is taken to be the response to it. Matching ids would let a server that re-encodes the id (1.0 as 1) slip its list past the filter.

When a tool list cannot be filtered (too large, compressed, unparseable), the proxy returns an error, or closes the stream if it has already started one. Showing an unfiltered list would be the friendlier failure, and the wrong one.

The HTTP server has no `ReadTimeout` or `WriteTimeout`: both are connection deadlines that would cut long streams. The request body gets its own read deadline, which is cleared before the response starts. The upstream client has a response-header timeout and no overall timeout, for the same reason.

## Audit log

**JSONL in a local file.** Greppable, appendable, and readable without mcpwho. A database would make queries faster and the tamper-evidence story harder to explain. Shipping the file elsewhere is left to whatever log shipper is already in place.

**Hash chain.** Each record stores the hash of the previous one and its own hash over its canonical JSON. This catches in-place edits, deletions, insertions and reordering. It does not catch a rewrite of the whole tail by someone who recomputes the hashes, or truncation; nothing can, without a secret or an outside witness. The README says so at length because a hash chain is easy to oversell. The proxy logs the head at startup and shutdown and `audit verify --expect-head` checks against one; anchoring that head somewhere safe is the operator's job.

An HMAC with a key from the configuration was considered and dropped: an attacker who can rewrite the log file on the proxy host can usually read the proxy's configuration too, so the key would add ceremony without changing the threat model much. Signing with a key held elsewhere (a KMS, a transparency log) would change it, and is the natural next step.

**Verification works on stored JSON, not on the Go struct.** The hash is computed over the generic decoded form with sorted keys and number literals preserved. Adding a field to `Record` later does not invalidate old logs, and old binaries can verify new logs.

**Written after the call, then fail closed.** The record includes outcome, size and duration, which are known only at the end. So a crash mid-call loses the record. Writing an intent record before forwarding and a completion record after would close that gap at the price of two lines per call and a more complicated report; it was not done. What is done: if an append fails, the proxy stops forwarding until one succeeds. The refusal's own record doubles as the probe.

**No argument values by default.** Tool arguments are where the personal data and the secrets are. Keys and a hash are usually enough to answer "was it the same call" and "what kind of call was it". The hash is unsalted so that equal calls are comparable across the log; the cost is that low-entropy arguments can be guessed.

**Unauthenticated requests are not audited.** The log is a record of what identified callers did. Requests that never established an identity go to metrics and the operational log, which can be sampled or dropped under load without damaging the audit trail. For the same reason the per-agent and per-user rate limits are applied before a malformed request is refused: every line in the log is paid for from somebody's bucket.

## Policy

Rules select by agent (required), optionally by user and upstream, and list allowed and denied tool globs. Deny wins across all applicable rules; unmatched tools get the default. This is deliberately not a general policy language. It covers the two questions that come up first ("which tools may this agent use" and "for whom") and stays readable in a code review. Anything richer belongs in a real policy engine, called from the same place in the handler.

The glob syntax is `*` and `?` only, with `*` matching across `/`. `path.Match` was rejected because its `*` stops at `/`, which is surprising for tool names, and because its character classes would make names containing `[` awkward.

A policy denial is HTTP 200 with a JSON-RPC error. An HTTP 403 from an MCP endpoint reads as `insufficient_scope` and can push a client into a re-authorization loop that cannot succeed.

Rate limits are plain token buckets held in memory. Buckets that have refilled are dropped once there are many of them, since a full bucket and a missing bucket behave the same; this bounds memory when tool names are attacker-chosen. Limits are per process. A shared store would make them global and would put a network dependency in the request path.

## Sessions for older revisions

Before 2026-07-28 a session id is a bearer secret separate from the access token. A proxy that authenticates callers but ignores sessions would let any authenticated caller join any session whose id it learned. mcpwho remembers which identity received each session id from the upstream's `initialize` response and refuses the id from anyone else.

The binding table is in memory, bounded, and expires idle entries. The default for an unknown session id is to reject it, which forces a re-initialize after a proxy restart and requires sticky routing across replicas. `sessions.unknown: bind` trades that for trust-on-first-use.

Unknown and mismatched sessions get the same response, so the proxy does not confirm which session ids exist.

## Metrics

The user is not a label. User populations are unbounded and per-user questions are what the audit report is for. Agent and tool labels are capped, with overflow folded into `other`, and the method label is restricted to known protocol methods, because all three ultimately come from the caller.

## Dependencies

Standard library plus three: `golang-jwt/jwt` for token parsing and signing, `prometheus/client_golang` for metrics, `yaml.v3` for configuration. JWKS handling is written against the standard library (about 250 lines) to avoid a fourth; it supports RSA and P-256 keys only.

## Not done

Listed here so nobody has to discover them: TLS termination, CORS, token introspection and revocation, DPoP and mTLS-bound tokens, RFC 8693 token exchange, external anchoring or signing of the audit head, log rotation, shared state across replicas, policy for resources and prompts, validation of `Mcp-Param-*` headers against the body, linking the round trips of one multi round-trip call, auditing of server-initiated requests inside streams (older revisions), proxying of the standalone GET stream of older revisions, and automated interoperability testing. The official Python SDK was tried once by hand (see the README); nothing in CI talks to an SDK, a real identity provider, or a desktop client.
