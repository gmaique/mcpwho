#!/usr/bin/env bash
# Starts a fake MCP server and mcpwho in front of it, makes calls as two
# different agents, and prints what the audit log says about them.
# Needs: go, curl. Run from anywhere: `make demo` or `examples/demo.sh`.
set -euo pipefail
cd "$(dirname "$0")/.."

# Each run gets its own directory, so the audit log always starts empty.
work=.demo/run-$(date +%Y%m%d-%H%M%S)
proxy=http://127.0.0.1:18080
endpoint=$proxy/mcp/demo
config=examples/mcpwho.yaml

export MCPWHO_DEV_SECRET=demo-secret-demo-secret-demo-secret
export DEMO_UPSTREAM_TOKEN=credential-only-the-proxy-holds

mkdir -p "$work"
go build -o "$work/mcpwho" ./cmd/mcpwho
go build -o "$work/fakemcp" ./examples/fakemcp

pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

"$work/fakemcp" --listen 127.0.0.1:19101 --bearer "$DEMO_UPSTREAM_TOKEN" \
  --identity-jwks "$proxy/.well-known/mcpwho/jwks.json" --identity-issuer "$proxy" \
  --step-delay 200ms 2>"$work/fakemcp.log" &
pids+=($!)
(cd "$work" && exec ./mcpwho serve --config "$OLDPWD/$config") 2>"$work/mcpwho.log" &
proxy_pid=$!
pids+=("$proxy_pid")

for _ in $(seq 1 50); do
  curl -fsS "$proxy/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done

mint() { "$work/mcpwho" token mint --config "$config" "$@"; }
SUPPORT=$(mint --agent support-bot --user alice)
IDE=$(mint --agent ide-agent --user bob --actor ide-agent --actor planner)

step() { printf '\n== %s\n' "$*"; }

# call TOKEN METHOD NAME BODY [extra curl args...]: one request in revision
# 2026-07-28, with the method and name mirrored in headers as it requires.
call() {
  local token=$1 method=$2 name=$3 body=$4
  shift 4
  local args=(-sS -X POST "$endpoint"
    -H "Authorization: Bearer $token"
    -H 'Content-Type: application/json'
    -H 'Accept: application/json, text/event-stream'
    -H 'MCP-Protocol-Version: 2026-07-28'
    -H "Mcp-Method: $method")
  if [ -n "$name" ]; then args+=(-H "Mcp-Name: $name"); fi
  curl "${args[@]}" "$@" -d "$body"
  echo
}
tool() { # tool TOKEN NAME ARGUMENTS [extra curl args...]
  local token=$1 name=$2 arguments=$3
  shift 3
  call "$token" tools/call "$name" \
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$name\",\"arguments\":$arguments}}" "$@"
}

step "no token: 401 with a pointer to the resource metadata"
curl -sS -o /dev/null -D - -X POST "$endpoint" -d '{}' | grep -iE '^(HTTP|www-authenticate)' | tr -d '\r'

step "the metadata that pointer leads to (RFC 9728)"
curl -sS "$proxy/.well-known/oauth-protected-resource/mcp/demo"; echo

step "support-bot (for alice) lists tools: policy hides what it may not call"
call "$SUPPORT" tools/list "" '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

step "support-bot (for alice) calls echo"
tool "$SUPPORT" echo '{"text":"hello"}'

step "support-bot (for alice) calls whoami: the upstream verifies the proxy's signed identity header"
tool "$SUPPORT" whoami '{}'

step "support-bot (for alice) calls delete_record: not on its allow list"
tool "$SUPPORT" delete_record '{"id":"42"}'

step "ide-agent (for bob, via planner) calls whoami"
tool "$IDE" whoami '{}'

step "ide-agent (for bob) calls countdown: an SSE response, relayed as it is produced"
tool "$IDE" countdown '{"from":3}' -N

step "ide-agent (for bob) calls fail: the tool reports an error"
tool "$IDE" fail '{}'

step "ide-agent (for bob) calls delete_record: explicitly denied"
tool "$IDE" delete_record '{"id":"42"}'

step "header says echo, body says delete_record: rejected with -32020"
call "$IDE" tools/call echo \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_record","arguments":{"id":"42"}}}'

step "support-bot calls echo three more times: the per-agent-and-tool bucket holds 3"
for i in 2 3 4; do tool "$SUPPORT" echo "{\"text\":\"call $i\"}"; done

step "old revision (2025-06-18): ide-agent opens a session, support-bot tries to reuse it"
session=$(curl -sS -o /dev/null -D - -X POST "$endpoint" \
  -H "Authorization: Bearer $IDE" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo-ide","version":"1.0"}}}' \
  | tr -d '\r' | awk 'tolower($1)=="mcp-session-id:" {print $2}')
legacy() { # legacy TOKEN
  curl -sS -w ' (HTTP %{http_code})\n' -X POST "$endpoint" \
    -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2025-06-18' \
    -H "Mcp-Session-Id: $session" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":2,"b":3}}}'
}
echo "ide-agent:   $(legacy "$IDE")"
echo "support-bot: $(legacy "$SUPPORT")"

step "metrics (the user is never a label)"
curl -sS "$proxy/metrics" | grep -E '^mcpwho_(calls_total|denials_total|auth_failures_total)' | sort

kill "$proxy_pid" && wait "$proxy_pid" 2>/dev/null || true

log=$work/demo-audit.jsonl

step "one audit record"
sed -n '4p' "$log"

step "mcpwho audit verify"
"$work/mcpwho" audit verify "$log"

step "mcpwho audit report"
"$work/mcpwho" audit report "$log"

step "mcpwho audit report --agent support-bot --tool 'delete_*'"
"$work/mcpwho" audit report "$log" --agent support-bot --tool 'delete_*'

step "edit one record (alice -> mallory) in a copy, then verify the copy"
sed '4s/"user":"alice"/"user":"mallory"/' "$log" > "$work/tampered.jsonl"
"$work/mcpwho" audit verify "$work/tampered.jsonl" || true

step "drop one record from a copy, then verify the copy"
sed -n '6!p' "$log" > "$work/thinned.jsonl"
"$work/mcpwho" audit verify "$work/thinned.jsonl" || true
